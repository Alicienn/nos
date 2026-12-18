//! Server wiring for the four-eyes change proposal workflow (`nos_txn::proposals`):
//!
//! - `nos-server proposal create --title <text> --device <id> --file <xml> [--author <user>]`
//! - `nos-server proposal list [--status <status>] [--limit <n>] [--json]`
//! - `nos-server proposal show <id> [--json]`
//! - `nos-server proposal plan <id> [--actor <user>]`
//! - `nos-server proposal submit <id> [--actor <user>]`
//! - `nos-server proposal comment <id> --text <text> [--author <user>]`
//! - `nos-server proposal waive <id> --rule <name> --reason <text> [--actor <user>]`
//! - `nos-server proposal approve <id> --fingerprint <hex> [--validator <user>]`
//! - `nos-server proposal reject <id> --reason <text> [--actor <user>]`
//! - `nos-server proposal deploy <id> [--actor <user>]`
//!
//! When a `nacm:` policy is loaded, `NacmEquipements` is used as [`PermissionControl`] to enforce
//! `nos:valider-proposition` and rule `derogation_right` waivers. Without a `nacm:` section, local
//! CLI operators are authorized by default while the four-eyes invariant (`validator != author`)
//! remains strictly enforced by [`WorkflowProposal`].

use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;
use std::sync::Arc;

use nos_connect::netconf_client::NetconfConnector;
use nos_devices::inventory::Inventory;
use nos_north::commands::separate_globals_j2;
use nos_store::audit::{ActorIdentity, EntryListener};
use nos_store::engine::DeviceId;
use nos_txn::plan::{ModificationTarget, PlanFingerprint};
use nos_txn::proposals::{
    DeploymentReport, PROPOSALS_PAGE_MAX, Proposal, ProposalContent, ProposalIdentifier,
    ProposalStatus, WorkflowProposal,
};
use nos_txn::rules::{PermissionControl, Waiver};
use nos_txn::transaction::{Clock, DeviceProvider, SystemClock, TransactionContext};

use crate::assembly::Server;
use crate::cluster::ClusterNode;

/// Maximum size of a device configuration XML file accepted by `proposal create` (16 MiB).
const MAX_XML_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Default local actor name when `--author` / `--actor` / `--validator` is omitted.
const DEFAULT_LOCAL_ACTOR: &str = "local";

/// Usage text for the `proposal` control commands.
pub const PROPOSAL_USAGE: &str = "\
usage : nos-server proposal list [--status <status>] [--limit <1..1000>] [--json]
        nos-server proposal show <id> [--json]
        nos-server proposal create --title <text> --device <id> --file <xml> [--author <user>]
        nos-server proposal plan <id> [--actor <user>]
        nos-server proposal submit <id> [--actor <user>]
        nos-server proposal comment <id> --text <text> [--author <user>]
        nos-server proposal waive <id> --rule <name> --reason <text> [--actor <user>]
        nos-server proposal approve <id> --fingerprint <hex> [--validator <user>]
        nos-server proposal reject <id> --reason <text> [--actor <user>]
        nos-server proposal deploy <id> [--actor <user>]
";

/// Whether `command` is a `proposal ...` or `proposals ...` control command.
pub fn is_proposal_command(command: &[String]) -> bool {
    let tokens = match separate_globals_j2(command) {
        Ok((_, rest)) => rest,
        Err(_) => command,
    };
    matches!(
        tokens.first().map(String::as_str),
        Some("proposal" | "proposals")
    )
}

/// Fallback permission control used only when no `nacm:` section is configured on the server.
/// The four-eyes invariant (`validator != author`) is still enforced by [`WorkflowProposal`].
struct LocalDefaultPermissions;

impl PermissionControl for LocalDefaultPermissions {
    fn authorized(&self, _actor: &ActorIdentity, _permission: &str) -> bool {
        true
    }
}

/// Builds a [`WorkflowProposal`] backed by the server's store, audit log, rules, and permissions.
pub fn workflow_for_server(server: &Server) -> WorkflowProposal {
    let permissions: Arc<dyn PermissionControl> = server
        .shared_rule_permissions()
        .unwrap_or_else(|| Arc::new(LocalDefaultPermissions));
    WorkflowProposal {
        store: server.shared_store(),
        audit: server.shared_audit_log(),
        rules: server.shared_rule_set(),
        permissions,
    }
}

/// Parses a CLI status filter in either English or canonical French form.
pub fn parse_status(raw: &str) -> Option<ProposalStatus> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "draft" | "brouillon" => Some(ProposalStatus::Draft),
        "computed-plan" | "plan-calcule" => Some(ProposalStatus::ComputedPlan),
        "in-review" | "en-revue" => Some(ProposalStatus::InReview),
        "approved" | "approuvee" => Some(ProposalStatus::Approved),
        "rejected" | "rejetee" => Some(ProposalStatus::RejectedProposal),
        "in-deployment" | "en-deploiement" => Some(ProposalStatus::InDeployment),
        "deployed" | "deployee" => Some(ProposalStatus::Deployed),
        "failed" | "echouee" => Some(ProposalStatus::Unsuccessful),
        "stale" | "perimee" => Some(ProposalStatus::Stale),
        _ => None,
    }
}

/// English display name for a [`ProposalStatus`].
pub fn status_name(status: ProposalStatus) -> &'static str {
    match status {
        ProposalStatus::Draft => "draft",
        ProposalStatus::ComputedPlan => "computed-plan",
        ProposalStatus::InReview => "in-review",
        ProposalStatus::Approved => "approved",
        ProposalStatus::RejectedProposal => "rejected",
        ProposalStatus::InDeployment => "in-deployment",
        ProposalStatus::Deployed => "deployed",
        ProposalStatus::Unsuccessful => "failed",
        ProposalStatus::Stale => "stale",
    }
}

/// Control facade for executing `nos-server proposal ...` commands.
pub struct ProposalControl<'a> {
    /// Server backing the store, audit log, device provider, and connectors.
    pub server: &'a Server,
    /// Cluster node, used to refuse mutating commands on followers.
    pub cluster: Option<Arc<ClusterNode>>,
}

impl ProposalControl<'_> {
    /// Executes a `nos-server proposal ...` command and returns an exit code
    /// (`0` success, `1` execution error, `2` usage error).
    pub async fn execute(
        &self,
        command: &[String],
        output: &mut impl Write,
        errors: &mut impl Write,
    ) -> u8 {
        let tokens = match separate_globals_j2(command) {
            Ok((_, rest)) => rest,
            Err(_) => command,
        };
        let args: Vec<&str> = tokens.iter().skip(1).map(String::as_str).collect();
        match args.as_slice() {
            ["list", rest @ ..] => self.cmd_list(rest, output, errors),
            ["show", id, rest @ ..] => self.cmd_show(id, rest, output, errors),
            ["create", rest @ ..] => {
                if let Some(code) = self.require_leader(errors) {
                    return code;
                }
                self.cmd_create(rest, output, errors)
            }
            ["plan", id, rest @ ..] => {
                if let Some(code) = self.require_leader(errors) {
                    return code;
                }
                self.cmd_plan(id, rest, output, errors)
            }
            ["submit", id, rest @ ..] => {
                if let Some(code) = self.require_leader(errors) {
                    return code;
                }
                self.cmd_submit(id, rest, output, errors)
            }
            ["comment", id, rest @ ..] => {
                if let Some(code) = self.require_leader(errors) {
                    return code;
                }
                self.cmd_comment(id, rest, output, errors)
            }
            ["waive", id, rest @ ..] => {
                if let Some(code) = self.require_leader(errors) {
                    return code;
                }
                self.cmd_waive(id, rest, output, errors)
            }
            ["approve", id, rest @ ..] => {
                if let Some(code) = self.require_leader(errors) {
                    return code;
                }
                self.cmd_approve(id, rest, output, errors)
            }
            ["reject", id, rest @ ..] => {
                if let Some(code) = self.require_leader(errors) {
                    return code;
                }
                self.cmd_reject(id, rest, output, errors)
            }
            ["deploy", id, rest @ ..] => {
                if let Some(code) = self.require_leader(errors) {
                    return code;
                }
                self.cmd_deploy(id, rest, output, errors).await
            }
            ["--help" | "-h" | "help"] => {
                let _ = output.write_all(PROPOSAL_USAGE.as_bytes());
                0
            }
            _ => {
                let _ = errors.write_all(PROPOSAL_USAGE.as_bytes());
                2
            }
        }
    }

    fn require_leader(&self, errors: &mut impl Write) -> Option<u8> {
        if let Err(err) = crate::assembly::refuse_if_follower(self.cluster.as_deref()) {
            let _ = writeln!(errors, "error: {err}");
            return Some(1);
        }
        None
    }

    fn cmd_list(&self, rest: &[&str], output: &mut impl Write, errors: &mut impl Write) -> u8 {
        let mut status_filter: Option<ProposalStatus> = None;
        let mut limit: usize = 100;
        let mut as_json = false;
        let mut i = 0;
        while i < rest.len() {
            match rest[i] {
                "--status" => {
                    let Some(raw) = rest.get(i + 1) else {
                        let _ = writeln!(errors, "error: --status expects a value");
                        return 2;
                    };
                    let Some(parsed) = parse_status(raw) else {
                        let _ = writeln!(errors, "error: unknown proposal status `{raw}`");
                        return 2;
                    };
                    status_filter = Some(parsed);
                    i += 2;
                }
                "--limit" => {
                    let Some(raw) = rest.get(i + 1) else {
                        let _ = writeln!(errors, "error: --limit expects a number");
                        return 2;
                    };
                    let Ok(parsed) = raw.parse::<usize>() else {
                        let _ = writeln!(errors, "error: invalid --limit `{raw}`");
                        return 2;
                    };
                    if parsed == 0 || parsed > PROPOSALS_PAGE_MAX {
                        let _ = writeln!(
                            errors,
                            "error: --limit must be between 1 and {PROPOSALS_PAGE_MAX}"
                        );
                        return 2;
                    }
                    limit = parsed;
                    i += 2;
                }
                "--json" => {
                    as_json = true;
                    i += 1;
                }
                other => {
                    let _ = writeln!(errors, "error: unknown option `{other}`");
                    return 2;
                }
            }
        }

        let workflow = workflow_for_server(self.server);
        let proposals = match workflow.list_entries(status_filter, None, limit) {
            Ok(list) => list,
            Err(err) => {
                let _ = writeln!(errors, "error: {err}");
                return 1;
            }
        };

        if as_json {
            let items: Vec<String> = proposals.iter().map(proposal_summary_json).collect();
            let _ = writeln!(output, "{{\"proposals\":[{}]}}", items.join(","));
            return 0;
        }

        if proposals.is_empty() {
            let _ = writeln!(output, "no proposals");
            return 0;
        }
        for p in &proposals {
            let _ = writeln!(
                output,
                "{}\t{}\t{}\t{} device(s)\t{}",
                p.id,
                status_name(p.status),
                p.author.user,
                p.content.modifications.len(),
                p.title
            );
        }
        0
    }

    fn cmd_show(
        &self,
        raw_id: &str,
        rest: &[&str],
        output: &mut impl Write,
        errors: &mut impl Write,
    ) -> u8 {
        let mut as_json = false;
        for arg in rest {
            if *arg == "--json" {
                as_json = true;
            } else {
                let _ = writeln!(errors, "error: unknown option `{arg}`");
                return 2;
            }
        }
        let Some(id) = parse_id(raw_id, errors) else {
            return 2;
        };
        let workflow = workflow_for_server(self.server);
        let proposal = match workflow.read(id) {
            Ok(p) => p,
            Err(err) => {
                let _ = writeln!(errors, "error: {err}");
                return 1;
            }
        };
        if as_json {
            let _ = writeln!(output, "{}", proposal_detail_json(&proposal));
            return 0;
        }
        write_proposal_detail(&proposal, output);
        0
    }

    fn cmd_create(&self, rest: &[&str], output: &mut impl Write, errors: &mut impl Write) -> u8 {
        let mut title: Option<&str> = None;
        let mut device_raw: Option<&str> = None;
        let mut file_raw: Option<&str> = None;
        let mut author_raw: &str = DEFAULT_LOCAL_ACTOR;
        let mut i = 0;
        while i < rest.len() {
            match rest[i] {
                "--title" => {
                    title = rest.get(i + 1).copied();
                    i += 2;
                }
                "--device" => {
                    device_raw = rest.get(i + 1).copied();
                    i += 2;
                }
                "--file" => {
                    file_raw = rest.get(i + 1).copied();
                    i += 2;
                }
                "--author" => {
                    let Some(val) = rest.get(i + 1).copied() else {
                        let _ = writeln!(errors, "error: --author expects a value");
                        return 2;
                    };
                    author_raw = val;
                    i += 2;
                }
                other => {
                    let _ = writeln!(errors, "error: unknown option `{other}`");
                    return 2;
                }
            }
        }
        let (Some(title), Some(device_raw), Some(file_raw)) = (title, device_raw, file_raw) else {
            let _ = writeln!(
                errors,
                "error: --title, --device and --file are required for proposal create"
            );
            return 2;
        };
        let Ok(device_id) = DeviceId::new(device_raw) else {
            let _ = writeln!(errors, "error: invalid device identifier `{device_raw}`");
            return 2;
        };
        let Some(actor) = build_actor(author_raw, errors) else {
            return 2;
        };
        let xml_bytes = match read_bounded_file(Path::new(file_raw)) {
            Ok(bytes) => bytes,
            Err(msg) => {
                let _ = writeln!(errors, "error: {msg}");
                return 1;
            }
        };
        let record = match Inventory::on(&self.server.shared_store()).obtain(&device_id) {
            Ok(Some(rec)) => rec,
            Ok(None) => {
                let _ = writeln!(errors, "error: device `{device_id}` not found in inventory");
                return 1;
            }
            Err(err) => {
                let _ = writeln!(errors, "error: {err}");
                return 1;
            }
        };
        let schema = match self.server.schema(&record) {
            Ok(s) => s,
            Err(err) => {
                let _ = writeln!(errors, "error: {err}");
                return 1;
            }
        };
        let tree = match nos_data::codec_xml::decoder_xml(
            &schema,
            &xml_bytes,
            &nos_data::codec_xml::DecodingOptions::default(),
        ) {
            Ok(t) => t,
            Err(err) => {
                let _ = writeln!(errors, "error: invalid XML configuration: {err}");
                return 1;
            }
        };
        let mut modifications = BTreeMap::new();
        modifications.insert(device_id, ModificationTarget::Wanted(tree));
        let workflow = workflow_for_server(self.server);
        let clock = SystemClock;
        match workflow.create(
            ProposalContent {
                modifications,
                strategy: None,
            },
            actor,
            title,
            clock.now(),
        ) {
            Ok(proposal) => {
                let _ = writeln!(
                    output,
                    "proposal {} created ({})",
                    proposal.id,
                    status_name(proposal.status)
                );
                0
            }
            Err(err) => {
                let _ = writeln!(errors, "error: {err}");
                1
            }
        }
    }

    fn cmd_plan(
        &self,
        raw_id: &str,
        rest: &[&str],
        output: &mut impl Write,
        errors: &mut impl Write,
    ) -> u8 {
        let Some(id) = parse_id(raw_id, errors) else {
            return 2;
        };
        let Some(actor_name) = parse_optional_actor(rest, "--actor", errors) else {
            return 2;
        };
        let Some(actor) = build_actor(actor_name, errors) else {
            return 2;
        };
        let workflow = workflow_for_server(self.server);
        let connector = NetconfConnector::new();
        let clock = SystemClock;
        let store = self.server.shared_store();
        let ctx = TransactionContext::new(
            &store,
            &connector,
            self.server.transaction_locks(),
            self.server,
            &clock,
        )
        .with_audit(self.server.audit_log())
        .with_settings(self.server.transaction_settings().clone());
        match workflow.compute_plan(&ctx, id, actor) {
            Ok(proposal) => {
                let _ = writeln!(
                    output,
                    "proposal {} planned ({})",
                    proposal.id,
                    status_name(proposal.status)
                );
                if let Some(fp) = proposal.fingerprint_content {
                    let _ = writeln!(output, "fingerprint {fp}");
                }
                let _ = writeln!(output, "verdicts {}", proposal.verdicts.len());
                0
            }
            Err(err) => {
                let _ = writeln!(errors, "error: {err}");
                1
            }
        }
    }

    fn cmd_submit(
        &self,
        raw_id: &str,
        rest: &[&str],
        output: &mut impl Write,
        errors: &mut impl Write,
    ) -> u8 {
        let Some(id) = parse_id(raw_id, errors) else {
            return 2;
        };
        let Some(actor_name) = parse_optional_actor(rest, "--actor", errors) else {
            return 2;
        };
        let Some(actor) = build_actor(actor_name, errors) else {
            return 2;
        };
        let workflow = workflow_for_server(self.server);
        match workflow.submit(id, actor) {
            Ok(proposal) => {
                let _ = writeln!(
                    output,
                    "proposal {} submitted ({})",
                    proposal.id,
                    status_name(proposal.status)
                );
                0
            }
            Err(err) => {
                let _ = writeln!(errors, "error: {err}");
                1
            }
        }
    }

    fn cmd_comment(
        &self,
        raw_id: &str,
        rest: &[&str],
        output: &mut impl Write,
        errors: &mut impl Write,
    ) -> u8 {
        let Some(id) = parse_id(raw_id, errors) else {
            return 2;
        };
        let mut text: Option<&str> = None;
        let mut author_raw: &str = DEFAULT_LOCAL_ACTOR;
        let mut i = 0;
        while i < rest.len() {
            match rest[i] {
                "--text" => {
                    text = rest.get(i + 1).copied();
                    i += 2;
                }
                "--author" => {
                    let Some(val) = rest.get(i + 1).copied() else {
                        let _ = writeln!(errors, "error: --author expects a value");
                        return 2;
                    };
                    author_raw = val;
                    i += 2;
                }
                other => {
                    let _ = writeln!(errors, "error: unknown option `{other}`");
                    return 2;
                }
            }
        }
        let Some(text) = text else {
            let _ = writeln!(errors, "error: --text is required for proposal comment");
            return 2;
        };
        let Some(author) = build_actor(author_raw, errors) else {
            return 2;
        };
        let workflow = workflow_for_server(self.server);
        match workflow.add_comment(id, author, None, text.to_owned()) {
            Ok(()) => {
                let _ = writeln!(output, "comment added to proposal {id}");
                0
            }
            Err(err) => {
                let _ = writeln!(errors, "error: {err}");
                1
            }
        }
    }

    fn cmd_waive(
        &self,
        raw_id: &str,
        rest: &[&str],
        output: &mut impl Write,
        errors: &mut impl Write,
    ) -> u8 {
        let Some(id) = parse_id(raw_id, errors) else {
            return 2;
        };
        let mut rule: Option<&str> = None;
        let mut reason: Option<&str> = None;
        let mut actor_raw: &str = DEFAULT_LOCAL_ACTOR;
        let mut i = 0;
        while i < rest.len() {
            match rest[i] {
                "--rule" => {
                    rule = rest.get(i + 1).copied();
                    i += 2;
                }
                "--reason" => {
                    reason = rest.get(i + 1).copied();
                    i += 2;
                }
                "--actor" => {
                    let Some(val) = rest.get(i + 1).copied() else {
                        let _ = writeln!(errors, "error: --actor expects a value");
                        return 2;
                    };
                    actor_raw = val;
                    i += 2;
                }
                other => {
                    let _ = writeln!(errors, "error: unknown option `{other}`");
                    return 2;
                }
            }
        }
        let (Some(rule), Some(reason)) = (rule, reason) else {
            let _ = writeln!(
                errors,
                "error: --rule and --reason are required for proposal waive"
            );
            return 2;
        };
        let Some(actor) = build_actor(actor_raw, errors) else {
            return 2;
        };
        let workflow = workflow_for_server(self.server);
        let proposal = match workflow.read(id) {
            Ok(p) => p,
            Err(err) => {
                let _ = writeln!(errors, "error: {err}");
                return 1;
            }
        };
        let Some(fp) = proposal.fingerprint_content else {
            let _ = writeln!(
                errors,
                "error: proposal {id} has no computed plan fingerprint yet"
            );
            return 1;
        };
        let clock = SystemClock;
        let waiver = match Waiver::new_value(rule, actor, proposal.author, reason, fp, clock.now())
        {
            Ok(w) => w,
            Err(err) => {
                let _ = writeln!(errors, "error: {err}");
                return 1;
            }
        };
        match workflow.waive(id, waiver) {
            Ok(updated) => {
                let _ = writeln!(
                    output,
                    "waiver attached to proposal {} (total waivers: {})",
                    updated.id,
                    updated.waivers.len()
                );
                0
            }
            Err(err) => {
                let _ = writeln!(errors, "error: {err}");
                1
            }
        }
    }

    fn cmd_approve(
        &self,
        raw_id: &str,
        rest: &[&str],
        output: &mut impl Write,
        errors: &mut impl Write,
    ) -> u8 {
        let Some(id) = parse_id(raw_id, errors) else {
            return 2;
        };
        let mut fp_raw: Option<&str> = None;
        let mut validator_raw: &str = DEFAULT_LOCAL_ACTOR;
        let mut i = 0;
        while i < rest.len() {
            match rest[i] {
                "--fingerprint" => {
                    fp_raw = rest.get(i + 1).copied();
                    i += 2;
                }
                "--validator" => {
                    let Some(val) = rest.get(i + 1).copied() else {
                        let _ = writeln!(errors, "error: --validator expects a value");
                        return 2;
                    };
                    validator_raw = val;
                    i += 2;
                }
                other => {
                    let _ = writeln!(errors, "error: unknown option `{other}`");
                    return 2;
                }
            }
        }
        let Some(fp_raw) = fp_raw else {
            let _ = writeln!(
                errors,
                "error: --fingerprint is required for proposal approve"
            );
            return 2;
        };
        let Ok(fp) = fp_raw.parse::<PlanFingerprint>() else {
            let _ = writeln!(errors, "error: invalid plan fingerprint `{fp_raw}`");
            return 2;
        };
        let Some(validator) = build_actor(validator_raw, errors) else {
            return 2;
        };
        let workflow = workflow_for_server(self.server);
        match workflow.validate(id, validator, fp) {
            Ok(proposal) => {
                let _ = writeln!(
                    output,
                    "proposal {} approved ({})",
                    proposal.id,
                    status_name(proposal.status)
                );
                0
            }
            Err(err) => {
                let _ = writeln!(errors, "error: {err}");
                1
            }
        }
    }

    fn cmd_reject(
        &self,
        raw_id: &str,
        rest: &[&str],
        output: &mut impl Write,
        errors: &mut impl Write,
    ) -> u8 {
        let Some(id) = parse_id(raw_id, errors) else {
            return 2;
        };
        let mut reason: Option<&str> = None;
        let mut actor_raw: &str = DEFAULT_LOCAL_ACTOR;
        let mut i = 0;
        while i < rest.len() {
            match rest[i] {
                "--reason" => {
                    reason = rest.get(i + 1).copied();
                    i += 2;
                }
                "--actor" => {
                    let Some(val) = rest.get(i + 1).copied() else {
                        let _ = writeln!(errors, "error: --actor expects a value");
                        return 2;
                    };
                    actor_raw = val;
                    i += 2;
                }
                other => {
                    let _ = writeln!(errors, "error: unknown option `{other}`");
                    return 2;
                }
            }
        }
        let Some(reason) = reason else {
            let _ = writeln!(errors, "error: --reason is required for proposal reject");
            return 2;
        };
        let Some(actor) = build_actor(actor_raw, errors) else {
            return 2;
        };
        let workflow = workflow_for_server(self.server);
        match workflow.reject(id, actor, reason) {
            Ok(proposal) => {
                let _ = writeln!(
                    output,
                    "proposal {} rejected ({})",
                    proposal.id,
                    status_name(proposal.status)
                );
                0
            }
            Err(err) => {
                let _ = writeln!(errors, "error: {err}");
                1
            }
        }
    }

    async fn cmd_deploy(
        &self,
        raw_id: &str,
        rest: &[&str],
        output: &mut impl Write,
        errors: &mut impl Write,
    ) -> u8 {
        let Some(id) = parse_id(raw_id, errors) else {
            return 2;
        };
        let Some(actor_name) = parse_optional_actor(rest, "--actor", errors) else {
            return 2;
        };
        let Some(actor) = build_actor(actor_name, errors) else {
            return 2;
        };
        let connector = match self.server.fenced_connector(NetconfConnector::new()) {
            Ok(c) => c,
            Err(err) => {
                let _ = writeln!(errors, "error: {err}");
                return 1;
            }
        };
        let workflow = workflow_for_server(self.server);
        let clock = SystemClock;
        let store = self.server.shared_store();
        let ctx = TransactionContext::new(
            &store,
            &connector,
            self.server.transaction_locks(),
            self.server,
            &clock,
        )
        .with_audit(self.server.audit_log())
        .with_settings(self.server.transaction_settings().clone());
        match workflow.deploy(&ctx, id, actor).await {
            Ok(DeploymentReport::Direct { commit }) => {
                match commit {
                    Some(num) => {
                        let _ = writeln!(output, "proposal {id} deployed (commit {num})");
                    }
                    None => {
                        let _ = writeln!(output, "proposal {id} deployed (no-op)");
                    }
                }
                0
            }
            Ok(DeploymentReport::Waves(report)) => {
                let _ = writeln!(
                    output,
                    "proposal {id} deployed via waves ({:?})",
                    report.state
                );
                0
            }
            Err(err) => {
                let _ = writeln!(errors, "error: {err}");
                1
            }
        }
    }
}

fn parse_id(raw: &str, errors: &mut impl Write) -> Option<ProposalIdentifier> {
    match raw.parse::<ProposalIdentifier>() {
        Ok(id) => Some(id),
        Err(_) => {
            let _ = writeln!(errors, "error: invalid proposal identifier `{raw}`");
            None
        }
    }
}

fn parse_optional_actor<'a>(
    rest: &'a [&'a str],
    flag: &str,
    errors: &mut impl Write,
) -> Option<&'a str> {
    match rest {
        [] => Some(DEFAULT_LOCAL_ACTOR),
        [f, val] if *f == flag => Some(val),
        _ => {
            let _ = writeln!(errors, "error: expected optional `{flag} <user>`");
            None
        }
    }
}

fn build_actor(name: &str, errors: &mut impl Write) -> Option<ActorIdentity> {
    match ActorIdentity::new_value(name, EntryListener::Cli) {
        Ok(actor) => Some(actor),
        Err(err) => {
            let _ = writeln!(errors, "error: invalid actor `{name}`: {err}");
            None
        }
    }
}

fn read_bounded_file(path: &Path) -> Result<Vec<u8>, String> {
    let meta =
        std::fs::metadata(path).map_err(|e| format!("cannot read `{}`: {e}", path.display()))?;
    if meta.len() > MAX_XML_FILE_BYTES {
        return Err(format!(
            "`{}` exceeds the {MAX_XML_FILE_BYTES}-byte limit",
            path.display()
        ));
    }
    std::fs::read(path).map_err(|e| format!("cannot read `{}`: {e}", path.display()))
}

fn json_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn json_opt_string(value: Option<&str>) -> String {
    value.map_or_else(|| "null".to_owned(), json_string)
}

fn json_devices(p: &Proposal) -> String {
    let items: Vec<String> = p
        .content
        .modifications
        .keys()
        .map(|d| json_string(&d.to_string()))
        .collect();
    format!("[{}]", items.join(","))
}

fn proposal_summary_json(p: &Proposal) -> String {
    let fp = p.fingerprint_content.map(|f| f.to_string());
    let commit = p.commit_deployment.map(|c| c.to_string());
    format!(
        "{{\"id\":{},\"status\":{},\"title\":{},\"author\":{},\"devices\":{},\"fingerprint\":{},\"verdicts\":{},\"waivers\":{},\"comments\":{},\"commit_deployment\":{}}}",
        json_string(&p.id.to_string()),
        json_string(status_name(p.status)),
        json_string(&p.title),
        json_string(&p.author.user),
        json_devices(p),
        json_opt_string(fp.as_deref()),
        p.verdicts.len(),
        p.waivers.len(),
        p.comments.len(),
        json_opt_string(commit.as_deref()),
    )
}

fn proposal_detail_json(p: &Proposal) -> String {
    let comments: Vec<String> = p
        .comments
        .iter()
        .map(|c| {
            format!(
                "{{\"author\":{},\"obsolete\":{},\"text\":{}}}",
                json_string(&c.author.user),
                c.obsolete,
                json_string(&c.text),
            )
        })
        .collect();
    let notices: Vec<String> = p
        .notice
        .iter()
        .map(|n| {
            let fp = n.fingerprint.map(|f| f.to_string());
            format!(
                "{{\"actor\":{},\"approved\":{},\"reason\":{},\"fingerprint\":{}}}",
                json_string(&n.actor.user),
                n.approved,
                json_opt_string(n.pattern.as_deref()),
                json_opt_string(fp.as_deref()),
            )
        })
        .collect();
    let waivers: Vec<String> = p
        .waivers
        .iter()
        .map(|w| {
            format!(
                "{{\"rule\":{},\"actor\":{},\"justification\":{}}}",
                json_string(&w.rule),
                json_string(&w.actor.user),
                json_string(&w.justification),
            )
        })
        .collect();
    let fp = p.fingerprint_content.map(|f| f.to_string());
    let commit = p.commit_deployment.map(|c| c.to_string());
    format!(
        "{{\"id\":{},\"status\":{},\"title\":{},\"author\":{},\"devices\":{},\"fingerprint\":{},\"verdicts\":{},\"waivers\":[{}],\"comments\":[{}],\"notices\":[{}],\"commit_deployment\":{}}}",
        json_string(&p.id.to_string()),
        json_string(status_name(p.status)),
        json_string(&p.title),
        json_string(&p.author.user),
        json_devices(p),
        json_opt_string(fp.as_deref()),
        p.verdicts.len(),
        waivers.join(","),
        comments.join(","),
        notices.join(","),
        json_opt_string(commit.as_deref()),
    )
}

fn write_proposal_detail(p: &Proposal, output: &mut impl Write) {
    let _ = writeln!(output, "id          : {}", p.id);
    let _ = writeln!(output, "status      : {}", status_name(p.status));
    let _ = writeln!(output, "title       : {}", p.title);
    let _ = writeln!(output, "author      : {}", p.author.user);
    let devices: Vec<String> = p
        .content
        .modifications
        .keys()
        .map(ToString::to_string)
        .collect();
    let _ = writeln!(output, "devices     : {}", devices.join(", "));
    if let Some(fp) = p.fingerprint_content {
        let _ = writeln!(output, "fingerprint : {fp}");
    }
    let _ = writeln!(output, "verdicts    : {}", p.verdicts.len());
    let _ = writeln!(output, "waivers     : {}", p.waivers.len());
    let _ = writeln!(output, "comments    : {}", p.comments.len());
    if let Some(commit) = p.commit_deployment {
        let _ = writeln!(output, "commit      : {commit}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Configuration;
    use nos_connect::profile::EffectiveSettings;
    use nos_devices::inventory::{CredentialsSource, Device};
    use nos_yang::context::{ContextBuilder, FormatSource, YangContext};

    fn test_schema() -> Arc<YangContext> {
        let yang = r#"
module test-proposal-dev {
  yang-version 1.1;
  namespace "urn:nos:test:proposal-dev";
  prefix tpd;
  container system {
    leaf hostname { type string; }
  }
}
"#;
        let ctx = ContextBuilder::new()
            .add_module_text(yang, FormatSource::Yang)
            .expect("add test YANG")
            .compile()
            .expect("load test YANG");
        Arc::new(ctx)
    }

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "nos-proposal-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    fn vec_s(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn command_detection_and_status_parsing() {
        assert!(is_proposal_command(&vec_s(&["proposal", "list"])));
        assert!(is_proposal_command(&vec_s(&["proposals", "list"])));
        assert!(!is_proposal_command(&vec_s(&["mcp", "status"])));
        assert_eq!(parse_status("draft"), Some(ProposalStatus::Draft));
        assert_eq!(parse_status("brouillon"), Some(ProposalStatus::Draft));
        assert_eq!(
            parse_status("computed-plan"),
            Some(ProposalStatus::ComputedPlan)
        );
        assert_eq!(parse_status("in-review"), Some(ProposalStatus::InReview));
        assert_eq!(parse_status("approved"), Some(ProposalStatus::Approved));
        assert_eq!(
            parse_status("rejected"),
            Some(ProposalStatus::RejectedProposal)
        );
        assert_eq!(
            parse_status("in-deployment"),
            Some(ProposalStatus::InDeployment)
        );
        assert_eq!(parse_status("deployed"), Some(ProposalStatus::Deployed));
        assert_eq!(parse_status("failed"), Some(ProposalStatus::Unsuccessful));
        assert_eq!(parse_status("stale"), Some(ProposalStatus::Stale));
        assert_eq!(parse_status("bogus"), None);
        assert_eq!(status_name(ProposalStatus::Draft), "draft");
        assert_eq!(status_name(ProposalStatus::Approved), "approved");
        assert_eq!(status_name(ProposalStatus::RejectedProposal), "rejected");
        assert_eq!(json_string("a\"b\\c\nd"), "\"a\\\"b\\\\c\\nd\"");
    }

    #[tokio::test]
    async fn proposal_control_full_four_eyes_and_reject_lifecycle() {
        let dir = temp_dir("lifecycle");
        let profiles_dir = dir.join("profiles");
        std::fs::create_dir_all(&profiles_dir).expect("profiles dir");
        let cfg = Configuration {
            data: dir.join("data"),
            profiles: profiles_dir,
            cache_schemas: dir.join("cache"),
            ..Configuration::default()
        };
        let server = Arc::new(Server::open(&cfg).expect("open server"));
        let schema = test_schema();
        let record = Device::new(
            "pe-1",
            "127.0.0.1",
            "test-profile",
            CredentialsSource::Environment {
                user: "NOS_TEST_USER".to_owned(),
                password: "NOS_TEST_PASS".to_owned(),
            },
            "SHA256:abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ",
        )
        .expect("device record");
        let dev_id = record.id.clone();
        Inventory::on(&server.shared_store())
            .add(
                record,
                &["test-profile".to_owned()],
                "test",
                SystemClock.now(),
            )
            .expect("register device");
        let empty = nos_data::tree::DataTree::new(Arc::clone(&schema));
        let difference = nos_data::diff::diff(&empty, &empty).expect("empty diff");
        server
            .shared_store()
            .validate_commit(nos_store::engine::NewCommit {
                author: "test".to_owned(),
                message: "init".to_owned(),
                timestamp: SystemClock.now(),
                changes: vec![nos_store::engine::DeviceChange::Config {
                    device: dev_id.clone(),
                    base: None,
                    difference,
                }],
            })
            .expect("seed base config");

        let control = ProposalControl {
            server: &server,
            cluster: None,
        };

        // Empty list returns 0.
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = control
            .execute(&vec_s(&["proposal", "list"]), &mut out, &mut err)
            .await;
        assert_eq!(code, 0);
        assert!(String::from_utf8(out).unwrap().contains("no proposals"));

        // Help returns 0, unknown subcommand returns 2.
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(
            control
                .execute(&vec_s(&["proposal", "help"]), &mut out, &mut err)
                .await,
            0
        );
        assert_eq!(
            control
                .execute(&vec_s(&["proposal", "unknown"]), &mut out, &mut err)
                .await,
            2
        );

        // Create proposal via WorkflowProposal directly (schema already in memory).
        let wf = workflow_for_server(&server);
        let alice = ActorIdentity::new_value("alice", EntryListener::Cli).expect("alice");
        let bob = ActorIdentity::new_value("bob", EntryListener::Cli).expect("bob");
        let xml = b"<system xmlns=\"urn:nos:test:proposal-dev\"><hostname>pe1-updated</hostname></system>";
        let desired = nos_data::codec_xml::decoder_xml(
            &schema,
            xml,
            &nos_data::codec_xml::DecodingOptions::default(),
        )
        .expect("decode xml");
        let mut mods = BTreeMap::new();
        mods.insert(dev_id.clone(), ModificationTarget::Wanted(desired));
        let created = wf
            .create(
                ProposalContent {
                    modifications: mods.clone(),
                    strategy: None,
                },
                alice.clone(),
                "Update pe-1 hostname",
                SystemClock.now(),
            )
            .expect("create proposal");
        let id_str = created.id.to_string();

        // List JSON & show text/JSON work.
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = control
            .execute(
                &vec_s(&["proposal", "list", "--status", "draft", "--json"]),
                &mut out,
                &mut err,
            )
            .await;
        assert_eq!(code, 0);
        let list_text = String::from_utf8(out).expect("utf8");
        assert!(list_text.contains("\"proposals\":["), "{list_text}");
        assert!(list_text.contains("Update pe-1 hostname"), "{list_text}");

        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = control
            .execute(
                &vec_s(&["proposal", "show", &id_str, "--json"]),
                &mut out,
                &mut err,
            )
            .await;
        assert_eq!(code, 0);
        let detail_text = String::from_utf8(out).expect("utf8");
        assert!(
            detail_text.contains("\"status\":\"draft\""),
            "{detail_text}"
        );
        assert!(
            detail_text.contains("\"author\":\"alice\""),
            "{detail_text}"
        );

        // Compute plan directly with a schema-backed provider, then test CLI submit/comment/approve.
        let profile = nos_connect::profile::DeviceProfile::from_yaml(
            "name: test-profile\nbrand: example\nmodel: router\nfamily: test\nsupport_level: simulateur\nrecognition:\n  - \"urn:ietf:params:netconf:base:1.0\"\nmodules:\n  source: get-schema\n  departure: [\"test-proposal-dev\"]\ntarget_datastore: running\nread_filters:\n  - '<system xmlns=\"urn:nos:test:proposal-dev\"/>'\n",
        )
        .expect("valid profile");
        let capabilities = nos_connect::netconf_client::Capabilities::from_uris(&[
            "urn:ietf:params:netconf:base:1.0".to_owned(),
            "urn:ietf:params:netconf:capability:writable-running:1.0".to_owned(),
        ])
        .expect("valid capabilities");
        let eff = profile
            .effective_settings(&capabilities)
            .expect("effective settings");
        struct MemProvider(Arc<YangContext>, EffectiveSettings);
        impl DeviceProvider for MemProvider {
            fn schema(
                &self,
                _device: &Device,
            ) -> Result<Arc<YangContext>, nos_txn::errors::TxnError> {
                Ok(Arc::clone(&self.0))
            }
            fn settings(
                &self,
                _device: &Device,
            ) -> Result<EffectiveSettings, nos_txn::errors::TxnError> {
                Ok(self.1.clone())
            }
        }
        let provider = MemProvider(Arc::clone(&schema), eff);
        let connector = NetconfConnector::new();
        let clock = SystemClock;
        let store = server.shared_store();
        let ctx = TransactionContext::new(
            &store,
            &connector,
            server.transaction_locks(),
            &provider,
            &clock,
        )
        .with_audit(server.audit_log());
        let planned = wf
            .compute_plan(&ctx, created.id, alice.clone())
            .expect("compute plan");
        let fp = planned
            .fingerprint_content
            .expect("fingerprint")
            .to_string();

        // Submit via CLI.
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(
            control
                .execute(
                    &vec_s(&["proposal", "submit", &id_str, "--actor", "alice"]),
                    &mut out,
                    &mut err
                )
                .await,
            0
        );

        // Comment via CLI.
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(
            control
                .execute(
                    &vec_s(&[
                        "proposal",
                        "comment",
                        &id_str,
                        "--text",
                        "LGTM after peer review",
                        "--author",
                        "bob"
                    ]),
                    &mut out,
                    &mut err
                )
                .await,
            0
        );

        // Four-eyes: author alice cannot self-approve.
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(
            control
                .execute(
                    &vec_s(&[
                        "proposal",
                        "approve",
                        &id_str,
                        "--fingerprint",
                        &fp,
                        "--validator",
                        "alice"
                    ]),
                    &mut out,
                    &mut err
                )
                .await,
            1
        );

        // Distinct reviewer bob approves with matching fingerprint.
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(
            control
                .execute(
                    &vec_s(&[
                        "proposal",
                        "approve",
                        &id_str,
                        "--fingerprint",
                        &fp,
                        "--validator",
                        "bob"
                    ]),
                    &mut out,
                    &mut err
                )
                .await,
            0
        );
        assert_eq!(
            wf.read(created.id).expect("read").status,
            ProposalStatus::Approved
        );

        // Second proposal: planned then rejected via CLI.
        let second = wf
            .create(
                ProposalContent {
                    modifications: mods,
                    strategy: None,
                },
                alice.clone(),
                "Second change",
                SystemClock.now(),
            )
            .expect("create second");
        let _ = wf
            .compute_plan(&ctx, second.id, alice)
            .expect("plan second");
        let second_id = second.id.to_string();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(
            control
                .execute(
                    &vec_s(&[
                        "proposal",
                        "reject",
                        &second_id,
                        "--reason",
                        "maintenance window closed",
                        "--actor",
                        &bob.user
                    ]),
                    &mut out,
                    &mut err
                )
                .await,
            0
        );
        assert_eq!(
            wf.read(second.id).expect("read second").status,
            ProposalStatus::RejectedProposal
        );

        // Text-mode list & show, plus usage validation for list/show/create/comment/waive/approve/reject.
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(
            control
                .execute(
                    &vec_s(&["proposal", "list", "--limit", "10"]),
                    &mut out,
                    &mut err
                )
                .await,
            0
        );
        let text_list = String::from_utf8(out).expect("utf8");
        assert!(text_list.contains("Update pe-1 hostname"), "{text_list}");
        assert!(text_list.contains("Second change"), "{text_list}");

        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(
            control
                .execute(&vec_s(&["proposal", "show", &id_str]), &mut out, &mut err)
                .await,
            0
        );
        let text_show = String::from_utf8(out).expect("utf8");
        assert!(text_show.contains("status      : approved"), "{text_show}");
        assert!(text_show.contains("author      : alice"), "{text_show}");
        assert!(text_show.contains("comments    : 1"), "{text_show}");

        for bad in [
            vec_s(&["proposal", "list", "--limit", "0"]),
            vec_s(&["proposal", "list", "--limit", "9999"]),
            vec_s(&["proposal", "list", "--limit", "abc"]),
            vec_s(&["proposal", "list", "--status", "nope"]),
            vec_s(&["proposal", "list", "--bogus"]),
            vec_s(&["proposal", "show", "not-a-number"]),
            vec_s(&["proposal", "show", &id_str, "--bogus"]),
            vec_s(&["proposal", "create", "--title", "only-title"]),
            vec_s(&["proposal", "comment", &id_str]),
            vec_s(&["proposal", "waive", &id_str, "--rule", "r"]),
            vec_s(&["proposal", "approve", &id_str]),
            vec_s(&["proposal", "approve", &id_str, "--fingerprint", "bad"]),
            vec_s(&["proposal", "reject", &id_str]),
        ] {
            let (mut out, mut err) = (Vec::new(), Vec::new());
            assert_eq!(
                control.execute(&bad, &mut out, &mut err).await,
                2,
                "expected usage error 2 for {bad:?}"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
