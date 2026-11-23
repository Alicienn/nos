//! Locked acceptance tests (WP829T): manage the devices from the
//! interactive CLI while the server runs (add, `ssh fetch-host-keys`, `sync-from`, `check-sync`, `compare-config`).
//!
//! Written against the facade `Core` (method `manage_device`, types `DeviceRequest`,
//! `NorthDeviceRecord`, `DeviceResult` of `nos_north::tls`) and against `SessionCli`. The core is a
//! **test double** written in this file: it records each call (identity, listener, request), keeps the list
//! of known devices, refuses permissions on request and simulates a cluster follower.
//!
//! Each test contains at least one expectation that fails as long as WP829 is not done (a call to the core
//! after `commit`, or an action that must reach the core): `rouge.sh` requires that all tests be
//! red.
//!
//! No secret is used: the credentials are **names** of environment variables.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use nos_data::codec_json::OperationTree;
use nos_data::path::DataPath;
use nos_data::tree::DataTree;
use nos_north::cli_interactive::session::SessionCli;
use nos_north::errors::{ErrorLabel, ErrorType, NorthError};
use nos_north::netconf_server::session::TerminalParameters;
use nos_north::tls::{
    AccessAction, Authenticator, Core, Datastore, DeviceRequest, DeviceResult, FutureCore,
    Identity, InfoSession, Listener, ListenerLimits, ListenersContext, Method, NorthCommitOptions,
    NorthConfirmationState, NorthPlan, NorthboundCommitResult, NorthboundLock,
    NorthboundModification, NorthboundTarget, ReadVersion,
};
use nos_store::engine::{DeviceId, Timestamp};
use nos_store::history_log::CommitSummary;
use nos_yang::context::{ContextBuilder, FormatSource, YangContext};

// ---------------------------------------------------------------------------------- YANG model

const YANG: &str = r#"
module ex-eq {
  yang-version 1.1;
  namespace "urn:nos:test:ex-eq";
  prefix exq;
  container ex {
    container top {
      leaf name { type string; }
    }
  }
}
"#;

fn schema() -> Arc<YangContext> {
    static SCHEMA: OnceLock<Arc<YangContext>> = OnceLock::new();
    SCHEMA
        .get_or_init(|| {
            let context = ContextBuilder::new()
                .add_module_text(YANG, FormatSource::Yang)
                .and_then(ContextBuilder::compile);
            match context {
                Ok(c) => Arc::new(c),
                Err(e) => panic!("sample model invalid: {e}"),
            }
        })
        .clone()
}

fn config_device() -> DataTree {
    let mut tree = DataTree::new(schema());
    let path = match DataPath::parse("/ex-eq:ex/top/name") {
        Ok(c) => c,
        Err(e) => panic!("test path invalid: {e}"),
    };
    if let Err(e) = tree.define_text(&path, "ROUTEUR-SIM") {
        panic!("preparation failed: {e}");
    }
    tree
}

fn id(name: &str) -> DeviceId {
    match DeviceId::new(name) {
        Ok(i) => i,
        Err(e) => panic!("invalid test identifier {name}: {e}"),
    }
}

// ---------------------------------------------------------------------------------- core test double

const TEST_FINGERPRINT: &str = "SHA256:EMPREINTE-DE-TEST-0123456789ABCDEFGHIJKLMNOP";
const LEADER_ADDRESS: &str = "10.77.0.2:4571";

/// A call received by `manage_device`.
#[derive(Debug, Clone)]
struct Call {
    name: String,
    listener: Listener,
    session: Option<u32>,
    request: DeviceRequest,
}

struct DeviceCore {
    calls: Mutex<Vec<Call>>,
    existing_nodes: Mutex<BTreeSet<String>>,
    synchronized: Mutex<BTreeSet<String>>,
    /// Permissions denied for this action and this user (name, action).
    denial: Mutex<Vec<(String, AccessAction)>>,
    follower: Mutex<bool>,
    candidate_calls: AtomicU32,
    erreur_liste: Mutex<bool>,
}

fn protocol_error(label: ErrorLabel, message: &str, app_tag: Option<&str>) -> NorthError {
    NorthError::Protocol {
        error_type: ErrorType::Application,
        label,
        path: None,
        message: message.to_owned(),
        app_tag: app_tag.map(str::to_owned),
        info: Vec::new(),
    }
}

fn not_connected<T: Send + 'static>() -> FutureCore<'static, T> {
    Box::pin(async {
        Err(protocol_error(
            ErrorLabel::OperationNotSupported,
            "stub: operation not used by these tests",
            None,
        ))
    })
}

impl DeviceCore {
    fn new() -> Arc<DeviceCore> {
        Arc::new(DeviceCore {
            calls: Mutex::new(Vec::new()),
            existing_nodes: Mutex::new(BTreeSet::new()),
            synchronized: Mutex::new(BTreeSet::new()),
            denial: Mutex::new(Vec::new()),
            follower: Mutex::new(false),
            candidate_calls: AtomicU32::new(0),
            erreur_liste: Mutex::new(false),
        })
    }

    fn calls(&self) -> Vec<Call> {
        self.calls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn requests(&self) -> Vec<DeviceRequest> {
        self.calls().into_iter().map(|a| a.request).collect()
    }

    fn know(&self, name: &str) {
        self.existing_nodes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(name.to_owned());
    }

    fn refuse(&self, name: &str, action: AccessAction) {
        self.denial
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((name.to_owned(), action));
    }

    fn echouer_liste(&self) {
        *self
            .erreur_liste
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = true;
    }
}

impl Core for DeviceCore {
    fn schema_server(&self) -> Arc<YangContext> {
        schema()
    }

    fn schema_device(&self, id: &DeviceId) -> FutureCore<'_, Arc<YangContext>> {
        let known = self
            .synchronized
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(id.as_str());
        Box::pin(async move {
            if known {
                Ok(schema())
            } else {
                Err(protocol_error(
                    ErrorLabel::DataMissing,
                    "device models missing: run sync-from",
                    None,
                ))
            }
        })
    }

    fn list_devices(&self) -> FutureCore<'_, Vec<DeviceId>> {
        let error = *self
            .erreur_liste
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let names: Vec<String> = self
            .existing_nodes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .cloned()
            .collect();
        Box::pin(async move {
            if error {
                Err(protocol_error(
                    ErrorLabel::OperationFailed,
                    "inventory unavailable",
                    None,
                ))
            } else {
                Ok(names.iter().map(|n| id(n)).collect())
            }
        })
    }

    fn read_config(
        &self,
        _identity: &Identity,
        _datastore: Datastore,
        target: &NorthboundTarget,
        _version: ReadVersion,
    ) -> FutureCore<'_, Option<DataTree>> {
        let outcome = match target {
            NorthboundTarget::Device { id, .. }
                if self
                    .synchronized
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .contains(id.as_str()) =>
            {
                Ok(Some(config_device()))
            }
            _ => Ok(None),
        };
        Box::pin(async move { outcome })
    }

    fn read_state(
        &self,
        _identity: &Identity,
        _target: &NorthboundTarget,
    ) -> FutureCore<'_, Option<DataTree>> {
        Box::pin(async { Ok(None) })
    }

    fn prepare_plan(
        &self,
        _identity: &Identity,
        _modifications: Vec<NorthboundModification>,
    ) -> FutureCore<'_, NorthPlan> {
        not_connected()
    }

    fn prepare_candidate_plan(&self, _identity: &Identity) -> FutureCore<'_, NorthPlan> {
        self.candidate_calls.fetch_add(1, Ordering::SeqCst);
        not_connected()
    }

    fn apply_plan(
        &self,
        _identity: &Identity,
        _plan: &NorthPlan,
        _options: &NorthCommitOptions,
    ) -> FutureCore<'_, NorthboundCommitResult> {
        not_connected()
    }

    fn modify_candidate(
        &self,
        _identity: &Identity,
        _modifications: Vec<NorthboundModification>,
    ) -> FutureCore<'_, ()> {
        Box::pin(async { Ok(()) })
    }

    fn validate(&self, _identity: &Identity, _datastore: Datastore) -> FutureCore<'_, ()> {
        Box::pin(async { Ok(()) })
    }

    fn cancel_candidate(&self, _identity: &Identity) -> FutureCore<'_, ()> {
        Box::pin(async { Ok(()) })
    }

    fn set_lock(&self, _identity: &Identity, _datastore: Datastore) -> FutureCore<'_, ()> {
        not_connected()
    }

    fn release_lock(&self, _identity: &Identity, _datastore: Datastore) -> FutureCore<'_, ()> {
        not_connected()
    }

    fn session_terminated(&self, _session: u32) -> FutureCore<'_, ()> {
        Box::pin(async { Ok(()) })
    }

    fn holding_lock(&self, _datastore: Datastore) -> FutureCore<'_, Option<NorthboundLock>> {
        Box::pin(async { Ok(None) })
    }

    fn confirmation_state(&self) -> FutureCore<'_, Option<NorthConfirmationState>> {
        Box::pin(async { Ok(None) })
    }

    fn confirm(&self, _identity: &Identity, _persist_id: Option<&str>) -> FutureCore<'_, ()> {
        not_connected()
    }

    fn cancel_confirmation(
        &self,
        _identity: &Identity,
        _persist_id: Option<&str>,
    ) -> FutureCore<'_, ()> {
        not_connected()
    }

    fn execute_operation(
        &self,
        _identity: &Identity,
        _device: Option<&DeviceId>,
        _entry: OperationTree,
    ) -> FutureCore<'_, Option<OperationTree>> {
        not_connected()
    }

    fn source_module(&self, _name: &str, _revision: Option<&str>) -> FutureCore<'_, String> {
        not_connected()
    }

    fn history_log(
        &self,
        _identity: &Identity,
        _limit: usize,
    ) -> FutureCore<'_, Vec<CommitSummary>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn authorize(
        &self,
        identity: &Identity,
        action: AccessAction,
        _target: &NorthboundTarget,
    ) -> Result<(), NorthError> {
        let refused = self
            .denial
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .any(|(name, a)| *name == identity.name && *a == action);
        if refused {
            Err(protocol_error(
                ErrorLabel::AccessDenied,
                "accès refusé",
                None,
            ))
        } else {
            Ok(())
        }
    }

    fn manage_device(
        &self,
        identity: &Identity,
        request: DeviceRequest,
    ) -> FutureCore<'_, DeviceResult> {
        self.calls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(Call {
                name: identity.name.clone(),
                listener: identity.listener,
                session: identity.session,
                request: request.clone(),
            });
        let follower = *self.follower.lock().unwrap_or_else(PoisonError::into_inner);
        let outcome = if follower {
            Err(protocol_error(
                ErrorLabel::OperationFailed,
                &format!("operation impossible, resource unavailable; leader: {LEADER_ADDRESS}"),
                Some("not-leader"),
            ))
        } else {
            self.process(request)
        };
        Box::pin(async move { outcome })
    }
}

impl DeviceCore {
    fn process(&self, request: DeviceRequest) -> Result<DeviceResult, NorthError> {
        let mut existing_nodes = self
            .existing_nodes
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let ok = |text: String| {
            Ok(DeviceResult {
                text,
                succeeded: true,
            })
        };
        match request {
            DeviceRequest::Declare(record) => {
                let name = record.id.as_str().to_owned();
                let new = !existing_nodes.contains(&name);
                if new
                    && (record.address.is_none()
                        || record.profile.is_none()
                        || record.identifiers.is_none())
                {
                    return Err(protocol_error(
                        ErrorLabel::MissingElement,
                        &format!("{name}: address, profile and credentials are required"),
                        None,
                    ));
                }
                existing_nodes.insert(name.clone());
                ok(format!(
                    "{name}: {}\n",
                    if new { "added" } else { "modified" }
                ))
            }
            DeviceRequest::Remove(i) => {
                existing_nodes.remove(i.as_str());
                ok(format!("{i}: removed\n"))
            }
            DeviceRequest::RecoverHostKeys(i) => {
                ok(format!("{i}: host key recorded {TEST_FINGERPRINT}\n"))
            }
            DeviceRequest::SyncFrom(i) => {
                self.synchronized
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(i.as_str().to_owned());
                ok(format!(
                    "{i}: synchronized (version 7 : 3 created, 0 removed, 0 modified, 0 moved ; 3 node(s))\n"
                ))
            }
            DeviceRequest::LoadModels(i) => ok(format!("{i}: models loaded\n")),
            DeviceRequest::CheckSync(i) => ok(format!("{i}: in sync\n")),
            DeviceRequest::CompareConfig(i) => Ok(DeviceResult {
                text: format!("{i}: difference\n- ex top name ANCIEN\n+ ex top name ROUTEUR-SIM\n"),
                succeeded: false,
            }),
            DeviceRequest::Migrate { device, .. } => ok(format!("{device}: migrated\n")),
        }
    }
}

// ---------------------------------------------------------------------------------- session bench

struct AuthDenied;

impl Authenticator for AuthDenied {
    fn verify_password(
        &self,
        _name: &str,
        _password: &str,
        _address: std::net::IpAddr,
        _listener: Listener,
    ) -> Result<Identity, NorthError> {
        Err(NorthError::Authentication {
            reason: "refused".to_owned(),
        })
    }

    fn verify_public_key(
        &self,
        _name: &str,
        _openssh_key: &str,
        _address: std::net::IpAddr,
        _listener: Listener,
    ) -> Result<Identity, NorthError> {
        Err(NorthError::Authentication {
            reason: "refused".to_owned(),
        })
    }

    fn identity_from_certificate(
        &self,
        _der: &[u8],
        _address: std::net::IpAddr,
        _listener: Listener,
    ) -> Result<Identity, NorthError> {
        Err(NorthError::Authentication {
            reason: "refused".to_owned(),
        })
    }
}

static NEXT_SESSION: AtomicU32 = AtomicU32::new(500);

struct Bench {
    core: Arc<DeviceCore>,
    ctx: Arc<ListenersContext>,
}

impl Bench {
    fn new() -> Bench {
        let core = DeviceCore::new();
        let ctx = Arc::new(ListenersContext::new(
            core.clone(),
            Arc::new(AuthDenied),
            ListenerLimits::default(),
        ));
        Bench { core, ctx }
    }

    fn terminal(&self, name: &str) -> Terminal {
        let number_value = NEXT_SESSION.fetch_add(1, Ordering::SeqCst);
        let info = InfoSession {
            id: number_value,
            identity: Identity::new_value(
                name,
                Method::Password,
                std::net::IpAddr::from([127, 0, 0, 1]),
                Listener::Cli,
            )
            .with_session(number_value),
            opened_at: Timestamp(0),
            rpc_received: 0,
            rpc_in_error: 0,
        };
        let mut session =
            SessionCli::new_value(self.ctx.clone(), info, TerminalParameters::by_default());
        let _ = session.opening_bytes();
        Terminal { session }
    }

    /// Terminal already in configuration mode.
    async fn configuration(&self, name: &str) -> Terminal {
        let mut t = self.terminal(name);
        t.line("configure").await;
        t
    }
}

struct Terminal {
    session: SessionCli,
}

impl Terminal {
    async fn line(&mut self, text: &str) -> String {
        let output = self
            .session
            .receive_bytes(format!("{text}\r").as_bytes())
            .await;
        clean(&output.bytes)
    }
}

/// Readable text: escape sequences and carriage returns removed.
fn clean(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let mut s = String::new();
    let mut it = text.chars().peekable();
    while let Some(c) = it.next() {
        if c == '\u{1b}' {
            if it.peek() == Some(&'[') {
                it.next();
                while let Some(&d) = it.peek() {
                    it.next();
                    if d.is_ascii_alphabetic() || d == '~' {
                        break;
                    }
                }
            } else {
                it.next();
            }
        } else if c != '\r' {
            s.push(c);
        }
    }
    s
}

async fn bytes(t: &mut Terminal, input: &[u8]) -> String {
    let output = t.session.receive_bytes(input).await;
    clean(&output.bytes)
}

fn contient_tous(text: &str, words: &[&str]) -> bool {
    words.iter().all(|word| text.contains(word))
}

#[tokio::test]
async fn ceqa_aide_apres_devices_device_liste_les_equipements_du_coeur() {
    // exigence: NSO-CLI-COMPLETION-01
    let bench = Bench::new();
    bench.core.know("sros1");
    let mut terminal = bench.terminal("alice");
    let _ = bytes(&mut terminal, b"devices device ").await;
    let help = bytes(&mut terminal, b"?").await;
    assert!(
        help.contains("sros1"),
        "the help must list the known device: {help:?}"
    );
}

#[tokio::test]
async fn ceqa_aide_apres_no_devices_device_liste_les_equipements() {
    // exigence: NSO-CLI-COMPLETION-01
    let bench = Bench::new();
    bench.core.know("sros1");
    let mut terminal = bench.configuration("alice").await;
    let _ = bytes(&mut terminal, b"no devices device ").await;
    let help = bytes(&mut terminal, b"?").await;
    assert!(
        help.contains("sros1"),
        "the delete help must list the devices: {help:?}"
    );
}

#[tokio::test]
async fn ceqa_aide_apres_le_nom_en_configuration_liste_champs_et_actions() {
    // exigence: NSO-DEVICE-ARBRE-08
    let bench = Bench::new();
    let mut terminal = bench.configuration("alice").await;
    let _ = bytes(&mut terminal, b"devices device sros1 ").await;
    let help = bytes(&mut terminal, b"?").await;
    assert!(
        contient_tous(
            &help,
            &[
                "address",
                "port",
                "profile",
                "credentials",
                "ssh",
                "sync-from",
                "check-sync",
                "compare-config",
                "config"
            ]
        ),
        "fields and actions expected: {help:?}"
    );
}

#[tokio::test]
async fn ceqa_aide_apres_le_nom_en_operationnel_ne_liste_que_les_actions() {
    // exigence: NSO-DEVICE-ARBRE-08
    let bench = Bench::new();
    let mut terminal = bench.terminal("alice");
    let _ = bytes(&mut terminal, b"devices device sros1 ").await;
    let help = bytes(&mut terminal, b"?").await;
    assert!(
        contient_tous(&help, &["ssh", "sync-from", "check-sync", "compare-config"])
            && !contient_tous(
                &help,
                &["address", "port", "profile", "credentials", "config"]
            ),
        "only actions are allowed in operational mode: {help:?}"
    );
}

#[tokio::test]
async fn ceqa_aide_apres_ssh_propose_fetch_host_keys() {
    // exigence: NSO-CLI-COMPLETION-01
    let bench = Bench::new();
    let mut terminal = bench.terminal("alice");
    let _ = bytes(&mut terminal, b"devices device sros1 ssh ").await;
    let help = bytes(&mut terminal, b"?").await;
    assert!(
        help.contains("fetch-host-keys"),
        "the SSH command must be proposed: {help:?}"
    );
}

#[tokio::test]
async fn ceqa_aide_pour_un_nom_nouveau_propose_les_champs_de_declaration() {
    // exigence: NSO-DEVICE-ARBRE-08
    let bench = Bench::new();
    let mut terminal = bench.configuration("alice").await;
    let _ = bytes(&mut terminal, b"devices device nouveau ").await;
    let help = bytes(&mut terminal, b"?").await;
    assert!(
        contient_tous(&help, &["address", "port", "profile", "credentials", "ssh"]),
        "the declaration help does not depend on a prior existence: {help:?}"
    );
}

#[tokio::test]
async fn ceqa_tab_complete_un_nom_d_equipement_unique() {
    // exigence: NSO-CLI-COMPLETION-01
    let bench = Bench::new();
    bench.core.know("sros1");
    let mut terminal = bench.terminal("alice");
    let _ = bytes(&mut terminal, b"devices device sr\t sync-from\r").await;
    assert!(
        matches!(bench.core.requests().as_slice(), [DeviceRequest::SyncFrom(id)] if id.as_str() == "sros1"),
        "Tab must complete the name before the action: {:?}",
        bench.core.requests()
    );
}

#[tokio::test]
async fn ceqa_tab_complete_une_action_puis_entree_appelle_le_coeur() {
    // exigence: NSO-CLI-COMPLETION-01
    let bench = Bench::new();
    bench.core.know("sros1");
    let mut terminal = bench.terminal("alice");
    let _ = bytes(&mut terminal, b"devices device sros1 sync\t\r").await;
    let calls = bench.core.calls();
    assert!(
        matches!(
            calls.as_slice(),
            [Call { name, listener: Listener::Cli, session: Some(_), request: DeviceRequest::SyncFrom(_) }] if name == "alice"
        ),
        "Tab then Enter must call SyncFrom with the CLI identity: {calls:?}"
    );
}

#[tokio::test]
async fn ceqa_tab_ne_complete_pas_un_mot_ambigu() {
    // exigence: NSO-CLI-COMPLETION-01
    let bench = Bench::new();
    let mut terminal = bench.terminal("alice");
    let _ = bytes(&mut terminal, b"devices device sros1 c").await;
    let tab = bytes(&mut terminal, b"\t").await;
    assert!(
        tab.contains("devices device sros1 c"),
        "Tab on an ambiguous prefix must redraw the unchanged input: {tab:?}"
    );
    let _ = bytes(&mut terminal, b"\r").await;
    assert!(
        bench.core.requests().is_empty(),
        "an ambiguous prefix must not invoke an action"
    );
}

#[tokio::test]
async fn ceqa_droit_d_ecriture_refuse_masque_les_commandes_d_ecriture() {
    // exigence: NSO-OPS-NACM-12
    let bench = Bench::new();
    bench.core.refuse("alice", AccessAction::Write);
    let mut terminal = bench.configuration("alice").await;
    let _ = bytes(&mut terminal, b"devices device sros1 ").await;
    let help = bytes(&mut terminal, b"?").await;
    assert!(
        contient_tous(&help, &["check-sync", "compare-config", "config"])
            && !contient_tous(
                &help,
                &[
                    "address",
                    "port",
                    "profile",
                    "credentials",
                    "ssh",
                    "sync-from"
                ]
            ),
        "the help must respect write permission: {help:?}"
    );
}

#[tokio::test]
async fn ceqa_erreur_de_liste_d_equipements_n_empeche_pas_la_saisie() {
    // exigence: BRIEF-SEC-1
    let bench = Bench::new();
    bench.core.echouer_liste();
    let mut terminal = bench.terminal("alice");
    let _ = bytes(&mut terminal, b"devices device ").await;
    let help = bytes(&mut terminal, b"?").await;
    let _ = bytes(&mut terminal, b"\x15").await;
    let sequence = bytes(&mut terminal, b"configure\r").await;
    assert!(
        !help.contains("inventory unavailable")
            && !help.contains("sros1")
            && sequence.contains("configure")
            && sequence.contains("(config)#"),
        "an inventory error stays silent and the session accepts the rest: help={help:?}, rest={sequence:?}"
    );
}

#[tokio::test]
async fn ceqa_tab_completes_the_devices_family_step_by_step() {
    let bench = Bench::new();
    bench.core.know("sros1");
    for configuration in [false, true] {
        let mut terminal = if configuration {
            bench.configuration("alice").await
        } else {
            bench.terminal("alice")
        };
        let _ = bytes(&mut terminal, b"devi\t").await;
        let out = bytes(&mut terminal, b"\t").await;
        assert!(
            out.contains("devices device "),
            "devices then device: {out:?}"
        );
        let out = bytes(&mut terminal, b"sr\t").await;
        assert!(
            out.contains("devices device sros1 "),
            "device name: {out:?}"
        );
        let out = bytes(&mut terminal, b"load\t").await;
        assert!(
            out.contains("devices device sros1 load-models "),
            "load-models: {out:?}"
        );
    }
}

#[tokio::test]
async fn ceqa_tab_lists_the_choices_when_the_word_stays_ambiguous() {
    let bench = Bench::new();
    bench.core.know("sros1");
    let mut terminal = bench.terminal("alice");
    let out = bytes(&mut terminal, b"devices device sros1 \t").await;
    assert!(
        contient_tous(
            &out,
            &["check-sync", "compare-config", "sync-from", "load-models"]
        ),
        "{out:?}"
    );
}

#[tokio::test]
async fn ceqa_help_works_at_every_level_of_the_devices_family() {
    let bench = Bench::new();
    bench.core.know("sros1");
    for configuration in [false, true] {
        let mut terminal = if configuration {
            bench.configuration("alice").await
        } else {
            bench.terminal("alice")
        };
        let root = bytes(&mut terminal, b"?").await;
        assert!(
            root.contains("devices"),
            "root help lists devices: {root:?}"
        );
        let _ = bytes(&mut terminal, &[0x15]).await;
        let show = bytes(&mut terminal, b"show ?").await;
        assert!(
            show.contains("devices"),
            "show help lists devices: {show:?}"
        );
        let _ = bytes(&mut terminal, &[0x15]).await;
        let level1 = bytes(&mut terminal, b"devices ?").await;
        assert!(level1.contains("device"), "{level1:?}");
        assert!(!level1.contains("unknown"), "{level1:?}");
        let _ = bytes(&mut terminal, &[0x15]).await;
        let level2 = bytes(&mut terminal, b"devices device ?").await;
        assert!(level2.contains("sros1"), "{level2:?}");
        let _ = bytes(&mut terminal, &[0x15]).await;
        let level3 = bytes(&mut terminal, b"devices device sros1 ?").await;
        assert!(level3.contains("load-models"), "{level3:?}");
        let _ = bytes(&mut terminal, &[0x15]).await;
        let list = bytes(&mut terminal, b"show devices ?").await;
        assert!(list.contains("list"), "{list:?}");
    }
}

#[tokio::test]
async fn ceqa_incomplete_devices_lines_print_a_usage_not_an_unknown_word() {
    let bench = Bench::new();
    for configuration in [false, true] {
        let mut terminal = if configuration {
            bench.configuration("alice").await
        } else {
            bench.terminal("alice")
        };
        for line in ["devices", "devices device", "devices device sros1"] {
            let out = terminal.line(line).await;
            assert!(
                out.contains("incomplete command") && !out.contains("unknown or unexpected"),
                "{line}: {out:?}"
            );
        }
    }
}

#[tokio::test]
async fn ceqa_show_devices_works_in_both_modes_and_after_do() {
    let bench = Bench::new();
    bench.core.know("sros1");
    let mut operational = bench.terminal("alice");
    let mut configuration = bench.configuration("alice").await;
    for line in ["show devices list", "show devices"] {
        assert!(operational.line(line).await.contains("sros1"), "{line}");
        assert!(configuration.line(line).await.contains("sros1"), "{line}");
    }
    assert!(
        configuration
            .line("do show devices list")
            .await
            .contains("sros1")
    );
}

#[tokio::test]
async fn ceqa_load_models_calls_the_core_with_the_cli_identity() {
    let bench = Bench::new();
    bench.core.know("sros1");
    let mut terminal = bench.terminal("alice");
    let out = terminal.line("devices device sros1 load-models").await;
    assert!(out.contains("models loaded"), "{out:?}");
    assert!(
        matches!(bench.core.requests().as_slice(), [DeviceRequest::LoadModels(id)] if id.as_str() == "sros1"),
        "{:?}",
        bench.core.requests()
    );
}
