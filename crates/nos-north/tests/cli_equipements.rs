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
    NorthConfirmationState, NorthDeviceRecord, NorthPlan, NorthboundCommitResult, NorthboundLock,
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
                Err(e) => panic!("invalid example model : {e}"),
            }
        })
        .clone()
}

fn config_device() -> DataTree {
    let mut tree = DataTree::new(schema());
    let path = match DataPath::parse("/ex-eq:ex/top/name") {
        Ok(c) => c,
        Err(e) => panic!("invalid test path : {e}"),
    };
    if let Err(e) = tree.define_text(&path, "ROUTEUR-SIM") {
        panic!("setup failed : {e}");
    }
    tree
}

fn id(name: &str) -> DeviceId {
    match DeviceId::new(name) {
        Ok(i) => i,
        Err(e) => panic!("invalid test identifier {name} : {e}"),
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
            "double : operation not used by these tests",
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

    fn become_follower(&self) {
        *self.follower.lock().unwrap_or_else(PoisonError::into_inner) = true;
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
                    "device models absent : run sync-from",
                    None,
                ))
            }
        })
    }

    fn list_devices(&self) -> FutureCore<'_, Vec<DeviceId>> {
        let names: Vec<String> = self
            .existing_nodes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .cloned()
            .collect();
        Box::pin(async move { Ok(names.iter().map(|n| id(n)).collect()) })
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
                &format!("operation failed, resource unavailable; meneur : {LEADER_ADDRESS}"),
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
                        &format!("{name} : address, profile and credentials are required"),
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
                ok(format!("{i} : retiré\n"))
            }
            DeviceRequest::RecoverHostKeys(i) => {
                ok(format!("{i} : host key recorded {TEST_FINGERPRINT}\n"))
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
                text: format!("{i} : écart\n- ex top name ANCIEN\n+ ex top name ROUTEUR-SIM\n"),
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
        Terminal {
            session,
            number_value,
        }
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
    number_value: u32,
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

/// The body of a response: without the echo line of the command nor the final prompt.
fn body(output: &str) -> String {
    let after = match output.find('\n') {
        Some(i) => &output[i + 1..],
        None => "",
    };
    match after.rfind('\n') {
        Some(i) => after[..=i].to_owned(),
        None => String::new(),
    }
}

impl Terminal {
    async fn line(&mut self, text: &str) -> String {
        let output = self
            .session
            .receive_bytes(format!("{text}\r").as_bytes())
            .await;
        clean(&output.bytes)
    }

    async fn command(&mut self, text: &str) -> String {
        let s = self.line(text).await;
        body(&s)
    }
}

fn record(
    name: &str,
    address: Option<&str>,
    port: Option<u16>,
    profile: Option<&str>,
    identifiers: Option<(&str, &str)>,
) -> DeviceRequest {
    DeviceRequest::Declare(NorthDeviceRecord {
        id: id(name),
        address: address.map(str::to_owned),
        port,
        profile: profile.map(str::to_owned),
        identifiers: identifiers.map(|(u, m)| (u.to_owned(), m.to_owned())),
    })
}

/// The four lines that describe `sros1`, as in the NSO documentation.
async fn describe_sros1(t: &mut Terminal) {
    t.line("devices device sros1 address 10.77.140.10").await;
    t.line("devices device sros1 port 830").await;
    t.line("devices device sros1 profile nokia-sros").await;
    t.line("devices device sros1 credentials SROS_USER SROS_MDP")
        .await;
}

fn sros1_complete() -> DeviceRequest {
    record(
        "sros1",
        Some("10.77.140.10"),
        Some(830),
        Some("nokia-sros"),
        Some(("SROS_USER", "SROS_MDP")),
    )
}

// ---------------------------------------------------------------------------------- tests

// exigence: NSO-DEVICE-ARBRE-08
// exigence: NSO-DEVICE-ARBRE-03
// exigence: NSO-DEVICE-SCHEMAS-08
#[tokio::test]
async fn ceq_create_device_then_commit_sends_complete_declaration() {
    let bench = Bench::new();
    let mut t = bench.configuration("alice").await;
    describe_sros1(&mut t).await;
    let output = t.command("commit").await;
    assert_eq!(
        bench.core.requests(),
        vec![sros1_complete()],
        "the commit sends a single complete declaration to the core"
    );
    assert!(output.contains("sros1: added"), "output : {output:?}");
    assert!(output.contains("Commit finished"), "output : {output:?}");
    assert_eq!(
        bench.core.candidate_calls.load(Ordering::SeqCst),
        0,
        "nothing changed in candidate : the commit does not touch candidate"
    );
}

// exigence: NSO-DEVICE-ARBRE-04
#[tokio::test]
async fn ceq_unentered_port_remains_empty_for_core_to_take_830() {
    let bench = Bench::new();
    let mut t = bench.configuration("alice").await;
    t.line("devices device sros1 address sros1.exemple.test")
        .await;
    t.line("devices device sros1 profile nokia-sros").await;
    t.line("devices device sros1 credentials SROS_USER SROS_MDP")
        .await;
    t.line("commit").await;
    assert_eq!(
        bench.core.requests(),
        vec![record(
            "sros1",
            Some("sros1.exemple.test"),
            None,
            Some("nokia-sros"),
            Some(("SROS_USER", "SROS_MDP")),
        )]
    );
}

// exigence: NSO-CLI-MODE-04
#[tokio::test]
async fn ceq_nothing_is_sent_before_commit() {
    let bench = Bench::new();
    let mut t = bench.configuration("alice").await;
    describe_sros1(&mut t).await;
    assert!(
        bench.core.calls().is_empty(),
        "no call before the commit : {:?}",
        bench.core.calls()
    );
    t.line("commit").await;
    assert_eq!(bench.core.calls().len(), 1, "one call at commit");
}

// exigence: NSO-CLI-CONFIG-08
#[tokio::test]
async fn ceq_abort_erases_pending_changes() {
    let bench = Bench::new();
    let mut t = bench.configuration("alice").await;
    t.line("devices device sros1 address 10.77.140.10").await;
    t.line("abort").await;
    t.line("configure").await;
    t.line("devices device sros2 address 10.77.140.11").await;
    t.line("devices device sros2 profile nokia-sros").await;
    t.line("devices device sros2 credentials SROS_USER SROS_MDP")
        .await;
    t.line("commit").await;
    let requests = bench.core.requests();
    assert_eq!(requests.len(), 1, "only sros2 is sent : {requests:?}");
    assert_eq!(
        requests[0],
        record(
            "sros2",
            Some("10.77.140.11"),
            None,
            Some("nokia-sros"),
            Some(("SROS_USER", "SROS_MDP")),
        ),
        "sros1 was abandoned by abort"
    );
}

// exigence: NSO-CLI-CONFIG-03
#[tokio::test]
async fn ceq_commit_dry_run_sends_nothing_and_keeps_changes() {
    let bench = Bench::new();
    let mut t = bench.configuration("alice").await;
    describe_sros1(&mut t).await;
    let attempt = t.command("commit dry-run").await;
    assert!(
        attempt.contains("sros1"),
        "the plan cites sros1 : {attempt:?}"
    );
    assert!(
        bench.core.calls().is_empty(),
        "dry-run does not call the core"
    );
    t.line("commit").await;
    assert_eq!(
        bench.core.requests(),
        vec![sros1_complete()],
        "changes were still pending after dry-run"
    );
}

// exigence: NSO-DEVICE-ARBRE-08
#[tokio::test]
async fn ceq_modify_existing_device_sends_only_entered_fields() {
    let bench = Bench::new();
    bench.core.know("sros1");
    let mut t = bench.configuration("alice").await;
    t.line("devices device sros1 address 10.77.140.99").await;
    let output = t.command("commit").await;
    assert_eq!(
        bench.core.requests(),
        vec![record("sros1", Some("10.77.140.99"), None, None, None)]
    );
    assert!(output.contains("sros1: modified"), "output : {output:?}");
}

// exigence: NSO-CLI-CONFIG-04
#[tokio::test]
async fn ceq_commit_refused_by_core_keeps_pending_changes() {
    let bench = Bench::new();
    let mut t = bench.configuration("alice").await;
    t.line("devices device sros1 address 10.77.140.10").await;
    let denial = t.command("commit").await;
    assert!(
        denial.contains("Error"),
        "the refusal is shown : {denial:?}"
    );
    assert!(
        denial.contains("required"),
        "the core message is repeated : {denial:?}"
    );
    t.line("devices device sros1 profile nokia-sros").await;
    t.line("devices device sros1 credentials SROS_USER SROS_MDP")
        .await;
    let output = t.command("commit").await;
    assert!(output.contains("sros1: added"), "output : {output:?}");
    let requests = bench.core.requests();
    assert_eq!(requests.len(), 2, "two attempts : {requests:?}");
    assert_eq!(
        requests[1],
        record(
            "sros1",
            Some("10.77.140.10"),
            None,
            Some("nokia-sros"),
            Some(("SROS_USER", "SROS_MDP")),
        ),
        "the address entered before the refusal stayed pending"
    );
}

// exigence: NSO-DEVICE-ARBRE-08
#[tokio::test]
async fn ceq_delete_device_then_commit() {
    let bench = Bench::new();
    bench.core.know("sros1");
    let mut t = bench.configuration("alice").await;
    t.line("no devices device sros1").await;
    let output = t.command("commit").await;
    assert_eq!(
        bench.core.requests(),
        vec![DeviceRequest::Remove(id("sros1"))]
    );
    assert!(output.contains("sros1 : retiré"), "sortie : {output:?}");
}

// exigence: BRIEF-SEC-1
// exigence: BRIEF-SEC-5
#[tokio::test]
async fn ceq_secret_typed_instead_of_variable_name_refused_without_echo_or_history() {
    let bench = Bench::new();
    let mut t = bench.configuration("alice").await;
    t.line("devices device sros1 address 10.77.140.10").await;
    t.line("devices device sros1 profile nokia-sros").await;
    let denial = t
        .command("devices device sros1 credentials SROS_USER hunter2-mdp!")
        .await;
    assert!(denial.contains("Error"), "refusal shown : {denial:?}");
    assert!(
        !denial.contains("hunter2"),
        "the secret is not repeated in the response : {denial:?}"
    );
    let history_log = t.command("show history").await;
    assert!(
        !history_log.contains("hunter2"),
        "the secret does not enter the history : {history_log:?}"
    );
    assert!(
        history_log.contains("profile nokia-sros"),
        "the history keeps the other lines : {history_log:?}"
    );
    t.line("devices device sros1 credentials SROS_USER SROS_MDP")
        .await;
    t.line("commit").await;
    let calls = format!("{:?}", bench.core.calls());
    assert!(
        !calls.contains("hunter2"),
        "the core does not receive the secret : {calls}"
    );
    assert_eq!(
        bench.core.requests().len(),
        1,
        "the commit succeeds with valid variable names"
    );
}

// exigence: BRIEF-SEC-5
#[tokio::test]
async fn ceq_valid_variable_names_remain_in_history() {
    let bench = Bench::new();
    let mut t = bench.configuration("alice").await;
    t.line("devices device sros1 credentials SROS_USER SROS_MDP")
        .await;
    let history_log = t.command("show history").await;
    assert!(
        history_log.contains("credentials SROS_USER SROS_MDP"),
        "history : {history_log:?}"
    );
    t.line("devices device sros1 address 10.77.140.10").await;
    t.line("devices device sros1 profile nokia-sros").await;
    t.line("commit").await;
    assert_eq!(bench.core.requests().len(), 1);
}

// exigence: NSO-DEVICE-HOSTKEY-01
// exigence: NSO-DEVICE-HOSTKEY-03
#[tokio::test]
async fn ceq_ssh_fetch_host_keys_requests_fingerprint_from_core() {
    let bench = Bench::new();
    bench.core.know("sros1");
    let mut t = bench.terminal("alice");
    let output = t.command("devices device sros1 ssh fetch-host-keys").await;
    assert_eq!(
        bench.core.requests(),
        vec![DeviceRequest::RecoverHostKeys(id("sros1"))]
    );
    assert!(output.contains(TEST_FINGERPRINT), "output : {output:?}");
}

// exigence: NSO-DEVICE-SYNCFROM-02
// exigence: NSO-CLI-COMMANDE-14
#[tokio::test]
async fn ceq_sync_from_check_sync_and_compare_config_go_through_core() {
    let bench = Bench::new();
    bench.core.know("sros1");
    let mut t = bench.terminal("alice");
    let sync = t.command("devices device sros1 sync-from").await;
    let check = t.command("devices device sros1 check-sync").await;
    let drift = t.command("devices device sros1 compare-config").await;
    assert_eq!(
        bench.core.requests(),
        vec![
            DeviceRequest::SyncFrom(id("sros1")),
            DeviceRequest::CheckSync(id("sros1")),
            DeviceRequest::CompareConfig(id("sros1")),
        ]
    );
    assert!(sync.contains("sros1: synchronized"), "sync : {sync:?}");
    assert!(check.contains("sros1: in sync"), "check : {check:?}");
    assert!(
        drift.contains("- ex top name ANCIEN") && drift.contains("+ ex top name ROUTEUR-SIM"),
        "drift : {drift:?}"
    );
}

// exigence: NSO-DEVICE-SYNCFROM-01
#[tokio::test]
async fn ceq_core_lines_are_rendered_with_terminal_line_returns() {
    let bench = Bench::new();
    bench.core.know("sros1");
    let mut t = bench.terminal("alice");
    let raw = t
        .session
        .receive_bytes(b"devices device sros1 compare-config\r")
        .await
        .bytes;
    let text = String::from_utf8_lossy(&raw).into_owned();
    assert!(
        text.contains("sros1 : écart\r\n- ex top name ANCIEN\r\n"),
        "each line ends with CR LF : {text:?}"
    );
    assert!(!text.contains("écart\n-"), "no lone LF : {text:?}");
}

// exigence: NSO-DEVICE-SCHEMAS-08
#[tokio::test]
async fn ceq_full_scenario_declare_keys_sync_then_display_config() {
    let bench = Bench::new();
    let mut t = bench.configuration("alice").await;
    describe_sros1(&mut t).await;
    t.line("commit").await;
    t.line("end").await;
    t.command("devices device sros1 ssh fetch-host-keys").await;
    let prior = t.command("show devices device sros1 config ex top").await;
    assert!(
        !prior.contains("ROUTEUR-SIM"),
        "before sync-from, no config : {prior:?}"
    );
    t.command("devices device sros1 sync-from").await;
    t.command("devices device sros1 check-sync").await;
    t.command("devices device sros1 compare-config").await;
    let after = t.command("show devices device sros1 config ex top").await;
    assert!(
        after.contains("ROUTEUR-SIM"),
        "after sync-from, the copied config is shown : {after:?}"
    );
    let requests = bench.core.requests();
    assert_eq!(requests.len(), 5, "requests : {requests:?}");
    assert_eq!(requests[0], sros1_complete());
    assert_eq!(requests[1], DeviceRequest::RecoverHostKeys(id("sros1")));
    assert_eq!(requests[2], DeviceRequest::SyncFrom(id("sros1")));
}

// exigence: NSO-OPS-NACM-01
#[tokio::test]
async fn ceq_write_permission_denied_no_call_to_core() {
    let bench = Bench::new();
    bench.core.know("sros1");
    bench.core.refuse("stagiaire", AccessAction::Write);
    let mut intern = bench.terminal("stagiaire");
    let denial = intern.command("devices device sros1 sync-from").await;
    assert!(denial.contains("denied"), "refusal shown : {denial:?}");
    let key_denial = intern
        .command("devices device sros1 ssh fetch-host-keys")
        .await;
    assert!(
        key_denial.contains("denied"),
        "refusal shown : {key_denial:?}"
    );
    assert!(
        bench.core.calls().is_empty(),
        "a refusal must not reach the core : {:?}",
        bench.core.calls()
    );
    let mut alice = bench.terminal("alice");
    alice.command("devices device sros1 sync-from").await;
    assert_eq!(
        bench.core.calls().len(),
        1,
        "another authorized user reaches the core"
    );
}

// exigence: NSO-OPS-NACM-01
#[tokio::test]
async fn ceq_write_permission_denied_also_blocks_inventory_commit() {
    let bench = Bench::new();
    bench.core.refuse("stagiaire", AccessAction::Write);
    let mut t = bench.configuration("stagiaire").await;
    describe_sros1(&mut t).await;
    let denial = t.command("commit").await;
    assert!(denial.contains("denied"), "refusal shown : {denial:?}");
    assert!(bench.core.calls().is_empty(), "the core is not called");
    let mut alice = bench.configuration("alice").await;
    describe_sros1(&mut alice).await;
    alice.line("commit").await;
    assert_eq!(bench.core.requests(), vec![sros1_complete()]);
}

// exigence: NSO-OPS-NACM-06
#[tokio::test]
async fn ceq_read_only_allows_check_sync_but_not_sync_from() {
    let bench = Bench::new();
    bench.core.know("sros1");
    bench.core.refuse("lecteur", AccessAction::Write);
    let mut t = bench.terminal("lecteur");
    let sync = t.command("devices device sros1 sync-from").await;
    let check = t.command("devices device sros1 check-sync").await;
    let drift = t.command("devices device sros1 compare-config").await;
    assert!(sync.contains("denied"), "sync-from refused : {sync:?}");
    assert!(check.contains("in sync"), "check-sync allowed : {check:?}");
    assert!(
        drift.contains("écart"),
        "compare-config allowed : {drift:?}"
    );
    assert_eq!(
        bench.core.requests(),
        vec![
            DeviceRequest::CheckSync(id("sros1")),
            DeviceRequest::CompareConfig(id("sros1")),
        ]
    );
}

// exigence: NSO-HA-REPLICATION-02
#[tokio::test]
async fn ceq_write_on_follower_displays_leader_address() {
    let bench = Bench::new();
    bench.core.know("sros1");
    bench.core.become_follower();
    let mut t = bench.terminal("alice");
    let output = t.command("devices device sros1 sync-from").await;
    assert_eq!(
        bench.core.requests(),
        vec![DeviceRequest::SyncFrom(id("sros1"))],
        "the request reaches the core, which decides the refusal"
    );
    assert!(output.contains("Error"), "error shown : {output:?}");
    assert!(
        output.contains(LEADER_ADDRESS),
        "the leader's address is given : {output:?}"
    );
}

// exigence: BRIEF-TRACE-1
#[tokio::test]
async fn ceq_identity_and_listener_are_transmitted_to_core() {
    let bench = Bench::new();
    bench.core.know("sros1");
    let mut t = bench.terminal("alice");
    t.command("devices device sros1 check-sync").await;
    let calls = bench.core.calls();
    assert_eq!(calls.len(), 1, "calls : {calls:?}");
    assert_eq!(calls[0].name, "alice");
    assert_eq!(calls[0].listener, Listener::Cli);
    assert_eq!(calls[0].session, Some(t.number_value));
}

// exigence: NSO-CLI-CONFIG-01
#[tokio::test]
async fn ceq_incomplete_commands_give_usage_error_without_call() {
    let bench = Bench::new();
    let mut t = bench.configuration("alice").await;
    for line in [
        "devices device sros1 address",
        "devices device sros1 port",
        "devices device sros1 port abc",
        "devices device sros1 port 0",
        "devices device sros1 port 70000",
        "devices device sros1 credentials SROS_USER",
        "devices device sros1 ssh",
        "devices device sros1 ssh inconnue",
    ] {
        let r = t.command(line).await;
        assert!(r.contains("Error"), "« {line} » must fail : {r:?}");
    }
    assert!(bench.core.calls().is_empty(), "no call to the core");
    describe_sros1(&mut t).await;
    t.line("commit").await;
    assert_eq!(
        bench.core.requests(),
        vec![sros1_complete()],
        "the error lines left nothing pending"
    );
}

// exigence: NSO-DEVICE-ARBRE-02
#[tokio::test]
async fn ceq_invalid_device_name_refused() {
    let bench = Bench::new();
    let mut t = bench.configuration("alice").await;
    let denial = t.command("devices device sr/sim1 address 10.0.0.1").await;
    assert!(denial.contains("Error"), "refusal shown : {denial:?}");
    let action_denial = t.command("devices device sr/sim1 sync-from").await;
    assert!(
        action_denial.contains("Error"),
        "refusal shown : {action_denial:?}"
    );
    assert!(bench.core.calls().is_empty());
    describe_sros1(&mut t).await;
    t.line("commit").await;
    assert_eq!(bench.core.requests(), vec![sros1_complete()]);
}

// exigence: NSO-CLI-MODE-04
#[tokio::test]
async fn ceq_close_signals_uncommitted_inventory_changes() {
    let bench = Bench::new();
    let mut t = bench.configuration("alice").await;
    t.line("devices device sros1 address 10.77.140.10").await;
    t.line("end").await;
    let output = t.line("exit").await;
    assert!(
        output.contains("inventory") && output.contains("Uncommitted"),
        "the close says the inventory was not committed : {output:?}"
    );
    assert!(bench.core.calls().is_empty());
}
