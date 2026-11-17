//! Locked acceptance tests (WP1107T) of the entry of external (adapter) devices into atomic
//! multi-device transactions (contract J11, WP1101 proposal section 8).
//!
//! The external devices are scripted fakes written in this file (`ExternalParticipant`), registered in
//! an `InMemoryParticipantRegistry`. NETCONF devices are the J2 simulators of `nos-testkit`
//! (real SSH, loopback only).
//!
//! Test design notes:
//!
//! - Every identifier (device names, participant nonces, fingerprints) is random.
//! - The fakes append every call to a shared journal; tests wait on journal events (`Notify`), never on a
//!   fixed duration. The only timeout is a generous guard that turns a hang into a failure.
//! - The simulator tests re-run their own binary (`--exact`) with the credential variables set by
//!   `Command::env` (edition 2024 forbids `set_var`), like the J2 tests.
//! - Choices where the contract is silent are listed in `agentwork/reports/wp1107t.md`.

use std::collections::BTreeMap;
use std::collections::hash_map::RandomState;
use std::future::Future;
use std::hash::{BuildHasher, Hasher};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nos_connect::errors::ConnectionError;
use nos_connect::netconf_client::{
    Capabilities, ClientNetconf, Connector, ExchangeObserver, NetconfConnector,
};
use nos_connect::netconf_transport::SshTarget;
use nos_connect::profile::{DeviceProfile, EffectiveSettings};
use nos_data::codec_xml::{DecodingOptions, decoder_xml};
use nos_data::diff::{Difference, diff};
use nos_data::tree::DataTree;
use nos_devices::inventory::{CredentialsSource, Device, Inventory};
use nos_devices::sync::sync_from;
use nos_store::engine::{
    CommitNumber, ConfigStored, DeviceChange, DeviceId, NewCommit, Store, Timestamp,
};
use nos_store::history_log::{CommitSummary, LogFilter};
use nos_testkit::sim_behaviors::{Effect, Failure, Repetition, Trigger};
use nos_testkit::sim_netconf::{
    Authentication as AuthSim, ConfigSimulator, Direction, ModuleYang, Simulator, SimulatorHandle,
};
use nos_testkit::sim_store::{Datastore, LightSchema, NS_NETCONF_BASE, NodeXml, TagError};
use nos_txn::errors::{EffectOnDevice, ExternalTxnError, TxnError};
use nos_txn::locks::LockManager;
use nos_txn::participant::{
    CommitExternal, ExternalParticipant, Guarantee, InMemoryParticipantRegistry, NativeStep,
    ParticipantFuture, ParticipantRegistry, PreparedExternal, RollbackStrategy,
};
use nos_txn::plan::{ModificationTarget, PlanFingerprint};
use nos_txn::tracked::{
    IdTransaction, close_transactions_unfinished, start_message, unfinished_transactions,
};
use nos_txn::transaction::{
    Clock, DeviceProvider, OptionsTransaction, PlanTransaction, Transaction, TransactionContext,
    TransactionReport, TransactionResult,
};
use nos_yang::context::{ContextBuilder, FormatSource, YangContext};

const NS: &str = "urn:nos:wp1107t";
const MODULE_NAME: &str = "nos-wp1107t";
const VAR_USER: &str = "NOS_WP1107T_USER";
const VAR_PASSWORD: &str = "NOS_WP1107T_PASSWORD";
const VAR_CHILD: &str = "NOS_WP1107T_CHILD";
const LIGHT_SCHEMA: &str =
    "lists:\n  - path: /{urn:nos:wp1107t}conf/{urn:nos:wp1107t}interface\n    keys: [nom]\n";
const DEPARTURE_MS: u64 = 1_700_000_000_000;
const NETCONF_PROFILE: &str = "p-candidate-valide";
const ADAPTER_PROFILE: &str = "p-adapter";
const ADAPTER_CAPABILITIES: [&str; 6] = [
    "urn:ietf:params:netconf:base:1.0",
    "urn:ietf:params:netconf:base:1.1",
    "urn:ietf:params:netconf:capability:candidate:1.0",
    "urn:ietf:params:netconf:capability:confirmed-commit:1.1",
    "urn:ietf:params:netconf:capability:validate:1.1",
    "urn:ietf:params:netconf:capability:writable-running:1.0",
];

const MODULE_YANG: &str = r#"module nos-wp1107t {
  yang-version 1.1;
  namespace "urn:nos:wp1107t";
  prefix w;
  revision 2024-01-10 { description "test"; }
  container conf {
    leaf nom { type string; }
    list interface {
      key "nom";
      leaf nom { type string; }
      leaf description { type string; }
      leaf mtu { type uint32; }
    }
  }
}
"#;

// ---------------------------------------------------------------------------------------
// General helpers (without unwrap or expect)
// ---------------------------------------------------------------------------------------

fn ok<T, E: std::fmt::Debug>(outcome: Result<T, E>, context: &str) -> T {
    outcome.unwrap_or_else(|e| panic!("{context} : {e:?}"))
}

fn present<T>(value: Option<T>, context: &str) -> T {
    value.unwrap_or_else(|| panic!("{context} : absent"))
}

/// Random lowercase hexadecimal string prefixed with `path_prefix` (32 digits after the prefix).
fn random(path_prefix: &str) -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut output = String::from(path_prefix);
    for _ in 0..2 {
        let mut h = RandomState::new().build_hasher();
        h.write_u64(COUNTER.fetch_add(1, Ordering::Relaxed));
        h.write_u128(nanos);
        output.push_str(&format!("{:016x}", h.finish()));
    }
    output
}

/// Random device name whose order is given by `prefix`.
fn device_name(prefix: &str) -> String {
    let suffix = random("");
    format!("{prefix}{}", &suffix[..10])
}

/// Keeps the value for the whole process lifetime (test only).
fn leak<T>(value: T) -> &'static T {
    Box::leak(Box::new(value))
}

/// Turns a hang into a failure: a generous guard, never a synchronization delay.
async fn guarded<F: Future>(future: F) -> F::Output {
    match tokio::time::timeout(Duration::from_secs(30), future).await {
        Ok(output) => output,
        Err(_) => panic!("l'événement attendu n'est jamais arrivé"),
    }
}

#[derive(Clone)]
struct Credentials {
    user: String,
    password: String,
}

/// Credentials of a test without simulator: never used for a connection.
fn local_credentials() -> Credentials {
    Credentials {
        user: random("u"),
        password: random("p"),
    }
}

/// Re-runs the test binary with credential variables (see the module notes). In the child: returns
/// the credentials. In the parent: runs the child, checks it succeeded, returns `None`.
fn parent_or_child(test: &str) -> Option<Credentials> {
    if std::env::var(VAR_CHILD).as_deref() == Ok(test) {
        return Some(Credentials {
            user: ok(std::env::var(VAR_USER), "variable utilisateur"),
            password: ok(std::env::var(VAR_PASSWORD), "variable mot de passe"),
        });
    }
    let exe = ok(std::env::current_exe(), "binaire de test");
    let output: Output = ok(
        Command::new(exe)
            .args([test, "--exact", "--nocapture", "--test-threads=1"])
            .env(VAR_CHILD, test)
            .env(VAR_USER, random("u"))
            .env(VAR_PASSWORD, random("mdp"))
            .output(),
        "lancement du test enfant",
    );
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
        "le test enfant {test} a échoué :\n{text}"
    );
    None
}

fn failure(outcome: Result<TransactionReport, TxnError>) -> TxnError {
    match outcome {
        Err(e) => e,
        Ok(report) => panic!("un échec était attendu, reçu {report:?}"),
    }
}

fn succeeded(outcome: Result<TransactionReport, TxnError>) -> TransactionReport {
    match outcome {
        Ok(report) => report,
        Err(e) => panic!("un succès était attendu, reçu {e:?}"),
    }
}

fn version_of(report: &TransactionReport) -> CommitNumber {
    match &report.outcome {
        TransactionResult::WasApplied { version } => *version,
        other => panic!("WasApplied attendu, obtenu {other:?}"),
    }
}

/// Fields of a `TxnError::DeviceFailure`.
fn device_failure(error: &TxnError) -> (String, String, EffectOnDevice) {
    match error {
        TxnError::DeviceFailure {
            device,
            step,
            effect,
            ..
        } => (device.to_string(), step.clone(), *effect),
        other => panic!("DeviceFailure attendu, obtenu {other:?}"),
    }
}

fn fingerprint_of(byte: u8) -> PlanFingerprint {
    PlanFingerprint::from_bytes([byte; 32])
}

// ---------------------------------------------------------------------------------------
// Test data
// ---------------------------------------------------------------------------------------

fn element(name: &str) -> NodeXml {
    NodeXml::element(Some(NS), name)
}

fn interface(name: &str, description: &str, mtu: u32) -> NodeXml {
    element("interface")
        .with_child(element("nom").with_text(name))
        .with_child(element("description").with_text(description))
        .with_child(element("mtu").with_text(&mtu.to_string()))
}

fn conf(interfaces: &[(&str, &str, u32)]) -> NodeXml {
    let mut c = element("conf").with_child(element("nom").with_text("routeur"));
    for (n, d, m) in interfaces {
        c = c.with_child(interface(n, d, *m));
    }
    c
}

fn data(children: Vec<NodeXml>) -> NodeXml {
    let mut d = NodeXml::element(Some(NS_NETCONF_BASE), "data");
    for e in children {
        d = d.with_child(e);
    }
    d
}

fn config_departure() -> NodeXml {
    data(vec![conf(&[
        ("eth0", "ancienne", 1500),
        ("eth1", "fibre", 1500),
    ])])
}

/// Wanted config: the description of `eth0` changes.
fn config_of(description: &str) -> NodeXml {
    data(vec![conf(&[
        ("eth0", description, 1500),
        ("eth1", "fibre", 1500),
    ])])
}

fn schema() -> Arc<YangContext> {
    let builder = ok(
        ContextBuilder::new().add_module_text(MODULE_YANG, FormatSource::Yang),
        "module de test",
    );
    Arc::new(ok(builder.compile(), "compilation du module"))
}

fn tree_of(schema: &Arc<YangContext>, root: &NodeXml) -> DataTree {
    let xml: String = root
        .children
        .iter()
        .filter(|e| e.name == "conf" && e.namespace_names.as_deref() == Some(NS))
        .map(|e| e.serialize())
        .collect();
    if xml.is_empty() {
        return DataTree::new(Arc::clone(schema));
    }
    ok(
        decoder_xml(schema, xml.as_bytes(), &DecodingOptions::default()),
        "décodage de la config",
    )
}

fn same(a: &DataTree, b: &DataTree) -> bool {
    ok(diff(a, b), "différence").is_empty()
}

// ---------------------------------------------------------------------------------------
// Clock, device provider, connector
// ---------------------------------------------------------------------------------------

struct TestClock(AtomicU64);

impl Clock for TestClock {
    fn now(&self) -> Timestamp {
        Timestamp(self.0.fetch_add(1000, Ordering::SeqCst))
    }
}

/// Models and settings per device, from the profile and the stored capabilities (no connection).
struct BenchProvider {
    schema: Arc<YangContext>,
    profiles: BTreeMap<String, DeviceProfile>,
}

impl DeviceProvider for BenchProvider {
    fn schema(&self, _device: &Device) -> Result<Arc<YangContext>, TxnError> {
        Ok(Arc::clone(&self.schema))
    }

    fn settings(&self, device: &Device) -> Result<EffectiveSettings, TxnError> {
        let profile = self.profiles.get(&device.profile);
        let capabilities = Capabilities::from_uris(&device.capabilities);
        match (profile, capabilities) {
            (Some(p), Ok(c)) => {
                p.effective_settings(&c)
                    .map_err(|_| TxnError::DeviceNotSynchronized {
                        device: device.id.clone(),
                    })
            }
            _ => Err(TxnError::DeviceNotSynchronized {
                device: device.id.clone(),
            }),
        }
    }
}

type Condition = Arc<dyn Fn() -> bool + Send + Sync>;

/// Holds a connection until a condition becomes true (polled): orders a NETCONF device after the
/// external participants.
async fn wait_condition(condition: &Condition) {
    for _ in 0..5000 {
        if condition() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

struct BenchConnector {
    by_port: BTreeMap<u16, NetconfConnector>,
    openings: AtomicUsize,
    retained_items: Mutex<BTreeMap<u16, Condition>>,
}

impl Connector for BenchConnector {
    type Session = ClientNetconf;

    async fn open(
        &self,
        target: &SshTarget,
        observer: Option<Arc<dyn ExchangeObserver>>,
    ) -> Result<ClientNetconf, ConnectionError> {
        self.openings.fetch_add(1, Ordering::SeqCst);
        let kept = self
            .retained_items
            .lock()
            .ok()
            .and_then(|g| g.get(&target.port).cloned());
        if let Some(condition) = kept {
            wait_condition(&condition).await;
        }
        match self.by_port.get(&target.port) {
            Some(connector) => connector.open(target, observer).await,
            None => Err(ConnectionError::Network {
                host: target.host.clone(),
                message: "aucun équipement NETCONF à ce port (test)".to_owned(),
            }),
        }
    }
}

// ---------------------------------------------------------------------------------------
// External participant fake and its journal
// ---------------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
enum Call {
    CheckSync,
    Prepare { dry_run: bool, changes: usize },
    Commit { steps: Vec<String> },
    Abort,
    Revert,
}

impl Call {
    fn kind(&self) -> &'static str {
        match self {
            Call::CheckSync => "check_sync",
            Call::Prepare { dry_run: true, .. } => "dry_prepare",
            Call::Prepare { .. } => "prepare",
            Call::Commit { .. } => "commit",
            Call::Abort => "abort",
            Call::Revert => "revert",
        }
    }
}

/// What the world looked like when a participant was called.
#[derive(Clone, Debug, Default)]
struct Seen {
    /// Devices whose fine lock is held.
    locks: Vec<String>,
    /// Unfinished-transaction markers open for this device.
    unfinished: usize,
    /// A NETCONF device already received its final confirmation.
    netconf_committed: bool,
}

#[derive(Clone, Debug)]
struct Event {
    device: String,
    call: Call,
    seen: Seen,
}

struct Journal {
    events: Mutex<Vec<Event>>,
    notification: tokio::sync::Notify,
}

impl Journal {
    fn new_value() -> Journal {
        Journal {
            events: Mutex::new(Vec::new()),
            notification: tokio::sync::Notify::new(),
        }
    }

    fn push(&self, event: Event) {
        if let Ok(mut events) = self.events.lock() {
            events.push(event);
        }
        self.notification.notify_waiters();
    }

    fn all(&self) -> Vec<Event> {
        self.events.lock().map(|e| e.clone()).unwrap_or_default()
    }

    /// Waits until the predicate holds on the events (event driven).
    async fn wait_for<F: Fn(&[Event]) -> bool>(&self, condition: F) {
        loop {
            let notified = self.notification.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if condition(&self.all()) {
                return;
            }
            notified.await;
        }
    }

    /// Kinds of calls of a device in order, without check-sync and dry-run preparations.
    fn flow(&self, device: &str) -> Vec<&'static str> {
        self.all()
            .iter()
            .filter(|e| e.device == device)
            .map(|e| e.call.kind())
            .filter(|k| *k != "check_sync" && *k != "dry_prepare")
            .collect()
    }

    /// Devices in the order in which a kind of call was made.
    fn order_of(&self, kind: &str) -> Vec<String> {
        self.all()
            .iter()
            .filter(|e| e.call.kind() == kind)
            .map(|e| e.device.clone())
            .collect()
    }

    fn has(&self, device: &str, kind: &str) -> bool {
        self.all()
            .iter()
            .any(|e| e.device == device && e.call.kind() == kind)
    }

    fn any_of(&self, kinds: &[&str]) -> bool {
        self.all().iter().any(|e| kinds.contains(&e.call.kind()))
    }
}

/// Back-reference to the testbed, set once the testbed lives forever.
struct Hooks {
    bench: OnceLock<&'static Bench>,
}

impl Hooks {
    fn seen(&self, device: &DeviceId) -> Seen {
        let Some(bench) = self.bench.get() else {
            return Seen::default();
        };
        Seen {
            locks: bench
                .locks
                .state()
                .holders
                .keys()
                .map(ToString::to_string)
                .collect(),
            unfinished: unfinished_transactions(&bench.store, Some(device))
                .map(|t| t.len())
                .unwrap_or(0),
            netconf_committed: bench
                .sims
                .values()
                .any(|s| ops_of(s).iter().any(|o| o == "commit-confirmation")),
        }
    }
}

#[derive(Clone)]
struct Behavior {
    in_sync: bool,
    fail_prepare: bool,
    block_prepare: bool,
    /// Fails only once this device has started its real preparation.
    wait_prepare_of: Option<String>,
    fail_commit: Option<EffectOnDevice>,
    fail_revert: Option<EffectOnDevice>,
    fingerprint: Option<String>,
}

struct Fake {
    device: DeviceId,
    guarantee: Guarantee,
    nonce: String,
    journal: Arc<Journal>,
    hooks: Arc<Hooks>,
    behavior: Mutex<Behavior>,
}

impl Fake {
    fn behavior(&self) -> Behavior {
        match self.behavior.lock() {
            Ok(b) => b.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    fn change<F: FnOnce(&mut Behavior)>(&self, f: F) {
        if let Ok(mut b) = self.behavior.lock() {
            f(&mut b);
        }
    }

    fn record(&self, call: Call) {
        self.journal.push(Event {
            device: self.device.to_string(),
            call,
            seen: self.hooks.seen(&self.device),
        });
    }

    /// The two native steps of this participant (the same in dry-run and real preparation).
    fn texts(&self) -> Vec<String> {
        vec![
            format!("cmd-{}-first", self.nonce),
            format!("cmd-{}-second", self.nonce),
        ]
    }
}

impl ExternalParticipant for Fake {
    fn device(&self) -> &DeviceId {
        &self.device
    }

    fn guarantee(&self) -> Guarantee {
        self.guarantee
    }

    fn check_in_sync(&self) -> ParticipantFuture<'_, Result<bool, ExternalTxnError>> {
        Box::pin(async move {
            self.record(Call::CheckSync);
            Ok(self.behavior().in_sync)
        })
    }

    fn prepare<'a>(
        &'a self,
        _tx_id: IdTransaction,
        _desired: &'a DataTree,
        diff: &'a Difference,
        dry_run: bool,
    ) -> ParticipantFuture<'a, Result<PreparedExternal, ExternalTxnError>> {
        Box::pin(async move {
            self.record(Call::Prepare {
                dry_run,
                changes: diff.changes().len(),
            });
            let behavior = self.behavior();
            if !dry_run {
                if let Some(other) = behavior.wait_prepare_of.clone() {
                    self.journal
                        .wait_for(|events| {
                            events.iter().any(|e| {
                                e.device == other
                                    && matches!(e.call, Call::Prepare { dry_run: false, .. })
                            })
                        })
                        .await;
                }
                if behavior.block_prepare {
                    std::future::pending::<()>().await;
                }
                if behavior.fail_prepare {
                    return Err(ExternalTxnError::ExternalPrepareFailed {
                        device: self.device.clone(),
                        reason: "refusé pour le test".to_owned(),
                    });
                }
            }
            Ok(PreparedExternal {
                device: self.device.clone(),
                token: format!("token-{}", self.nonce),
                native_plan: self
                    .texts()
                    .into_iter()
                    .map(|text| NativeStep {
                        text,
                        sensitive: false,
                    })
                    .collect(),
                nothing_to_do: diff.is_empty(),
                warnings: Vec::new(),
            })
        })
    }

    fn commit<'a>(
        &'a self,
        _tx_id: IdTransaction,
        prepared: &'a PreparedExternal,
    ) -> ParticipantFuture<'a, Result<CommitExternal, ExternalTxnError>> {
        Box::pin(async move {
            self.record(Call::Commit {
                steps: prepared
                    .native_plan
                    .iter()
                    .map(|s| s.text.clone())
                    .collect(),
            });
            let behavior = self.behavior();
            if let Some(effect) = behavior.fail_commit {
                return Err(ExternalTxnError::ExternalCommitFailed {
                    device: self.device.clone(),
                    reason: "refusé pour le test".to_owned(),
                    effect,
                });
            }
            Ok(CommitExternal {
                device: self.device.clone(),
                revert_token: format!("revert-{}", self.nonce),
                steps_applied: u32::try_from(prepared.native_plan.len()).unwrap_or(u32::MAX),
                fingerprint: behavior.fingerprint,
            })
        })
    }

    fn abort<'a>(
        &'a self,
        _tx_id: IdTransaction,
        _prepared: &'a PreparedExternal,
    ) -> ParticipantFuture<'a, Result<(), ExternalTxnError>> {
        Box::pin(async move {
            self.record(Call::Abort);
            Ok(())
        })
    }

    fn revert<'a>(
        &'a self,
        _tx_id: IdTransaction,
        _committed: &'a CommitExternal,
    ) -> ParticipantFuture<'a, Result<(), ExternalTxnError>> {
        Box::pin(async move {
            self.record(Call::Revert);
            match self.behavior().fail_revert {
                Some(effect) => Err(ExternalTxnError::ExternalRevertFailed {
                    device: self.device.clone(),
                    reason: "refusé pour le test".to_owned(),
                    effect,
                }),
                None => Ok(()),
            }
        })
    }
}

// ---------------------------------------------------------------------------------------
// NETCONF simulators and testbed
// ---------------------------------------------------------------------------------------

fn profile_yaml(name: &str) -> String {
    format!(
        "name: {name}\nbrand: test\nmodel: simulateur\nfamily: test\nsupport_level: simulateur\n\
         recognition:\n  - \"urn:ietf:params:netconf:base:1.0\"\n\
         modules:\n  source: get-schema\n  departure: [\"{MODULE_NAME}\"]\n\
         target_datastore: candidate\nacquire_lock: true\nvalidate_before_commit: true\n\
         read_filters:\n  - '<conf xmlns=\"{NS}\"/>'\n\
         timeouts:\n  connection_s: 10\n  response_s: 30\n"
    )
}

/// A NETCONF simulated device (candidate, confirmed commit 1.1, validate).
struct NetconfSpec {
    name: String,
    outages: Vec<Failure>,
}

impl NetconfSpec {
    fn new(name: &str) -> NetconfSpec {
        NetconfSpec {
            name: name.to_owned(),
            outages: Vec::new(),
        }
    }

    fn rejecting_edit_config(mut self) -> NetconfSpec {
        self.outages = vec![Failure {
            trigger: Trigger::Operation("edit-config".to_owned()),
            effect: Effect::RpcError {
                tag: TagError::InvalidValue,
                message: "refusé pour le test".to_owned(),
            },
            repetition: Repetition::Once,
        }];
        self
    }
}

/// An external device and its guarantee.
struct ExternalSpec {
    name: String,
    guarantee: Guarantee,
}

impl ExternalSpec {
    fn new(name: &str, guarantee: Guarantee) -> ExternalSpec {
        ExternalSpec {
            name: name.to_owned(),
            guarantee,
        }
    }

    fn two_phase(name: &str) -> ExternalSpec {
        ExternalSpec::new(name, Guarantee::TwoPhase)
    }
}

async fn start_sim(ids: &Credentials, spec: &NetconfSpec) -> SimulatorHandle {
    let mut cfg = ConfigSimulator::new_j2(
        &format!("sim-{}", spec.name),
        AuthSim::Password {
            user: ids.user.clone(),
            password: ids.password.clone(),
        },
    );
    cfg.config_initial = Some(Arc::new(config_departure()));
    cfg.schema = ok(LightSchema::from_yaml(LIGHT_SCHEMA), "schéma léger");
    cfg.modules = vec![ModuleYang {
        name: MODULE_NAME.to_owned(),
        revision: "2024-01-10".to_owned(),
        namespace_names: NS.to_owned(),
        text: MODULE_YANG.to_owned(),
    }];
    cfg.manual_clock = true;
    cfg.behaviors.outages = spec.outages.clone();
    ok(Simulator::start(cfg).await, "démarrage du simulateur")
}

fn operation_name(xml: &str) -> String {
    let Ok(root) = NodeXml::parse(xml) else {
        return "illisible".to_owned();
    };
    if root.name == "hello" {
        return "hello".to_owned();
    }
    let Some(op) = root.children.first() else {
        return root.name;
    };
    let has_child = |name: &str| op.children.iter().any(|e| e.name == name);
    let datastore = |container: &str| {
        op.children
            .iter()
            .find(|e| e.name == container)
            .and_then(|c| c.children.first())
            .map(|d| d.name.clone())
            .unwrap_or_default()
    };
    match op.name.as_str() {
        "lock" | "unlock" | "edit-config" => format!("{}:{}", op.name, datastore("target")),
        "get-config" | "validate" => format!("{}:{}", op.name, datastore("source")),
        "commit" if has_child("persist-id") => "commit-confirmation".to_owned(),
        "commit" if has_child("confirmed") => "commit-confirme".to_owned(),
        "cancel-commit" if has_child("persist-id") => "cancel-commit:persist-id".to_owned(),
        other => other.to_owned(),
    }
}

/// Operations received by the simulator, in order.
fn ops_of(sim: &SimulatorHandle) -> Vec<String> {
    sim.log()
        .into_iter()
        .filter(|m| m.direction == Direction::Received)
        .map(|m| operation_name(&m.xml))
        .collect()
}

struct Bench {
    sims: BTreeMap<String, SimulatorHandle>,
    fakes: BTreeMap<String, Arc<Fake>>,
    journal: Arc<Journal>,
    registry: Arc<InMemoryParticipantRegistry>,
    store: Store,
    schema: Arc<YangContext>,
    connector: BenchConnector,
    provider: BenchProvider,
    locks: LockManager,
    clock: TestClock,
    base: CommitNumber,
}

impl Bench {
    /// Builds the store, the NETCONF simulators and the external devices (all synchronized).
    async fn create(
        ids: Credentials,
        netconf: Vec<NetconfSpec>,
        externals: Vec<ExternalSpec>,
    ) -> &'static Bench {
        let store = ok(Store::in_memory(), "magasin");
        let schema = schema();
        let mut profiles = BTreeMap::new();
        for name in [NETCONF_PROFILE, ADAPTER_PROFILE] {
            profiles.insert(
                name.to_owned(),
                ok(DeviceProfile::from_yaml(&profile_yaml(name)), "profil"),
            );
        }
        let profile_names: Vec<String> = profiles.keys().cloned().collect();
        let credentials = || CredentialsSource::Environment {
            user: VAR_USER.to_owned(),
            password: VAR_PASSWORD.to_owned(),
        };
        let mut sims = BTreeMap::new();
        let mut by_port = BTreeMap::new();
        for spec in &netconf {
            let sim = start_sim(&ids, spec).await;
            let port = sim.address().port();
            if let Some(profile) = profiles.get(NETCONF_PROFILE) {
                by_port.insert(port, NetconfConnector::per_profile(profile.clone()));
            }
            let device = ok(
                Device::new(
                    &spec.name,
                    "127.0.0.1",
                    NETCONF_PROFILE,
                    credentials(),
                    &sim.fingerprint_host_key(),
                ),
                "équipement",
            )
            .with_port(port);
            ok(
                Inventory::on(&store).add(device, &profile_names, "alice", Timestamp(DEPARTURE_MS)),
                "déclaration de l'équipement",
            );
            sims.insert(spec.name.clone(), sim);
        }
        let connector = BenchConnector {
            by_port,
            openings: AtomicUsize::new(0),
            retained_items: Mutex::new(BTreeMap::new()),
        };
        for (i, spec) in netconf.iter().enumerate() {
            let id = ok(DeviceId::new(&spec.name), "identifiant");
            let device = present(
                ok(Inventory::on(&store).obtain(&id), "obtenir l'équipement"),
                "équipement déclaré",
            );
            ok(
                sync_from(
                    &connector,
                    &device,
                    None,
                    &schema,
                    &store,
                    "alice",
                    Timestamp(DEPARTURE_MS + 1 + i as u64),
                )
                .await,
                "synchronisation initiale",
            );
        }
        let departure = tree_of(&schema, &config_departure());
        let journal = Arc::new(Journal::new_value());
        let hooks = Arc::new(Hooks {
            bench: OnceLock::new(),
        });
        let registry = Arc::new(InMemoryParticipantRegistry::new());
        let mut fakes = BTreeMap::new();
        for (i, spec) in externals.iter().enumerate() {
            let id = ok(DeviceId::new(&spec.name), "identifiant");
            let device = ok(
                Device::new(
                    &spec.name,
                    "127.0.0.1",
                    ADAPTER_PROFILE,
                    credentials(),
                    &random("fp"),
                ),
                "équipement externe",
            )
            .with_capabilities(
                ADAPTER_CAPABILITIES
                    .iter()
                    .map(|c| (*c).to_owned())
                    .collect(),
            );
            ok(
                Inventory::on(&store).add(
                    device,
                    &profile_names,
                    "alice",
                    Timestamp(DEPARTURE_MS + 100 + i as u64),
                ),
                "déclaration de l'équipement externe",
            );
            let empty = DataTree::new(Arc::clone(&schema));
            ok(
                store.validate_commit(NewCommit {
                    author: "alice".to_owned(),
                    message: "copie de départ".to_owned(),
                    timestamp: Timestamp(DEPARTURE_MS + 200 + i as u64),
                    changes: vec![DeviceChange::Config {
                        device: id.clone(),
                        base: None,
                        difference: ok(diff(&empty, &departure), "différence de départ"),
                    }],
                }),
                "copie de départ de l'équipement externe",
            );
            let fake = Arc::new(Fake {
                device: id,
                guarantee: spec.guarantee,
                nonce: random("n"),
                journal: Arc::clone(&journal),
                hooks: Arc::clone(&hooks),
                behavior: Mutex::new(Behavior {
                    in_sync: true,
                    fail_prepare: false,
                    block_prepare: false,
                    wait_prepare_of: None,
                    fail_commit: None,
                    fail_revert: None,
                    fingerprint: None,
                }),
            });
            registry.register(Arc::clone(&fake) as Arc<dyn ExternalParticipant>);
            fakes.insert(spec.name.clone(), fake);
        }
        for sim in sims.values() {
            sim.clear_log();
        }
        let base = present(
            ok(store.last_commit(), "dernier commit"),
            "au moins un commit",
        );
        let bench = leak(Bench {
            sims,
            fakes,
            journal,
            registry,
            store,
            schema: Arc::clone(&schema),
            connector,
            provider: BenchProvider { schema, profiles },
            locks: LockManager::new(),
            clock: TestClock(AtomicU64::new(DEPARTURE_MS + 1_000_000)),
            base,
        });
        let _ = hooks.bench.set(bench);
        bench
    }

    async fn externals_only(externals: Vec<ExternalSpec>) -> &'static Bench {
        Bench::create(local_credentials(), Vec::new(), externals).await
    }

    fn id(&self, name: &str) -> DeviceId {
        ok(DeviceId::new(name), "identifiant")
    }

    fn fake(&self, name: &str) -> &Arc<Fake> {
        match self.fakes.get(name) {
            Some(f) => f,
            None => panic!("participant {name} inconnu"),
        }
    }

    fn sim(&self, name: &str) -> &SimulatorHandle {
        match self.sims.get(name) {
            Some(s) => s,
            None => panic!("simulateur {name} inconnu"),
        }
    }

    fn ctx(&self) -> TransactionContext<'_, BenchConnector> {
        let registry: Arc<dyn ParticipantRegistry> = Arc::clone(&self.registry) as _;
        TransactionContext::new(
            &self.store,
            &self.connector,
            &self.locks,
            &self.provider,
            &self.clock,
        )
        .with_participants(registry)
    }

    fn tree(&self, root: &NodeXml) -> DataTree {
        tree_of(&self.schema, root)
    }

    fn departure(&self) -> DataTree {
        self.tree(&config_departure())
    }

    fn transaction(&self, requested: &[(&str, NodeXml)]) -> Transaction {
        let mut t = Transaction::new_value();
        for (name, desired) in requested {
            ok(
                t.modify(
                    self.id(name),
                    ModificationTarget::Wanted(self.tree(desired)),
                ),
                "modifier",
            );
        }
        t
    }

    fn options(&self) -> OptionsTransaction {
        OptionsTransaction::new_items("alice", "deploy externe")
    }

    fn copy(&self, name: &str) -> ConfigStored {
        present(
            ok(
                self.store.read_config(&self.id(name), &self.schema),
                "lire la copie",
            ),
            "copie",
        )
    }

    fn running(&self, name: &str) -> DataTree {
        tree_of(&self.schema, &self.sim(name).config(Datastore::Running))
    }

    fn commits(&self) -> Vec<CommitSummary> {
        let mut commits: Vec<CommitSummary> = ok(self.store.log(&LogFilter::default()), "journal")
            .into_iter()
            .filter(|c| c.number_value > self.base)
            .collect();
        commits.reverse();
        commits
    }

    /// Configuration commits written since the start of the testbed (markers touch no device).
    fn commits_config(&self) -> Vec<CommitSummary> {
        self.commits()
            .into_iter()
            .filter(|c| !c.devices.is_empty())
            .collect()
    }

    fn openings(&self) -> usize {
        self.connector.openings.load(Ordering::SeqCst)
    }

    fn retain(&self, name: &str, condition: Condition) {
        let port = self.sim(name).address().port();
        if let Ok(mut g) = self.connector.retained_items.lock() {
            g.insert(port, condition);
        }
    }

    fn marker(&self, message: &str) -> CommitNumber {
        ok(
            self.store.validate_commit(NewCommit {
                author: "alice".to_owned(),
                message: message.to_owned(),
                timestamp: Timestamp(DEPARTURE_MS + 500_000),
                changes: Vec::new(),
            }),
            "marqueur",
        )
    }

    /// Changes the stored copy of a device (a write made elsewhere, after planning).
    fn bump_copy(&self, name: &str) -> CommitNumber {
        let stored = self.copy(name);
        let wanted = self.tree(&config_of(&random("autre")));
        ok(
            self.store.validate_commit(NewCommit {
                author: "bob".to_owned(),
                message: "écriture ailleurs".to_owned(),
                timestamp: Timestamp(DEPARTURE_MS + 600_000),
                changes: vec![DeviceChange::Config {
                    device: self.id(name),
                    base: Some(stored.version),
                    difference: ok(diff(&stored.tree, &wanted), "différence"),
                }],
            }),
            "écriture concurrente",
        )
    }

    /// Plans then applies; returns the plan and the outcome.
    async fn run(
        &self,
        txn: &Transaction,
    ) -> (PlanTransaction, Result<TransactionReport, TxnError>) {
        let ctx = self.ctx();
        let options = self.options();
        let plan = ok(txn.schedule(&ctx, &options), "plan");
        let outcome = txn.apply(&ctx, &plan, &options).await;
        (plan, outcome)
    }
}

/// Text of the section of a device in a plan display (`--- <device>` up to the next section).
fn section(display: &str, device: &str) -> String {
    let marker = format!("--- {device}");
    let Some(start) = display.find(&marker) else {
        return String::new();
    };
    let rest = &display[start + marker.len()..];
    match rest.find("\n--- ") {
        Some(end) => rest[..end].to_owned(),
        None => rest.to_owned(),
    }
}

/// Positions of each text in the display (all must be present).
fn positions(display: &str, texts: &[String]) -> Vec<usize> {
    texts
        .iter()
        .map(|t| present(display.find(t.as_str()), &format!("texte {t} dans le plan")))
        .collect()
}

// ---------------------------------------------------------------------------------------
// Success paths
// ---------------------------------------------------------------------------------------

// exigence: NSO-TXN-ATOMIQUE-02
#[tokio::test]
async fn ext_only_external_participant_commits_and_updates_the_store_copy() {
    let e1 = device_name("ea");
    let bench = Bench::externals_only(vec![ExternalSpec::two_phase(&e1)]).await;
    let desired = config_of(&random("desc"));
    let txn = bench.transaction(&[(&e1, desired.clone())]);
    let (_, outcome) = bench.run(&txn).await;
    let report = succeeded(outcome);

    let version = version_of(&report);
    assert_eq!(report.devices, vec![bench.id(&e1)]);
    assert!(same(&bench.copy(&e1).tree, &bench.tree(&desired)));
    assert_eq!(bench.copy(&e1).version, version);
    assert_eq!(bench.commits_config().len(), 1, "un seul commit de config");
    assert_eq!(bench.journal.flow(&e1), ["prepare", "commit"]);
    assert_eq!(bench.openings(), 0, "aucune connexion NETCONF");
}

// exigence: NSO-TXN-ATOMIQUE-01
#[tokio::test]
async fn ext_mixed_netconf_and_external_give_one_final_store_commit() {
    let test = "ext_mixed_netconf_and_external_give_one_final_store_commit";
    let Some(ids) = parent_or_child(test) else {
        return;
    };
    let n1 = device_name("na");
    let e1 = device_name("ea");
    let bench = Bench::create(
        ids,
        vec![NetconfSpec::new(&n1)],
        vec![ExternalSpec::two_phase(&e1)],
    )
    .await;
    let desired_n = config_of(&random("net"));
    let desired_e = config_of(&random("ext"));
    let txn = bench.transaction(&[(&n1, desired_n.clone()), (&e1, desired_e.clone())]);
    let (_, outcome) = bench.run(&txn).await;
    let report = succeeded(outcome);

    let version = version_of(&report);
    let commits = bench.commits_config();
    assert_eq!(commits.len(), 1, "un seul commit final");
    assert_eq!(commits[0].number_value, version);
    assert!(commits[0].devices.contains(&bench.id(&n1)));
    assert!(commits[0].devices.contains(&bench.id(&e1)));
    assert!(same(&bench.copy(&n1).tree, &bench.tree(&desired_n)));
    assert!(same(&bench.copy(&e1).tree, &bench.tree(&desired_e)));
    assert!(same(&bench.running(&n1), &bench.tree(&desired_n)));
    assert_eq!(bench.journal.flow(&e1), ["prepare", "commit"]);
}

// ---------------------------------------------------------------------------------------
// Failures and returns
// ---------------------------------------------------------------------------------------

// exigence: NSO-TXN-ATOMIQUE-01
#[tokio::test]
async fn ext_prepare_failure_of_an_external_aborts_everything_and_leaves_the_store_unchanged() {
    let test =
        "ext_prepare_failure_of_an_external_aborts_everything_and_leaves_the_store_unchanged";
    let Some(ids) = parent_or_child(test) else {
        return;
    };
    let n1 = device_name("na");
    let e1 = device_name("ea");
    let e2 = device_name("eb");
    let bench = Bench::create(
        ids,
        vec![NetconfSpec::new(&n1)],
        vec![ExternalSpec::two_phase(&e1), ExternalSpec::two_phase(&e2)],
    )
    .await;
    bench.fake(&e1).change(|b| {
        b.fail_prepare = true;
        b.wait_prepare_of = Some(e2.clone());
    });
    let txn = bench.transaction(&[
        (&n1, config_of(&random("net"))),
        (&e1, config_of(&random("one"))),
        (&e2, config_of(&random("two"))),
    ]);
    let (_, outcome) = bench.run(&txn).await;
    let error = failure(outcome);

    let (device, step, effect) = device_failure(&error);
    assert_eq!((device.as_str(), step.as_str()), (e1.as_str(), "prepare"));
    assert_eq!(effect, EffectOnDevice::Unchanged);
    assert_eq!(bench.journal.flow(&e2), ["prepare", "abort"]);
    assert!(!bench.journal.has(&e1, "commit") && !bench.journal.has(&e2, "commit"));
    assert!(
        !ops_of(bench.sim(&n1))
            .iter()
            .any(|o| o == "commit-confirmation"),
        "le NETCONF n'est jamais confirmé"
    );
    assert!(same(&bench.running(&n1), &bench.departure()));
    assert!(bench.commits_config().is_empty());
}

// exigence: NSO-TXN-ATOMIQUE-01
#[tokio::test]
async fn ext_netconf_failure_aborts_the_prepared_externals() {
    let Some(ids) = parent_or_child("ext_netconf_failure_aborts_the_prepared_externals") else {
        return;
    };
    let n1 = device_name("na");
    let e1 = device_name("ea");
    let e2 = device_name("eb");
    let bench = Bench::create(
        ids,
        vec![NetconfSpec::new(&n1).rejecting_edit_config()],
        vec![ExternalSpec::two_phase(&e1), ExternalSpec::two_phase(&e2)],
    )
    .await;
    // the NETCONF device only connects once both externals are prepared
    let journal = Arc::clone(&bench.journal);
    let (a, b) = (e1.clone(), e2.clone());
    bench.retain(
        &n1,
        Arc::new(move || {
            let events = journal.all();
            [&a, &b].iter().all(|d| {
                events
                    .iter()
                    .any(|e| &e.device == *d && e.call.kind() == "prepare")
            })
        }),
    );
    let txn = bench.transaction(&[
        (&n1, config_of(&random("net"))),
        (&e1, config_of(&random("one"))),
        (&e2, config_of(&random("two"))),
    ]);
    let (_, outcome) = bench.run(&txn).await;
    let _ = failure(outcome);

    for e in [&e1, &e2] {
        assert_eq!(bench.journal.flow(e), ["prepare", "abort"], "{e}");
    }
    assert!(same(&bench.running(&n1), &bench.departure()));
    assert!(bench.commits_config().is_empty());
}

// exigence: NSO-TXN-ATOMIQUE-03
#[tokio::test]
async fn ext_commit_failure_of_an_external_reverts_the_committed_ones_and_the_netconf_device() {
    let test =
        "ext_commit_failure_of_an_external_reverts_the_committed_ones_and_the_netconf_device";
    let Some(ids) = parent_or_child(test) else {
        return;
    };
    let n1 = device_name("na");
    let e1 = device_name("ea");
    let e2 = device_name("eb");
    let bench = Bench::create(
        ids,
        vec![NetconfSpec::new(&n1)],
        vec![ExternalSpec::two_phase(&e1), ExternalSpec::two_phase(&e2)],
    )
    .await;
    bench
        .fake(&e2)
        .change(|b| b.fail_commit = Some(EffectOnDevice::Unchanged));
    let txn = bench.transaction(&[
        (&n1, config_of(&random("net"))),
        (&e1, config_of(&random("one"))),
        (&e2, config_of(&random("two"))),
    ]);
    let (_, outcome) = bench.run(&txn).await;
    let error = failure(outcome);

    let (device, step, effect) = device_failure(&error);
    assert_eq!((device.as_str(), step.as_str()), (e2.as_str(), "commit"));
    assert_eq!(effect, EffectOnDevice::Unchanged);
    assert_eq!(bench.journal.flow(&e1), ["prepare", "commit", "revert"]);
    assert!(
        !bench.journal.has(&e2, "revert"),
        "e2 n'a rien appliqué : rien à défaire"
    );
    assert!(same(&bench.running(&n1), &bench.departure()));
    assert!(same(&bench.copy(&e1).tree, &bench.departure()));
    assert!(same(&bench.copy(&e2).tree, &bench.departure()));
    assert!(bench.commits_config().is_empty());
}

// exigence: NSO-TXN-ATOMIQUE-03
#[tokio::test]
async fn ext_failing_revert_reports_abandon_incomplete_naming_the_devices() {
    let e1 = device_name("ea");
    let e2 = device_name("eb");
    let bench = Bench::externals_only(vec![
        ExternalSpec::two_phase(&e1),
        ExternalSpec::two_phase(&e2),
    ])
    .await;
    bench
        .fake(&e1)
        .change(|b| b.fail_revert = Some(EffectOnDevice::Uncertain));
    bench
        .fake(&e2)
        .change(|b| b.fail_commit = Some(EffectOnDevice::Unchanged));
    let txn = bench.transaction(&[
        (&e1, config_of(&random("one"))),
        (&e2, config_of(&random("two"))),
    ]);
    let (_, outcome) = bench.run(&txn).await;
    let error = failure(outcome);

    match &error {
        TxnError::IncompleteAbandon {
            transaction,
            devices,
            ..
        } => {
            assert_eq!(*transaction, txn.id());
            assert!(devices.contains(&bench.id(&e1)), "e1 doit être nommé");
            assert!(!devices.contains(&bench.id(&e2)), "e2 est sûr");
        }
        other => panic!("IncompleteAbandon attendu, obtenu {other:?}"),
    }
    assert_eq!(bench.journal.flow(&e1), ["prepare", "commit", "revert"]);
    let open = ok(
        unfinished_transactions(&bench.store, Some(&bench.id(&e1))),
        "transactions à résoudre",
    );
    assert_eq!(open.len(), 1, "le marqueur de e1 reste ouvert (Uncertain)");
    assert!(bench.commits_config().is_empty());
}

// ---------------------------------------------------------------------------------------
// Order, guarantees
// ---------------------------------------------------------------------------------------

// exigence: NSO-TXN-ROLLBACK-01
#[tokio::test]
async fn ext_commit_order_runs_the_hardest_to_undo_last() {
    let Some(ids) = parent_or_child("ext_commit_order_runs_the_hardest_to_undo_last") else {
        return;
    };
    let n1 = device_name("na");
    // names sort in the reverse order of the expected commit order
    let guarantees = [
        ("ea", Guarantee::Revertible(RollbackStrategy::None)),
        (
            "eb",
            Guarantee::Revertible(RollbackStrategy::InverseCommands),
        ),
        (
            "ec",
            Guarantee::Revertible(RollbackStrategy::SnapshotRestore),
        ),
        ("ed", Guarantee::Revertible(RollbackStrategy::Native)),
        ("ee", Guarantee::TwoPhase),
    ];
    let mut specs = Vec::new();
    let mut expected: Vec<(u8, String)> = Vec::new();
    for (prefix, guarantee) in guarantees {
        let name = device_name(prefix);
        expected.push((guarantee.undo_difficulty(), name.clone()));
        specs.push(ExternalSpec::new(&name, guarantee));
    }
    expected.sort();
    let expected: Vec<String> = expected.into_iter().map(|(_, n)| n).collect();
    let bench = Bench::create(ids, vec![NetconfSpec::new(&n1)], specs).await;
    let mut requested = vec![(n1.clone(), config_of(&random("net")))];
    for name in bench.fakes.keys() {
        requested.push((name.clone(), config_of(&random("ext"))));
    }
    let refs: Vec<(&str, NodeXml)> = requested
        .iter()
        .map(|(n, c)| (n.as_str(), c.clone()))
        .collect();
    let txn = bench.transaction(&refs);
    let (_, outcome) = bench.run(&txn).await;
    succeeded(outcome);

    assert_eq!(bench.journal.order_of("commit"), expected);
    assert!(
        bench
            .journal
            .all()
            .iter()
            .filter(|e| e.call.kind() == "commit")
            .all(|e| e.seen.netconf_committed),
        "le NETCONF est validé avant tout externe"
    );
}

// exigence: NSO-TXN-ATOMIQUE-01
#[tokio::test]
async fn ext_best_effort_participant_is_refused_unless_allowed() {
    let e1 = device_name("ea");
    let e2 = device_name("eb");
    let bench = Bench::externals_only(vec![
        ExternalSpec::two_phase(&e1),
        ExternalSpec::new(&e2, Guarantee::BestEffort),
    ])
    .await;
    let txn = bench.transaction(&[
        (&e1, config_of(&random("one"))),
        (&e2, config_of(&random("two"))),
    ]);
    let ctx = bench.ctx();
    let options = bench.options();
    let error = match txn.schedule(&ctx, &options) {
        Err(e) => e,
        Ok(plan) => failure(txn.apply(&ctx, &plan, &options).await),
    };

    match &error {
        TxnError::InvalidSettings { field, reason } => {
            assert_eq!(field, "allow_best_effort");
            assert!(reason.contains(&e2), "l'équipement fautif est nommé");
        }
        other => panic!("InvalidSettings(allow_best_effort) attendu, obtenu {other:?}"),
    }
    assert!(!bench.journal.any_of(&["prepare", "commit"]));
    assert!(bench.commits_config().is_empty());
    assert!(same(&bench.copy(&e1).tree, &bench.departure()));
}

// exigence: NSO-TXN-ATOMIQUE-01
#[tokio::test]
async fn ext_report_marks_the_guarantee_of_each_external_device() {
    let e1 = device_name("ea");
    let e2 = device_name("eb");
    let e3 = device_name("ec");
    let native = Guarantee::Revertible(RollbackStrategy::Native);
    let inverse = Guarantee::Revertible(RollbackStrategy::InverseCommands);
    let bench = Bench::externals_only(vec![
        ExternalSpec::two_phase(&e1),
        ExternalSpec::new(&e2, native),
        ExternalSpec::new(&e3, inverse),
    ])
    .await;
    let txn = bench.transaction(&[
        (&e1, config_of(&random("one"))),
        (&e2, config_of(&random("two"))),
        (&e3, config_of(&random("three"))),
    ]);
    let (plan, outcome) = bench.run(&txn).await;
    succeeded(outcome);

    let display = plan.display();
    for (name, guarantee) in [(&e1, Guarantee::TwoPhase), (&e2, native), (&e3, inverse)] {
        let text = section(&display, name);
        assert!(
            text.contains(&guarantee.report_label()),
            "{name} : garantie {} absente de sa section :\n{text}",
            guarantee.report_label()
        );
    }
    assert!(section(&display, &e1).contains("transactional"));
    assert!(section(&display, &e2).contains("revertible (native)"));
    assert!(section(&display, &e3).contains("revertible (inverse_commands)"));
}

// ---------------------------------------------------------------------------------------
// Dry-run and plan
// ---------------------------------------------------------------------------------------

// exigence: NSO-TXN-DRYRUN-03
#[tokio::test]
async fn ext_dry_run_plan_contains_the_native_plan_of_externals_verbatim() {
    let e1 = device_name("ea");
    let e2 = device_name("eb");
    let bench = Bench::externals_only(vec![
        ExternalSpec::two_phase(&e1),
        ExternalSpec::two_phase(&e2),
    ])
    .await;
    let txn = bench.transaction(&[
        (&e1, config_of(&random("one"))),
        (&e2, config_of(&random("two"))),
    ]);
    let plan = ok(txn.schedule(&bench.ctx(), &bench.options()), "plan");

    let display = plan.display();
    let mut texts = bench.fake(&e1).texts();
    texts.extend(bench.fake(&e2).texts());
    let found = positions(&display, &texts);
    assert!(
        found.windows(2).all(|w| w[0] < w[1]),
        "étapes natives dans l'ordre, équipements triés :\n{display}"
    );
    for name in [&e1, &e2] {
        let text = section(&display, name);
        for step in bench.fake(name).texts() {
            assert!(
                text.contains(&step),
                "{name} : étape {step} dans sa section"
            );
        }
    }
}

// exigence: BRIEF-SIG-1
#[tokio::test]
async fn ext_what_is_committed_equals_what_the_plan_showed() {
    let e1 = device_name("ea");
    let bench = Bench::externals_only(vec![ExternalSpec::two_phase(&e1)]).await;
    let desired = config_of(&random("desc"));
    let txn = bench.transaction(&[(&e1, desired.clone())]);
    let ctx = bench.ctx();
    let options = bench.options();
    let plan = ok(txn.schedule(&ctx, &options), "plan");
    let again = ok(txn.schedule(&ctx, &options), "second plan");
    assert_eq!(plan.fingerprint, again.fingerprint, "empreinte stable");

    let shown = plan.display();
    let mut confirmed = options.clone();
    confirmed.fingerprint_expected = Some(plan.fingerprint);
    succeeded(txn.apply(&ctx, &plan, &confirmed).await);

    let committed: Vec<Vec<String>> = bench
        .journal
        .all()
        .into_iter()
        .filter_map(|e| match e.call {
            Call::Commit { steps } => Some(steps),
            _ => None,
        })
        .collect();
    assert_eq!(committed, vec![bench.fake(&e1).texts()]);
    for step in &committed[0] {
        assert!(shown.contains(step), "le plan affiché contient {step}");
    }
    let expected_changes = ok(diff(&bench.departure(), &bench.tree(&desired)), "diff")
        .changes()
        .len();
    assert!(expected_changes > 0);
    assert!(bench.journal.all().iter().any(|e| matches!(
        e.call,
        Call::Prepare { dry_run: false, changes } if changes == expected_changes
    )));
}

// exigence: NSO-TXN-DRYRUN-01
#[tokio::test]
async fn ext_dry_run_never_calls_commit_on_an_external() {
    let e1 = device_name("ea");
    let e2 = device_name("eb");
    let bench = Bench::externals_only(vec![
        ExternalSpec::two_phase(&e1),
        ExternalSpec::two_phase(&e2),
    ])
    .await;
    let txn = bench.transaction(&[
        (&e1, config_of(&random("one"))),
        (&e2, config_of(&random("two"))),
    ]);
    let ctx = bench.ctx();
    let options = bench.options();
    let _ = ok(txn.schedule(&ctx, &options), "plan");
    let _ = ok(txn.schedule(&ctx, &options), "second plan");

    let events = bench.journal.all();
    assert!(
        events.iter().any(|e| e.call.kind() == "dry_prepare"),
        "le plan natif vient d'une préparation à blanc"
    );
    assert!(
        !bench
            .journal
            .any_of(&["prepare", "commit", "abort", "revert"])
    );
    assert!(
        bench.commits().is_empty(),
        "aucun commit, pas même un marqueur"
    );
    assert!(same(&bench.copy(&e1).tree, &bench.departure()));
}

// ---------------------------------------------------------------------------------------
// Determinism, locks, conflicts
// ---------------------------------------------------------------------------------------

// exigence: NSO-TXN-ATOMIQUE-05
#[tokio::test]
async fn ext_participants_are_called_in_a_deterministic_order() {
    for _ in 0..3 {
        let mut names = vec![device_name("ea"), device_name("eb"), device_name("ec")];
        let bench = Bench::externals_only(
            names
                .iter()
                .rev()
                .map(|n| ExternalSpec::two_phase(n))
                .collect(),
        )
        .await;
        let requested: Vec<(&str, NodeXml)> = names
            .iter()
            .rev()
            .map(|n| (n.as_str(), config_of(&random("desc"))))
            .collect();
        let txn = bench.transaction(&requested);
        let (_, outcome) = bench.run(&txn).await;
        succeeded(outcome);

        names.sort();
        assert_eq!(bench.journal.order_of("prepare"), names, "préparation");
        assert_eq!(bench.journal.order_of("commit"), names, "validation");
        assert_eq!(bench.journal.order_of("check_sync"), names, "synchro");
    }
}

// exigence: NSO-TXN-VERROU-05
#[tokio::test]
async fn ext_fine_locks_cover_external_devices_and_are_released_on_every_path() {
    // success: the lock is held during the preparation
    let e1 = device_name("ea");
    let bench = Bench::externals_only(vec![ExternalSpec::two_phase(&e1)]).await;
    let txn = bench.transaction(&[(&e1, config_of(&random("desc")))]);
    let (_, outcome) = bench.run(&txn).await;
    succeeded(outcome);
    let prepare = present(
        bench
            .journal
            .all()
            .into_iter()
            .find(|e| e.call.kind() == "prepare"),
        "préparation",
    );
    assert!(
        prepare.seen.locks.contains(&e1),
        "verrou tenu pendant prepare"
    );
    assert!(bench.locks.state().is_empty(), "verrous rendus (succès)");

    // failure
    let e2 = device_name("eb");
    let bench = Bench::externals_only(vec![ExternalSpec::two_phase(&e2)]).await;
    bench
        .fake(&e2)
        .change(|b| b.fail_commit = Some(EffectOnDevice::Unchanged));
    let txn = bench.transaction(&[(&e2, config_of(&random("desc")))]);
    let (_, outcome) = bench.run(&txn).await;
    let _ = failure(outcome);
    assert!(bench.locks.state().is_empty(), "verrous rendus (échec)");

    // cancellation of the future while a participant prepares
    let e3 = device_name("ec");
    let bench = Bench::externals_only(vec![ExternalSpec::two_phase(&e3)]).await;
    bench.fake(&e3).change(|b| b.block_prepare = true);
    let txn = bench.transaction(&[(&e3, config_of(&random("desc")))]);
    let ctx = bench.ctx();
    let options = bench.options();
    let plan = ok(txn.schedule(&ctx, &options), "plan");
    let mut apply = Box::pin(txn.apply(&ctx, &plan, &options));
    tokio::select! {
        _ = &mut apply => panic!("l'application ne peut pas se terminer"),
        () = guarded(bench.journal.wait_for(|events| {
            events.iter().any(|e| e.call.kind() == "prepare")
        })) => {}
    }
    assert!(
        !bench.locks.state().is_empty(),
        "verrou tenu avant l'annulation"
    );
    drop(apply);
    assert!(
        bench.locks.state().is_empty(),
        "verrous rendus (annulation)"
    );
}

// exigence: NSO-TXN-VERROU-06
#[tokio::test]
async fn ext_version_conflict_on_an_external_copy_is_refused() {
    let e1 = device_name("ea");
    let bench = Bench::externals_only(vec![ExternalSpec::two_phase(&e1)]).await;
    let txn = bench.transaction(&[(&e1, config_of(&random("desc")))]);
    let ctx = bench.ctx();
    let options = bench.options();
    let plan = ok(txn.schedule(&ctx, &options), "plan");
    bench.bump_copy(&e1);
    let before = bench.commits().len();

    let error = failure(txn.apply(&ctx, &plan, &options).await);
    match &error {
        TxnError::TransactionConflict { device, .. } => assert_eq!(device, &bench.id(&e1)),
        other => panic!("TransactionConflict attendu, obtenu {other:?}"),
    }
    assert!(!bench.journal.any_of(&["prepare", "commit"]));
    assert_eq!(bench.commits().len(), before, "aucun commit de plus");
    assert!(bench.locks.state().is_empty());

    // a new plan on the fresh copy goes through to the participant
    let fresh = ok(txn.schedule(&ctx, &options), "nouveau plan");
    let report = succeeded(txn.apply(&ctx, &fresh, &options).await);
    assert!(matches!(
        report.outcome,
        TransactionResult::WasApplied { .. }
    ));
    assert_eq!(bench.journal.flow(&e1), ["prepare", "commit"]);
}

// exigence: NSO-TXN-ATOMIQUE-03
#[tokio::test]
async fn ext_future_cancellation_aborts_prepared_externals() {
    let e1 = device_name("ea");
    let e2 = device_name("eb");
    let bench = Bench::externals_only(vec![
        ExternalSpec::two_phase(&e1),
        ExternalSpec::two_phase(&e2),
    ])
    .await;
    bench.fake(&e2).change(|b| b.block_prepare = true);
    let txn = bench.transaction(&[
        (&e1, config_of(&random("one"))),
        (&e2, config_of(&random("two"))),
    ]);
    let ctx = bench.ctx();
    let options = bench.options();
    let plan = ok(txn.schedule(&ctx, &options), "plan");
    let mut apply = Box::pin(txn.apply(&ctx, &plan, &options));
    let both_started = |events: &[Event]| {
        [&e1, &e2].iter().all(|d| {
            events
                .iter()
                .any(|e| &e.device == *d && e.call.kind() == "prepare")
        })
    };
    tokio::select! {
        _ = &mut apply => panic!("l'application ne peut pas se terminer"),
        () = guarded(bench.journal.wait_for(both_started)) => {}
    }
    drop(apply);

    guarded(bench.journal.wait_for(|events| {
        events
            .iter()
            .any(|e| e.device == e1 && e.call.kind() == "abort")
    }))
    .await;
    assert!(!bench.journal.any_of(&["commit"]));
    assert!(bench.commits_config().is_empty());
    assert!(bench.locks.state().is_empty());
}

// ---------------------------------------------------------------------------------------
// Markers, synchronization, confirmed mode
// ---------------------------------------------------------------------------------------

// exigence: NSO-TXN-ATOMIQUE-03
#[tokio::test]
async fn ext_start_and_close_markers_are_written_for_external_devices() {
    let e1 = device_name("ea");
    let e2 = device_name("eb");
    let bench = Bench::externals_only(vec![
        ExternalSpec::two_phase(&e1),
        ExternalSpec::two_phase(&e2),
    ])
    .await;
    bench
        .fake(&e2)
        .change(|b| b.fail_commit = Some(EffectOnDevice::Unchanged));
    let txn = bench.transaction(&[
        (&e1, config_of(&random("one"))),
        (&e2, config_of(&random("two"))),
    ]);
    let (_, outcome) = bench.run(&txn).await;
    let _ = failure(outcome);

    for e in bench
        .journal
        .all()
        .iter()
        .filter(|e| e.call.kind() == "prepare")
    {
        assert!(
            e.seen.unfinished >= 1,
            "{} : marqueur de début écrit avant tout envoi",
            e.device
        );
    }
    let id = txn.id().to_string();
    let marked = bench
        .commits()
        .into_iter()
        .filter(|c| c.message.contains(&id))
        .count();
    assert!(marked >= 2, "début et clôture écrits : {marked} commit(s)");
    let open = ok(unfinished_transactions(&bench.store, None), "à résoudre");
    assert!(open.is_empty(), "tout est clos après un abandon propre");
    assert!(bench.commits_config().is_empty());
}

// exigence: NSO-TXN-ATOMIQUE-03
#[tokio::test]
async fn ext_unfinished_transaction_blocks_a_new_one_on_the_same_external_device() {
    let e1 = device_name("ea");
    let bench = Bench::externals_only(vec![ExternalSpec::two_phase(&e1)]).await;
    let former = IdTransaction::from_value(7);
    bench.marker(&start_message(former, &bench.id(&e1), &fingerprint_of(1)));
    let before = bench.commits().len();
    let txn = bench.transaction(&[(&e1, config_of(&random("desc")))]);
    let ctx = bench.ctx();
    let options = bench.options();
    let plan = ok(txn.schedule(&ctx, &options), "plan");

    let error = failure(txn.apply(&ctx, &plan, &options).await);
    match &error {
        TxnError::UnfinishedTransaction {
            device,
            transaction,
            ..
        } => {
            assert_eq!(device, &bench.id(&e1));
            assert_eq!(*transaction, former);
        }
        other => panic!("UnfinishedTransaction attendu, obtenu {other:?}"),
    }
    assert!(!bench.journal.any_of(&["prepare", "commit"]));
    assert_eq!(bench.commits().len(), before, "aucun commit de plus");

    // the explicit closure lifts the refusal
    let closures = ok(
        close_transactions_unfinished(
            &bench.store,
            &bench.id(&e1),
            "alice",
            Timestamp(DEPARTURE_MS + 700_000),
            "sync-from",
        ),
        "clôture",
    );
    assert_eq!(closures.len(), 1);
    let report = succeeded(txn.apply(&ctx, &plan, &options).await);
    assert!(matches!(
        report.outcome,
        TransactionResult::WasApplied { .. }
    ));
}

// exigence: NSO-DEVICE-CHECKSYNC-08
#[tokio::test]
async fn ext_out_of_sync_external_device_refuses_the_transaction() {
    let e1 = device_name("ea");
    let e2 = device_name("eb");
    let bench = Bench::externals_only(vec![
        ExternalSpec::two_phase(&e1),
        ExternalSpec::two_phase(&e2),
    ])
    .await;
    bench.fake(&e1).change(|b| b.in_sync = false);
    let txn = bench.transaction(&[
        (&e1, config_of(&random("one"))),
        (&e2, config_of(&random("two"))),
    ]);
    let (_, outcome) = bench.run(&txn).await;
    let error = failure(outcome);

    match &error {
        TxnError::OutOfSync { device, .. } => assert_eq!(device, &bench.id(&e1)),
        TxnError::DeviceFailure { .. } => {
            let (device, step, effect) = device_failure(&error);
            assert_eq!(device, e1);
            assert_eq!(step, "check_sync");
            assert_eq!(effect, EffectOnDevice::Unchanged);
        }
        other => panic!("OutOfSync attendu, obtenu {other:?}"),
    }
    assert!(
        !bench.journal.any_of(&["prepare", "commit"]),
        "rien préparé"
    );
    assert!(bench.commits_config().is_empty());
    assert!(bench.locks.state().is_empty());
}

// exigence: NSO-TXN-CONFIRME-04
#[tokio::test]
async fn ext_confirmed_mode_is_refused_when_an_external_device_cannot_confirm() {
    let e1 = device_name("ea");
    let bench = Bench::externals_only(vec![ExternalSpec::two_phase(&e1)]).await;
    let txn = bench.transaction(&[(&e1, config_of(&random("desc")))]);
    let ctx = bench.ctx();
    let mut options = bench.options();
    options.confirmed = Some(Duration::from_secs(60));
    let error = match txn.schedule(&ctx, &options) {
        Err(e) => e,
        Ok(plan) => failure(txn.apply(&ctx, &plan, &options).await),
    };

    match &error {
        TxnError::UnsupportedConfirmation { devices } => {
            assert!(devices.contains(&bench.id(&e1)));
        }
        other => panic!("UnsupportedConfirmation attendu, obtenu {other:?}"),
    }
    assert!(!bench.journal.any_of(&["prepare", "commit"]));
    assert!(bench.commits().is_empty());
    assert_eq!(bench.openings(), 0);
}

// exigence: NSO-DEVICE-CHECKSYNC-02
#[tokio::test]
async fn ext_fingerprint_annex_is_written_in_the_final_commit() {
    let e1 = device_name("ea");
    let bench = Bench::externals_only(vec![ExternalSpec::two_phase(&e1)]).await;
    let fingerprint = random("fp");
    bench
        .fake(&e1)
        .change(|b| b.fingerprint = Some(fingerprint.clone()));
    let txn = bench.transaction(&[(&e1, config_of(&random("desc")))]);
    let (_, outcome) = bench.run(&txn).await;
    let report = succeeded(outcome);

    let key = format!("adapter/fingerprint/{e1}");
    let stored = ok(bench.store.read_annex(&key), "lecture de l'annexe");
    assert_eq!(stored, Some(fingerprint.into_bytes()));
    let version = version_of(&report);
    assert_eq!(
        ok(bench.store.commit_number_annex(&key), "commit de l'annexe"),
        Some(version),
        "annexe et copie dans le même commit"
    );
    assert_eq!(bench.copy(&e1).version, version);
    assert_eq!(bench.commits_config().len(), 1);
}

// exigence: NSO-TXN-ATOMIQUE-02
#[tokio::test]
async fn ext_plan_is_empty_for_an_external_device_with_no_change() {
    // alone: nothing to do, no call at all
    let e1 = device_name("ea");
    let bench = Bench::externals_only(vec![ExternalSpec::two_phase(&e1)]).await;
    let txn = bench.transaction(&[(&e1, config_departure())]);
    let ctx = bench.ctx();
    let options = bench.options();
    let plan = ok(txn.schedule(&ctx, &options), "plan");
    assert!(plan.is_empty(), "aucune différence : plan vide");
    let report = succeeded(txn.apply(&ctx, &plan, &options).await);
    assert_eq!(report.outcome, TransactionResult::NothingToDo);
    assert!(
        bench.journal.all().is_empty(),
        "aucun appel au participant : {:?}",
        bench.journal.all()
    );
    assert!(bench.commits().is_empty(), "ni commit ni marqueur");

    // next to a changed external device: the unchanged one is never called
    let e2 = device_name("eb");
    let e3 = device_name("ec");
    let bench = Bench::externals_only(vec![
        ExternalSpec::two_phase(&e2),
        ExternalSpec::two_phase(&e3),
    ])
    .await;
    let txn = bench.transaction(&[(&e2, config_departure()), (&e3, config_of(&random("desc")))]);
    let (plan, outcome) = bench.run(&txn).await;
    let report = succeeded(outcome);
    assert!(
        present(plan.plan_of(&bench.id(&e2)), "plan e2")
            .plan
            .is_empty()
    );
    assert!(matches!(
        report.outcome,
        TransactionResult::WasApplied { .. }
    ));
    assert!(
        bench.journal.all().iter().all(|e| e.device == e3),
        "e2 n'est jamais appelé : {:?}",
        bench.journal.all()
    );
    assert_eq!(bench.journal.flow(&e3), ["prepare", "commit"]);
}

// exigence: NSO-DEVICE-NEDID-04
#[tokio::test]
async fn ext_participant_registry_missing_device_is_a_planning_error() {
    let e1 = device_name("ea");
    let bench = Bench::externals_only(vec![ExternalSpec::two_phase(&e1)]).await;
    // the device has the adapter profile, but its participant is not registered
    let empty: Arc<dyn ParticipantRegistry> = Arc::new(InMemoryParticipantRegistry::new());
    let ctx = TransactionContext::new(
        &bench.store,
        &bench.connector,
        &bench.locks,
        &bench.provider,
        &bench.clock,
    )
    .with_participants(empty);
    let txn = bench.transaction(&[(&e1, config_of(&random("desc")))]);

    let error = match txn.schedule(&ctx, &bench.options()) {
        Err(e) => e,
        Ok(plan) => panic!("erreur de planification attendue, plan obtenu {plan:?}"),
    };
    assert!(
        error.to_string().contains(&e1),
        "l'équipement sans participant est nommé : {error}"
    );
    assert_eq!(bench.openings(), 0, "aucune connexion");
    assert!(bench.journal.all().is_empty());
    assert!(bench.commits().is_empty());
}
