//! Acceptance tests (WP217T) for the confirmed commit requested by the user on several
//! devices and for the automatic rollback (contract J2, WP203, §4 and §5): launch with a delay,
//! confirm, cancel, extend, expire, resume after a stop, refusal of devices without
//! `:confirmed-commit:1.1`.
//!
//! Written against the signatures and the documentation of the contract (`nos-txn::confirmed`, proposal
//! `WP203-contrat-j2-txn-devices.md`, §4 and §5), without reading any implementation. Peer devices:
//! the J2 simulator of `nos-testkit` (real SSH, local).
//!
//! Test design notes:
//!
//! - No real 600 s wait: the simulators' timers run on the simulator's **manual** clock
//!   (`SimulatorHandle::advance`) and the server's clock (`Clock` of the context) is
//!   a test clock set in parallel (`Bench::advance`). The "paused" time of `tokio` is
//!   not used: the SSH exchanges are real and a jumping time would break them.
//! - J2 process model: the CLI exits after each command; "abrupt stop" = the future
//!   is abandoned, then a **new context** (`ctx_new`, fresh fine-grained locks) works on the same
//!   store.
//! - The devices read their credentials from the environment, and edition 2024 forbids
//!   `set_var` without `unsafe`: each test re-runs the test binary on its own (`--exact`) with
//!   variables set by `Command::env`; the parent checks that the child succeeded, the child carries the
//!   real assertions.
//! - The contract prevails over the spec: `confirm` after the deadline returns `ConfirmationExpired`; a
//!   device unreachable at resume is not an error (`IssueResumption::ToResolve`).

use std::collections::BTreeMap;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nos_connect::errors::ConnectionError;
use nos_connect::netconf_client::{
    Capabilities, ClientNetconf, Connector, NetconfConnector, ExchangeObserver, DeviceSession,
};
use nos_connect::netconf_transport::{Authentication, SshTarget, Secret, HostVerification};
use nos_connect::profile::{DeviceProfile, EffectiveSettings};
use nos_data::tree::{DataTree, IdDatastore};
use nos_data::codec_xml::{DecodingOptions, decoder_xml};
use nos_devices::inventory::{Device, Inventory, CredentialsSource};
use nos_devices::sync::sync_from;
use nos_store::history_log::{LogFilter, CommitSummary};
use nos_store::engine::{
    ConfigStored, Timestamp, DeviceId, Store, NewCommit, CommitNumber,
};
use nos_testkit::sim_behaviors::{Trigger, Effect, OperationStep, Failure, Repetition};
use nos_testkit::sim_netconf::{
    Authentication as AuthSim, ConfigSimulator, ModuleYang, SimulatorHandle, Direction, Simulator,
    ConfirmedCommitVersion,
};
use nos_testkit::sim_store::{Datastore, NS_NETCONF_BASE, NodeXml, LightSchema, TagError};
use nos_txn::confirmed::{
    ConfirmationState, MarkWait, OptionsConfirmation, parse_wait_message,
    parse_confirmation_message_in_progress, cancel, confirm, confirmations_state,
    wait_message, confirmation_in_progress_message, extend,
};
use nos_txn::errors::TxnError;
use nos_txn::plan::ModificationTarget;
use nos_txn::tracked::{BrandKind, IdTransaction, UnfinishedTransaction, parse_message};
use nos_txn::transaction::{
    TransactionContext, DeviceProvider, DeviceBrandKind, Clock, IssueResumption,
    OptionsTransaction, TransactionReport, TransactionResult, Transaction,
    parse_device_message, resume_transactions, multiple_unfinished_transactions,
};
use nos_txn::locks::LockManager;
use nos_yang::context::{ContextBuilder, YangContext, FormatSource};

const NS: &str = "urn:nos:wp217t";
const MODULE_NAME: &str = "nos-wp217t";
const VAR_USER: &str = "NOS_WP217T_UTILISATEUR";
const VAR_PASSWORD: &str = "NOS_WP217T_MOT_DE_PASSE";
const VAR_CHILD: &str = "NOS_WP217T_ENFANT";
const URI_ROLLBACK: &str = "urn:ietf:params:netconf:capability:rollback-on-error:1.0";
const LIGHT_SCHEMA: &str =
    "lists:\n  - path: /{urn:nos:wp217t}conf/{urn:nos:wp217t}interface\n    keys: [nom]\n";
const DEPARTURE_MS: u64 = 1_700_000_000_000;

const MODULE_YANG: &str = r#"module nos-wp217t {
  yang-version 1.1;
  namespace "urn:nos:wp217t";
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

/// Random string (hexadecimal) prefixed by `path_prefix`.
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

/// Keeps the value for the whole life of the process (test only: the handles are shared
/// with tasks).
fn leak<T>(value: T) -> &'static T {
    Box::leak(Box::new(value))
}

fn _contains_bytes(millstone: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && millstone.windows(needle.len()).any(|f| f == needle)
}

/// Credentials set by the parent in the child's environment.
#[derive(Clone)]
struct Credentials {
    user: String,
    password: String,
}

/// The devices read their credentials from the environment, and edition 2024 forbids
/// `set_var` without `unsafe`: the test re-runs its own binary (`--exact`) with variables set
/// by `Command::env`. In the child: returns the credentials. In the parent: runs the child, checks
/// that it succeeded, returns `None`.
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

fn conf(name: &str, interfaces: &[(&str, &str, u32)]) -> NodeXml {
    let mut c = element("conf").with_child(element("nom").with_text(name));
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

/// Starting configuration of each device.
fn config_departure() -> NodeXml {
    data(vec![conf(
        "routeur",
        &[("eth0", "ancienne", 1500), ("eth1", "fibre", 1500)],
    )])
}

/// Configuration with the given descriptions for `eth0` and `eth1`.
fn config_desc(eth0: &str, eth1: &str) -> NodeXml {
    data(vec![conf(
        "routeur",
        &[("eth0", eth0, 1500), ("eth1", eth1, 1500)],
    )])
}

/// Desired configuration: the description of `eth0` changes.
fn config_of(description: &str) -> NodeXml {
    config_desc(description, "fibre")
}

fn schema() -> Arc<YangContext> {
    let builder = ok(
        ContextBuilder::new().add_module_text(MODULE_YANG, FormatSource::Yang),
        "module de test",
    );
    Arc::new(ok(builder.compile(), "compilation du module"))
}

/// Data tree of the roots `conf` of a `<data>`.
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

// ---------------------------------------------------------------------------------------
// Clock, device provider, testbed connector
// ---------------------------------------------------------------------------------------

/// Server clock for the tests: moves only by `advance` (no read advances it),
/// set in parallel with that of the simulators (`Bench::advance`).
struct TestClock(AtomicU64);

impl TestClock {
    fn new_value() -> TestClock {
        TestClock(AtomicU64::new(DEPARTURE_MS))
    }

    fn advance(&self, duration: Duration) {
        self.0.fetch_add(duration.as_millis() as u64, Ordering::SeqCst);
    }
}

impl Clock for TestClock {
    fn now(&self) -> Timestamp {
        Timestamp(self.0.load(Ordering::SeqCst))
    }
}

/// A single test module; the settings come from each device's profile and its
/// stored capabilities (no connection).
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

/// Waits (at most 10 s) for a condition to become true; used to impose an order on the devices
/// (for example "`r2` connects only once `r1` is ready").
async fn wait(condition: &Condition) {
    for _ in 0..5000 {
        if condition() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

/// Connection rendezvous: each connection waits until all the others have arrived. A
/// sequential preparation never passes the rendezvous.
struct Listener {
    expected: usize,
    arrived: AtomicUsize,
    notification: tokio::sync::Notify,
}

impl Listener {
    async fn arrive(&self) -> Result<(), ConnectionError> {
        self.arrived.fetch_add(1, Ordering::SeqCst);
        self.notification.notify_waiters();
        let rendezvous = async {
            loop {
                let notified = self.notification.notified();
                if self.arrived.load(Ordering::SeqCst) >= self.expected {
                    return;
                }
                notified.await;
            }
        };
        tokio::time::timeout(Duration::from_secs(10), rendezvous)
            .await
            .map_err(|_| ConnectionError::TimeoutExceeded {
                operation: "rendez-vous de test".to_owned(),
                duration: Duration::from_secs(10),
            })
    }
}

/// Testbed connector: a real session (simulator) per device, with the device's profile
/// (chosen by the port), plus test commands: count the connections, hold
/// a connection until a condition, refuse connections (device unreachable), rendezvous.
struct BenchConnector {
    by_port: BTreeMap<u16, NetconfConnector>,
    openings: AtomicUsize,
    retained_items: Mutex<BTreeMap<u16, Condition>>,
    budgets: Mutex<BTreeMap<u16, usize>>,
    listener: Mutex<Option<Arc<Listener>>>,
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
            wait(&condition).await;
        }
        let listener = self.listener.lock().ok().and_then(|g| g.clone());
        if let Some(listener) = listener {
            listener.arrive().await?;
        }
        let refused = match self.budgets.lock() {
            Ok(mut budgets) => match budgets.get_mut(&target.port) {
                Some(0) => true,
                Some(remains) => {
                    *remains -= 1;
                    false
                }
                None => false,
            },
            Err(_) => false,
        };
        if refused {
            return Err(ConnectionError::Network {
                host: target.host.clone(),
                message: "équipement injoignable (test)".to_owned(),
            });
        }
        match self.by_port.get(&target.port) {
            Some(connector) => connector.open(target, observer).await,
            None => Err(ConnectionError::Network {
                host: target.host.clone(),
                message: "port inconnu du banc".to_owned(),
            }),
        }
    }
}

// ---------------------------------------------------------------------------------------
// Testbed: simulators, store, inventory
// ---------------------------------------------------------------------------------------

/// The device types of the contract (§2.3): A = `candidate` + confirmed commit 1.1 + `validate`;
/// B = `candidate` without confirmed commit; C = `running` writable alone.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    A,
    _AWithoutValidate,
    B,
    _C,
    /// `candidate` and `:confirmed-commit:1.0` only.
    V10,
}

impl Kind {
    fn profile(self) -> &'static str {
        match self {
            Kind::A | Kind::B | Kind::V10 => "p-candidate-valide",
            Kind::_AWithoutValidate => "p-candidate",
            Kind::_C => "p-running",
        }
    }
}

fn profile_yaml(name: &str, target: &str, validate: bool) -> String {
    format!(
        "name: {name}\nbrand: test\nmodel: simulateur\nfamily: test\nsupport_level: simulateur\n\
         recognition:\n  - \"urn:ietf:params:netconf:base:1.0\"\n\
         modules:\n  source: get-schema\n  departure: [\"{MODULE_NAME}\"]\n\
         target_datastore: {target}\nacquire_lock: true\nvalidate_before_commit: {validate}\n\
         read_filters:\n  - '<conf xmlns=\"{NS}\"/>'\n\
         timeouts:\n  connection_s: 10\n  response_s: 30\n"
    )
}

/// A simulated device to create.
struct Spec {
    name: String,
    kind: Kind,
    outages: Vec<Failure>,
    rollback: bool,
    syncing: bool,
    ignore_timer: bool,
}

impl Spec {
    fn new(name: &str, kind: Kind) -> Spec {
        Spec {
            name: name.to_owned(),
            kind,
            outages: Vec::new(),
            rollback: false,
            syncing: true,
            ignore_timer: false,
        }
    }

    fn with_failures(mut self, outages: Vec<Failure>) -> Spec {
        self.outages = outages;
        self
    }

    fn _with_rollback(mut self) -> Spec {
        self.rollback = true;
        self
    }

    fn without_timer(mut self) -> Spec {
        self.ignore_timer = true;
        self
    }

    fn _not_synced(mut self) -> Spec {
        self.syncing = false;
        self
    }
}

/// `r1`, `r2`... of type A.
fn specs_a(n: usize) -> Vec<Spec> {
    (1..=n)
        .map(|i| Spec::new(&format!("r{i}"), Kind::A))
        .collect()
}

async fn start_sim(ids: &Credentials, spec: &Spec) -> SimulatorHandle {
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
    cfg.ignore_timer = spec.ignore_timer;
    match spec.kind {
        Kind::A => {}
        Kind::_AWithoutValidate => cfg.with_validate = false,
        Kind::V10 => {
            cfg = cfg.with_confirmed_commit(ConfirmedCommitVersion::V1_0);
        }
        Kind::B => {
            cfg.with_confirmed_commit = false;
            cfg.confirmed_commit_version = ConfirmedCommitVersion::NoneEntry;
        }
        Kind::_C => {
            cfg.with_candidate = false;
            cfg.with_confirmed_commit = false;
            cfg.confirmed_commit_version = ConfirmedCommitVersion::NoneEntry;
            cfg.with_validate = false;
        }
    }
    if spec.rollback {
        cfg.capabilities_additional.push(URI_ROLLBACK.to_owned());
    }
    cfg.behaviors.outages = spec.outages.clone();
    ok(Simulator::start(cfg).await, "démarrage du simulateur")
}

/// A failure at a specific step, only once.
fn failure_step(operation: &str, step: OperationStep, effect: Effect) -> Failure {
    Failure {
        trigger: Trigger::Step {
            operation: operation.to_owned(),
            step,
        },
        effect,
        repetition: Repetition::Once,
    }
}

/// Consumes the first `commit` received (the provisional confirmed commit) without changing anything: the next
/// failure on `commit` therefore targets the confirmation.
fn ignore_first_commit() -> Failure {
    failure_step("commit", OperationStep::Received, Effect::Timeout(Duration::ZERO))
}

/// `<rpc-error>` at each occurrence of the operation (only once).
fn failure_error_rpc(operation: &str, tag: TagError) -> Failure {
    Failure {
        trigger: Trigger::Operation(operation.to_owned()),
        effect: Effect::RpcError {
            tag,
            message: "refusé pour le test".to_owned(),
        },
        repetition: Repetition::Once,
    }
}

/// The store as seen by the test: last commit number and configuration commits written since the start of the testbed.
struct Bench {
    sims: BTreeMap<String, SimulatorHandle>,
    store: Store,
    schema: Arc<YangContext>,
    ids: Credentials,
    connector: BenchConnector,
    provider: BenchProvider,
    locks: LockManager,
    clock: TestClock,
    base: CommitNumber,
}

impl Bench {
    /// Starts the simulators, declares the devices and synchronizes those that must be.
    async fn create(ids: Credentials, specs: Vec<Spec>) -> &'static Bench {
        let store = ok(Store::in_memory(), "magasin");
        let schema = schema();
        let mut profiles = BTreeMap::new();
        for (name, target, validate) in [
            ("p-candidate-valide", "candidate", true),
            ("p-candidate", "candidate", false),
            ("p-running", "running", false),
        ] {
            profiles.insert(
                name.to_owned(),
                ok(
                    DeviceProfile::from_yaml(&profile_yaml(name, target, validate)),
                    "profil",
                ),
            );
        }
        let profile_names: Vec<String> = profiles.keys().cloned().collect();
        let mut sims = BTreeMap::new();
        let mut by_port = BTreeMap::new();
        let mut devices = Vec::new();
        for spec in &specs {
            let sim = start_sim(&ids, spec).await;
            let port = sim.address().port();
            if let Some(profile) = profiles.get(spec.kind.profile()) {
                by_port.insert(port, NetconfConnector::per_profile(profile.clone()));
            }
            let eq = ok(
                Device::new(
                    &spec.name,
                    "127.0.0.1",
                    spec.kind.profile(),
                    CredentialsSource::Environment {
                        user: VAR_USER.to_owned(),
                        password: VAR_PASSWORD.to_owned(),
                    },
                    &sim.fingerprint_host_key(),
                ),
                "équipement",
            )
            .with_port(port);
            ok(
                Inventory::on(&store).add(
                    eq,
                    &profile_names,
                    "alice",
                    Timestamp(DEPARTURE_MS),
                ),
                "déclaration de l'équipement",
            );
            devices.push((spec.name.clone(), spec.syncing));
            sims.insert(spec.name.clone(), sim);
        }
        let connector = BenchConnector {
            by_port,
            openings: AtomicUsize::new(0),
            retained_items: Mutex::new(BTreeMap::new()),
            budgets: Mutex::new(BTreeMap::new()),
            listener: Mutex::new(None),
        };
        for (i, (name, syncing)) in devices.iter().enumerate() {
            if !*syncing {
                continue;
            }
            let id = ok(DeviceId::new(name), "identifiant");
            let eq = present(
                ok(
                    Inventory::on(&store).obtain(&id),
                    "obtenir l'équipement",
                ),
                "équipement déclaré",
            );
            ok(
                sync_from(
                    &connector,
                    &eq,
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
        for sim in sims.values() {
            sim.clear_log();
        }
        connector.openings.store(0, Ordering::SeqCst);
        let base = present(
            ok(store.last_commit(), "dernier commit"),
            "au moins un commit",
        );
        leak(Bench {
            sims,
            store,
            schema: Arc::clone(&schema),
            ids,
            connector,
            provider: BenchProvider { schema, profiles },
            locks: LockManager::new(),
            clock: TestClock::new_value(),
            base,
        })
    }

    /// Advances the server clock and each simulator's clock by the same amount.
    fn advance(&self, duration: Duration) {
        self.clock.advance(duration);
        for sim in self.sims.values() {
            sim.advance(duration);
        }
    }

    fn now(&self) -> Timestamp {
        self.clock.now()
    }

    fn id(&self, name: &str) -> DeviceId {
        ok(DeviceId::new(name), "identifiant")
    }

    fn sim(&self, name: &str) -> &SimulatorHandle {
        match self.sims.get(name) {
            Some(s) => s,
            None => panic!("simulateur {name} inconnu"),
        }
    }

    /// Transaction context with the default settings.
    fn ctx(&self) -> TransactionContext<'_, BenchConnector> {
        TransactionContext::new(
            &self.store,
            &self.connector,
            &self.locks,
            &self.provider,
            &self.clock,
        )
    }

    /// Context of a "new process" on the same store: fresh fine-grained locks.
    fn ctx_new(&'static self) -> TransactionContext<'static, BenchConnector> {
        let locks = leak(LockManager::new());
        TransactionContext::new(
            &self.store,
            &self.connector,
            locks,
            &self.provider,
            &self.clock,
        )
    }

    fn tree(&self, root: &NodeXml) -> DataTree {
        tree_of(&self.schema, root)
    }

    /// Transaction that changes one description per device (complete desired configuration).
    fn transaction(&self, requested: &[(&str, NodeXml)]) -> Transaction {
        let mut t = Transaction::new_value();
        for (name, desired) in requested {
            ok(
                t.modify(self.id(name), ModificationTarget::Wanted(self.tree(desired))),
                "modifier",
            );
        }
        t
    }

    fn options(&self) -> OptionsTransaction {
        OptionsTransaction::new_items("alice", "deploy 1")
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

    /// Current configuration (`running`) of the simulated device, decoded.
    fn running(&self, name: &str) -> DataTree {
        tree_of(&self.schema, &self.sim(name).config(Datastore::Running))
    }

    fn departure(&self) -> DataTree {
        self.tree(&config_departure())
    }

    fn last_commit(&self) -> Option<CommitNumber> {
        ok(self.store.last_commit(), "dernier commit")
    }

    fn log(&self) -> Vec<CommitSummary> {
        ok(self.store.log(&LogFilter::default()), "journal")
    }

    /// Commits written since the start of the testbed, from the oldest to the most recent.
    fn commits(&self) -> Vec<CommitSummary> {
        let mut commits: Vec<CommitSummary> = self
            .log()
            .into_iter()
            .filter(|c| c.number_value > self.base)
            .collect();
        commits.reverse();
        commits
    }

    /// **Configuration** commits written since the start of the testbed (those that touch a device;
    /// markers touch none).
    fn commits_config(&self) -> Vec<CommitSummary> {
        self.commits()
            .into_iter()
            .filter(|c| !c.devices.is_empty())
            .collect()
    }

    fn openings(&self) -> usize {
        self.connector.openings.load(Ordering::SeqCst)
    }

    /// `true` if no simulator has received the slightest message.
    fn no_message(&self) -> bool {
        self.sims.values().all(|s| s.log().is_empty())
    }

    fn retain(&self, name: &str, condition: Condition) {
        let port = self.sim(name).address().port();
        if let Ok(mut g) = self.connector.retained_items.lock() {
            g.insert(port, condition);
        }
    }

    /// Allows `n` more connections to the device, then refuses them (unreachable).
    fn limit_connections(&self, name: &str, n: usize) {
        let port = self.sim(name).address().port();
        if let Ok(mut g) = self.connector.budgets.lock() {
            g.insert(port, n);
        }
    }

    fn render_reachable(&self, name: &str) {
        let port = self.sim(name).address().port();
        if let Ok(mut g) = self.connector.budgets.lock() {
            g.remove(&port);
        }
    }

    fn _install_listener(&self, expected: usize) {
        if let Ok(mut g) = self.connector.listener.lock() {
            *g = Some(Arc::new(Listener {
                expected,
                arrived: AtomicUsize::new(0),
                notification: tokio::sync::Notify::new(),
            }));
        }
    }

    /// Condition "the device has finished its preparation": two `get-config` received (synchronization
    /// check and read-back).
    fn condition_prepare(&'static self, name: &str) -> Condition {
        let sim = self.sim(name);
        Arc::new(move || {
            ops_of(sim)
                .iter()
                .filter(|o| o.as_str() == "get-config:running")
                .count()
                >= 2
        })
    }

    /// Condition "the device has received this operation" (name of `operation_name`).
    fn condition_received(&'static self, name: &str, operation: &'static str) -> Condition {
        let sim = self.sim(name);
        Arc::new(move || ops_of(sim).iter().any(|o| o == operation))
    }

    /// Ordinary session of the test client (without going through the testbed counters).
    async fn session(&self, name: &str) -> ClientNetconf {
        let sim = self.sim(name);
        let mut target = SshTarget::new_value(
            "127.0.0.1",
            &self.ids.user,
            Authentication::Password(Secret::new(self.ids.password.clone())),
            HostVerification::Fingerprint(sim.fingerprint_host_key()),
        );
        target.port = sim.address().port();
        match self.connector.by_port.get(&target.port) {
            Some(connector) => ok(
                connector.open(&target, None).await,
                "ouverture d'une session de test",
            ),
            None => panic!("port inconnu"),
        }
    }

    /// Another client can lock `candidate` of the device (the locks are released); a few tries, because the closing of a cut session is
    /// noticed on the device side.
    async fn other_locked_client(&self, name: &str) -> bool {
        for _ in 0..300 {
            let mut session = self.session(name).await;
            let locked = session.acquire_lock(IdDatastore::Candidate).await.is_ok();
            if locked {
                let _ = session.unlock(IdDatastore::Candidate).await;
            }
            let _ = session.close().await;
            if locked {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        false
    }

    /// Commit without change (hand-made marker).
    fn _marker(&self, message: &str) -> CommitNumber {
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
}

// ---------------------------------------------------------------------------------------
// Simulator journal: what each device has received
// ---------------------------------------------------------------------------------------

/// Name of the operation of a received message, with its datastore: `hello`, `lock:candidate`,
/// `get-config:running`, `edit-config:candidate`, `validate:candidate`, `commit` (simple),
/// `commit-confirmed` (`<confirmed/>`), `commit-confirmation` (`<persist-id>`), `cancel-commit`,
/// `cancel-commit:persist-id`, `discard-changes`, `unlock:running`, `close-session`.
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
        // `<confirmed/>` first: an extension carries `<confirmed/>` AND `<persist-id>`
        // (RFC 6241 § 8.4.1); only a confirmation has `<persist-id>` without `<confirmed/>`
        "commit" if has_child("confirmed") => "commit-confirme".to_owned(),
        "commit" if has_child("persist-id") => "commit-confirmation".to_owned(),
        "cancel-commit" if has_child("persist-id") => "cancel-commit:persist-id".to_owned(),
        other => other.to_owned(),
    }
}

/// Operations received by the simulator, in order (the `<hello>` first).
fn ops_of(sim: &SimulatorHandle) -> Vec<String> {
    sim.log()
        .into_iter()
        .filter(|m| m.direction == Direction::Received)
        .map(|m| operation_name(&m.xml))
        .collect()
}

/// Operations received with the session number.
fn _session_ops(sim: &SimulatorHandle) -> Vec<(u32, String)> {
    sim.log()
        .into_iter()
        .filter(|m| m.direction == Direction::Received)
        .map(|m| (m.session_id, operation_name(&m.xml)))
        .collect()
}

/// Text of a direct child of the operation of the first received message that carries this operation name.
fn text_of(sim: &SimulatorHandle, operation: &str, child: &str) -> Option<String> {
    sim.log()
        .into_iter()
        .filter(|m| m.direction == Direction::Received && operation_name(&m.xml) == operation)
        .find_map(|m| {
            let root = NodeXml::parse(&m.xml).ok()?;
            let op = root.children.first()?;
            let e = op.children.iter().find(|e| e.name == child)?;
            Some(e.text.clone().unwrap_or_default())
        })
}

/// Bytes of the first received message that carries this operation name.
fn _bytes_of(sim: &SimulatorHandle, operation: &str) -> Option<Vec<u8>> {
    sim.log()
        .into_iter()
        .find(|m| m.direction == Direction::Received && operation_name(&m.xml) == operation)
        .map(|m| m.bytes)
}

fn _as_strings(ops: &[&str]) -> Vec<String> {
    ops.iter().map(|o| (*o).to_owned()).collect()
}

/// Complete journal of a type A device (contract §2.3): 13 messages with `validate`, 12 without.
fn _ops_type_a(validate: bool) -> Vec<String> {
    let mut ops = _as_strings(&[
        "hello",
        "lock:candidate",
        "lock:running",
        "discard-changes",
        "get-config:running",
        "edit-config:candidate",
    ]);
    if validate {
        ops.push("validate:candidate".to_owned());
    }
    ops.extend(_as_strings(&[
        "commit-confirme",
        "get-config:running",
        "commit-confirmation",
        "unlock:running",
        "unlock:candidate",
        "close-session",
    ]));
    ops
}

/// Complete journal of a type B device: 12 messages with `validate`, 11 without.
fn _ops_type_b(validate: bool) -> Vec<String> {
    let mut ops = _as_strings(&[
        "hello",
        "lock:candidate",
        "lock:running",
        "discard-changes",
        "get-config:running",
        "edit-config:candidate",
    ]);
    if validate {
        ops.push("validate:candidate".to_owned());
    }
    ops.extend(_as_strings(&[
        "commit",
        "get-config:running",
        "unlock:running",
        "unlock:candidate",
        "close-session",
    ]));
    ops
}

/// Complete journal of a type C device: 7 messages.
fn _ops_type_c() -> Vec<String> {
    _as_strings(&[
        "hello",
        "lock:running",
        "get-config:running",
        "edit-config:running",
        "get-config:running",
        "unlock:running",
        "close-session",
    ])
}

/// The device was undone as the contract requires (§2.6): if it
/// received a provisional confirmed commit, a `cancel-commit` with `persist-id`; if it
/// received an edit without commit, a `discard-changes` after it; in all cases
/// the last session releases its locks (`unlock:running` then `unlock:candidate`, then `close-session`).
fn _verify_undone(name: &str, ops: &[String]) {
    let position = |target: &str| ops.iter().position(|o| o == target);
    if let Some(i) = position("commit-confirme") {
        assert!(
            ops.iter().skip(i).any(|o| o == "cancel-commit:persist-id"),
            "{name} : commit confirmé sans cancel-commit après lui : {ops:?}"
        );
    } else if let Some(i) = position("edit-config:candidate") {
        assert!(
            ops.iter().skip(i).any(|o| o == "discard-changes"),
            "{name} : édition de candidate sans discard-changes après elle : {ops:?}"
        );
    }
    assert!(
        ops.ends_with(&_as_strings(&[
            "unlock:running",
            "unlock:candidate",
            "close-session"
        ])),
        "{name} : les verrous ne sont pas rendus à la fin : {ops:?}"
    );
}

// ---------------------------------------------------------------------------------------
// Store markers
// ---------------------------------------------------------------------------------------

/// A tracking marker read from the history.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Mark {
    Begin {
        id: IdTransaction,
        device: String,
    },
    Success {
        id: IdTransaction,
    },
    DeviceFailure {
        id: IdTransaction,
        device: String,
        effect: String,
    },
    DeviceClosure {
        id: IdTransaction,
        device: String,
        reason: String,
    },
    GlobalFailure {
        id: IdTransaction,
        effect: String,
    },
    GlobalClosure {
        id: IdTransaction,
        reason: String,
    },
}

fn mark_of(message: &str) -> Option<Mark> {
    if let Some(m) = parse_device_message(message) {
        return Some(match m.kind {
            DeviceBrandKind::Failure { effect } => Mark::DeviceFailure {
                id: m.id,
                device: m.device.as_str().to_owned(),
                effect,
            },
            DeviceBrandKind::Closure { reason } => Mark::DeviceClosure {
                id: m.id,
                device: m.device.as_str().to_owned(),
                reason,
            },
        });
    }
    parse_message(message).map(|m| match m.kind {
        BrandKind::Begin { device, .. } => Mark::Begin {
            id: m.id,
            device,
        },
        BrandKind::Success => Mark::Success { id: m.id },
        BrandKind::Failure { effect } => Mark::GlobalFailure { id: m.id, effect },
        BrandKind::Closure { reason } => Mark::GlobalClosure { id: m.id, reason },
    })
}

impl Bench {
    /// Markers written since the start of the testbed, from the oldest to the most recent.
    fn marks(&self) -> Vec<Mark> {
        self.commits()
            .iter()
            .filter_map(|c| mark_of(&c.message))
            .collect()
    }

    /// Lifelines to resolve (per transaction and per device).
    fn unfinished(&self) -> Vec<UnfinishedTransaction> {
        ok(
            multiple_unfinished_transactions(&self.store),
            "transactions inachevées",
        )
    }

    /// Devices to resolve, sorted.
    fn unfinished_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self
            .unfinished()
            .iter()
            .map(|t| t.device.as_str().to_owned())
            .collect();
        names.sort();
        names.dedup();
        names
    }

    /// Each device of the plan has a single start marker.
    fn starts_of(&self, id: IdTransaction) -> Vec<String> {
        let mut names: Vec<String> = self
            .marks()
            .into_iter()
            .filter_map(|m| match m {
                Mark::Begin { id: i, device } if i == id => Some(device),
                _ => None,
            })
            .collect();
        names.sort();
        names
    }

    /// End markers per device (failure or closing) of the transaction.
    fn ends_of(&self, id: IdTransaction) -> Vec<Mark> {
        self.marks()
            .into_iter()
            .filter(|m| match m {
                Mark::DeviceFailure { id: i, .. } | Mark::DeviceClosure { id: i, .. } => {
                    *i == id
                }
                _ => false,
            })
            .collect()
    }
}

/// All start markers are closed "failure (effect unchanged)" (one per given device).
fn _assert_ends_unchanged(bench: &Bench, id: IdTransaction, names: &[&str]) {
    let ends = bench.ends_of(id);
    for name in names {
        assert!(
            ends.iter().any(|m| matches!(m,
                Mark::DeviceFailure { device, effect, .. }
                    if device == name && effect == "inchange")),
            "{name} : fin « échec (effet inchange) » absente : {ends:?}"
        );
    }
    assert!(bench.unfinished().is_empty(), "plus rien à résoudre");
}

/// Final state of a transaction that failed cleanly: all devices and all copies
/// are at their starting configuration, the store has no additional configuration commit.
fn assert_all_to_copy(bench: &Bench, names: &[&str]) {
    for name in names {
        assert!(
            bench.running(name) == bench.departure(),
            "{name} : l'équipement n'est pas revenu à sa config de départ"
        );
        assert!(
            bench.copy(name).tree == bench.departure(),
            "{name} : la copie a changé"
        );
    }
    assert!(
        bench.commits_config().is_empty(),
        "aucun commit de configuration attendu : {:?}",
        bench.commits_config()
    );
}

/// The pair (error, step) of a `DeviceFailure`.
fn _device_failure(e: &TxnError) -> (&DeviceId, &str) {
    match e {
        TxnError::DeviceFailure {
            device, step, ..
        } => (device, step.as_str()),
        other => panic!("EchecEquipement attendue, obtenu {other:?}"),
    }
}

/// The application must fail: returns the error.
fn failure(outcome: Result<TransactionReport, TxnError>) -> TxnError {
    match outcome {
        Err(e) => e,
        Ok(report) => panic!("un échec était attendu, reçu {report:?}"),
    }
}

/// The application must succeed: returns the report.
fn succeeded(outcome: Result<TransactionReport, TxnError>) -> TransactionReport {
    match outcome {
        Ok(report) => report,
        Err(e) => panic!("un succès était attendu, reçu {e:?}"),
    }
}

fn _version_of(report: &TransactionReport) -> CommitNumber {
    match &report.outcome {
        TransactionResult::WasApplied { version } => *version,
        other => panic!("Appliquee attendue, obtenu {other:?}"),
    }
}

fn names_of(ids: &[DeviceId]) -> Vec<String> {
    ids.iter().map(|i| i.as_str().to_owned()).collect()
}

// ---------------------------------------------------------------------------------------
// Helpers specific to the confirmed commit
// ---------------------------------------------------------------------------------------

/// A confirmed commit launched by the user.
struct Launch {
    id: IdTransaction,
    token: String,
    until: Timestamp,
}

fn seconds(n: u64) -> Duration {
    Duration::from_secs(n)
}

/// Expected configuration of `name` after a launch by `launch`.
fn new_config(bench: &Bench, name: &str) -> DataTree {
    bench.tree(&config_of(&format!("nouvelle-{name}")))
}

/// Launches `apply` with `--confirmed` on the devices `names` (one description per device).
/// Without delay: that of the settings (`confirmation_timeout`).
async fn launch(
    bench: &'static Bench,
    names: &[&str],
    timeout: Option<Duration>,
    persist: Option<&str>,
    message: &str,
) -> Launch {
    let requested: Vec<(&str, NodeXml)> = names
        .iter()
        .map(|n| (*n, config_of(&format!("nouvelle-{n}"))))
        .collect();
    let txn = bench.transaction(&requested);
    let ctx = bench.ctx();
    let mut options = OptionsTransaction::new_items("alice", message);
    options.confirmed = Some(timeout.unwrap_or(ctx.settings.confirmation_timeout));
    options.persist = persist.map(str::to_owned);
    let plan = ok(txn.schedule(&ctx, &options), "plan");
    let report = succeeded(txn.apply(&ctx, &plan, &options).await);
    match report.outcome {
        TransactionResult::Waiting {
            until,
            persist_id,
        } => Launch {
            id: txn.id(),
            token: persist_id,
            until,
        },
        other => panic!("EnAttente attendue, obtenu {other:?}"),
    }
}

fn options_conf(author: &str) -> OptionsConfirmation {
    OptionsConfirmation::new_items(author)
}

/// The confirmations not finished at the server's time.
fn state(bench: &Bench) -> Vec<nos_txn::confirmed::ConfirmationInProgress> {
    ok(
        confirmations_state(&bench.store, bench.now()),
        "état des confirmations",
    )
}

/// The operation must fail: returns the error.
fn error<T: std::fmt::Debug>(outcome: Result<T, TxnError>) -> TxnError {
    match outcome {
        Err(e) => e,
        Ok(v) => panic!("un échec était attendu, reçu {v:?}"),
    }
}

/// Empties the log of each simulator and resets the connection counter to zero.
fn restart_from_zero(bench: &Bench) {
    for sim in bench.sims.values() {
        sim.clear_log();
    }
    bench.connector.openings.store(0, Ordering::SeqCst);
}

/// All the "closing" marks of a device for the transaction, with their reason.
fn closures_of(bench: &Bench, id: IdTransaction) -> Vec<(String, String)> {
    bench.ends_of(id)
        .into_iter()
        .filter_map(|m| match m {
            Mark::DeviceClosure {
                device, reason, ..
            } => Some((device, reason)),
            _ => None,
        })
        .collect()
}

/// The device has released its locks (a few tries: the closing of a cut session is
/// noticed on the device side).
async fn wait_locks_released(bench: &'static Bench, names: &[&str]) {
    for name in names {
        assert!(
            bench.other_locked_client(name).await,
            "{name} : verrou jamais rendu"
        );
    }
}

/// Last commit message that reads like a waiting marker.
fn wait_markers(bench: &Bench) -> Vec<(CommitSummary, MarkWait)> {
    bench.commits()
        .into_iter()
        .filter_map(|c| parse_wait_message(&c.message).map(|m| (c, m)))
        .collect()
}

// ---------------------------------------------------------------------------------------
// Launch
// ---------------------------------------------------------------------------------------

// exigence: RFC6241-8.4.1-MUST-1, NSO-TXN-CONFIRME-02, NSO-TXN-CONFIRME-05
#[tokio::test]
async fn confirmed_launch_default_timeout() {
    let Some(ids) = parent_or_child("confirmed_launch_default_timeout") else {
        return;
    };
    let bench = Bench::create(ids, specs_a(2)).await;
    assert_eq!(bench.ctx().settings.confirmation_timeout, seconds(600));
    let l = launch(bench, &["r1", "r2"], None, None, "").await;

    assert_eq!(l.token, format!("nos-{}", l.id));
    assert_eq!(l.until, Timestamp(DEPARTURE_MS + 600_000));
    for name in ["r1", "r2"] {
        let sim = bench.sim(name);
        assert_eq!(
            text_of(sim, "commit-confirme", "confirm-timeout"),
            Some("600".to_owned()),
            "{name} : délai"
        );
        assert_eq!(
            text_of(sim, "commit-confirme", "persist"),
            Some(l.token.clone()),
            "{name} : jeton"
        );
        assert!(
            bench.running(name) == new_config(bench, name),
            "{name} : running montre la nouvelle config"
        );
        // no confirmation commit: the device waits
        assert!(!ops_of(sim).iter().any(|o| o == "commit-confirmation"));
    }
    let waits = state(bench);
    assert_eq!(waits.len(), 1);
    assert_eq!(waits[0].state, ConfirmationState::Waiting);
    assert_eq!(waits[0].brand.id, l.id);
    assert_eq!(waits[0].brand.token, l.token);
    assert_eq!(waits[0].brand.until, l.until);
    assert_eq!(waits[0].author, "alice");
    assert_eq!(names_of(&waits[0].brand.devices), ["r1", "r2"]);
}

// exigence: RFC6241-8.4.1-MUST-3
#[tokio::test]
async fn confirmed_explicit_timeout_and_user_token() {
    let Some(ids) = parent_or_child("confirmed_explicit_timeout_and_user_token") else {
        return;
    };
    let bench = Bench::create(ids, specs_a(2)).await;
    let l = launch(
        bench,
        &["r1", "r2"],
        Some(seconds(90)),
        Some("mon-jeton"),
        "",
    )
    .await;

    assert_eq!(l.token, "mon-jeton");
    assert_eq!(l.until, Timestamp(DEPARTURE_MS + 90_000));
    for name in ["r1", "r2"] {
        let sim = bench.sim(name);
        assert_eq!(
            text_of(sim, "commit-confirme", "confirm-timeout"),
            Some("90".to_owned())
        );
        assert_eq!(
            text_of(sim, "commit-confirme", "persist"),
            Some("mon-jeton".to_owned())
        );
    }
    let waits = state(bench);
    assert_eq!(waits.len(), 1);
    assert_eq!(waits[0].brand.token, "mon-jeton");
}

// exigence: NSO-TXN-CONFIRME-02, BRIEF-PRUD-1
#[tokio::test]
async fn confirmed_no_config_commit_before_confirmation() {
    let Some(ids) = parent_or_child("confirmed_no_config_commit_before_confirmation") else {
        return;
    };
    let bench = Bench::create(ids, specs_a(2)).await;
    let versions: Vec<CommitNumber> = ["r1", "r2"].iter().map(|n| bench.copy(n).version).collect();
    let l = launch(bench, &["r1", "r2"], None, None, "deploy 3").await;

    // the store has only markers: one start per device, then the wait
    let commits = bench.commits();
    assert_eq!(commits.len(), 3, "2 débuts et 1 attente : {commits:?}");
    assert!(bench.commits_config().is_empty());
    assert_eq!(bench.starts_of(l.id), ["r1", "r2"]);
    assert_eq!(wait_markers(bench).len(), 1);
    for (i, name) in ["r1", "r2"].iter().enumerate() {
        assert_eq!(
            bench.copy(name).version,
            versions[i],
            "{name} : copie inchangée"
        );
        assert!(bench.copy(name).tree == bench.departure());
    }
}

// exigence: RFC6241-8.4.1-MUST-1, BRIEF-TRACE-1
#[tokio::test]
async fn confirmed_utc_deadline_recorded() {
    let Some(ids) = parent_or_child("confirmed_utc_deadline_recorded") else {
        return;
    };
    let bench = Bench::create(ids, specs_a(2)).await;
    let l = launch(bench, &["r1", "r2"], Some(seconds(300)), None, "").await;

    let expected = DEPARTURE_MS + 300_000;
    assert_eq!(l.until, Timestamp(expected));
    let markers = wait_markers(bench);
    assert_eq!(markers.len(), 1);
    assert_eq!(markers[0].1.until, Timestamp(expected));
    assert!(
        markers[0]
            .0
            .message
            .contains(&format!("jusqu'à {expected},")),
        "millisecondes UTC dans le marqueur : {}",
        markers[0].0.message
    );
    // the server's "wall" clock changes: the recorded deadline does not move
    bench.clock.advance(seconds(3600));
    let lu = ok(
        confirmations_state(&bench.store, Timestamp(DEPARTURE_MS + 7_200_000)),
        "état",
    );
    assert_eq!(lu.len(), 1);
    assert_eq!(lu[0].brand.until, Timestamp(expected));
}

// ---------------------------------------------------------------------------------------
// Markers (pure functions)
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-TRACE-1
#[test]
fn confirmed_marker_wait_format() {
    let eq = |name: &str| ok(DeviceId::new(name), "identifiant");
    let id = IdTransaction::from_value(7);
    let mut brand = MarkWait {
        id,
        until: Timestamp(1_700_000_090_000),
        token: "nos-0000000000000007".to_owned(),
        devices: vec![eq("r1"), eq("r2")],
        message: "deploy 7\nsuite sur une deuxième ligne".to_owned(),
    };
    let latest = "transaction 0000000000000007 : attente (jusqu'à 1700000090000, jeton nos-0000000000000007, équipements r1,r2)";
    let text = wait_message(&brand);
    assert_eq!(
        text,
        format!("deploy 7\nsuite sur une deuxième ligne\n\n{latest}")
    );
    assert_eq!(parse_wait_message(&text), Some(brand.clone()));
    // J1 unchanged: it does not recognize this marker
    assert!(parse_message(&text).is_none());
    assert!(parse_message(latest).is_none());

    // empty message: the marker alone
    brand.message = String::new();
    let only = wait_message(&brand);
    assert_eq!(only, latest);
    assert_eq!(parse_wait_message(&only), Some(brand));

    // other texts: never recognized, never a panic
    for other in [
        "",
        "rien",
        "transaction 0000000000000001",
        "transaction 0000000000000001 : début (équipement r1, empreinte aa)",
        "transaction 0000000000000001 : échec (effet inchange)",
        "transaction 0000000000000001 : attente (jusqu'à abc, jeton x, équipements r1)",
    ] {
        assert!(parse_wait_message(other).is_none(), "{other:?}");
    }

    // marker "confirmation in progress"
    let in_progress = confirmation_in_progress_message(id, "nos-0000000000000007");
    assert_eq!(
        in_progress,
        "transaction 0000000000000007 : confirmation en cours (jeton nos-0000000000000007)"
    );
    assert_eq!(
        parse_confirmation_message_in_progress(&in_progress),
        Some((id, "nos-0000000000000007".to_owned()))
    );
    assert!(parse_message(&in_progress).is_none());
    assert!(parse_wait_message(&in_progress).is_none());
    assert!(parse_confirmation_message_in_progress(latest).is_none());
}

// ---------------------------------------------------------------------------------------
// Expiry and resume
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-PRUD-1, RFC6241-8.4.1-MUST-1
#[tokio::test]
async fn confirmed_expires_without_confirmation() {
    let Some(ids) = parent_or_child("confirmed_expires_without_confirmation") else {
        return;
    };
    let bench = Bench::create(ids, specs_a(2)).await;
    let l = launch(bench, &["r1", "r2"], None, None, "").await;

    bench.advance(seconds(601));
    // rollback done by the devices themselves
    for name in ["r1", "r2"] {
        assert!(
            bench.running(name) == bench.departure(),
            "{name} : retour automatique"
        );
    }
    let waits = state(bench);
    assert_eq!(waits.len(), 1);
    assert_eq!(waits[0].state, ConfirmationState::Expired);

    // the next command finds by read-back and closes
    let ctx = bench.ctx_new();
    let report = ok(
        resume_transactions(&ctx, "alice", false).await,
        "reprise",
    );
    let t = present(
        report.transactions.iter().find(|t| t.id == l.id),
        "transaction reprise",
    );
    assert_eq!(t.reason, "expirée");
    assert!(
        t.devices
            .iter()
            .all(|(_, issue)| *issue == IssueResumption::AlreadyCopied),
        "{:?}",
        t.devices
    );
    let mut closures = closures_of(bench, l.id);
    closures.sort();
    assert_eq!(
        closures,
        [
            ("r1".to_owned(), "expirée".to_owned()),
            ("r2".to_owned(), "expirée".to_owned())
        ]
    );
    assert!(bench.unfinished().is_empty());
    assert!(state(bench).is_empty());
    assert_all_to_copy(bench, &["r1", "r2"]);
}

// exigence: BRIEF-TEST-6, RFC6241-8.4.1-MUST-5
#[tokio::test]
async fn confirmed_abrupt_stop_timeout_passed() {
    let Some(ids) = parent_or_child("confirmed_abrupt_stop_timeout_passed") else {
        return;
    };
    let bench = Bench::create(ids, specs_a(2)).await;
    let l = launch(bench, &["r1", "r2"], None, None, "").await;

    // abrupt stop: nothing of the process remains; the deadline passes while it is stopped
    bench.advance(seconds(700));
    let ctx = bench.ctx_new();
    let report = ok(
        resume_transactions(&ctx, "alice", false).await,
        "reprise",
    );
    let t = present(
        report.transactions.iter().find(|t| t.id == l.id),
        "transaction reprise",
    );
    assert_eq!(t.reason, "expirée");
    let names: Vec<String> = t
        .devices
        .iter()
        .map(|(e, _)| e.as_str().to_owned())
        .collect();
    assert_eq!(names, ["r1", "r2"]);
    assert_eq!(closures_of(bench, l.id).len(), 2);
    assert!(bench.unfinished().is_empty());
    assert_all_to_copy(bench, &["r1", "r2"]);
}

// exigence: NSO-TXN-CONFIRME-05, BRIEF-PRUD-1
#[tokio::test]
async fn confirmed_device_unreachable_at_finding() {
    let Some(ids) = parent_or_child("confirmed_device_unreachable_at_finding") else {
        return;
    };
    let bench = Bench::create(ids, specs_a(2)).await;
    let l = launch(bench, &["r1", "r2"], None, None, "").await;

    bench.advance(seconds(601));
    bench.limit_connections("r2", 0);
    let ctx = bench.ctx_new();
    let report = ok(
        resume_transactions(&ctx, "alice", false).await,
        "reprise",
    );
    let t = present(
        report.transactions.iter().find(|t| t.id == l.id),
        "transaction reprise",
    );
    let issue = |name: &str| {
        t.devices
            .iter()
            .find(|(e, _)| e.as_str() == name)
            .map(|(_, i)| *i)
    };
    assert_eq!(issue("r1"), Some(IssueResumption::AlreadyCopied));
    assert_eq!(issue("r2"), Some(IssueResumption::ToResolve));
    // r1 is closed, r2 stays open "to resynchronize"
    assert_eq!(
        closures_of(bench, l.id),
        [("r1".to_owned(), "expirée".to_owned())]
    );
    assert_eq!(bench.unfinished_names(), ["r2"]);
    // and r2 refuses another transaction
    let other = bench.transaction(&[("r2", config_of("autre"))]);
    let options = bench.options();
    let plan = ok(other.schedule(&ctx, &options), "plan");
    let e = failure(other.apply(&ctx, &plan, &options).await);
    assert!(
        matches!(&e, TxnError::UnfinishedTransaction { device, transaction, .. }
            if device.as_str() == "r2" && *transaction == l.id),
        "{e:?}"
    );

    // the device comes back: a new resume closes it
    bench.render_reachable("r2");
    let report = ok(
        resume_transactions(&ctx, "alice", false).await,
        "reprise 2",
    );
    assert!(report.transactions.iter().any(|t| t.id == l.id));
    assert!(bench.unfinished().is_empty());
    assert_eq!(closures_of(bench, l.id).len(), 2);
    assert_all_to_copy(bench, &["r1", "r2"]);
}

// exigence: BRIEF-PRUD-1
#[tokio::test]
async fn confirmed_device_does_not_return_alone() {
    let Some(ids) = parent_or_child("confirmed_device_does_not_return_alone") else {
        return;
    };
    let bench = Bench::create(
        ids,
        vec![
            Spec::new("r1", Kind::A),
            Spec::new("r2", Kind::A).without_timer(),
        ],
    )
    .await;
    let l = launch(bench, &["r1", "r2"], None, None, "").await;

    bench.advance(seconds(601));
    assert!(bench.running("r1") == bench.departure(), "r1 revient seul");
    assert!(
        bench.running("r2") == new_config(bench, "r2"),
        "r2 ignore son minuteur"
    );
    let ctx = bench.ctx_new();
    let report = ok(
        resume_transactions(&ctx, "alice", false).await,
        "reprise",
    );
    let t = present(
        report.transactions.iter().find(|t| t.id == l.id),
        "transaction reprise",
    );
    let issue = |name: &str| {
        t.devices
            .iter()
            .find(|(e, _)| e.as_str() == name)
            .map(|(_, i)| *i)
    };
    assert_eq!(issue("r1"), Some(IssueResumption::AlreadyCopied));
    assert!(
        matches!(
            issue("r2"),
            Some(IssueResumption::WasCancelled | IssueResumption::Restored)
        ),
        "r2 doit être ramené par la reprise : {:?}",
        issue("r2")
    );
    assert!(bench.unfinished().is_empty());
    assert_all_to_copy(bench, &["r1", "r2"]);
}

// exigence: BRIEF-PRUD-1, BRIEF-TEST-6
#[tokio::test]
async fn confirmed_resumption_manual_change_refused() {
    let Some(ids) = parent_or_child("confirmed_resumption_manual_change_refused") else {
        return;
    };
    let bench = Bench::create(ids, specs_a(2)).await;
    let l = launch(bench, &["r1", "r2"], None, None, "").await;

    bench.advance(seconds(601));
    // someone changes r1 by hand after the automatic rollback
    bench.sim("r1")
        .replace_config(Datastore::Running, config_of("manuelle"));
    let ctx = bench.ctx_new();
    let report = ok(
        resume_transactions(&ctx, "alice", false).await,
        "reprise",
    );
    assert!(
        report
            .manual_changes
            .iter()
            .any(|(id, eq, _)| *id == l.id && eq.as_str() == "r1"),
        "changement manuel signalé"
    );
    assert!(
        bench.running("r1") == bench.tree(&config_of("manuelle")),
        "rien n'est écrasé sans --ecraser"
    );
    assert_eq!(bench.unfinished_names(), ["r1"]);
    assert!(bench.running("r2") == bench.departure());

    // with --ecraser: return to the copy
    ok(
        resume_transactions(&ctx, "alice", true).await,
        "reprise --ecraser",
    );
    assert!(bench.running("r1") == bench.departure());
    assert!(bench.unfinished().is_empty());
    assert!(bench.commits_config().is_empty());
}

// ---------------------------------------------------------------------------------------
// Confirm
// ---------------------------------------------------------------------------------------

// exigence: RFC6241-8.4.1-MUST-3, NSO-TXN-CONFIRME-02
#[tokio::test]
async fn confirmed_confirm_before_end() {
    let Some(ids) = parent_or_child("confirmed_confirm_before_end") else {
        return;
    };
    let bench = Bench::create(ids, specs_a(2)).await;
    let l = launch(bench, &["r1", "r2"], None, None, "").await;

    bench.advance(seconds(100));
    restart_from_zero(bench);
    let ctx = bench.ctx_new();
    let report = ok(
        confirm(&ctx, None, &options_conf("alice")).await,
        "confirmer",
    );
    let TransactionResult::WasApplied { version } = report.outcome else {
        panic!("Appliquee attendue : {:?}", report.outcome);
    };
    assert_eq!(report.id, l.id);
    assert_eq!(names_of(&report.devices), ["r1", "r2"]);

    for name in ["r1", "r2"] {
        let ops = ops_of(bench.sim(name));
        let conf = present(
            ops.iter().position(|o| o == "commit-confirmation"),
            "commit de confirmation",
        );
        let rereading = present(
            ops.iter().rposition(|o| o == "get-config:running"),
            "relecture",
        );
        assert!(
            conf < rereading,
            "{name} : relecture après la confirmation : {ops:?}"
        );
        assert_eq!(
            text_of(bench.sim(name), "commit-confirmation", "persist-id"),
            Some(l.token.clone())
        );
        assert!(!ops.iter().any(|o| o.starts_with("cancel-commit")));
    }
    // a single configuration commit, for all; markers closed by the success
    let commits = bench.commits_config();
    assert_eq!(commits.len(), 1, "{commits:?}");
    assert_eq!(commits[0].number_value, version);
    assert_eq!(names_of(&commits[0].devices), ["r1", "r2"]);
    assert_eq!(Some(version), bench.last_commit());
    assert!(
        commits[0]
            .message
            .ends_with(&format!("transaction {}", l.id))
    );
    assert!(bench.unfinished().is_empty());
    assert!(state(bench).is_empty());
    // advancing the clocks afterwards changes nothing anymore
    bench.advance(seconds(5000));
    for name in ["r1", "r2"] {
        assert!(bench.running(name) == new_config(bench, name), "{name}");
        assert!(
            bench.copy(name).tree == new_config(bench, name),
            "{name} : copie"
        );
    }
}

// exigence: RFC6241-8.4.1-MUST-1
#[tokio::test]
async fn confirmed_confirm_after_expiration_refused() {
    let Some(ids) = parent_or_child("confirmed_confirm_after_expiration_refused") else {
        return;
    };
    let bench = Bench::create(ids, specs_a(2)).await;
    let l = launch(bench, &["r1", "r2"], None, None, "").await;

    bench.advance(seconds(700));
    restart_from_zero(bench);
    let prior = bench.commits().len();
    let ctx = bench.ctx_new();
    let e = error(confirm(&ctx, Some(l.id), &options_conf("alice")).await);
    assert!(
        matches!(&e, TxnError::ConfirmationExpired { transaction, until }
            if *transaction == l.id && *until == l.until),
        "{e:?}"
    );
    // nothing is sent, nothing is written
    assert!(bench.no_message());
    assert_eq!(bench.openings(), 0);
    assert_eq!(bench.commits().len(), prior);
    assert_all_to_copy(bench, &["r1", "r2"]);
}

// exigence: RFC6241-8.4.1-MUST-3
#[tokio::test]
async fn confirmed_invalid_token() {
    let Some(ids) = parent_or_child("confirmed_invalid_token") else {
        return;
    };
    let bench = Bench::create(ids, specs_a(2)).await;
    let l = launch(bench, &["r1", "r2"], None, None, "").await;

    restart_from_zero(bench);
    let prior = bench.commits().len();
    let ctx = bench.ctx_new();
    let mut options = options_conf("alice");
    options.persist_id = Some("faux-jeton".to_owned());
    let e = error(confirm(&ctx, Some(l.id), &options).await);
    assert!(matches!(e, TxnError::InvalidToken { .. }), "{e:?}");
    assert!(
        !e.to_string().contains("faux-jeton"),
        "le jeton n'est pas recopié"
    );
    assert!(bench.no_message());
    assert_eq!(bench.commits().len(), prior);
    // the wait remains valid
    let waits = state(bench);
    assert_eq!(waits.len(), 1);
    assert_eq!(waits[0].state, ConfirmationState::Waiting);
    for name in ["r1", "r2"] {
        assert!(bench.running(name) == new_config(bench, name), "{name}");
    }
    // the right token then succeeds
    options.persist_id = Some(l.token.clone());
    let report = ok(confirm(&ctx, Some(l.id), &options).await, "confirmer");
    assert!(matches!(
        report.outcome,
        TransactionResult::WasApplied { .. }
    ));
    assert_eq!(bench.commits_config().len(), 1);
}

// exigence: NSO-CLI-CONFIG-07, BRIEF-TRACE-1
#[tokio::test]
async fn confirmed_original_message_preserved() {
    let Some(ids) = parent_or_child("confirmed_original_message_preserved") else {
        return;
    };
    let bench = Bench::create(ids, specs_a(2)).await;
    let t1 = launch(bench, &["r1"], None, None, "deploy 7").await;
    let t2 = launch(bench, &["r2"], None, None, "deploy 8").await;
    let ctx = bench.ctx_new();

    // without message: that of the launch, the identifier, the author of the confirmation
    ok(
        confirm(&ctx, Some(t1.id), &options_conf("bob")).await,
        "confirmer 1",
    );
    // with message: that one is used
    let mut options = options_conf("carole");
    options.message = Some("autre message".to_owned());
    ok(confirm(&ctx, Some(t2.id), &options).await, "confirmer 2");

    let commits = bench.commits_config();
    assert_eq!(commits.len(), 2, "{commits:?}");
    let c1 = present(
        commits.iter().find(|c| names_of(&c.devices) == ["r1"]),
        "commit de t1",
    );
    assert!(c1.message.starts_with("deploy 7"), "{}", c1.message);
    assert!(c1.message.ends_with(&format!("transaction {}", t1.id)));
    assert_eq!(c1.author, "bob");
    let c2 = present(
        commits.iter().find(|c| names_of(&c.devices) == ["r2"]),
        "commit de t2",
    );
    assert!(c2.message.starts_with("autre message"), "{}", c2.message);
    assert!(!c2.message.contains("deploy 8"));
    assert!(c2.message.ends_with(&format!("transaction {}", t2.id)));
    assert_eq!(c2.author, "carole");
}

// exigence: RFC6241-8.4.1-MUST-3, BRIEF-PRUD-1
#[tokio::test]
async fn confirmed_ambiguous_without_identifier() {
    let Some(ids) = parent_or_child("confirmed_ambiguous_without_identifier") else {
        return;
    };
    let bench = Bench::create(ids, specs_a(2)).await;
    let t1 = launch(bench, &["r1"], Some(seconds(300)), None, "").await;
    let t2 = launch(bench, &["r2"], Some(seconds(100)), None, "").await;

    restart_from_zero(bench);
    let prior = bench.commits().len();
    let ctx = bench.ctx_new();
    for e in [
        error(confirm(&ctx, None, &options_conf("alice")).await),
        error(cancel(&ctx, None, &options_conf("alice")).await),
    ] {
        // from the nearest to the furthest deadline
        assert!(
            matches!(&e, TxnError::AmbiguousConfirmation { waiting }
                if *waiting == [t2.id, t1.id]),
            "{e:?}"
        );
    }
    assert!(bench.no_message());
    assert_eq!(bench.commits().len(), prior);
}

// exigence: BRIEF-PRUD-1, NSO-TXN-CONFIRME-02
#[tokio::test]
async fn confirmed_confirmation_verifies_reread_config() {
    let Some(ids) = parent_or_child("confirmed_confirmation_verifies_reread_config") else {
        return;
    };
    let bench = Bench::create(ids, specs_a(2)).await;
    let l = launch(bench, &["r1", "r2"], None, None, "").await;

    // someone changes r1 by hand during the wait: the re-read configuration is no longer that of the plan
    bench.sim("r1")
        .replace_config(Datastore::Running, config_of("modif-manuelle"));
    bench.advance(seconds(100));
    let ctx = bench.ctx_new();
    let e = error(confirm(&ctx, Some(l.id), &options_conf("alice")).await);
    assert!(
        matches!(&e, TxnError::VerificationFailed { device, .. }
            if device.as_str() == "r1"),
        "{e:?}"
    );
    // return to the copy of all devices
    assert_all_to_copy(bench, &["r1", "r2"]);
}

// exigence: RFC6241-8.4.1-MUST-5, BRIEF-PRUD-1
#[tokio::test]
async fn confirmed_device_restarts_during_wait() {
    let Some(ids) = parent_or_child("confirmed_device_restarts_during_wait") else {
        return;
    };
    let bench = Bench::create(ids, specs_a(2)).await;
    let l = launch(bench, &["r1", "r2"], None, None, "").await;

    // r2 restarts: it forgets the pending commit and returns to the previous state
    bench.sim("r2").restart_server();
    bench.advance(seconds(100));
    let ctx = bench.ctx_new();
    let e = error(confirm(&ctx, Some(l.id), &options_conf("alice")).await);
    assert!(e.to_string().contains("r2"), "l'erreur nomme r2 : {e}");
    // r1, possibly already confirmed, is brought back to the copy; no configuration commit
    assert_all_to_copy(bench, &["r1", "r2"]);
}

// ---------------------------------------------------------------------------------------
// Cancel
// ---------------------------------------------------------------------------------------

// exigence: RFC6241-8.4.4.1-MUST-2, NSO-CLI-CONFIG-07
#[tokio::test]
async fn confirmed_explicit_cancel() {
    let Some(ids) = parent_or_child("confirmed_explicit_cancel") else {
        return;
    };
    let bench = Bench::create(ids, specs_a(2)).await;
    let l = launch(bench, &["r1", "r2"], None, None, "").await;

    bench.advance(seconds(100));
    restart_from_zero(bench);
    let ctx = bench.ctx_new();
    let report = ok(cancel(&ctx, None, &options_conf("alice")).await, "annuler");
    assert_eq!(report.id, l.id);
    assert_eq!(report.outcome, TransactionResult::NothingToDo);
    assert_eq!(names_of(&report.devices), ["r1", "r2"]);
    assert_eq!(report.closures.len(), 2);

    for name in ["r1", "r2"] {
        let sim = bench.sim(name);
        assert!(
            ops_of(sim).iter().any(|o| o == "cancel-commit:persist-id"),
            "{name} : cancel-commit avec persist-id : {:?}",
            ops_of(sim)
        );
        assert_eq!(
            text_of(sim, "cancel-commit:persist-id", "persist-id"),
            Some(l.token.clone())
        );
        // immediate return, verified by read-back
        assert!(ops_of(sim).iter().any(|o| o == "get-config:running"));
        assert!(bench.running(name) == bench.departure());
    }
    let mut closures = closures_of(bench, l.id);
    closures.sort();
    assert_eq!(
        closures,
        [
            ("r1".to_owned(), "annulée".to_owned()),
            ("r2".to_owned(), "annulée".to_owned())
        ]
    );
    assert!(bench.unfinished().is_empty());
    assert!(state(bench).is_empty());
    assert_all_to_copy(bench, &["r1", "r2"]);
    // the clock passing the old deadline changes nothing
    bench.advance(seconds(5000));
    assert_all_to_copy(bench, &["r1", "r2"]);
}

// exigence: RFC6241-8.4.4.1-MUST-2
#[tokio::test]
async fn confirmed_cancel_unknown() {
    let Some(ids) = parent_or_child("confirmed_cancel_unknown") else {
        return;
    };
    let bench = Bench::create(ids, specs_a(2)).await;
    restart_from_zero(bench);
    let ctx = bench.ctx_new();

    // unknown identifier
    let unknown = IdTransaction::from_value(999);
    let e = error(cancel(&ctx, Some(unknown), &options_conf("alice")).await);
    assert!(
        matches!(&e, TxnError::UnknownConfirmation { transaction: Some(t) } if *t == unknown),
        "{e:?}"
    );
    // no wait and no identifier
    let e = error(cancel(&ctx, None, &options_conf("alice")).await);
    assert!(
        matches!(e, TxnError::UnknownConfirmation { transaction: None }),
        "{e:?}"
    );
    assert!(bench.no_message());

    // already finished: confirmed, then repeated requests
    let l = launch(bench, &["r1"], None, None, "").await;
    ok(
        confirm(&ctx, Some(l.id), &options_conf("alice")).await,
        "confirmer",
    );
    restart_from_zero(bench);
    let prior = bench.commits().len();
    let e = error(cancel(&ctx, Some(l.id), &options_conf("alice")).await);
    assert!(matches!(e, TxnError::UnknownConfirmation { .. }), "{e:?}");
    let e = error(confirm(&ctx, Some(l.id), &options_conf("alice")).await);
    assert!(matches!(e, TxnError::UnknownConfirmation { .. }), "{e:?}");
    assert!(bench.no_message());
    assert_eq!(bench.commits().len(), prior);
    assert!(bench.running("r1") == new_config(bench, "r1"));
}

// ---------------------------------------------------------------------------------------
// Extend
// ---------------------------------------------------------------------------------------

// exigence: RFC6241-8.4.1-MUST-1, RFC6241-8.4.1-MUST-3
#[tokio::test]
async fn confirmed_extend_new_timeout() {
    let Some(ids) = parent_or_child("confirmed_extend_new_timeout") else {
        return;
    };
    let bench = Bench::create(ids, specs_a(2)).await;
    let l = launch(bench, &["r1", "r2"], Some(seconds(100)), None, "").await;

    bench.advance(seconds(50));
    restart_from_zero(bench);
    let ctx = bench.ctx_new();
    let report = ok(
        extend(&ctx, None, seconds(120), &options_conf("alice")).await,
        "prolonger",
    );
    // "now" read before the first commit: 50 s after the launch
    let new_value = Timestamp(DEPARTURE_MS + 50_000 + 120_000);
    assert_eq!(
        report.outcome,
        TransactionResult::Waiting {
            until: new_value,
            persist_id: l.token.clone()
        }
    );
    for name in ["r1", "r2"] {
        let sim = bench.sim(name);
        assert!(ops_of(sim).iter().any(|o| o == "commit-confirme"), "{name}");
        assert_eq!(
            text_of(sim, "commit-confirme", "persist"),
            Some(l.token.clone())
        );
        assert_eq!(
            text_of(sim, "commit-confirme", "confirm-timeout"),
            Some("120".to_owned())
        );
    }
    let waits = state(bench);
    assert_eq!(waits.len(), 1);
    assert_eq!(waits[0].brand.until, new_value);
    assert_eq!(waits[0].brand.token, l.token);
    assert_eq!(waits[0].state, ConfirmationState::Waiting);

    // at the old deadline (100 s) nothing comes back
    bench.advance(seconds(51));
    for name in ["r1", "r2"] {
        assert!(
            bench.running(name) == new_config(bench, name),
            "{name} : avant la nouvelle échéance"
        );
    }
    assert_eq!(state(bench)[0].state, ConfirmationState::Waiting);
    // at the new one (170 s) everything comes back: 101 s + 70 s = 171 s
    bench.advance(seconds(70));
    for name in ["r1", "r2"] {
        assert!(
            bench.running(name) == bench.departure(),
            "{name} : après la nouvelle échéance"
        );
    }
    assert_eq!(state(bench)[0].state, ConfirmationState::Expired);
    assert!(bench.commits_config().is_empty());
}

// ---------------------------------------------------------------------------------------
// Refusal before any connection
// ---------------------------------------------------------------------------------------

// exigence: NSO-TXN-CONFIRME-04
#[tokio::test]
async fn confirmed_rejects_device_without_confirmed_commit() {
    let Some(ids) = parent_or_child("confirmed_rejects_device_without_confirmed_commit") else {
        return;
    };
    let bench = Bench::create(
        ids,
        vec![Spec::new("r1", Kind::A), Spec::new("r2", Kind::B)],
    )
    .await;
    let txn = bench.transaction(&[
        ("r1", config_of("nouvelle-r1")),
        ("r2", config_of("nouvelle-r2")),
    ]);
    let ctx = bench.ctx();
    let mut options = bench.options();
    options.confirmed = Some(seconds(600));
    let e = error(txn.schedule(&ctx, &options).map(|_| ()));
    assert!(
        matches!(&e, TxnError::UnsupportedConfirmation { devices }
            if names_of(devices) == ["r2"]),
        "{e:?}"
    );
    assert_eq!(bench.openings(), 0, "aucune connexion");
    assert!(bench.no_message());
    assert!(bench.commits().is_empty(), "aucun marqueur");
}

// exigence: NSO-TXN-CONFIRME-04, RFC6241-8.4.1-MUST-2
#[tokio::test]
async fn confirmed_rejects_device_in_1_0_only() {
    let Some(ids) = parent_or_child("confirmed_rejects_device_in_1_0_only") else {
        return;
    };
    let bench = Bench::create(
        ids,
        vec![
            Spec::new("r1", Kind::A),
            Spec::new("r2", Kind::V10),
        ],
    )
    .await;
    let txn = bench.transaction(&[
        ("r1", config_of("nouvelle-r1")),
        ("r2", config_of("nouvelle-r2")),
    ]);
    let ctx = bench.ctx();
    let mut options = bench.options();
    options.confirmed = Some(seconds(600));
    let e = error(txn.schedule(&ctx, &options).map(|_| ()));
    assert!(
        matches!(&e, TxnError::UnsupportedConfirmation { devices }
            if names_of(devices) == ["r2"]),
        "{e:?}"
    );
    assert_eq!(bench.openings(), 0);
    assert!(bench.commits().is_empty());
}

// exigence: NSO-DEVICE-DATASTORE-09
// exigence: RFC6241-8.4.1-MUST-4, RFC6241-7.9-MUST-1, BRIEF-PRUD-1
#[tokio::test]
async fn confirmed_fallback_1_0_abandon_closes_session() {
    let Some(ids) = parent_or_child("confirmed_fallback_1_0_abandon_closes_session") else {
        return;
    };
    let bench = Bench::create(
        ids,
        vec![
            Spec::new("r1", Kind::V10),
            Spec::new("r2", Kind::A).with_failures(vec![failure_error_rpc(
                "edit-config",
                TagError::InvalidValue,
            )]),
        ],
    )
    .await;
    // r2 connects only once r1 is ready (confirmed commit 1.0 done)
    bench.retain("r2", bench.condition_prepare("r1"));
    let txn = bench.transaction(&[
        ("r1", config_of("nouvelle-r1")),
        ("r2", config_of("nouvelle-r2")),
    ]);
    let ctx = bench.ctx();
    let options = bench.options();
    let plan = ok(txn.schedule(&ctx, &options), "plan");
    let e = failure(txn.apply(&ctx, &plan, &options).await);
    assert!(matches!(e, TxnError::DeviceFailure { .. }), "{e:?}");

    let ops1 = ops_of(bench.sim("r1"));
    assert!(ops1.iter().any(|o| o == "commit-confirme"), "{ops1:?}");
    assert_eq!(
        text_of(bench.sim("r1"), "commit-confirme", "persist"),
        None,
        "1.0 : pas de persist"
    );
    // abandon = closing of the session; never cancel-commit toward a device without 1.1
    assert!(
        !ops1.iter().any(|o| o.starts_with("cancel-commit")),
        "{ops1:?}"
    );
    assert_all_to_copy(bench, &["r1", "r2"]);
}

// ---------------------------------------------------------------------------------------
// Disjoint devices and locking
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-PRUD-1
#[tokio::test]
async fn confirmed_two_waits_on_disjoint_devices() {
    let Some(ids) = parent_or_child("confirmed_two_waits_on_disjoint_devices") else {
        return;
    };
    let bench = Bench::create(ids, specs_a(2)).await;
    let t1 = launch(bench, &["r1"], Some(seconds(100)), None, "").await;
    let t2 = launch(bench, &["r2"], Some(seconds(300)), None, "").await;
    assert_ne!(t1.token, t2.token);
    assert_ne!(t1.until, t2.until);

    // confirming T1 does not touch r2
    bench.advance(seconds(50));
    restart_from_zero(bench);
    let ctx = bench.ctx_new();
    ok(
        confirm(&ctx, Some(t1.id), &options_conf("alice")).await,
        "confirmer t1",
    );
    assert!(bench.sim("r2").log().is_empty(), "r2 n'a rien reçu");
    let waits = state(bench);
    assert_eq!(waits.len(), 1);
    assert_eq!(waits[0].brand.id, t2.id);
    assert_eq!(waits[0].brand.until, t2.until);

    // T2 expires alone
    bench.advance(seconds(260));
    assert!(bench.running("r2") == bench.departure(), "r2 est revenu");
    assert!(
        bench.running("r1") == new_config(bench, "r1"),
        "r1 est confirmé"
    );
    assert_eq!(state(bench)[0].state, ConfirmationState::Expired);
    assert_eq!(bench.commits_config().len(), 1);
}

// exigence: NSO-TXN-HORSBANDE-01, RFC6241-8.4.1-SHOULD-1
#[tokio::test]
async fn confirmed_device_pending_refuses_another_transaction() {
    let Some(ids) = parent_or_child("confirmed_device_pending_refuses_another_transaction")
    else {
        return;
    };
    let bench = Bench::create(ids, specs_a(3)).await;
    let l = launch(bench, &["r1"], None, None, "").await;
    restart_from_zero(bench);
    let ctx = bench.ctx_new();

    // new transaction on r1: refused without connection
    let other = bench.transaction(&[("r1", config_of("autre-r1"))]);
    let options = bench.options();
    let plan = ok(other.schedule(&ctx, &options), "plan");
    let e = failure(other.apply(&ctx, &plan, &options).await);
    assert!(
        matches!(&e, TxnError::UnfinishedTransaction { device, transaction, .. }
            if device.as_str() == "r1" && *transaction == l.id),
        "{e:?}"
    );
    assert_eq!(bench.openings(), 0, "aucune connexion");
    assert!(bench.no_message());

    // a transaction on r3 passes without waiting
    let on_r3 = bench.transaction(&[("r3", config_of("nouvelle-r3"))]);
    let plan = ok(on_r3.schedule(&ctx, &options), "plan r3");
    let report = succeeded(on_r3.apply(&ctx, &plan, &options).await);
    assert!(matches!(
        report.outcome,
        TransactionResult::WasApplied { .. }
    ));
    assert!(bench.running("r3") == new_config(bench, "r3"));
    // r1 still waits
    assert!(bench.running("r1") == new_config(bench, "r1"));
    assert_eq!(state(bench).len(), 1);
}

// ---------------------------------------------------------------------------------------
// Abrupt stops
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-TEST-6, RFC6241-8.4.1-MUST-3
#[tokio::test]
async fn confirmed_abrupt_stop_wait_continues() {
    let Some(ids) = parent_or_child("confirmed_abrupt_stop_wait_continues") else {
        return;
    };
    let bench = Bench::create(ids, specs_a(2)).await;
    let l = launch(bench, &["r1", "r2"], None, None, "").await;

    // process stop: the whole context has disappeared; a new context, same store
    bench.advance(seconds(100));
    let ctx = bench.ctx_new();
    let waits = state(bench);
    assert_eq!(waits.len(), 1);
    assert_eq!(waits[0].state, ConfirmationState::Waiting);
    assert_eq!(waits[0].brand.id, l.id);
    assert_eq!(waits[0].brand.token, l.token);
    assert_eq!(waits[0].brand.until, l.until);

    let report = ok(
        confirm(&ctx, Some(l.id), &options_conf("alice")).await,
        "confirmer après redémarrage",
    );
    assert!(matches!(
        report.outcome,
        TransactionResult::WasApplied { .. }
    ));
    assert_eq!(bench.commits_config().len(), 1);
    for name in ["r1", "r2"] {
        assert!(bench.copy(name).tree == new_config(bench, name), "{name}");
    }
}

/// Abrupt stop **during** `confirm`: r2 does not answer its confirmation, the future is abandoned
/// at that moment. Returns the testbed and the launch.
async fn stop_during_confirmation(ids: Credentials) -> (&'static Bench, Launch) {
    let bench = Bench::create(
        ids,
        vec![
            Spec::new("r1", Kind::A),
            Spec::new("r2", Kind::A).with_failures(vec![
                ignore_first_commit(),
                failure_step("commit", OperationStep::Received, Effect::Silent),
            ]),
        ],
    )
    .await;
    let l = launch(bench, &["r1", "r2"], None, None, "").await;
    bench.advance(seconds(100));
    let ctx = bench.ctx_new();
    let condition = bench.condition_received("r2", "commit-confirmation");
    let opts = options_conf("alice");
    {
        let future = confirm(&ctx, Some(l.id), &opts);
        tokio::select! {
            r = future => panic!("confirmer ne devait pas finir : {r:?}"),
            () = wait(&condition) => {}
        }
    }
    assert!(condition(), "r2 a reçu sa confirmation");
    wait_locks_released(bench, &["r2"]).await;
    (bench, l)
}

// exigence: BRIEF-TEST-6, RFC6241-8.4.1-MUST-3, BRIEF-PRUD-1
#[tokio::test]
async fn confirmed_stop_during_confirmation_then_replay() {
    let Some(ids) = parent_or_child("confirmed_stop_during_confirmation_then_replay") else {
        return;
    };
    let (bench, l) = stop_during_confirmation(ids).await;

    // the "confirmation in progress" marker is written: it is no longer a wait
    let waits = state(bench);
    assert_eq!(waits.len(), 1);
    assert_eq!(waits[0].state, ConfirmationState::InConfirmation);
    assert!(
        bench.commits()
            .iter()
            .any(|c| parse_confirmation_message_in_progress(&c.message)
                == Some((l.id, l.token.clone()))),
        "marqueur « confirmation en cours »"
    );
    assert!(bench.commits_config().is_empty());

    // confirming is replayable: a device already confirmed is accepted if its read-back is correct
    let ctx = bench.ctx_new();
    let report = ok(
        confirm(&ctx, Some(l.id), &options_conf("alice")).await,
        "confirmer rejoué",
    );
    assert!(matches!(
        report.outcome,
        TransactionResult::WasApplied { .. }
    ));
    assert_eq!(bench.commits_config().len(), 1);
    for name in ["r1", "r2"] {
        assert!(bench.running(name) == new_config(bench, name), "{name}");
        assert!(
            bench.copy(name).tree == new_config(bench, name),
            "{name} : copie"
        );
    }
    assert!(bench.unfinished().is_empty());
    assert!(state(bench).is_empty());
}

// exigence: BRIEF-TEST-6, BRIEF-PRUD-1
#[tokio::test]
async fn confirmed_stop_during_confirmation_then_resume() {
    let Some(ids) = parent_or_child("confirmed_stop_during_confirmation_then_resume")
    else {
        return;
    };
    let (bench, l) = stop_during_confirmation(ids).await;

    // the resume treats the interrupted confirmation as an interrupted transaction: copy
    let ctx = bench.ctx_new();
    let report = ok(
        resume_transactions(&ctx, "alice", false).await,
        "reprise",
    );
    let t = present(
        report.transactions.iter().find(|t| t.id == l.id),
        "transaction reprise",
    );
    assert_eq!(t.reason, "reprise : retour à la copie");
    assert_eq!(t.devices.len(), 2);
    assert!(
        t.devices
            .iter()
            .all(|(_, issue)| *issue != IssueResumption::ToResolve),
        "{:?}",
        t.devices
    );
    let closures = closures_of(bench, l.id);
    assert_eq!(closures.len(), 2);
    assert!(
        closures
            .iter()
            .all(|(_, reason)| reason == "reprise : retour à la copie")
    );
    assert!(bench.unfinished().is_empty());
    assert!(state(bench).is_empty());
    assert_all_to_copy(bench, &["r1", "r2"]);
}

// exigence: BRIEF-TEST-6, BRIEF-PRUD-1
#[tokio::test]
async fn confirmed_stop_during_launch_resumption() {
    let Some(ids) = parent_or_child("confirmed_stop_during_launch_resumption") else {
        return;
    };
    // r2 does not answer its confirmed commit: process stop at that moment
    let bench = Bench::create(
        ids,
        vec![
            Spec::new("r1", Kind::A),
            Spec::new("r2", Kind::A).with_failures(vec![failure_step(
                "commit",
                OperationStep::Received,
                Effect::Silent,
            )]),
        ],
    )
    .await;
    let txn = bench.transaction(&[
        ("r1", config_of("nouvelle-r1")),
        ("r2", config_of("nouvelle-r2")),
    ]);
    let ctx = bench.ctx_new();
    let mut options = bench.options();
    options.confirmed = Some(seconds(600));
    let plan = ok(txn.schedule(&ctx, &options), "plan");
    let condition = bench.condition_received("r2", "commit-confirme");
    {
        let future = txn.apply(&ctx, &plan, &options);
        tokio::select! {
            r = future => panic!("le lancement ne devait pas finir : {r:?}"),
            () = wait(&condition) => {}
        }
    }
    assert!(condition());
    wait_locks_released(bench, &["r2"]).await;

    // the process has restarted; the deadline passes; the resume brings everything back to the copy
    bench.advance(seconds(601));
    let ctx = bench.ctx_new();
    ok(
        resume_transactions(&ctx, "alice", false).await,
        "reprise",
    );
    assert!(bench.unfinished().is_empty());
    assert!(state(bench).is_empty());
    assert_all_to_copy(bench, &["r1", "r2"]);
}

// exigence: RFC6241-8.4.1-MUST-3, BRIEF-TRACE-1
#[tokio::test]
async fn confirmed_marker_wait_written_before_first_confirmed_commit() {
    let Some(ids) =
        parent_or_child("confirmed_marker_wait_written_before_first_confirmed_commit")
    else {
        return;
    };
    // r1 cuts the connection on receiving its confirmed commit: the launch fails, but the waiting
    // marker (with the --persist token) is already written
    let bench = Bench::create(
        ids,
        vec![
            Spec::new("r1", Kind::A).with_failures(vec![failure_step(
                "commit",
                OperationStep::Received,
                Effect::CutConnection,
            )]),
            Spec::new("r2", Kind::A),
        ],
    )
    .await;
    let txn = bench.transaction(&[
        ("r1", config_of("nouvelle-r1")),
        ("r2", config_of("nouvelle-r2")),
    ]);
    let ctx = bench.ctx();
    let mut options = bench.options();
    options.confirmed = Some(seconds(600));
    options.persist = Some("mon-jeton".to_owned());
    let plan = ok(txn.schedule(&ctx, &options), "plan");
    let _ = failure(txn.apply(&ctx, &plan, &options).await);

    let markers = wait_markers(bench);
    assert_eq!(markers.len(), 1, "marqueur d'attente déjà écrit");
    let (commit, brand) = &markers[0];
    assert_eq!(brand.id, txn.id());
    assert_eq!(brand.token, "mon-jeton");
    assert_eq!(brand.until, Timestamp(DEPARTURE_MS + 600_000));
    assert_eq!(names_of(&brand.devices), ["r1", "r2"]);
    // the author is not in the text: it is the author of the commit
    assert_eq!(commit.author, "alice");
    assert!(!commit.message.contains("alice"), "{}", commit.message);
    assert!(bench.commits_config().is_empty());
    assert!(bench.running("r1") == bench.departure());
}

// ---------------------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-PRUD-1, NSO-CLI-CONFIG-07
#[tokio::test]
async fn confirmed_state_sorted_by_deadline() {
    let Some(ids) = parent_or_child("confirmed_state_sorted_by_deadline") else {
        return;
    };
    let bench = Bench::create(ids, specs_a(3)).await;
    let t1 = launch(bench, &["r1"], Some(seconds(300)), None, "").await;
    let t2 = launch(bench, &["r2"], Some(seconds(100)), None, "").await;
    let t3 = launch(bench, &["r3"], Some(seconds(200)), None, "").await;

    let order = |a: &[nos_txn::confirmed::ConfirmationInProgress]| -> Vec<IdTransaction> {
        a.iter().map(|c| c.brand.id).collect()
    };
    let waits = state(bench);
    assert_eq!(order(&waits), [t2.id, t3.id, t1.id]);
    assert!(
        waits
            .iter()
            .all(|c| c.state == ConfirmationState::Waiting)
    );

    // T2 is due: flagged, without changing anything
    bench.advance(seconds(150));
    restart_from_zero(bench);
    let prior = bench.commits().len();
    let waits = state(bench);
    assert_eq!(order(&waits), [t2.id, t3.id, t1.id]);
    assert_eq!(waits[0].state, ConfirmationState::Expired);
    assert_eq!(waits[1].state, ConfirmationState::Waiting);
    assert_eq!(waits[2].state, ConfirmationState::Waiting);
    assert!(
        bench.no_message(),
        "lecture seule du journal, aucune connexion"
    );
    assert_eq!(bench.openings(), 0);
    assert_eq!(bench.commits().len(), prior);
}
