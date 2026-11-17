//! Properties (WP217T) of the confirmed commit across several devices: a single consistent final outcome,
//! expiry always returns to the copy, a terminal outcome is final, never mixed config
//! during the wait (contract J2, WP203, §4 and §5).
//!
//! Written against the signatures and contract documentation, without reading any implementation. The
//! devices are in-process simulators (real SSH, local) with a **manual** clock:
//! no real wait. They read their credentials from the environment: each property re-runs
//! the test binary on its own (`--exact`) with variables set by `Command::env`; the
//! parent checks that the child succeeded, the child runs `TestRunner` (`failure_persistence: None`,
//! 8 cases: each case starts simulators and connects for real; one `tokio` engine with a single
//! thread per case).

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
    ConfirmationState, MarkWait, OptionsConfirmation, parse_wait_message, cancel,
    confirm, confirmations_state,
};
use nos_txn::errors::TxnError;
use nos_txn::plan::ModificationTarget;
use nos_txn::tracked::{BrandKind, IdTransaction, UnfinishedTransaction, parse_message};
use nos_txn::transaction::{
    TransactionContext, DeviceProvider, DeviceBrandKind, Clock, OptionsTransaction,
    TransactionReport, TransactionResult, Transaction, parse_device_message,
    resume_transactions, multiple_unfinished_transactions,
};
use nos_txn::locks::LockManager;
use nos_yang::context::{ContextBuilder, YangContext, FormatSource};
use proptest::prelude::{ProptestConfig, prop_assert};
use proptest::test_runner::TestRunner;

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
// General helpers (no unwrap or expect)
// ---------------------------------------------------------------------------------------

fn ok<T, E: std::fmt::Debug>(outcome: Result<T, E>, context: &str) -> T {
    outcome.unwrap_or_else(|e| panic!("{context} : {e:?}"))
}

fn present<T>(value: Option<T>, context: &str) -> T {
    value.unwrap_or_else(|| panic!("{context} : absent"))
}

/// Random hexadecimal string prefixed with `path_prefix`.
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

/// Keeps the value for the whole process lifetime (test only: the handles are shared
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

/// Devices read their credentials from the environment, and edition 2024 forbids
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

/// Starting config of each device.
fn config_departure() -> NodeXml {
    data(vec![conf(
        "routeur",
        &[("eth0", "ancienne", 1500), ("eth1", "fibre", 1500)],
    )])
}

/// Config with the descriptions given for `eth0` and `eth1`.
fn config_desc(eth0: &str, eth1: &str) -> NodeXml {
    data(vec![conf(
        "routeur",
        &[("eth0", eth0, 1500), ("eth1", eth1, 1500)],
    )])
}

/// Target config: the description of `eth0` changes.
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

/// Waits (at most 10 s) for a condition to become true; used to impose an order on devices
/// (for example "`r2` only connects once `r1` is ready").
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

/// Testbed connector: one real session (simulator) per device, with the device's profile
/// (chosen by port), plus test commands: count connections, hold a connection until a
/// condition, refuse connections (unreachable device), rendezvous.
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
/// B = `candidate` without confirmed commit; C = `running` writable only.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    A,
    _AWithoutValidate,
    _B,
    _C,
    /// `candidate` and `:confirmed-commit:1.0` only.
    _V10,
}

impl Kind {
    fn profile(self) -> &'static str {
        match self {
            Kind::A | Kind::_B | Kind::_V10 => "p-candidate-valide",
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

    fn _with_failures(mut self, outages: Vec<Failure>) -> Spec {
        self.outages = outages;
        self
    }

    fn _with_rollback(mut self) -> Spec {
        self.rollback = true;
        self
    }

    fn _without_timer(mut self) -> Spec {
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
        Kind::_V10 => {
            cfg = cfg.with_confirmed_commit(ConfirmedCommitVersion::V1_0);
        }
        Kind::_B => {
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
fn _step_failure(operation: &str, step: OperationStep, effect: Effect) -> Failure {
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
fn _ignore_first_commit() -> Failure {
    _step_failure("commit", OperationStep::Received, Effect::Timeout(Duration::ZERO))
}

/// `<rpc-error>` at each occurrence of the operation (only once).
fn _rpc_error_failure(operation: &str, tag: TagError) -> Failure {
    Failure {
        trigger: Trigger::Operation(operation.to_owned()),
        effect: Effect::RpcError {
            tag,
            message: "refusé pour le test".to_owned(),
        },
        repetition: Repetition::Once,
    }
}

/// The store as seen by the test: last commit number and commits written since the start of the testbed.
struct Bench {
    sims: BTreeMap<String, SimulatorHandle>,
    store: Store,
    schema: Arc<YangContext>,
    _ids: Credentials,
    connector: BenchConnector,
    provider: BenchProvider,
    locks: LockManager,
    clock: TestClock,
    base: CommitNumber,
}

impl Bench {
    /// Starts the simulators, declares the devices and syncs those that must be.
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
            _ids: ids,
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

    /// Transaction context with default settings.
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

    /// Transaction that changes one description per device (complete target config).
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

    fn _options(&self) -> OptionsTransaction {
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

    /// Current config (`running`) of the simulated device, decoded.
    fn running(&self, name: &str) -> DataTree {
        tree_of(&self.schema, &self.sim(name).config(Datastore::Running))
    }

    fn departure(&self) -> DataTree {
        self.tree(&config_departure())
    }

    fn _last_commit(&self) -> Option<CommitNumber> {
        ok(self.store.last_commit(), "dernier commit")
    }

    fn log(&self) -> Vec<CommitSummary> {
        ok(self.store.log(&LogFilter::default()), "journal")
    }

    /// Commits written since the start of the testbed, from oldest to newest.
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

    fn _openings(&self) -> usize {
        self.connector.openings.load(Ordering::SeqCst)
    }

    /// `true` if no simulator has received any message.
    fn no_message(&self) -> bool {
        self.sims.values().all(|s| s.log().is_empty())
    }

    fn _retain(&self, name: &str, condition: Condition) {
        let port = self.sim(name).address().port();
        if let Ok(mut g) = self.connector.retained_items.lock() {
            g.insert(port, condition);
        }
    }

    /// Allows `n` more connections to the device, then refuses them (unreachable).
    fn _limit_connections(&self, name: &str, n: usize) {
        let port = self.sim(name).address().port();
        if let Ok(mut g) = self.connector.budgets.lock() {
            g.insert(port, n);
        }
    }

    fn _make_reachable(&self, name: &str) {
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

    /// "the device has finished its preparation" condition: two `get-config` received (sync check
    /// and re-read).
    fn _condition_prepare(&'static self, name: &str) -> Condition {
        let sim = self.sim(name);
        Arc::new(move || {
            _ops_of(sim)
                .iter()
                .filter(|o| o.as_str() == "get-config:running")
                .count()
                >= 2
        })
    }

    /// Condition "the device has received this operation" (name of `operation_name`).
    fn _condition_received(&'static self, name: &str, operation: &'static str) -> Condition {
        let sim = self.sim(name);
        Arc::new(move || _ops_of(sim).iter().any(|o| o == operation))
    }

    /// Ordinary session of the test client (bypassing the testbed counters).
    async fn _session(&self, name: &str) -> ClientNetconf {
        let sim = self.sim(name);
        let mut target = SshTarget::new_value(
            "127.0.0.1",
            &self._ids.user,
            Authentication::Password(Secret::new(self._ids.password.clone())),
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

    /// Another client can lock `candidate` on the device (the locks are released);
    /// a few attempts, since the closing of a dropped session is observed on the device side.
    async fn _other_client_locked(&self, name: &str) -> bool {
        for _ in 0..300 {
            let mut session = self._session(name).await;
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

    /// Commit with no change (hand-made marker).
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
// Simulator log: what each device received
// ---------------------------------------------------------------------------------------

/// Operation name of a received message, with its datastore: `hello`, `lock:candidate`,
/// `get-config:running`, `edit-config:candidate`, `validate:candidate`, `commit` (simple),
/// `commit-confirmed` (`<confirmed/>`), `commit-confirmation` (`<persist-id>`), `cancel-commit`,
/// `cancel-commit:persist-id`, `discard-changes`, `unlock:running`, `close-session`.
fn _operation_name(xml: &str) -> String {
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
fn _ops_of(sim: &SimulatorHandle) -> Vec<String> {
    sim.log()
        .into_iter()
        .filter(|m| m.direction == Direction::Received)
        .map(|m| _operation_name(&m.xml))
        .collect()
}

/// Operations received with the session number.
fn _session_ops(sim: &SimulatorHandle) -> Vec<(u32, String)> {
    sim.log()
        .into_iter()
        .filter(|m| m.direction == Direction::Received)
        .map(|m| (m.session_id, _operation_name(&m.xml)))
        .collect()
}

/// Text of a direct child of the operation in the first received message carrying this operation name.
fn _text_of(sim: &SimulatorHandle, operation: &str, child: &str) -> Option<String> {
    sim.log()
        .into_iter()
        .filter(|m| m.direction == Direction::Received && _operation_name(&m.xml) == operation)
        .find_map(|m| {
            let root = NodeXml::parse(&m.xml).ok()?;
            let op = root.children.first()?;
            let e = op.children.iter().find(|e| e.name == child)?;
            Some(e.text.clone().unwrap_or_default())
        })
}

/// Bytes of the first received message carrying this operation name.
fn _bytes_of(sim: &SimulatorHandle, operation: &str) -> Option<Vec<u8>> {
    sim.log()
        .into_iter()
        .find(|m| m.direction == Direction::Received && _operation_name(&m.xml) == operation)
        .map(|m| m.bytes)
}

fn _as_strings(ops: &[&str]) -> Vec<String> {
    ops.iter().map(|o| (*o).to_owned()).collect()
}

/// Full log of a type A device (contract §2.3): 13 messages with `validate`, 12 without.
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

/// Full log of a type B device: 12 messages with `validate`, 11 without.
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

/// Full log of a type C device: 7 messages.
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
enum _Brand {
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

fn _brand_of(message: &str) -> Option<_Brand> {
    if let Some(m) = parse_device_message(message) {
        return Some(match m.kind {
            DeviceBrandKind::Failure { effect } => _Brand::DeviceFailure {
                id: m.id,
                device: m.device.as_str().to_owned(),
                effect,
            },
            DeviceBrandKind::Closure { reason } => _Brand::DeviceClosure {
                id: m.id,
                device: m.device.as_str().to_owned(),
                reason,
            },
        });
    }
    parse_message(message).map(|m| match m.kind {
        BrandKind::Begin { device, .. } => _Brand::Begin {
            id: m.id,
            device,
        },
        BrandKind::Success => _Brand::Success { id: m.id },
        BrandKind::Failure { effect } => _Brand::GlobalFailure { id: m.id, effect },
        BrandKind::Closure { reason } => _Brand::GlobalClosure { id: m.id, reason },
    })
}

impl Bench {
    /// Markers written since the start of the testbed, from oldest to newest.
    fn _marks(&self) -> Vec<_Brand> {
        self.commits()
            .iter()
            .filter_map(|c| _brand_of(&c.message))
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

    /// Each device in the plan has a single start marker.
    fn _starts(&self, id: IdTransaction) -> Vec<String> {
        let mut names: Vec<String> = self
            ._marks()
            .into_iter()
            .filter_map(|m| match m {
                _Brand::Begin { id: i, device } if i == id => Some(device),
                _ => None,
            })
            .collect();
        names.sort();
        names
    }

    /// End markers per device (failure or closure) for the transaction.
    fn _ends(&self, id: IdTransaction) -> Vec<_Brand> {
        self._marks()
            .into_iter()
            .filter(|m| match m {
                _Brand::DeviceFailure { id: i, .. }
                | _Brand::DeviceClosure { id: i, .. } => *i == id,
                _ => false,
            })
            .collect()
    }
}

/// All start markers are closed with "failure (effect unchanged)" (one per given device).
fn _assert_ends_unchanged(bench: &Bench, id: IdTransaction, names: &[&str]) {
    let ends = bench._ends(id);
    for name in names {
        assert!(
            ends.iter().any(|m| matches!(m,
                _Brand::DeviceFailure { device, effect, .. }
                    if device == name && effect == "inchange")),
            "{name} : fin « échec (effet inchange) » absente : {ends:?}"
        );
    }
    assert!(bench.unfinished().is_empty(), "plus rien à résoudre");
}

/// Final state of a transaction that failed cleanly: all devices and all copies
/// are at their starting config, and the store has no additional configuration commit.
fn _assert_all_to_copy(bench: &Bench, names: &[&str]) {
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

/// The (error, step) pair of a `DeviceFailure`.
fn _device_failure(e: &TxnError) -> (&DeviceId, &str) {
    match e {
        TxnError::DeviceFailure {
            device, step, ..
        } => (device, step.as_str()),
        other => panic!("EchecEquipement attendue, obtenu {other:?}"),
    }
}

/// The application must fail: returns the error.
fn _failure(outcome: Result<TransactionReport, TxnError>) -> TxnError {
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
// Helpers specific to confirmed commit
// ---------------------------------------------------------------------------------------

/// A confirmed commit launched by the user.
struct Launch {
    id: IdTransaction,
    _token: String,
    _until: Timestamp,
}

fn seconds(n: u64) -> Duration {
    Duration::from_secs(n)
}

/// Expected config of `name` after a launch by `launch`.
fn new_config(bench: &Bench, name: &str) -> DataTree {
    bench.tree(&config_of(&format!("nouvelle-{name}")))
}

/// Launches `apply` with `--confirmed` on the devices `names` (one description per device).
/// No delay: the one from the settings (`confirmation_timeout`).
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
            _token: persist_id,
            _until: until,
        },
        other => panic!("EnAttente attendue, obtenu {other:?}"),
    }
}

fn options_conf(author: &str) -> OptionsConfirmation {
    OptionsConfirmation::new_items(author)
}

/// The confirmations not yet completed at server time.
fn _state(bench: &Bench) -> Vec<nos_txn::confirmed::ConfirmationInProgress> {
    ok(
        confirmations_state(&bench.store, bench.now()),
        "état des confirmations",
    )
}

/// The operation must fail: returns the error.
fn _error<T: std::fmt::Debug>(outcome: Result<T, TxnError>) -> TxnError {
    match outcome {
        Err(e) => e,
        Ok(v) => panic!("un échec était attendu, reçu {v:?}"),
    }
}

/// Clears the log of each simulator and resets the connection counter.
fn restart_from_zero(bench: &Bench) {
    for sim in bench.sims.values() {
        sim.clear_log();
    }
    bench.connector.openings.store(0, Ordering::SeqCst);
}

/// All "closure" marks of a device for the transaction, with their reason.
fn _closures(bench: &Bench, id: IdTransaction) -> Vec<(String, String)> {
    bench._ends(id)
        .into_iter()
        .filter_map(|m| match m {
            _Brand::DeviceClosure {
                device, reason, ..
            } => Some((device, reason)),
            _ => None,
        })
        .collect()
}

/// The device released its locks (a few attempts: the closing of a dropped session is
/// observed on the device side).
async fn _wait_locks_released(bench: &'static Bench, names: &[&str]) {
    for name in names {
        assert!(
            bench._other_client_locked(name).await,
            "{name} : verrou jamais rendu"
        );
    }
}

/// Last commit message that reads like a waiting marker.
fn _wait_markers(bench: &Bench) -> Vec<(CommitSummary, MarkWait)> {
    bench.commits()
        .into_iter()
        .filter_map(|c| parse_wait_message(&c.message).map(|m| (c, m)))
        .collect()
}

// ---------------------------------------------------------------------------------------
// Property engine
// ---------------------------------------------------------------------------------------

/// A property case: a `tokio` engine with a single thread per case.
fn do_block<F: std::future::Future>(future: F) -> F::Output {
    ok(
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build(),
        "moteur tokio",
    )
    .block_on(future)
}

fn setting() -> ProptestConfig {
    ProptestConfig {
        cases: 8,
        max_shrink_iters: 0,
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

type Context = TransactionContext<'static, BenchConnector>;

/// Events generated after launching a confirmed commit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Event {
    Confirm,
    Cancel,
    Proceed(u64),
    Destroy,
    FalseToken,
}

fn event_of(code: usize) -> Event {
    match code % 8 {
        0 => Event::Confirm,
        1 => Event::Cancel,
        2 => Event::Proceed(100),
        3 => Event::Proceed(300),
        4 => Event::Proceed(700),
        5 => Event::Destroy,
        6 => Event::FalseToken,
        _ => Event::Proceed(10),
    }
}

/// Plays an event; errors are expected (deadline passed, outcome already taken...) and ignored:
/// it is the final state that is judged.
async fn play(bench: &'static Bench, ctx: &mut Context, id: IdTransaction, evnt: Event) {
    match evnt {
        Event::Confirm => {
            let _ = confirm(ctx, Some(id), &options_conf("alice")).await;
        }
        Event::Cancel => {
            let _ = cancel(ctx, Some(id), &options_conf("alice")).await;
        }
        Event::Proceed(s) => bench.advance(seconds(s)),
        Event::Destroy => *ctx = bench.ctx_new(),
        Event::FalseToken => {
            let mut options = options_conf("alice");
            options.persist_id = Some("jeton-faux".to_owned());
            let _ = confirm(ctx, Some(id), &options).await;
        }
    }
}

/// Forces the end: the deadline passes, then recovery observes and closes what remains.
async fn terminate(bench: &'static Bench, ctx: &Context) -> Result<(), String> {
    bench.advance(seconds(5000));
    resume_transactions(ctx, "alice", false)
        .await
        .map(|_| ())
        .map_err(|e| format!("reprise : {e:?}"))
}

/// Consistent final outcome: all at the new config with exactly one config commit touching
/// all of them, or all at the copy without a config commit; nothing left to resolve.
fn verify_final_outcome(bench: &Bench, names: &[String]) -> Result<(), String> {
    let configs = bench.commits_config();
    match configs.len() {
        1 => {
            let touches = names_of(&configs[0].devices);
            if touches != names {
                return Err(format!("le commit touche {touches:?}, pas {names:?}"));
            }
            for name in names {
                if bench.running(name) != new_config(bench, name) {
                    return Err(format!("{name} : pas à la nouvelle config"));
                }
                if bench.copy(name).tree != new_config(bench, name) {
                    return Err(format!("{name} : copie pas à la nouvelle config"));
                }
            }
        }
        0 => {
            for name in names {
                if bench.running(name) != bench.departure() {
                    return Err(format!("{name} : pas revenu à la copie"));
                }
                if bench.copy(name).tree != bench.departure() {
                    return Err(format!("{name} : la copie a changé"));
                }
            }
        }
        n => return Err(format!("{n} commits de config")),
    }
    if !bench.unfinished().is_empty() {
        return Err(format!("à résoudre : {:?}", bench.unfinished_names()));
    }
    Ok(())
}

fn names_n(n: usize) -> Vec<String> {
    (1..=n).map(|i| format!("r{i}")).collect()
}

fn refs(names: &[String]) -> Vec<&str> {
    names.iter().map(String::as_str).collect()
}

// ---------------------------------------------------------------------------------------
// Properties
// ---------------------------------------------------------------------------------------

async fn execute_single_shot(
    ids: Credentials,
    n: usize,
    codes: Vec<usize>,
) -> Result<(), String> {
    let bench = Bench::create(ids, specs_a(n)).await;
    let names = names_n(n);
    let l = launch(bench, &refs(&names), None, None, "").await;
    let mut ctx = bench.ctx_new();
    for code in codes {
        play(bench, &mut ctx, l.id, event_of(code)).await;
    }
    terminate(bench, &ctx).await?;
    verify_final_outcome(bench, &names)
}

// exigence: BRIEF-PRUD-1, BRIEF-TEST-2
#[test]
fn prop_single_coherent_final_outcome() {
    let Some(ids) = parent_or_child("prop_single_coherent_final_outcome") else {
        return;
    };
    let mut runner = TestRunner::new(setting());
    let strategy = (2usize..=4, proptest::collection::vec(0usize..8, 0..6));
    let outcome = runner.run(&strategy, |(n, codes)| {
        let verdict = do_block(execute_single_shot(ids.clone(), n, codes.clone()));
        prop_assert!(
            verdict.is_ok(),
            "{verdict:?} (n = {n}, événements {codes:?})"
        );
        Ok(())
    });
    assert!(outcome.is_ok(), "{outcome:?}");
}

async fn execute_expiration(
    ids: Credentials,
    timeout: u64,
    codes: Vec<usize>,
) -> Result<(), String> {
    let bench = Bench::create(ids, specs_a(2)).await;
    let names = names_n(2);
    let l = launch(bench, &refs(&names), Some(seconds(timeout)), None, "").await;
    let mut ctx = bench.ctx_new();
    for code in codes {
        // never a confirmation or a cancellation: only time, wrong tokens, stops
        let evnt = match event_of(code) {
            Event::Confirm | Event::Cancel => Event::FalseToken,
            other => other,
        };
        play(bench, &mut ctx, l.id, evnt).await;
    }
    // the deadline has passed in all cases
    bench.advance(seconds(timeout + 1));
    resume_transactions(&ctx, "alice", false)
        .await
        .map_err(|e| format!("reprise : {e:?}"))?;
    if !bench.commits_config().is_empty() {
        return Err("commit de config malgré l'expiration".to_owned());
    }
    verify_final_outcome(bench, &names)
}

// exigence: RFC6241-8.4.1-MUST-1, BRIEF-TEST-2
#[test]
fn prop_expiration_always_reverts_to_copy() {
    let Some(ids) = parent_or_child("prop_expiration_always_reverts_to_copy") else {
        return;
    };
    let mut runner = TestRunner::new(setting());
    let strategy = (0usize..3, proptest::collection::vec(0usize..8, 0..5));
    let outcome = runner.run(&strategy, |(d, codes)| {
        let timeout = [30u64, 100, 600][d % 3];
        let verdict = do_block(execute_expiration(ids.clone(), timeout, codes.clone()));
        prop_assert!(
            verdict.is_ok(),
            "{verdict:?} (délai {timeout} s, événements {codes:?})"
        );
        Ok(())
    });
    assert!(outcome.is_ok(), "{outcome:?}");
}

async fn execute_terminal(
    ids: Credentials,
    terminal: usize,
    requests: Vec<usize>,
) -> Result<(), String> {
    let bench = Bench::create(ids, specs_a(2)).await;
    let names = names_n(2);
    let l = launch(bench, &refs(&names), None, None, "").await;
    let mut ctx = bench.ctx_new();
    match terminal % 3 {
        0 => {
            confirm(&ctx, Some(l.id), &options_conf("alice"))
                .await
                .map_err(|e| format!("confirmer : {e:?}"))?;
        }
        1 => {
            cancel(&ctx, Some(l.id), &options_conf("alice"))
                .await
                .map_err(|e| format!("annuler : {e:?}"))?;
        }
        _ => {
            bench.advance(seconds(601));
            resume_transactions(&ctx, "alice", false)
                .await
                .map_err(|e| format!("reprise : {e:?}"))?;
        }
    }
    verify_final_outcome(bench, &names)?;

    // state frozen after the final outcome
    let commits = bench.commits().len();
    let configs: Vec<DataTree> = names.iter().map(|n| bench.running(n)).collect();
    restart_from_zero(bench);
    for code in requests {
        if code % 5 == 4 {
            ctx = bench.ctx_new();
        }
        let id = if code % 2 == 0 { Some(l.id) } else { None };
        let options = options_conf("alice");
        let refused = if code % 5 < 2 {
            confirm(&ctx, id, &options).await.map(|_| ())
        } else {
            cancel(&ctx, id, &options).await.map(|_| ())
        };
        if refused.is_ok() {
            return Err(format!("demande {code} acceptée après l'issue finale"));
        }
    }
    if bench.commits().len() != commits {
        return Err("le magasin a changé".to_owned());
    }
    if !bench.no_message() {
        return Err("un message a été envoyé à un équipement".to_owned());
    }
    for (i, name) in names.iter().enumerate() {
        if bench.running(name) != configs[i] {
            return Err(format!("{name} a changé"));
        }
    }
    Ok(())
}

// exigence: RFC6241-8.4.4.1-MUST-2, BRIEF-TEST-2
#[test]
fn prop_terminal_outcome_definitive() {
    let Some(ids) = parent_or_child("prop_terminal_outcome_definitive") else {
        return;
    };
    let mut runner = TestRunner::new(setting());
    let strategy = (0usize..3, proptest::collection::vec(0usize..10, 1..5));
    let outcome = runner.run(&strategy, |(terminal, requests)| {
        let verdict = do_block(execute_terminal(ids.clone(), terminal, requests.clone()));
        prop_assert!(
            verdict.is_ok(),
            "{verdict:?} (issue {terminal}, demandes {requests:?})"
        );
        Ok(())
    });
    assert!(outcome.is_ok(), "{outcome:?}");
}

async fn execute_wait(ids: Credentials, d: usize, step: Vec<usize>) -> Result<(), String> {
    // delays never multiples of 10 s: a step never lands exactly on the deadline
    let timeout = [301u64, 355, 601][d % 3];
    let bench = Bench::create(ids, specs_a(3)).await;
    let names = names_n(3);
    let l = launch(bench, &refs(&names), Some(seconds(timeout)), None, "").await;
    let mut elapsed = 0u64;
    let mut instants = vec![0u64];
    for p in step {
        elapsed += [0u64, 10, 200, 400][p % 4];
        instants.push(elapsed);
    }
    let mut password = 0u64;
    for instant in instants {
        bench.advance(seconds(instant - password));
        password = instant;
        let expired = instant > timeout;
        for name in &names {
            let expected = if expired {
                bench.departure()
            } else {
                new_config(bench, name)
            };
            if bench.running(name) != expected {
                return Err(format!(
                    "{name} à {instant} s (échéance {timeout} s) : ni la config provisoire attendue ni la copie attendue"
                ));
            }
        }
        if !bench.commits_config().is_empty() {
            return Err(format!("commit de config à {instant} s"));
        }
        let waits = confirmations_state(&bench.store, bench.now())
            .map_err(|e| format!("état : {e:?}"))?;
        let good = waits.len() == 1
            && waits[0].brand.id == l.id
            && waits[0].state
                == if expired {
                    ConfirmationState::Expired
                } else {
                    ConfirmationState::Waiting
                };
        if !good {
            return Err(format!("état incohérent à {instant} s : {waits:?}"));
        }
    }
    Ok(())
}

// exigence: BRIEF-PRUD-1, BRIEF-TEST-2
#[test]
fn prop_never_mixed_config_during_wait() {
    let Some(ids) = parent_or_child("prop_never_mixed_config_during_wait") else {
        return;
    };
    let mut runner = TestRunner::new(setting());
    let strategy = (0usize..3, proptest::collection::vec(0usize..4, 1..5));
    let outcome = runner.run(&strategy, |(d, step)| {
        let verdict = do_block(execute_wait(ids.clone(), d, step.clone()));
        prop_assert!(verdict.is_ok(), "{verdict:?} (délai {d}, pas {step:?})");
        Ok(())
    });
    assert!(outcome.is_ok(), "{outcome:?}");
}
