//! Failure scenarios (WP216T) for all-or-nothing transactions across several devices: network cut,
//! silence, refusal, abrupt server stop then resume, concurrent access, store refusal at final commit.
//! Each test checks the final state of **each** device (config re-read directly in the simulator) and of the store:
//! no device changed without a trace, never a state not accepted in the store, resume always possible
//! (contract J2, WP203, §2.6 and §5).
//!
//! Written against the signatures and contract documentation, without reading any implementation.
//!
//! Test design notes:
//!
//! - Devices read their credentials from the environment: each
//!   test re-runs its own binary (`--exact`) with variables set by `Command::env`
//!   (the parent checks, the child carries the assertions).
//! - Failures are set by the simulator's step triggers (`received`, `applied`,
//!   `avant_reponse`); the first failure `commit` "consumes" the provisional confirmed
//!   commit so that the next one targets the confirmation.
//!   Confirmed-commit timers are on the simulator's manual clock (`advance`).
//! - "Abrupt stop": the future of `apply` is destroyed (`abort`) at a precise wait point, without
//!   a clean end; a new context (fresh locks) on the **same** store resumes.
//! - The order between devices is imposed by the testbed connector
//!   (connection held until a condition), not by a real delay; only the
//!   silent-device tests wait for a 500 ms preparation delay.

use std::cell::RefCell;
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
use nos_data::path::DataPath;
use nos_data::codec_xml::{DecodingOptions, decoder_xml};
use nos_data::diff::diff;
use nos_devices::drifts::verify_drifts;
use nos_devices::inventory::{Device, Inventory, CredentialsSource};
use nos_devices::sync::sync_from;
use nos_store::errors::StorageError;
use nos_store::history_log::{LogFilter, CommitSummary};
use nos_store::engine::{
    DeviceChange, ConfigStored, Timestamp, DeviceId, Store, NewCommit,
    CommitNumber, TransactionWrite,
};
use nos_testkit::sim_behaviors::{Trigger, Effect, OperationStep, Failure, Repetition};
use nos_testkit::sim_netconf::{
    Authentication as AuthSim, ConfigSimulator, ModuleYang, SimulatorHandle, Direction, Simulator,
    ConfirmedCommitVersion,
};
use nos_testkit::sim_store::{Datastore, NS_NETCONF_BASE, NodeXml, LightSchema, TagError};
use nos_txn::errors::{EffectOnDevice, TxnError};
use nos_txn::plan::ModificationTarget;
use nos_txn::tracked::{
    TransactionState, BrandKind, IdTransaction, UnfinishedTransaction, parse_message,
};
use nos_txn::transaction::{
    TransactionContext, DeviceProvider, DeviceBrandKind, Clock, IssueResumption,
    OptionsTransaction, ResumptionReport, TransactionReport, TransactionSettings,
    TransactionResult, Transaction, parse_device_message, resume_transactions,
    multiple_unfinished_transactions,
};
use nos_txn::locks::LockManager;
use nos_yang::context::{ContextBuilder, YangContext, FormatSource};

const NS: &str = "urn:nos:wp216t";
const MODULE_NAME: &str = "nos-wp216t";
const VAR_USER: &str = "NOS_WP216T_UTILISATEUR";
const VAR_PASSWORD: &str = "NOS_WP216T_MOT_DE_PASSE";
const VAR_CHILD: &str = "NOS_WP216T_ENFANT";
const URI_ROLLBACK: &str = "urn:ietf:params:netconf:capability:rollback-on-error:1.0";
const LIGHT_SCHEMA: &str =
    "lists:\n  - path: /{urn:nos:wp216t}conf/{urn:nos:wp216t}interface\n    keys: [nom]\n";
const DEPARTURE_MS: u64 = 1_700_000_000_000;

const MODULE_YANG: &str = r#"module nos-wp216t {
  yang-version 1.1;
  namespace "urn:nos:wp216t";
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
  container sonde {
    presence "sonde active";
    leaf seuil { type uint32; mandatory true; }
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

/// Test clock: each read advances by one second (commit times strictly increasing).
struct TestClock(AtomicU64);

impl TestClock {
    fn new_value() -> TestClock {
        TestClock(AtomicU64::new(DEPARTURE_MS))
    }
}

impl Clock for TestClock {
    fn now(&self) -> Timestamp {
        Timestamp(self.0.fetch_add(1000, Ordering::SeqCst))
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
}

impl Kind {
    fn profile(self) -> &'static str {
        match self {
            Kind::A | Kind::_B => "p-candidate-valide",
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
}

impl Spec {
    fn new(name: &str, kind: Kind) -> Spec {
        Spec {
            name: name.to_owned(),
            kind,
            outages: Vec::new(),
            rollback: false,
            syncing: true,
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
    match spec.kind {
        Kind::A => {}
        Kind::_AWithoutValidate => cfg.with_validate = false,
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

/// The store as seen by the test: last commit number and commits written since the start of the testbed.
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
            ids,
            connector,
            provider: BenchProvider { schema, profiles },
            locks: LockManager::new(),
            clock: TestClock::new_value(),
            base,
        })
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

    fn ctx_with(&self, settings: TransactionSettings) -> TransactionContext<'_, BenchConnector> {
        self.ctx().with_settings(settings)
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

    /// Invalid target config: the device's copy plus the container `probe` without its mandatory
    /// leaf `threshold`.
    fn _invalid_config(&self, name: &str) -> DataTree {
        let mut tree = self.copy(name).tree.clone();
        let path = ok(
            DataPath::parse("/nos-wp216t:sonde"),
            "chemin de la sonde",
        );
        ok(tree.create(&path), "création de la sonde");
        tree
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

    /// Current config (`running`) of the simulated device, decoded.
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

    fn openings(&self) -> usize {
        self.connector.openings.load(Ordering::SeqCst)
    }

    /// `true` if no simulator has received any message.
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

    /// "the device has finished its preparation" condition: two `get-config` received (sync check
    /// and re-read).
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

    /// "the device received this operation" condition (name of `operation_name`).
    fn _condition_received(&'static self, name: &str, operation: &'static str) -> Condition {
        let sim = self.sim(name);
        Arc::new(move || ops_of(sim).iter().any(|o| o == operation))
    }

    /// Ordinary session of the test client (bypassing the testbed counters).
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

    /// Another client can lock `candidate` of the device (locks are released);
    /// a few attempts, because the closing of a cut session is observed on the device side.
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

    /// Commit with no change (hand-built marker).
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

/// Operations received by the simulator, in order (the `<hello>` first).
fn ops_of(sim: &SimulatorHandle) -> Vec<String> {
    sim.log()
        .into_iter()
        .filter(|m| m.direction == Direction::Received)
        .map(|m| operation_name(&m.xml))
        .collect()
}

/// Operations received with the session number.
fn ops_per_session(sim: &SimulatorHandle) -> Vec<(u32, String)> {
    sim.log()
        .into_iter()
        .filter(|m| m.direction == Direction::Received)
        .map(|m| (m.session_id, operation_name(&m.xml)))
        .collect()
}

/// Text of a direct child of the operation in the first received message bearing this operation name.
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

/// Bytes of the first received message bearing this operation name.
fn _bytes_of(sim: &SimulatorHandle, operation: &str) -> Option<Vec<u8>> {
    sim.log()
        .into_iter()
        .find(|m| m.direction == Direction::Received && operation_name(&m.xml) == operation)
        .map(|m| m.bytes)
}

fn in_strings(ops: &[&str]) -> Vec<String> {
    ops.iter().map(|o| (*o).to_owned()).collect()
}

/// Full log of a type A device (contract §2.3): 13 messages with `validate`, 12 without.
fn _ops_type_a(validate: bool) -> Vec<String> {
    let mut ops = in_strings(&[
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
    ops.extend(in_strings(&[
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
    let mut ops = in_strings(&[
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
    ops.extend(in_strings(&[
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
    in_strings(&[
        "hello",
        "lock:running",
        "get-config:running",
        "edit-config:running",
        "get-config:running",
        "unlock:running",
        "close-session",
    ])
}

/// The device was undone as the contract requires (§2.6): if it received a provisional confirmed
/// commit, a `cancel-commit` with `persist-id`; if it received an edit without commit, a
/// `discard-changes` after it; in all cases the last session releases its locks
/// (`unlock:running` then `unlock:candidate`, then `close-session`).
fn verify_undone(name: &str, ops: &[String]) {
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
        ops.ends_with(&in_strings(&[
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
    /// Markers written since the start of the testbed, from oldest to newest.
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

    /// Each device in the plan has a single start marker.
    fn _starts(&self, id: IdTransaction) -> Vec<String> {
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

    /// End markers per device (failure or closure) of the transaction.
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

/// All start markers are closed "failure (no effect)" (one per given device).
fn assert_ends_unchanged(bench: &Bench, id: IdTransaction, names: &[&str]) {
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
/// are at their starting config, the store has no additional configuration commit.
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

/// The (error, step) pair of a `DeviceFailure`.
fn device_failure(e: &TxnError) -> (&DeviceId, &str) {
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

fn version_of(report: &TransactionReport) -> CommitNumber {
    match &report.outcome {
        TransactionResult::WasApplied { version } => *version,
        other => panic!("Appliquee attendue, obtenu {other:?}"),
    }
}

fn names_of(ids: &[DeviceId]) -> Vec<String> {
    ids.iter().map(|i| i.as_str().to_owned()).collect()
}

// ---------------------------------------------------------------------------------------
// Capture of spans and events `tracing`
// ---------------------------------------------------------------------------------------

/// A span seen by the capture.
#[derive(Clone, Debug)]
struct SeenSpan {
    _name: String,
    _parent: Option<u64>,
    fields: BTreeMap<String, String>,
}

/// An event seen by the capture; `scope`: spans containing it, from nearest to root.
#[derive(Clone, Debug)]
struct SeenEvent {
    level: tracing::Level,
    _target: String,
    fields: BTreeMap<String, String>,
    _scope: Vec<u64>,
}

#[derive(Default)]
struct CaptureState {
    _spans: Mutex<BTreeMap<u64, SeenSpan>>,
    events: Mutex<Vec<SeenEvent>>,
}

impl CaptureState {
    fn events(&self) -> Vec<SeenEvent> {
        self.events
            .lock()
            .map(|e| e.clone())
            .unwrap_or_default()
    }

    fn _spans(&self) -> BTreeMap<u64, SeenSpan> {
        self._spans.lock().map(|s| s.clone()).unwrap_or_default()
    }
}

struct Visitor<'a>(&'a mut BTreeMap<String, String>);

impl tracing::field::Visit for Visitor<'_> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.0
            .insert(field.name().to_owned(), format!("{value:?}"));
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        self.0.insert(field.name().to_owned(), value.to_owned());
    }
}

struct CaptureLayer(Arc<CaptureState>);

impl<S> tracing_subscriber::Layer<S> for CaptureLayer
where
    S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
{
    fn on_new_span(
        &self,
        attributes: &tracing::span::Attributes<'_>,
        id: &tracing::span::Id,
        ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let mut fields = BTreeMap::new();
        attributes.record(&mut Visitor(&mut fields));
        let parent = ctx
            .span(id)
            .and_then(|s| s.parent())
            .map(|p| p.id().into_u64());
        if let Ok(mut _spans) = self.0._spans.lock() {
            _spans.insert(
                id.into_u64(),
                SeenSpan {
                    _name: attributes.metadata().name().to_owned(),
                    _parent: parent,
                    fields,
                },
            );
        }
    }

    fn on_record(
        &self,
        id: &tracing::span::Id,
        values: &tracing::span::Record<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        if let Ok(mut _spans) = self.0._spans.lock()
            && let Some(span) = _spans.get_mut(&id.into_u64())
        {
            values.record(&mut Visitor(&mut span.fields));
        }
    }

    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let mut fields = BTreeMap::new();
        event.record(&mut Visitor(&mut fields));
        let scope: Vec<u64> = ctx
            .event_scope(event)
            .map(|s| s.map(|sp| sp.id().into_u64()).collect())
            .unwrap_or_default();
        if let Ok(mut events) = self.0.events.lock() {
            events.push(SeenEvent {
                level: *event.metadata().level(),
                _target: event.metadata().target().to_owned(),
                fields,
                _scope: scope,
            });
        }
    }
}

/// Installs the capture for the current thread (the tests use the single-thread engine); it
/// stops when the guard is dropped.
fn install_capture() -> (Arc<CaptureState>, tracing::subscriber::DefaultGuard) {
    use tracing_subscriber::layer::SubscriberExt;
    let state = Arc::new(CaptureState::default());
    let subscriber = tracing_subscriber::registry().with(CaptureLayer(Arc::clone(&state)));
    (state, tracing::subscriber::set_default(subscriber))
}

// ---------------------------------------------------------------------------------------
// Concurrent transactions and generated failures
// ---------------------------------------------------------------------------------------

/// Starts at the same time one transaction per set of devices (indices in `names`); transaction `k`
/// sets the description of `eth0` to `t<k>`. All plans are computed before the
/// launch. Returns, for each transaction, its identifier and outcome.
async fn launch_concurrent(
    bench: &'static Bench,
    names: &[String],
    sets: &[Vec<usize>],
) -> Vec<(IdTransaction, Result<TransactionReport, TxnError>)> {
    let mut prepared_entries = Vec::new();
    for (k, set) in sets.iter().enumerate() {
        let desired = config_of(&format!("t{k}"));
        let requested: Vec<(&str, NodeXml)> = set
            .iter()
            .filter_map(|i| names.get(*i))
            .map(|n| (n.as_str(), desired.clone()))
            .collect();
        let txn = bench.transaction(&requested);
        let options = bench.options();
        let plan = ok(txn.schedule(&bench.ctx(), &options), "plan concurrent");
        prepared_entries.push((txn, plan, options));
    }
    let ids: Vec<IdTransaction> = prepared_entries.iter().map(|(t, _, _)| t.id()).collect();
    let local = tokio::task::LocalSet::new();
    let outputs = local
        .run_until(async move {
            let mut set_tasks = tokio::task::JoinSet::new();
            for (k, (txn, plan, options)) in prepared_entries.into_iter().enumerate() {
                set_tasks.spawn_local(async move {
                    let ctx = bench.ctx();
                    (k, txn.apply(&ctx, &plan, &options).await)
                });
            }
            let mut outputs = Vec::new();
            while let Some(end) = set_tasks.join_next().await {
                outputs.push(ok(end, "tâche de transaction"));
            }
            outputs
        })
        .await;
    let mut sorted_entries: Vec<(usize, Result<TransactionReport, TxnError>)> = outputs;
    sorted_entries.sort_by_key(|(k, _)| *k);
    sorted_entries
        .into_iter()
        .map(|(k, r)| {
            (
                ids.get(k).copied().unwrap_or_else(IdTransaction::new),
                r,
            )
        })
        .collect()
}

/// Checks the final state after concurrent transactions: each transaction
/// either succeeded or failed cleanly (`TransactionConflict`, `LockNotObtained`); the final config of each
/// device is that of the last successful transaction touching it (in store
/// commit order); a single config version per success; nothing mixed;
/// nothing to resolve; locks released.
fn verify_concurrent(
    bench: &Bench,
    names: &[String],
    sets: &[Vec<usize>],
    results: &[(IdTransaction, Result<TransactionReport, TxnError>)],
) -> Result<(), String> {
    let commits = bench.commits_config();
    let mut success: Vec<(usize, CommitNumber)> = Vec::new();
    for (k, (_, outcome)) in results.iter().enumerate() {
        match outcome {
            Ok(report) => match &report.outcome {
                TransactionResult::WasApplied { version } => success.push((k, *version)),
                other => return Err(format!("transaction {k} : résultat inattendu {other:?}")),
            },
            Err(TxnError::TransactionConflict { .. } | TxnError::LockNotObtained { .. }) => {}
            Err(other) => return Err(format!("transaction {k} : échec impropre {other:?}")),
        }
    }
    if commits.len() != success.len() {
        return Err(format!(
            "{} commit(s) de config pour {} succès",
            commits.len(),
            success.len()
        ));
    }
    for (k, version) in &success {
        let expected_all: Vec<String> = sets
            .get(*k)
            .map(|e| e.iter().filter_map(|i| names.get(*i).cloned()).collect())
            .unwrap_or_default();
        let Some(commit) = commits.iter().find(|c| c.number_value == *version) else {
            return Err(format!("transaction {k} : commit {version:?} absent"));
        };
        let mut touches = names_of(&commit.devices);
        touches.sort();
        let mut expected_all = expected_all;
        expected_all.sort();
        if touches != expected_all {
            return Err(format!(
                "transaction {k} : le commit touche {touches:?}, attendu {expected_all:?}"
            ));
        }
    }
    for (i, name) in names.iter().enumerate() {
        // last successful transaction (in commit order) touching the device
        let latest = success
            .iter()
            .filter(|(k, _)| sets.get(*k).is_some_and(|e| e.contains(&i)))
            .max_by_key(|(_, v)| *v)
            .map(|(k, _)| *k);
        let expected_value = match latest {
            Some(k) => bench.tree(&config_of(&format!("t{k}"))),
            None => bench.departure(),
        };
        if bench.running(name) != expected_value {
            return Err(format!("{name} : config de l'équipement mélangée"));
        }
        if bench.copy(name).tree != expected_value {
            return Err(format!("{name} : la copie diffère de l'équipement"));
        }
    }
    if !bench.locks.state().is_empty() {
        return Err("verrous fins non rendus".to_owned());
    }
    if !bench.unfinished().is_empty() {
        return Err("une transaction reste à résoudre".to_owned());
    }
    Ok(())
}

/// The generated failures: number 0 to 11. Returns the failures of the targeted device, whether the
/// failure makes the device unreachable afterwards (`irrecuperable`), whether the device goes silent (`silent`).
fn _failures_of(choice: usize) -> (Vec<Failure>, bool, bool) {
    let outage = |operation: &str, step: OperationStep| {
        failure_step(operation, step, Effect::CutConnection)
    };
    match choice % 12 {
        0 => (Vec::new(), false, false),
        1 => (
            vec![failure_error_rpc("lock", TagError::LockDenied)],
            false,
            false,
        ),
        2 => (
            vec![failure_error_rpc("edit-config", TagError::InvalidValue)],
            false,
            false,
        ),
        3 => (
            vec![failure_error_rpc("validate", TagError::InvalidValue)],
            false,
            false,
        ),
        4 => (
            vec![failure_error_rpc("commit", TagError::OperationFailed)],
            false,
            false,
        ),
        5 => (vec![outage("lock", OperationStep::Received)], false, false),
        6 => (
            vec![outage("edit-config", OperationStep::Applied)],
            false,
            false,
        ),
        7 => (
            vec![outage("commit", OperationStep::Applied)],
            false,
            false,
        ),
        8 => (
            vec![
                ignore_first_commit(),
                outage("commit", OperationStep::Received),
            ],
            false,
            false,
        ),
        9 => (
            vec![
                ignore_first_commit(),
                outage("commit", OperationStep::Applied),
            ],
            false,
            false,
        ),
        10 => (
            vec![failure_step("lock", OperationStep::Applied, Effect::Silent)],
            false,
            true,
        ),
        _ => (
            vec![outage("commit", OperationStep::Applied)],
            true,
            false,
        ),
    }
}

/// What a transaction over `n` type A devices (`r1`...) with failure `choice` on the device
/// at index `k % n` left behind.
struct _Issue {
    bench: &'static Bench,
    names: Vec<String>,
    targeted: String,
    outcome: Result<TransactionReport, TxnError>,
}

async fn _execute_default(ids: Credentials, n: usize, choice: usize, k: usize) -> _Issue {
    let (outages, irrecuperable, silent) = _failures_of(choice);
    let names: Vec<String> = (1..=n).map(|i| format!("r{i}")).collect();
    let targeted = names.get(k % n).cloned().unwrap_or_default();
    let specs: Vec<Spec> = names
        .iter()
        .map(|name| {
            let spec = Spec::new(name, Kind::A);
            if *name == targeted {
                spec.with_failures(outages.clone())
            } else {
                spec
            }
        })
        .collect();
    let bench = Bench::create(ids, specs).await;
    if irrecuperable {
        bench.limit_connections(&targeted, 1);
    }
    let requested: Vec<(&str, NodeXml)> = names
        .iter()
        .map(|name| (name.as_str(), config_of(&format!("nouvelle-{name}"))))
        .collect();
    let txn = bench.transaction(&requested);
    let mut settings = TransactionSettings::default();
    if silent {
        settings.prepare_timeout = Duration::from_millis(300);
    }
    let ctx = bench.ctx_with(settings);
    let options = bench.options();
    let plan = ok(txn.schedule(&ctx, &options), "plan");
    let outcome = txn.apply(&ctx, &plan, &options).await;
    _Issue {
        bench,
        names,
        targeted,
        outcome,
    }
}

/// Invariant T1: all or nothing (`IncompleteAbandon` only if
/// the failure made the device unreachable).
fn _verify_all_or_nothing(issue: &_Issue, choice: usize) -> Result<(), String> {
    let bench = issue.bench;
    let commits = bench.commits_config();
    match &issue.outcome {
        Ok(_) => {
            if commits.len() != 1 {
                return Err(format!(
                    "{} commit(s) de config au lieu d'un",
                    commits.len()
                ));
            }
            for name in &issue.names {
                let desired = bench.tree(&config_of(&format!("nouvelle-{name}")));
                if bench.running(name) != desired {
                    return Err(format!("{name} : pas la config voulue"));
                }
                if bench.copy(name).tree != desired {
                    return Err(format!("{name} : la copie n'est pas la config voulue"));
                }
            }
            let touches = commits.first().map(|c| names_of(&c.devices));
            let mut touches = touches.unwrap_or_default();
            touches.sort();
            if touches != issue.names {
                return Err(format!("le commit touche {touches:?}"));
            }
            Ok(())
        }
        Err(TxnError::IncompleteAbandon { devices, .. }) => {
            if choice % 12 != 11 {
                return Err(
                    "AbandonIncomplet alors que la reprise de connexion était possible".to_owned(),
                );
            }
            let list = names_of(devices);
            if !list.contains(&issue.targeted) {
                return Err(format!("AbandonIncomplet ne liste pas {}", issue.targeted));
            }
            if !commits.is_empty() {
                return Err("commit de config malgré l'abandon".to_owned());
            }
            for name in issue.names.iter().filter(|n| !list.contains(n)) {
                if bench.running(name) != bench.departure() || bench.copy(name).tree != bench.departure() {
                    return Err(format!("{name} : non listé mais pas revenu à la copie"));
                }
            }
            Ok(())
        }
        Err(_) => {
            if !commits.is_empty() {
                return Err("commit de config malgré l'échec".to_owned());
            }
            for name in &issue.names {
                if bench.running(name) != bench.departure() {
                    return Err(format!("{name} : pas revenu à sa config de départ"));
                }
                if bench.copy(name).tree != bench.departure() {
                    return Err(format!("{name} : la copie a changé"));
                }
            }
            Ok(())
        }
    }
}

// ---------------------------------------------------------------------------------------
// Helpers specific to failure scenarios
// ---------------------------------------------------------------------------------------

thread_local! {
    /// Write transaction kept open by a test: while it is open, any store write made in this thread
    /// fails immediately (contract M3, `Store::writing`).
    static BLOQUEUR: RefCell<Option<TransactionWrite<'static>>> = const { RefCell::new(None) };
}

/// Failures of the device that no longer responds to confirmation (the provisional commit passes, the
/// confirmation is received then never processed).
fn confirmation_silent() -> Vec<Failure> {
    vec![
        ignore_first_commit(),
        failure_step("commit", OperationStep::Received, Effect::Silent),
    ]
}

/// The device received a confirmation (`commit` with `persist-id`).
fn condition_confirmation_received(bench: &'static Bench, names: &[&str]) -> Condition {
    let sims: Vec<&'static SimulatorHandle> = names.iter().map(|n| bench.sim(n)).collect();
    Arc::new(move || {
        sims.iter()
            .all(|s| ops_of(s).iter().any(|o| o == "commit-confirmation"))
    })
}

/// Starts the transaction in a task, waits for the condition, then abruptly abandons it (without a
/// clean end: the future is destroyed at its wait point, like a process dying). Returns
/// the transaction identifier.
async fn abrupt_stop(
    bench: &'static Bench,
    names: &[&str],
    settings: TransactionSettings,
    condition: Condition,
) -> IdTransaction {
    let requested: Vec<(&str, NodeXml)> = names
        .iter()
        .map(|n| (*n, config_of(&format!("nouvelle-{n}"))))
        .collect();
    let txn = bench.transaction(&requested);
    let id = txn.id();
    let options = bench.options();
    let plan = ok(
        txn.schedule(&bench.ctx_with(settings.clone()), &options),
        "plan",
    );
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async move {
            let task = tokio::task::spawn_local(async move {
                let ctx = bench.ctx_with(settings);
                let _ = txn.apply(&ctx, &plan, &options).await;
            });
            wait(&condition).await;
            assert!(
                condition(),
                "la condition de l'arrêt brutal n'est jamais venue"
            );
            task.abort();
            let _ = task.await;
        })
        .await;
    id
}

/// Two type A devices whose confirmations remain unanswered; the server "dies"
/// when both have received their confirmation. Returns the testbed and the transaction identifier.
async fn two_devices_interrupted(ids: Credentials) -> (&'static Bench, IdTransaction) {
    let bench = Bench::create(
        ids,
        vec![
            Spec::new("r1", Kind::A).with_failures(confirmation_silent()),
            Spec::new("r2", Kind::A).with_failures(confirmation_silent()),
        ],
    )
    .await;
    let id = abrupt_stop(
        bench,
        &["r1", "r2"],
        TransactionSettings::default(),
        condition_confirmation_received(bench, &["r1", "r2"]),
    )
    .await;
    (bench, id)
}

/// Devices restored to their copy, nothing left to resolve, no config commit.
fn assert_resumed(bench: &Bench, names: &[&str]) {
    for name in names {
        assert!(
            bench.running(name) == bench.departure(),
            "{name} : revenu à la copie"
        );
        assert!(
            bench.copy(name).tree == bench.departure(),
            "{name} : copie inchangée"
        );
        assert!(
            bench.sim(name).confirmation_pending().is_none(),
            "{name} : plus de commit en attente"
        );
    }
    assert!(bench.unfinished().is_empty(), "plus rien à résoudre");
    assert!(bench.commits_config().is_empty());
}

fn issues(report: &ResumptionReport, id: IdTransaction) -> Vec<(String, IssueResumption)> {
    report
        .transactions
        .iter()
        .find(|t| t.id == id)
        .map(|t| {
            t.devices
                .iter()
                .map(|(e, i)| (e.as_str().to_owned(), *i))
                .collect()
        })
        .unwrap_or_default()
}

/// Devices closed by the resume, with the reason written.
fn resumption_closures(bench: &Bench, id: IdTransaction) -> Vec<(String, String)> {
    let mut closures: Vec<(String, String)> = bench
        .ends_of(id)
        .into_iter()
        .filter_map(|m| match m {
            Mark::DeviceClosure {
                device, reason, ..
            } => Some((device, reason)),
            _ => None,
        })
        .collect();
    closures.sort();
    closures
}

// ---------------------------------------------------------------------------------------
// Cuts during the transaction
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-TEST-6, RFC6241-8.4.4.1-MUST-2, NSO-TXN-ATOMIQUE-13
#[tokio::test]
async fn failure_outage_network_during_commit() {
    let Some(ids) = parent_or_child("failure_outage_network_during_commit") else {
        return;
    };
    let bench = Bench::create(
        ids,
        vec![
            Spec::new("r1", Kind::A),
            // r2's provisional commit is applied, the reply never arrives
            Spec::new("r2", Kind::A).with_failures(vec![failure_step(
                "commit",
                OperationStep::Applied,
                Effect::CutConnection,
            )]),
        ],
    )
    .await;
    bench.retain("r2", bench.condition_prepare("r1"));
    let txn = bench.transaction(&[
        ("r1", config_of("nouvelle-r1")),
        ("r2", config_of("nouvelle-r2")),
    ]);
    let ctx = bench.ctx();
    let options = bench.options();
    let plan = ok(txn.schedule(&ctx, &options), "plan");
    let e = failure(txn.apply(&ctx, &plan, &options).await);

    // the transaction fails naming r2; everything is rolled back, so no AbandonIncomplet
    let (device, step) = device_failure(&e);
    assert_eq!(device.as_str(), "r2");
    assert_eq!(step, "commit");
    // new session to r2: cancel-commit with the persist-id, then re-read
    let by_session = ops_per_session(bench.sim("r2"));
    let session_commit = by_session
        .iter()
        .find(|(_, o)| o == "commit-confirme")
        .map(|(s, _)| *s);
    let session_cancel = by_session
        .iter()
        .find(|(_, o)| o == "cancel-commit:persist-id")
        .map(|(s, _)| *s);
    assert!(
        session_commit.is_some() && session_cancel.is_some(),
        "{by_session:?}"
    );
    assert_ne!(
        session_commit, session_cancel,
        "annulation par une nouvelle session"
    );
    assert_eq!(
        text_of(bench.sim("r2"), "cancel-commit:persist-id", "persist-id"),
        Some(format!("nos-{}", txn.id()))
    );
    assert_all_to_copy(bench, &["r1", "r2"]);
    assert!(bench.sim("r2").confirmation_pending().is_none());
    assert_ends_unchanged(bench, txn.id(), &["r1", "r2"]);
    assert!(bench.locks.state().is_empty());
}

// exigence: BRIEF-TEST-6, NSO-TXN-ATOMIQUE-13, RFC6241-8.4.4.1-MUST-2
#[tokio::test]
async fn failure_outage_during_commit_reconnection_impossible() {
    let Some(ids) = parent_or_child("failure_outage_during_commit_reconnection_impossible") else {
        return;
    };
    let bench = Bench::create(
        ids,
        vec![
            Spec::new("r1", Kind::A),
            Spec::new("r2", Kind::A).with_failures(vec![failure_step(
                "commit",
                OperationStep::Applied,
                Effect::CutConnection,
            )]),
        ],
    )
    .await;
    bench.retain("r2", bench.condition_prepare("r1"));
    // a single connection to r2: the reconnection for the abandonment is refused
    bench.limit_connections("r2", 1);
    let txn = bench.transaction(&[
        ("r1", config_of("nouvelle-r1")),
        ("r2", config_of("nouvelle-r2")),
    ]);
    let ctx = bench.ctx();
    let options = bench.options();
    let plan = ok(txn.schedule(&ctx, &options), "plan");
    let e = failure(txn.apply(&ctx, &plan, &options).await);
    match &e {
        TxnError::IncompleteAbandon {
            transaction,
            devices,
            cause,
        } => {
            assert_eq!(*transaction, txn.id());
            assert_eq!(names_of(devices), ["r2"]);
            assert!(
                matches!(**cause, TxnError::DeviceFailure { .. }),
                "cause : {cause:?}"
            );
        }
        other => panic!("AbandonIncomplet attendue, obtenu {other:?}"),
    }
    assert_eq!(e.effect_on_device(), EffectOnDevice::Uncertain);
    // r2 remains "to resolve", r1 is back, nothing in the config store
    assert_eq!(bench.unfinished_names(), ["r2"]);
    assert!(bench.running("r1") == bench.departure());
    assert!(bench.commits_config().is_empty());
    assert!(bench.locks.state().is_empty());
    // the resume (r2 reachable again) returns it to its copy
    bench.render_reachable("r2");
    let report = ok(
        resume_transactions(&bench.ctx_new(), "alice", false).await,
        "reprise",
    );
    assert_eq!(
        issues(&report, txn.id()),
        [("r2".to_owned(), IssueResumption::WasCancelled)]
    );
    assert_resumed(bench, &["r1", "r2"]);
}

// exigence: BRIEF-TEST-6, NSO-TXN-ATOMIQUE-06
#[tokio::test]
async fn failure_outage_during_confirmation_not_applied() {
    let Some(ids) = parent_or_child("failure_outage_during_confirmation_not_applied") else {
        return;
    };
    let bench = Bench::create(
        ids,
        vec![
            Spec::new("r1", Kind::A),
            // r2's confirmation is cut on receipt (not applied)
            Spec::new("r2", Kind::A).with_failures(vec![
                ignore_first_commit(),
                failure_step("commit", OperationStep::Received, Effect::CutConnection),
            ]),
        ],
    )
    .await;
    let txn = bench.transaction(&[
        ("r1", config_of("nouvelle-r1")),
        ("r2", config_of("nouvelle-r2")),
    ]);
    let ctx = bench.ctx();
    let options = bench.options();
    let plan = ok(txn.schedule(&ctx, &options), "plan");
    let e = failure(txn.apply(&ctx, &plan, &options).await);
    // never an announced success; the error names r2
    assert_eq!(device_failure(&e).0.as_str(), "r2");
    // r2: reconnection and cancel-commit with the persist-id
    assert!(
        ops_of(bench.sim("r2"))
            .iter()
            .any(|o| o == "cancel-commit:persist-id"),
        "r2 : cancel-commit après la reconnexion"
    );
    // r1 (confirmed or not at the time of the failure) is restored to its copy
    assert_all_to_copy(bench, &["r1", "r2"]);
    assert!(bench.sim("r1").confirmation_pending().is_none());
    assert!(bench.sim("r2").confirmation_pending().is_none());
    assert_ends_unchanged(bench, txn.id(), &["r1", "r2"]);
}

// exigence: BRIEF-TEST-6, NSO-TXN-ATOMIQUE-13
#[tokio::test]
async fn failure_outage_during_confirmation_applied() {
    let Some(ids) = parent_or_child("failure_outage_during_confirmation_applied") else {
        return;
    };
    let bench = Bench::create(
        ids,
        vec![
            Spec::new("r1", Kind::A),
            // r2's confirmation is applied, the reply is lost
            Spec::new("r2", Kind::A).with_failures(vec![
                // the provisional commit consumes this "Apply" trigger: the next
                // failure does hit the confirmation (each trigger only looks at its own step)
                failure_step(
                    "commit",
                    OperationStep::Applied,
                    Effect::Timeout(Duration::ZERO),
                ),
                failure_step("commit", OperationStep::Applied, Effect::CutConnection),
            ]),
        ],
    )
    .await;
    let txn = bench.transaction(&[
        ("r1", config_of("nouvelle-r1")),
        ("r2", config_of("nouvelle-r2")),
    ]);
    let ctx = bench.ctx();
    let options = bench.options();
    let plan = ok(txn.schedule(&ctx, &options), "plan");
    // the re-read after reconnection shows the target config: the transaction succeeds
    let report = succeeded(txn.apply(&ctx, &plan, &options).await);
    let version = version_of(&report);
    assert_eq!(bench.commits_config().len(), 1);
    assert_eq!(bench.commits_config()[0].number_value, version);
    for name in ["r1", "r2"] {
        let desired = bench.tree(&config_of(&format!("nouvelle-{name}")));
        assert!(bench.running(name) == desired, "{name} : config voulue");
        assert!(bench.copy(name).tree == desired, "{name} : copie");
    }
    // r2 was re-read by a new session, without a new edit
    let by_session = ops_per_session(bench.sim("r2"));
    let first_one = by_session.first().map(|(s, _)| *s).unwrap_or_default();
    let reread_entry = by_session
        .iter()
        .any(|(s, o)| *s != first_one && o == "get-config:running");
    assert!(reread_entry, "relecture après reconnexion : {by_session:?}");
    assert_eq!(
        by_session
            .iter()
            .filter(|(_, o)| o == "edit-config:candidate")
            .count(),
        1,
        "aucune édition de plus"
    );
    assert!(bench.unfinished().is_empty());
    assert!(bench.locks.state().is_empty());
}

// exigence: BRIEF-TEST-6, NSO-TXN-ATOMIQUE-22
#[tokio::test]
async fn failure_device_silent_after_lock() {
    let Some(ids) = parent_or_child("failure_device_silent_after_lock") else {
        return;
    };
    let bench = Bench::create(
        ids,
        vec![
            Spec::new("r1", Kind::A),
            Spec::new("r2", Kind::A),
            Spec::new("r3", Kind::A).with_failures(vec![failure_step(
                "lock",
                OperationStep::Applied,
                Effect::Silent,
            )]),
        ],
    )
    .await;
    let settings = TransactionSettings {
        prepare_timeout: Duration::from_millis(500),
        ..TransactionSettings::default()
    };
    let txn = bench.transaction(&[
        ("r1", config_of("nouvelle-r1")),
        ("r2", config_of("nouvelle-r2")),
        ("r3", config_of("nouvelle-r3")),
    ]);
    let ctx = bench.ctx_with(settings);
    let options = bench.options();
    let plan = ok(txn.schedule(&ctx, &options), "plan");
    let e = failure(txn.apply(&ctx, &plan, &options).await);
    // the error comes after the timeout and names r3 and the timeout
    assert_eq!(device_failure(&e).0.as_str(), "r3");
    match &e {
        TxnError::DeviceFailure { source, .. } => match source.cause() {
            ConnectionError::TimeoutExceeded { duration, .. } => {
                assert_eq!(*duration, Duration::from_millis(500));
            }
            other => panic!("délai dépassé attendu, obtenu {other:?}"),
        },
        other => panic!("EchecEquipement attendue, obtenu {other:?}"),
    }
    for name in ["r1", "r2"] {
        let ops = ops_of(bench.sim(name));
        if !ops.is_empty() {
            verify_undone(name, &ops);
        }
    }
    assert_all_to_copy(bench, &["r1", "r2", "r3"]);
    assert!(bench.unfinished().is_empty());
    // r3: its session was closed, its lock is released
    assert!(bench.other_locked_client("r3").await);
}

// exigence: BRIEF-TEST-6, NSO-TXN-ATOMIQUE-22
#[tokio::test]
async fn failure_two_devices_cut() {
    let Some(ids) = parent_or_child("failure_two_devices_cut") else {
        return;
    };
    let outage = || {
        vec![failure_step(
            "commit",
            OperationStep::Applied,
            Effect::CutConnection,
        )]
    };
    let bench = Bench::create(
        ids,
        vec![
            Spec::new("r1", Kind::A).with_failures(outage()),
            Spec::new("r2", Kind::A).with_failures(outage()),
            Spec::new("r3", Kind::A),
        ],
    )
    .await;
    // r1 and r2 do not reconnect: their state is uncertain
    bench.limit_connections("r1", 1);
    bench.limit_connections("r2", 1);
    let txn = bench.transaction(&[
        ("r1", config_of("nouvelle-r1")),
        ("r2", config_of("nouvelle-r2")),
        ("r3", config_of("nouvelle-r3")),
    ]);
    let ctx = bench.ctx();
    let options = bench.options();
    let plan = ok(txn.schedule(&ctx, &options), "plan");
    let e = failure(txn.apply(&ctx, &plan, &options).await);
    match &e {
        TxnError::IncompleteAbandon {
            transaction,
            devices,
            cause,
        } => {
            assert_eq!(*transaction, txn.id());
            let mut list = names_of(devices);
            list.sort();
            assert_eq!(list, ["r1", "r2"], "l'erreur nomme les deux");
            assert!(
                matches!(**cause, TxnError::DeviceFailure { .. }),
                "cause : {cause:?}"
            );
        }
        other => panic!("AbandonIncomplet attendue, obtenu {other:?}"),
    }
    // r3 is undone; nothing in the config store; r1 and r2 remain to resolve
    assert!(bench.running("r3") == bench.departure());
    assert!(bench.commits_config().is_empty());
    assert_eq!(bench.unfinished_names(), ["r1", "r2"]);
    assert!(bench.unfinished().iter().all(|t| matches!(
        t.state,
        TransactionState::UncertainFailure | TransactionState::ModifiedFailure
    )));
    assert!(bench.locks.state().is_empty());
    // resume is always possible once the devices are reachable
    bench.render_reachable("r1");
    bench.render_reachable("r2");
    let report = ok(
        resume_transactions(&bench.ctx_new(), "alice", false).await,
        "reprise",
    );
    assert_eq!(
        issues(&report, txn.id()),
        [
            ("r1".to_owned(), IssueResumption::WasCancelled),
            ("r2".to_owned(), IssueResumption::WasCancelled)
        ]
    );
    assert_resumed(bench, &["r1", "r2", "r3"]);
}

// exigence: RFC6241-8.3.4.1-MUST-1, NSO-TXN-ATOMIQUE-21
#[tokio::test]
async fn failure_commit_refused_after_validate_ok() {
    let Some(ids) = parent_or_child("failure_commit_refused_after_validate_ok") else {
        return;
    };
    let bench = Bench::create(
        ids,
        vec![
            Spec::new("r1", Kind::A),
            Spec::new("r2", Kind::A)
                .with_failures(vec![failure_error_rpc("commit", TagError::OperationFailed)]),
        ],
    )
    .await;
    bench.retain("r2", bench.condition_prepare("r1"));
    let txn = bench.transaction(&[
        ("r1", config_of("nouvelle-r1")),
        ("r2", config_of("nouvelle-r2")),
    ]);
    let ctx = bench.ctx();
    let options = bench.options();
    let plan = ok(txn.schedule(&ctx, &options), "plan");
    let e = failure(txn.apply(&ctx, &plan, &options).await);
    let (device, step) = device_failure(&e);
    assert_eq!(device.as_str(), "r2");
    assert_eq!(step, "commit");
    assert_eq!(e.rpc_label(), Some("operation-failed"));
    assert_eq!(e.effect_on_device(), EffectOnDevice::Unchanged);
    // r2 validated then refused the commit: running did not move, candidate is abandoned
    let ops2 = ops_of(bench.sim("r2"));
    let validate = ops2.iter().position(|o| o == "validate:candidate");
    let commit = ops2.iter().position(|o| o == "commit-confirme");
    assert!(
        validate.is_some() && commit.is_some() && validate < commit,
        "{ops2:?}"
    );
    assert!(
        ops2[commit.unwrap_or_default()..]
            .iter()
            .any(|o| o == "discard-changes")
    );
    verify_undone("r1", &ops_of(bench.sim("r1")));
    assert_all_to_copy(bench, &["r1", "r2"]);
    assert_ends_unchanged(bench, txn.id(), &["r1", "r2"]);
}

// ---------------------------------------------------------------------------------------
// Abrupt stop and resume
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-TEST-6, RFC6241-8.4.1-MUST-1
#[tokio::test]
async fn failure_abrupt_stop_before_confirmation_then_resumption() {
    let Some(ids) = parent_or_child("failure_abrupt_stop_before_confirmation_then_resumption") else {
        return;
    };
    let (bench, id) = two_devices_interrupted(ids).await;
    // right after the stop: both devices have provisionally committed, nothing is confirmed
    assert!(bench.locks.state().is_empty(), "verrous fins rendus");
    assert_eq!(bench.unfinished_names(), ["r1", "r2"]);
    assert!(bench.commits_config().is_empty());
    for name in ["r1", "r2"] {
        assert!(bench.sim(name).confirmation_pending().is_some());
        assert!(bench.running(name) == bench.tree(&config_of(&format!("nouvelle-{name}"))));
    }
    // a new context on the same store: the resume brings everything back to the copy
    let report = ok(
        resume_transactions(&bench.ctx_new(), "alice", false).await,
        "reprise",
    );
    assert_eq!(report.transactions.len(), 1);
    assert_eq!(
        issues(&report, id),
        [
            ("r1".to_owned(), IssueResumption::WasCancelled),
            ("r2".to_owned(), IssueResumption::WasCancelled)
        ]
    );
    let t = &report.transactions[0];
    assert_eq!(t.reason, "reprise : retour à la copie");
    assert_eq!(t.closures.len(), 2);
    assert!(report.waiting.is_empty() && report.manual_changes.is_empty());
    assert_eq!(
        resumption_closures(bench, id),
        [
            ("r1".to_owned(), "reprise : retour à la copie".to_owned()),
            ("r2".to_owned(), "reprise : retour à la copie".to_owned())
        ]
    );
    assert_resumed(bench, &["r1", "r2"]);
    // the copy and the devices agree
    for name in ["r1", "r2"] {
        let eq = present(
            ok(
                Inventory::on(&bench.store).obtain(&bench.id(name)),
                "obtenir",
            ),
            "équipement",
        );
        let drifts = ok(
            verify_drifts(&bench.connector, &eq, None, &bench.schema, &bench.store).await,
            "vérification des écarts",
        );
        assert!(drifts.in_phase(), "{name} : en phase");
    }
}

// exigence: BRIEF-TEST-6, NSO-TXN-ATOMIQUE-09
#[tokio::test]
async fn failure_abrupt_stop_before_final_commit_then_resumption() {
    let Some(ids) = parent_or_child("failure_abrupt_stop_before_final_commit_then_resumption") else {
        return;
    };
    // the confirmations are applied, but their replies never arrive: the server dies
    // before being able to write the final commit
    let late = || {
        vec![
            // the provisional commit consumes this "BeforeReply" trigger: the next
            // failure does hit the confirmation
            failure_step(
                "commit",
                OperationStep::BeforeResponse,
                Effect::Timeout(Duration::ZERO),
            ),
            failure_step("commit", OperationStep::BeforeResponse, Effect::Silent),
        ]
    };
    let bench = Bench::create(
        ids,
        vec![
            Spec::new("r1", Kind::A).with_failures(late()),
            Spec::new("r2", Kind::A).with_failures(late()),
        ],
    )
    .await;
    let received_items = condition_confirmation_received(bench, &["r1", "r2"]);
    let applied_all: Condition = {
        let (s1, s2) = (bench.sim("r1"), bench.sim("r2"));
        Arc::new(move || {
            received_items()
                && s1.confirmation_pending().is_none()
                && s2.confirmation_pending().is_none()
        })
    };
    let id = abrupt_stop(
        bench,
        &["r1", "r2"],
        TransactionSettings::default(),
        applied_all,
    )
    .await;
    // both devices have the target config, the copy does not: no invented success
    assert!(bench.commits_config().is_empty());
    for name in ["r1", "r2"] {
        assert!(bench.running(name) == bench.tree(&config_of(&format!("nouvelle-{name}"))));
        assert!(bench.copy(name).tree == bench.departure());
    }
    assert_eq!(bench.unfinished_names(), ["r1", "r2"]);
    // "return to the copy" rule: restore_copy, never complete the transaction
    let report = ok(
        resume_transactions(&bench.ctx_new(), "alice", false).await,
        "reprise",
    );
    assert_eq!(
        issues(&report, id),
        [
            ("r1".to_owned(), IssueResumption::Restored),
            ("r2".to_owned(), IssueResumption::Restored)
        ]
    );
    assert_eq!(resumption_closures(bench, id).len(), 2);
    assert_resumed(bench, &["r1", "r2"]);
}

// exigence: BRIEF-TEST-6, NSO-TXN-ATOMIQUE-13
#[tokio::test]
async fn failure_future_abandoned_guard_drop() {
    let Some(ids) = parent_or_child("failure_future_abandoned_guard_drop") else {
        return;
    };
    let bench = Bench::create(
        ids,
        vec![
            Spec::new("r1", Kind::A),
            // r2's provisional commit remains unanswered: the future is abandoned at that instant
            Spec::new("r2", Kind::A).with_failures(vec![failure_step(
                "commit",
                OperationStep::Received,
                Effect::Silent,
            )]),
        ],
    )
    .await;
    let (capture, guard) = install_capture();
    let received: Condition = {
        let (s1, s2) = (bench.sim("r1"), bench.sim("r2"));
        Arc::new(move || {
            ops_of(s1).iter().any(|o| o == "commit-confirme")
                && ops_of(s2).iter().any(|o| o == "commit-confirme")
        })
    };
    let id = abrupt_stop(bench, &["r1", "r2"], TransactionSettings::default(), received).await;
    drop(guard);
    // fine-grained locks released, ERROR event of uncertain effect, markers still open, nothing in config
    assert!(
        bench.locks.state().is_empty(),
        "verrous fins rendus au drop"
    );
    let errors: Vec<SeenEvent> = capture
        .events()
        .into_iter()
        .filter(|e| {
            e.level == tracing::Level::ERROR
                && e.fields
                    .get("effet")
                    .is_some_and(|v| v.contains("incertain"))
        })
        .collect();
    assert!(!errors.is_empty(), "événement ERROR avec effet=incertain");
    assert_eq!(bench.unfinished_names(), ["r1", "r2"]);
    assert!(bench.commits_config().is_empty());
    // resume is still possible
    let report = ok(
        resume_transactions(&bench.ctx_new(), "alice", false).await,
        "reprise",
    );
    let issues = issues(&report, id);
    assert_eq!(
        issues,
        [
            ("r1".to_owned(), IssueResumption::WasCancelled),
            ("r2".to_owned(), IssueResumption::AlreadyCopied)
        ]
    );
    assert_resumed(bench, &["r1", "r2"]);
}

// exigence: BRIEF-TEST-6, NSO-TXN-HORSBANDE-01
#[tokio::test]
async fn failure_resumption_device_unreachable_remains_to_resolve() {
    let Some(ids) = parent_or_child("failure_resumption_device_unreachable_remains_to_resolve")
    else {
        return;
    };
    let (bench, id) = two_devices_interrupted(ids).await;
    // on resume, r2 is powered off
    bench.limit_connections("r2", 0);
    let report = ok(
        resume_transactions(&bench.ctx_new(), "alice", false).await,
        "la reprise ne rend pas d'erreur pour un équipement injoignable",
    );
    assert_eq!(
        issues(&report, id),
        [
            ("r1".to_owned(), IssueResumption::WasCancelled),
            ("r2".to_owned(), IssueResumption::ToResolve)
        ]
    );
    // r1 is restored and closed; r2 remains "to resolve", with nothing written for it
    assert_eq!(
        resumption_closures(bench, id),
        [("r1".to_owned(), "reprise : retour à la copie".to_owned())]
    );
    assert_eq!(bench.unfinished_names(), ["r2"]);
    assert!(bench.running("r1") == bench.departure());
    // a new apply on r2 is refused
    let txn = bench.transaction(&[("r2", config_of("autre"))]);
    let plan = ok(txn.schedule(&bench.ctx(), &bench.options()), "plan");
    let e = failure(txn.apply(&bench.ctx(), &plan, &bench.options()).await);
    match &e {
        TxnError::UnfinishedTransaction {
            device,
            transaction,
            ..
        } => {
            assert_eq!(device.as_str(), "r2");
            assert_eq!(*transaction, id);
        }
        other => panic!("TransactionInachevee attendue, obtenu {other:?}"),
    }
    // r2 reachable again: the resume resolves it
    bench.render_reachable("r2");
    let report = ok(
        resume_transactions(&bench.ctx_new(), "alice", false).await,
        "seconde reprise",
    );
    assert_eq!(
        issues(&report, id),
        [("r2".to_owned(), IssueResumption::WasCancelled)]
    );
    assert_resumed(bench, &["r1", "r2"]);
}

// exigence: BRIEF-TEST-6
#[tokio::test]
async fn failure_resumption_idempotent() {
    let Some(ids) = parent_or_child("failure_resumption_idempotent") else {
        return;
    };
    // zero open transactions: no message, no connection, no commit
    let empty = Bench::create(ids.clone(), specs_a(2)).await;
    let prior = empty.last_commit();
    let report = ok(
        resume_transactions(&empty.ctx_new(), "alice", false).await,
        "reprise à vide",
    );
    assert!(report.transactions.is_empty() && report.waiting.is_empty());
    assert!(empty.no_message());
    assert_eq!(empty.openings(), 0);
    assert_eq!(empty.last_commit(), prior);

    // after a real resume, the second one does nothing
    let (bench, id) = two_devices_interrupted(ids).await;
    let first_one = ok(
        resume_transactions(&bench.ctx_new(), "alice", false).await,
        "première reprise",
    );
    assert_eq!(first_one.transactions.len(), 1);
    assert_eq!(first_one.transactions[0].id, id);
    for name in ["r1", "r2"] {
        bench.sim(name).clear_log();
    }
    let prior = bench.last_commit();
    let openings = bench.openings();
    let second = ok(
        resume_transactions(&bench.ctx_new(), "alice", false).await,
        "seconde reprise",
    );
    assert!(second.transactions.is_empty() && second.waiting.is_empty());
    assert!(bench.no_message());
    assert_eq!(bench.openings(), openings);
    assert_eq!(bench.last_commit(), prior);
    assert_resumed(bench, &["r1", "r2"]);
}

// exigence: BRIEF-TEST-6, NSO-TXN-HORSBANDE-03, NSO-TXN-ATOMIQUE-09
#[tokio::test]
async fn failure_manual_change_refused_then_overwrite() {
    let Some(ids) = parent_or_child("failure_manual_change_refused_then_overwrite") else {
        return;
    };
    let (bench, id) = two_devices_interrupted(ids).await;
    // r1 reverts on its own (confirmed-commit timer), then someone modifies it by hand
    bench.sim("r1").advance(Duration::from_secs(3600));
    for ds in [Datastore::Running, Datastore::Candidate] {
        bench.sim("r1").replace_config(ds, config_of("manuelle"));
    }
    let report = ok(
        resume_transactions(&bench.ctx_new(), "alice", false).await,
        "reprise",
    );
    // the resume refuses to overwrite the manual change: r1 remains to resolve, the difference is given
    assert_eq!(
        issues(&report, id),
        [
            ("r1".to_owned(), IssueResumption::ToResolve),
            ("r2".to_owned(), IssueResumption::WasCancelled)
        ]
    );
    assert_eq!(report.manual_changes.len(), 1);
    let (transaction, device, difference) = &report.manual_changes[0];
    assert_eq!(*transaction, id);
    assert_eq!(device.as_str(), "r1");
    assert!(!difference.changes().is_empty());
    assert!(
        bench.running("r1") == bench.tree(&config_of("manuelle")),
        "rien écrasé"
    );
    assert_eq!(bench.unfinished_names(), ["r1"]);
    assert!(bench.commits_config().is_empty());
    // with the explicit option, revert to the copy
    let report = ok(
        resume_transactions(&bench.ctx_new(), "alice", true).await,
        "reprise avec --ecraser",
    );
    assert_eq!(
        issues(&report, id),
        [("r1".to_owned(), IssueResumption::Restored)]
    );
    assert!(report.manual_changes.is_empty());
    assert_resumed(bench, &["r1", "r2"]);
}

// ---------------------------------------------------------------------------------------
// Store refused at final commit
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-TEST-6, NSO-TXN-ATOMIQUE-21
#[tokio::test]
async fn failure_disk_full_not_testable() {
    // exigence-na: BRIEF-TEST-6 full disk, no injection point in M3 (deferred)
    let Some(ids) = parent_or_child("failure_disk_full_not_testable") else {
        return;
    };
    let bench = Bench::create(
        ids,
        vec![
            Spec::new("r1", Kind::A),
            // r2's confirmation drags on: time to write elsewhere in r1's copy
            Spec::new("r2", Kind::A).with_failures(vec![
                ignore_first_commit(),
                failure_step(
                    "commit",
                    OperationStep::Received,
                    Effect::Timeout(Duration::from_millis(400)),
                ),
            ]),
        ],
    )
    .await;
    let txn = bench.transaction(&[
        ("r1", config_of("nouvelle-r1")),
        ("r2", config_of("nouvelle-r2")),
    ]);
    let ctx = bench.ctx();
    let options = bench.options();
    let plan = ok(txn.schedule(&ctx, &options), "plan");
    let sim2 = bench.sim("r2");
    let write_elsewhere = async {
        let condition: Condition =
            Arc::new(move || ops_of(sim2).iter().any(|o| o == "commit-confirmation"));
        wait(&condition).await;
        let copy = bench.copy("r1");
        let concurrent = bench.tree(&config_of("concurrent"));
        let difference = ok(diff(&copy.tree, &concurrent), "différence");
        ok(
            bench.store.validate_commit(NewCommit {
                author: "bob".to_owned(),
                message: "concurrent".to_owned(),
                timestamp: Timestamp(DEPARTURE_MS + 700_000),
                changes: vec![DeviceChange::Config {
                    device: bench.id("r1"),
                    base: Some(copy.version),
                    difference,
                }],
            }),
            "écriture concurrente",
        );
    };
    let (outcome, ()) = tokio::join!(txn.apply(&ctx, &plan, &options), write_elsewhere);
    let e = failure(outcome);
    // the store refuses (stale base): certain refusal, so restore then Storage; never a success
    assert!(
        matches!(&e, TxnError::Storage(StorageError::BaseObsolete { .. })),
        "Stockage(BaseObsolete) attendue, obtenu {e:?}"
    );
    // the devices are restored to their copy
    assert!(bench.running("r2") == bench.departure());
    assert!(bench.copy("r2").tree == bench.departure());
    assert!(
        bench.running("r1") == bench.copy("r1").tree,
        "r1 est ramené à sa copie"
    );
    // only the concurrent write is in the config store
    let commits = bench.commits_config();
    assert_eq!(commits.len(), 1);
    assert_eq!(commits[0].author, "bob");
    assert_ends_unchanged(bench, txn.id(), &["r1", "r2"]);
    assert!(bench.sim("r1").confirmation_pending().is_none());
    assert!(bench.locks.state().is_empty());
}

// exigence: BRIEF-TEST-6, NSO-TXN-ATOMIQUE-09
#[tokio::test]
async fn failure_copy_not_recorded_then_resumption() {
    let Some(ids) = parent_or_child("failure_copy_not_recorded_then_resumption") else {
        return;
    };
    let bench = Bench::create(
        ids,
        vec![
            Spec::new("r1", Kind::A),
            Spec::new("r2", Kind::A).with_failures(vec![
                ignore_first_commit(),
                failure_step(
                    "commit",
                    OperationStep::Received,
                    Effect::Timeout(Duration::from_millis(400)),
                ),
            ]),
        ],
    )
    .await;
    let txn = bench.transaction(&[
        ("r1", config_of("nouvelle-r1")),
        ("r2", config_of("nouvelle-r2")),
    ]);
    let ctx = bench.ctx();
    let options = bench.options();
    let plan = ok(txn.schedule(&ctx, &options), "plan");
    let sim2 = bench.sim("r2");
    // while r2's confirmation drags on, the store becomes unavailable for this thread
    let block_the_store = async {
        let condition: Condition =
            Arc::new(move || ops_of(sim2).iter().any(|o| o == "commit-confirmation"));
        wait(&condition).await;
        BLOQUEUR.with(|b| *b.borrow_mut() = bench.store.writing().ok());
    };
    let (outcome, ()) = tokio::join!(txn.apply(&ctx, &plan, &options), block_the_store);
    BLOQUEUR.with(|b| drop(b.borrow_mut().take()));
    let e = failure(outcome);
    // the copy may have been written: engine error, devices left as they are, never a success
    assert!(matches!(e, TxnError::UnrecordedCopy { .. }), "{e:?}");
    assert!(!e.copy_certainly_unchanged());
    for name in ["r1", "r2"] {
        assert!(
            bench.running(name) == bench.tree(&config_of(&format!("nouvelle-{name}"))),
            "{name} : laissé tel quel"
        );
        assert!(
            bench.copy(name).tree == bench.departure(),
            "{name} : copie inchangée"
        );
    }
    assert!(bench.commits_config().is_empty());
    assert_eq!(
        bench.unfinished_names(),
        ["r1", "r2"],
        "les deux restent à résoudre"
    );
    // remedy: the resume returns to the copy (the re-read is the target: not a manual change)
    let report = ok(
        resume_transactions(&bench.ctx_new(), "alice", false).await,
        "reprise",
    );
    assert_eq!(
        issues(&report, txn.id()),
        [
            ("r1".to_owned(), IssueResumption::Restored),
            ("r2".to_owned(), IssueResumption::Restored)
        ]
    );
    assert!(report.manual_changes.is_empty());
    assert_resumed(bench, &["r1", "r2"]);
}

// ---------------------------------------------------------------------------------------
// Concurrent access
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-TEST-6, NSO-TXN-CONCURRENCE-02
#[tokio::test]
async fn failure_concurrent_access_twenty_transactions_five_devices() {
    let Some(ids) = parent_or_child("failure_concurrent_access_twenty_transactions_five_devices")
    else {
        return;
    };
    let bench = Bench::create(ids, specs_a(5)).await;
    let names: Vec<String> = (1..=5).map(|i| format!("r{i}")).collect();
    // 20 sets of 1 to 3 devices, overlapping
    let sets: Vec<Vec<usize>> = (0..20)
        .map(|k| {
            let size = 1 + k % 3;
            let start = (k * 2) % 5;
            let mut e: Vec<usize> = (0..size).map(|i| (start + i) % 5).collect();
            e.sort();
            e.dedup();
            e
        })
        .collect();
    let results = launch_concurrent(bench, &names, &sets).await;
    assert_eq!(results.len(), 20);
    let succeeded_items = results.iter().filter(|(_, r)| r.is_ok()).count();
    assert!(succeeded_items >= 1, "au moins une transaction passe");
    let verdict = verify_concurrent(bench, &names, &sets, &results);
    assert!(verdict.is_ok(), "{verdict:?}");
}
