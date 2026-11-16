//! Failures (WP325T): transaction annexes (`nos-txn`). Network cut, silent device, abrupt stop,
//! abandoned future: the final commit did not happen, so **no** annex is written, neither in a
//! configuration commit nor in a tracking marker, and the configuration remains that of the
//! copy. Two concurrent transactions on the same annex key: the final value is whole.
//!
//! Setup: that of WP216T, reduced to type A devices. The simulator's failure triggers
//! only look at their own step and are consumed at the first pass: to target the
//! confirmation (2nd `commit`), a first trigger consumes the provisional commit.

use nos_txn::transaction::{
    IssueResumption, TransactionSettings, resume_transactions, multiple_unfinished_transactions,
};

use std::collections::BTreeMap;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nos_connect::errors::ConnectionError;
use nos_connect::netconf_client::{
    Capabilities, ClientNetconf, Connector, NetconfConnector, ExchangeObserver,
};
use nos_connect::netconf_transport::SshTarget;
use nos_connect::profile::{DeviceProfile, EffectiveSettings};
use nos_data::tree::DataTree;
use nos_data::codec_xml::{DecodingOptions, decoder_xml};
use nos_devices::inventory::{Device, Inventory, CredentialsSource};
use nos_devices::sync::sync_from;
use nos_store::history_log::{LogFilter, CommitSummary};
use nos_store::engine::{ConfigStored, Timestamp, DeviceId, Store, CommitNumber};
use nos_testkit::sim_behaviors::{Trigger, Effect, OperationStep, Failure, Repetition};
use nos_testkit::sim_netconf::{
    Authentication as AuthSim, ConfigSimulator, ModuleYang, SimulatorHandle, Direction, Simulator,
};
use nos_testkit::sim_store::{Datastore, NS_NETCONF_BASE, NodeXml, LightSchema};
use nos_txn::errors::TxnError;
use nos_txn::plan::ModificationTarget;
use nos_txn::tracked::IdTransaction;
use nos_txn::transaction::{
    TransactionContext, DeviceProvider, Clock, OptionsTransaction, TransactionReport,
    TransactionResult, Transaction,
};
use nos_txn::locks::LockManager;
use nos_yang::context::{ContextBuilder, YangContext, FormatSource};

const NS: &str = "urn:nos:wp325t";
const MODULE_NAME: &str = "nos-wp325t";
const VAR_USER: &str = "NOS_WP325T_UTILISATEUR";
const VAR_PASSWORD: &str = "NOS_WP325T_MOT_DE_PASSE";
const VAR_CHILD: &str = "NOS_WP325T_ENFANT";
const LIGHT_SCHEMA: &str =
    "lists:\n  - path: /{urn:nos:wp325t}conf/{urn:nos:wp325t}interface\n    keys: [nom]\n";
const DEPARTURE_MS: u64 = 1_700_000_000_000;
const MODULE_YANG: &str = r#"module nos-wp325t {
  yang-version 1.1;
  namespace "urn:nos:wp325t";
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

/// Desired configuration: the description of `eth0` changes.
fn config_of(description: &str) -> NodeXml {
    data(vec![conf(
        "routeur",
        &[("eth0", description, 1500), ("eth1", "fibre", 1500)],
    )])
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

/// Test clock: each read advances it by one second (commit times strictly increasing).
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
    profile: DeviceProfile,
}

impl DeviceProvider for BenchProvider {
    fn schema(&self, _device: &Device) -> Result<Arc<YangContext>, TxnError> {
        Ok(Arc::clone(&self.schema))
    }

    fn settings(&self, device: &Device) -> Result<EffectiveSettings, TxnError> {
        match Capabilities::from_uris(&device.capabilities) {
            Ok(c) => self.profile.effective_settings(&c).map_err(|_| {
                TxnError::DeviceNotSynchronized {
                    device: device.id.clone(),
                }
            }),
            Err(_) => Err(TxnError::DeviceNotSynchronized {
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

/// Testbed connector: a real session (simulator) per device, plus test commands:
/// count the connections, hold a connection until a condition.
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
            wait(&condition).await;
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
// Testbed: simulators, store, inventory (type A devices: `candidate`, confirmed commit 1.1,
// `validate`)
// ---------------------------------------------------------------------------------------

const PROFILE: &str = "p-candidate-valide";

fn profile_yaml() -> String {
    format!(
        "name: {PROFILE}\nbrand: test\nmodel: simulateur\nfamily: test\nsupport_level: simulateur\n\
         recognition:\n  - \"urn:ietf:params:netconf:base:1.0\"\n\
         modules:\n  source: get-schema\n  departure: [\"{MODULE_NAME}\"]\n\
         target_datastore: candidate\nacquire_lock: true\nvalidate_before_commit: true\n\
         read_filters:\n  - '<conf xmlns=\"{NS}\"/>'\n\
         timeouts:\n  connection_s: 10\n  response_s: 30\n"
    )
}

/// A simulated device to create.
struct Spec {
    name: String,
    outages: Vec<Failure>,
}

impl Spec {
    fn new(name: &str) -> Spec {
        Spec {
            name: name.to_owned(),
            outages: Vec::new(),
        }
    }

    fn with_failures(mut self, outages: Vec<Failure>) -> Spec {
        self.outages = outages;
        self
    }
}

/// `r1`, `r2`... without failure.
fn specs(n: usize) -> Vec<Spec> {
    (1..=n).map(|i| Spec::new(&format!("r{i}"))).collect()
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
    cfg.behaviors.outages = spec.outages.clone();
    ok(Simulator::start(cfg).await, "démarrage du simulateur")
}

/// A failure at a specific step, only once. The trigger only looks at **its** step and is
/// consumed at the first pass.
fn failing_step(operation: &str, step: OperationStep, effect: Effect) -> Failure {
    Failure {
        trigger: Trigger::Step {
            operation: operation.to_owned(),
            step,
        },
        effect,
        repetition: Repetition::Once,
    }
}

/// The store as seen by the test: last commit number and configuration commits written since the start of the testbed.
struct Bench {
    sims: BTreeMap<String, SimulatorHandle>,
    store: Store,
    schema: Arc<YangContext>,
    connector: BenchConnector,
    provider: BenchProvider,
    locks: LockManager,
    clock: TestClock,
    base: CommitNumber,
}

impl Bench {
    /// Starts the simulators, declares the devices and synchronizes them.
    async fn create(ids: Credentials, specs: Vec<Spec>) -> &'static Bench {
        let store = ok(Store::in_memory(), "magasin");
        let schema = schema();
        let profile = ok(DeviceProfile::from_yaml(&profile_yaml()), "profil");
        let profile_names = vec![PROFILE.to_owned()];
        let mut sims = BTreeMap::new();
        let mut by_port = BTreeMap::new();
        for spec in &specs {
            let sim = start_sim(&ids, spec).await;
            let port = sim.address().port();
            by_port.insert(port, NetconfConnector::per_profile(profile.clone()));
            let eq = ok(
                Device::new(
                    &spec.name,
                    "127.0.0.1",
                    PROFILE,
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
            sims.insert(spec.name.clone(), sim);
        }
        let connector = BenchConnector {
            by_port,
            openings: AtomicUsize::new(0),
            retained_items: Mutex::new(BTreeMap::new()),
        };
        for (i, spec) in specs.iter().enumerate() {
            let id = ok(DeviceId::new(&spec.name), "identifiant");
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
            connector,
            provider: BenchProvider { schema, profile },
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

    fn tree(&self, root: &NodeXml) -> DataTree {
        tree_of(&self.schema, root)
    }

    /// Transaction that changes one description per device (complete desired configuration), with
    /// annexes (`Some`: written, `None`: removed).
    fn transaction(
        &self,
        requested: &[(&str, NodeXml)],
        annexes: &[(&str, Option<&[u8]>)],
    ) -> Transaction {
        let mut t = Transaction::new_value();
        for (name, desired) in requested {
            ok(
                t.modify(self.id(name), ModificationTarget::Wanted(self.tree(desired))),
                "modifier",
            );
        }
        for (key, bytes) in annexes {
            match bytes {
                Some(o) => t.write_annex(key, o.to_vec()),
                None => t.remove_annex(key),
            }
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

    /// Commits written since the start of the testbed, from the oldest to the most recent.
    fn commits(&self) -> Vec<CommitSummary> {
        let mut commits: Vec<CommitSummary> =
            ok(self.store.log(&LogFilter::default()), "journal")
                .into_iter()
                .filter(|c| c.number_value > self.base)
                .collect();
        commits.reverse();
        commits
    }

    /// **Configuration** commits written since the start of the testbed (those that touch a device).
    fn commits_config(&self) -> Vec<CommitSummary> {
        self.commits()
            .into_iter()
            .filter(|c| !c.devices.is_empty())
            .collect()
    }

    /// Annex read from the store.
    fn annex(&self, key: &str) -> Option<Vec<u8>> {
        ok(self.store.read_annex(key), "lecture de l'annexe")
    }

    fn retain(&self, name: &str, condition: Condition) {
        let port = self.sim(name).address().port();
        if let Ok(mut g) = self.connector.retained_items.lock() {
            g.insert(port, condition);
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

    /// No annex in the store (all keys combined).
    fn no_annex(&self) -> bool {
        ok(self.store.annex_keys(""), "clés des annexes").is_empty()
    }

    /// Number of configuration commits written (at most one: the final commit) and their annexes.
    fn commit_annexes(&self, number_value: CommitNumber) -> Vec<nos_store::format::RecordedAnnex> {
        present(
            ok(
                self.store.commit_annexes(number_value, &self.schema),
                "annexes du commit",
            ),
            "commit présent",
        )
    }
}

// ---------------------------------------------------------------------------------------
// Simulator journal: what each device has received
// ---------------------------------------------------------------------------------------

/// Name of the operation of a received message, with its datastore: `hello`, `lock:candidate`,
/// `get-config:running`, `edit-config:candidate`, `validate:candidate`, `commit-confirmed`, etc.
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

/// Final state of a transaction that failed cleanly: all devices and all copies
/// are at their starting configuration, the store has no additional configuration commit and **no
/// annex**.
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
    assert!(bench.no_annex(), "aucune annexe ne doit être écrite");
}

/// Trial annex: never written if the transaction does not complete.
const KEY: &str = "services.memoire";
const BYTES: &[u8] = b"memoire-de-service";

/// No commit written since the start of the testbed (tracking markers included) carries an annex.
fn assert_none_annex_in_commits(bench: &Bench) {
    assert!(bench.no_annex(), "aucune annexe dans le magasin");
    assert_eq!(bench.annex(KEY), None);
    for commit in bench.commits() {
        assert!(
            bench.commit_annexes(commit.number_value).is_empty(),
            "le commit {} (marqueur ou config) ne doit porter aucune annexe",
            commit.number_value
        );
    }
}

fn requested_of<'a>(names: &[&'a str]) -> Vec<(&'a str, NodeXml)> {
    names.iter()
        .map(|n| (*n, config_of(&format!("nouvelle-{n}"))))
        .collect()
}

/// The device received a confirmation (`commit` with `persist-id`).
fn condition_confirmation_received(bench: &'static Bench, names: &[&str]) -> Condition {
    let sims: Vec<&'static SimulatorHandle> = names.iter().map(|n| bench.sim(n)).collect();
    Arc::new(move || {
        sims.iter()
            .all(|s| ops_of(s).iter().any(|o| o == "commit-confirmation"))
    })
}

/// Launches the transaction (with the trial annex) in a task, waits for the condition, then abandons it
/// abruptly (without a clean end: the future is destroyed at its wait point, like a process
/// dying). Returns the identifier of the transaction.
async fn abrupt_stop(bench: &'static Bench, names: &[&str], condition: Condition) -> IdTransaction {
    let txn = bench.transaction(&requested_of(names), &[(KEY, Some(BYTES))]);
    let id = txn.id();
    let options = bench.options();
    let plan = ok(txn.schedule(&bench.ctx(), &options), "plan");
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async move {
            let task = tokio::task::spawn_local(async move {
                let ctx = bench.ctx();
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

/// Devices still "to resolve" (start marker without end), sorted.
fn unfinished_names(bench: &Bench) -> Vec<String> {
    let mut names: Vec<String> = ok(
        multiple_unfinished_transactions(&bench.store),
        "transactions inachevées",
    )
    .iter()
    .map(|t| t.device.as_str().to_owned())
    .collect();
    names.sort();
    names.dedup();
    names
}

// ---------------------------------------------------------------------------------------
// Cuts and silences during the transaction
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-TEST-6
#[tokio::test]
async fn failure_outage_network_during_commit_no_annex() {
    let Some(ids) = parent_or_child("failure_outage_network_during_commit_no_annex") else {
        return;
    };
    let bench = Bench::create(
        ids,
        vec![
            Spec::new("r1"),
            // the provisional commit of r2 is applied, the response never arrives
            Spec::new("r2").with_failures(vec![failing_step(
                "commit",
                OperationStep::Applied,
                Effect::CutConnection,
            )]),
        ],
    )
    .await;
    bench.retain("r2", bench.condition_prepare("r1"));
    let txn = bench.transaction(&requested_of(&["r1", "r2"]), &[(KEY, Some(BYTES))]);
    let ctx = bench.ctx();
    let options = bench.options();
    let plan = ok(txn.schedule(&ctx, &options), "plan");
    assert_eq!(plan.annexes(), [(KEY.to_owned(), Some(BYTES.len()))]);
    let e = failure(txn.apply(&ctx, &plan, &options).await);
    assert!(matches!(e, TxnError::DeviceFailure { .. }), "{e:?}");
    // abandon: everything is back, the copy is the earlier one, no annex anywhere
    assert_all_to_copy(bench, &["r1", "r2"]);
    assert!(bench.sim("r2").confirmation_pending().is_none());
    assert_none_annex_in_commits(bench);
    assert!(bench.locks.state().is_empty());
}

// exigence: NSO-TXN-ATOMIQUE-22
#[tokio::test]
async fn failure_device_silent_no_annex() {
    let Some(ids) = parent_or_child("failure_device_silent_no_annex") else {
        return;
    };
    let bench = Bench::create(
        ids,
        vec![
            Spec::new("r1"),
            Spec::new("r2"),
            Spec::new("r3").with_failures(vec![failing_step(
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
    let txn = bench.transaction(&requested_of(&["r1", "r2", "r3"]), &[(KEY, Some(BYTES))]);
    let ctx = bench.ctx().with_settings(settings);
    let options = bench.options();
    let plan = ok(txn.schedule(&ctx, &options), "plan");
    let e = failure(txn.apply(&ctx, &plan, &options).await);
    match &e {
        TxnError::DeviceFailure {
            device, source, ..
        } => {
            assert_eq!(device.as_str(), "r3");
            assert!(
                matches!(source.cause(), ConnectionError::TimeoutExceeded { duration, .. }
                    if *duration == Duration::from_millis(500)),
                "{source:?}"
            );
        }
        other => panic!("EchecEquipement attendue, obtenu {other:?}"),
    }
    assert_all_to_copy(bench, &["r1", "r2", "r3"]);
    assert_none_annex_in_commits(bench);
    assert!(bench.locks.state().is_empty());
}

// ---------------------------------------------------------------------------------------
// Abrupt stop and abandoned future
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-TEST-6
#[tokio::test]
async fn failure_abrupt_stop_before_final_commit_no_annex() {
    let Some(ids) = parent_or_child("failure_abrupt_stop_before_final_commit_no_annex") else {
        return;
    };
    // the confirmations are applied, but their responses never arrive: the server dies
    // before it could write the final commit (the first trigger consumes the provisional commit,
    // the second hits the confirmation)
    let late = || {
        vec![
            failing_step(
                "commit",
                OperationStep::BeforeResponse,
                Effect::Timeout(Duration::ZERO),
            ),
            failing_step("commit", OperationStep::BeforeResponse, Effect::Silent),
        ]
    };
    let bench = Bench::create(
        ids,
        vec![
            Spec::new("r1").with_failures(late()),
            Spec::new("r2").with_failures(late()),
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
    let id = abrupt_stop(bench, &["r1", "r2"], applied_all).await;
    // both devices have the desired configuration, the copy does not: no final commit, so
    // no annex
    assert!(bench.commits_config().is_empty());
    assert_none_annex_in_commits(bench);
    for name in ["r1", "r2"] {
        assert!(bench.running(name) == bench.tree(&config_of(&format!("nouvelle-{name}"))));
        assert!(bench.copy(name).tree == bench.departure());
    }
    assert_eq!(unfinished_names(bench), ["r1", "r2"]);
    // "return to the copy" rule: the resume restores, never finishes the transaction
    let ctx = TransactionContext::new(
        &bench.store,
        &bench.connector,
        leak(LockManager::new()),
        &bench.provider,
        &bench.clock,
    );
    let report = ok(
        resume_transactions(&ctx, "alice", false).await,
        "reprise",
    );
    let issues: Vec<(String, IssueResumption)> = report
        .transactions
        .iter()
        .filter(|t| t.id == id)
        .flat_map(|t| {
            t.devices
                .iter()
                .map(|(e, i)| (e.as_str().to_owned(), *i))
        })
        .collect();
    assert_eq!(
        issues,
        [
            ("r1".to_owned(), IssueResumption::Restored),
            ("r2".to_owned(), IssueResumption::Restored)
        ]
    );
    for name in ["r1", "r2"] {
        assert!(
            bench.running(name) == bench.departure(),
            "{name} : revenu à la copie"
        );
        assert!(
            bench.copy(name).tree == bench.departure(),
            "{name} : copie inchangée"
        );
    }
    assert!(unfinished_names(bench).is_empty(), "marqueurs clos");
    assert!(bench.commits_config().is_empty());
    assert_none_annex_in_commits(bench);
}

// exigence: BRIEF-TEST-6
#[tokio::test]
async fn failure_future_abandoned_guard_drop_no_annex() {
    let Some(ids) = parent_or_child("failure_future_abandoned_guard_drop_no_annex") else {
        return;
    };
    let bench = Bench::create(
        ids,
        vec![
            Spec::new("r1"),
            // the provisional commit of r2 remains without response: the future is abandoned at this instant
            Spec::new("r2").with_failures(vec![failing_step(
                "commit",
                OperationStep::Received,
                Effect::Silent,
            )]),
        ],
    )
    .await;
    let received: Condition = {
        let (s1, s2) = (bench.sim("r1"), bench.sim("r2"));
        Arc::new(move || {
            ops_of(s1).iter().any(|o| o == "commit-confirme")
                && ops_of(s2).iter().any(|o| o == "commit-confirme")
        })
    };
    abrupt_stop(bench, &["r1", "r2"], received).await;
    // fine-grained locks released, markers still open, nothing in config, no annex
    assert!(bench.locks.state().is_empty(), "verrous rendus au drop");
    assert_eq!(unfinished_names(bench), ["r1", "r2"]);
    assert!(bench.commits_config().is_empty());
    assert_none_annex_in_commits(bench);
}

// ---------------------------------------------------------------------------------------
// Concurrency
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-TEST-6
#[tokio::test]
async fn failure_two_concurrent_transactions_same_key() {
    let Some(ids) = parent_or_child("failure_two_concurrent_transactions_same_key") else {
        return;
    };
    let bench = Bench::create(ids, specs(2)).await;
    let value_1 = vec![0xAAu8; 4096];
    let value_2 = vec![0xBBu8; 4096];
    // disjoint devices, same annex key
    let t1 = bench.transaction(&requested_of(&["r1"]), &[(KEY, Some(&value_1))]);
    let t2 = bench.transaction(&requested_of(&["r2"]), &[(KEY, Some(&value_2))]);
    let options = bench.options();
    let p1 = ok(t1.schedule(&bench.ctx(), &options), "plan 1");
    let p2 = ok(t2.schedule(&bench.ctx(), &options), "plan 2");
    let ctx1 = bench.ctx();
    let ctx2 = bench.ctx();
    let (r1, r2) = tokio::join!(
        t1.apply(&ctx1, &p1, &options),
        t2.apply(&ctx2, &p2, &options)
    );
    let v1 = version_of(&succeeded(r1));
    let v2 = version_of(&succeeded(r2));
    assert_ne!(v1, v2, "deux commits finaux distincts");
    // the final value is that of one of the two, whole, and comes from the most recent commit
    let ultimate = present(bench.annex(KEY), "annexe finale");
    assert!(ultimate == value_1 || ultimate == value_2, "valeur mélangée");
    let last = v1.max(v2);
    assert_eq!(
        ok(bench.store.commit_number_annex(KEY), "numéro de l'annexe"),
        Some(last)
    );
    let annexes = bench.commit_annexes(last);
    assert_eq!(annexes.len(), 1);
    assert_eq!(annexes[0].bytes.as_deref(), Some(ultimate.as_slice()));
    assert_eq!(bench.commits_config().len(), 2);
    assert!(bench.locks.state().is_empty());
}
