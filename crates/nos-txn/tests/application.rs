//! Acceptance tests (WP124T) for applying a plan to a device by `apply_plan`: the bytes sent
//! are those of the plan, verification is done by re-read, the copy is written only
//! after the device confirms, and each failure leaves a trace and cleans up.
//!
//! Written against the signatures and documentation of the contract `nos-txn` (WP106, §3 and §4),
//! without reading any implementation. Opposite device: the simulator of `nos-testkit` (real SSH, local).
//!
//! Test design notes:
//!
//! - `apply_plan` reads the credentials from the environment; edition 2024 forbids `set_var`
//!   without `unsafe` (`unsafe_code = "forbid"`). Each test therefore relaunches the test binary on itself
//!   alone (`--exact`) with variables set by `Command::env`: the parent checks that the child
//!   succeeded, the child carries the real assertions.
//! - The simulator cannot answer `validate` (the contract `nos-testkit` does not
//!   offer it): the session is wrapped by a "spy" that plays `validate`
//!   itself, notes each operation (`ops()`) and carries callbacks (device
//!   modification after `commit`, concurrent write to the store). The byte
//!   and connection checks are done on the simulator journal.
//! - The simulator failures (message counters) are set only on the test simulator;
//!   the initial sync is done on a first simulator without failure, with the same config.
//! - To make the store fail, a test keeps a `TransactionWrite` open in the current thread
//!   (contract M3: any write made in this thread then fails immediately); the tests
//!   use the `tokio` engine with a single thread.

use std::cell::RefCell;
use std::time::Duration;

use nos_data::diff::diff;
use nos_store::engine::{DeviceChange, TransactionWrite};
use nos_store::errors::StorageError;
use nos_txn::application::{ApplicationResult, Cleanup, cleanup_after_failure};
use nos_txn::errors::EffectOnDevice;
use nos_txn::plan::{PlanStep, effect_point_index};
use nos_txn::tracked::{
    BrandKind, IdTransaction, TransactionState, UnfinishedTransaction,
    close_transactions_unfinished, failure_message, start_message, unfinished_transactions,
};

use std::collections::BTreeMap;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use nos_connect::errors::{ConnectionError, RpcError, RpcErrorType, RpcLabel, RpcSeverity};
use nos_connect::netconf_client::{
    Capabilities, ClientNetconf, Connector, DeviceSession, ExchangeObserver, Filter,
    NetconfConnector, OptionsEdition,
};
use nos_connect::netconf_transport::{Authentication, HostVerification, Secret, SshTarget};
use nos_connect::profile::{DeviceProfile, EffectiveSettings};
use nos_data::codec_xml::{DecodingOptions, decoder_xml};
use nos_data::tree::{DataTree, IdDatastore};
use nos_devices::drifts::{compare, verify_drifts_on_session};
use nos_devices::inventory::{CredentialsSource, Device, Inventory};
use nos_devices::sync::{read_device_config, sync_on_session};
use nos_store::engine::{CommitNumber, ConfigStored, DeviceId, NewCommit, Store, Timestamp};
use nos_store::history_log::LogFilter;
use nos_testkit::sim_behaviors::{Effect, Failure, Repetition, Trigger};
use nos_testkit::sim_netconf::{
    Authentication as AuthSim, ConfigSimulator, Direction, ModuleYang, Simulator, SimulatorHandle,
};
use nos_testkit::sim_store::{Datastore, LightSchema, NS_NETCONF_BASE, NodeXml, TagError};
use nos_txn::application::{ApplicationReport, OptionsApplication, apply_plan};
use nos_txn::errors::TxnError;
use nos_txn::plan::{Plan, compute_plan};
use nos_txn::tracked::{TransactionMark, parse_message};
use nos_yang::context::{ContextBuilder, FormatSource, YangContext};

const NS: &str = "urn:nos:wp124t";
const PROFILE_NAME: &str = "profil-wp124t";
const VAR_USER: &str = "NOS_WP124T_UTILISATEUR";
const VAR_PASSWORD: &str = "NOS_WP124T_MOT_DE_PASSE";
const VAR_CHILD: &str = "NOS_WP124T_ENFANT";
const URI_VALIDATE: &str = "urn:ietf:params:netconf:capability:validate:1.0";
const LIGHT_SCHEMA: &str =
    "lists:\n  - path: /{urn:nos:wp124t}conf/{urn:nos:wp124t}interface\n    keys: [nom]\n";

const MODULE_YANG: &str = r#"module nos-wp124t {
  yang-version 1.1;
  namespace "urn:nos:wp124t";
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
/// with the spy's callbacks).
fn leak<T>(value: T) -> &'static T {
    Box::leak(Box::new(value))
}

/// Credentials set by the parent in the child's environment.
#[derive(Clone)]
struct Credentials {
    user: String,
    password: String,
}

/// The device reads its credentials from the environment, and edition 2024 forbids `set_var` without
/// `unsafe`: the test re-runs its own binary (`--exact`) with variables set by
/// `Command::env`. In the child: returns the credentials. In the parent: runs the child, checks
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

/// `<conf>` with a name and the interfaces `(name, description, mtu)`.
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

/// Device starting configuration.
fn config_departure() -> NodeXml {
    data(vec![conf(
        "routeur",
        &[("eth0", "ancienne", 1500), ("eth1", "fibre", 1500)],
    )])
}

/// Desired configuration: `eth0` changes its description, `eth2` is created.
fn wanted_config() -> NodeXml {
    data(vec![conf(
        "routeur",
        &[
            ("eth0", "nouvelle", 1500),
            ("eth1", "fibre", 1500),
            ("eth2", "backup", 1400),
        ],
    )])
}

/// Other desired configuration (second change, starting from `wanted_config`).
fn wanted_config_second() -> NodeXml {
    data(vec![conf(
        "routeur",
        &[
            ("eth0", "nouvelle", 9000),
            ("eth1", "fibre", 1500),
            ("eth2", "backup", 1400),
        ],
    )])
}

fn schema() -> Arc<YangContext> {
    let builder = ok(
        ContextBuilder::new().add_module_text(MODULE_YANG, FormatSource::Yang),
        "module de test",
    );
    Arc::new(ok(builder.compile(), "compilation du module"))
}

/// Data tree of the roots `conf` of a `<data>` (what the copy contains after `sync-from`).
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

fn operation_name(xml: &str) -> String {
    match NodeXml::parse(xml) {
        Ok(r) if r.name == "rpc" => r
            .children
            .first()
            .map(|e| e.name.clone())
            .unwrap_or_default(),
        Ok(r) => r.name,
        Err(_) => "illisible".to_owned(),
    }
}

fn contains_bytes(millstone: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && millstone.windows(needle.len()).any(|f| f == needle)
}

fn failure_error_rpc(operation: &str, repetition: Repetition) -> Failure {
    Failure {
        trigger: Trigger::Operation(operation.to_owned()),
        effect: Effect::RpcError {
            tag: TagError::InvalidValue,
            message: "refusé pour le test".to_owned(),
        },
        repetition,
    }
}

fn rpc_error_invalid_value() -> RpcError {
    RpcError {
        error_type: RpcErrorType::Protocol,
        label: RpcLabel::InvalidValue,
        severity: RpcSeverity::Error,
        label_app: None,
        path: None,
        message: Some("refusé pour le test".to_owned()),
        info: Vec::new(),
    }
}

// ---------------------------------------------------------------------------------------
// Spy: session and connector that record operations and carry test callbacks
// ---------------------------------------------------------------------------------------

type Callback = Arc<dyn Fn() + Send + Sync>;

/// State shared between the testbed and the sessions opened by `apply_plan`.
#[derive(Default)]
struct Ctx {
    ops: Mutex<Vec<String>>,
    ops_ds: Mutex<Vec<String>>,
    reads: AtomicUsize,
    validate_refused: AtomicBool,
    commit_sent: AtomicBool,
    freeze_after_commit: AtomicBool,
    after_commit: Mutex<Option<Callback>>,
    before_reread: Mutex<Option<Callback>>,
}

impl Ctx {
    fn note(&self, op: &str) {
        if let Ok(mut ops) = self.ops.lock() {
            ops.push(op.to_owned());
        }
    }

    /// Records an operation without datastore (`commit`, `discard-changes`) in both logs.
    fn note_without_ds(&self, op: &str) {
        self.note(op);
        if let Ok(mut ops) = self.ops_ds.lock() {
            ops.push(op.to_owned());
        }
    }

    /// Records the operation (without datastore) and its form `operation:datastore`.
    fn note_ds(&self, op: &str, ds: IdDatastore) {
        self.note(op);
        if let Ok(mut ops) = self.ops_ds.lock() {
            ops.push(format!("{op}:{}", ds.name()));
        }
    }

    fn callback(location: &Mutex<Option<Callback>>) -> Option<Callback> {
        location.lock().ok().and_then(|g| g.clone())
    }
}

/// Real session (simulator) wrapped: the simulator cannot answer `validate`, so
/// the spy plays it itself (without sending anything) and can deny it.
struct Spy {
    inner: ClientNetconf,
    ctx: Arc<Ctx>,
}

impl DeviceSession for Spy {
    fn capabilities(&self) -> &Capabilities {
        DeviceSession::capabilities(&self.inner)
    }

    fn is_usable(&self) -> bool {
        DeviceSession::is_usable(&self.inner)
    }

    fn settings(&self) -> Option<&EffectiveSettings> {
        DeviceSession::settings(&self.inner)
    }

    async fn read_config(
        &mut self,
        source: IdDatastore,
        filter: Option<&Filter>,
    ) -> Result<Vec<u8>, ConnectionError> {
        self.ctx.note_ds("get-config", source);
        if self.ctx.reads.fetch_add(1, Ordering::SeqCst) == 1
            && let Some(callback) = Ctx::callback(&self.ctx.before_reread)
        {
            callback();
        }
        self.inner.read_config(source, filter).await
    }

    async fn read_state(&mut self, filter: Option<&Filter>) -> Result<Vec<u8>, ConnectionError> {
        self.ctx.note("get");
        self.inner.read_state(filter).await
    }

    async fn obtain_schema(
        &mut self,
        identifier: &str,
        version: Option<&str>,
        format: &str,
    ) -> Result<String, ConnectionError> {
        self.inner.obtain_schema(identifier, version, format).await
    }

    async fn edit(
        &mut self,
        target: IdDatastore,
        config: &[u8],
        options: &OptionsEdition,
    ) -> Result<(), ConnectionError> {
        self.ctx.note_ds("edit-config", target);
        self.inner.edit(target, config, options).await
    }

    async fn acquire_lock(&mut self, target: IdDatastore) -> Result<(), ConnectionError> {
        self.ctx.note_ds("lock", target);
        self.inner.acquire_lock(target).await
    }

    async fn unlock(&mut self, target: IdDatastore) -> Result<(), ConnectionError> {
        self.ctx.note_ds("unlock", target);
        self.inner.unlock(target).await
    }

    async fn validate(&mut self, source: IdDatastore) -> Result<(), ConnectionError> {
        self.ctx.note_ds("validate", source);
        if self.ctx.validate_refused.load(Ordering::SeqCst) {
            return Err(ConnectionError::Rpc {
                device: "r1".to_owned(),
                errors: vec![rpc_error_invalid_value()],
            });
        }
        Ok(())
    }

    async fn validate_candidate(&mut self) -> Result<(), ConnectionError> {
        self.ctx.note_without_ds("commit");
        let outcome = self.inner.validate_candidate().await;
        if outcome.is_ok() {
            self.ctx.commit_sent.store(true, Ordering::SeqCst);
            if let Some(callback) = Ctx::callback(&self.ctx.after_commit) {
                callback();
            }
            if self.ctx.freeze_after_commit.load(Ordering::SeqCst) {
                std::future::pending::<()>().await;
            }
        }
        outcome
    }

    async fn abandon(&mut self) -> Result<(), ConnectionError> {
        self.ctx.note_without_ds("discard-changes");
        self.inner.abandon().await
    }

    async fn close(self) -> Result<(), ConnectionError> {
        self.ctx.note("close-session");
        self.inner.close().await
    }
}

struct SpyWatcher {
    inner: NetconfConnector,
    ctx: Arc<Ctx>,
}

impl Connector for SpyWatcher {
    type Session = Spy;

    async fn open(
        &self,
        target: &SshTarget,
        observer: Option<Arc<dyn ExchangeObserver>>,
    ) -> Result<Spy, ConnectionError> {
        let inner = self.inner.open(target, observer).await?;
        Ok(Spy {
            inner,
            ctx: Arc::clone(&self.ctx),
        })
    }
}

// ---------------------------------------------------------------------------------------
// Testbed: simulator, store, inventory with one device `r1`, profile
// ---------------------------------------------------------------------------------------

/// Testbed settings.
struct Params {
    departure: NodeXml,
    target: &'static str,
    lock: bool,
    validate: bool,
    outages: Vec<Failure>,
    response_s: u64,
}

impl Params {
    /// Profile `candidate` with lock and `validate`.
    fn candidate(departure: NodeXml) -> Params {
        Params {
            departure,
            target: "candidate",
            lock: true,
            validate: true,
            outages: Vec::new(),
            response_s: 30,
        }
    }

    /// Profile `running` without lock, without `validate`.
    fn running(departure: NodeXml) -> Params {
        Params {
            departure,
            target: "running",
            lock: false,
            validate: false,
            outages: Vec::new(),
            response_s: 30,
        }
    }

    fn without_validate(mut self) -> Params {
        self.validate = false;
        self
    }

    fn with_failures(mut self, outages: Vec<Failure>) -> Params {
        self.outages = outages;
        self
    }

    fn with_timeout(mut self, seconds: u64) -> Params {
        self.response_s = seconds;
        self
    }

    fn profile_yaml(&self) -> String {
        format!(
            "name: {PROFILE_NAME}\nbrand: test\nmodel: simulateur\nfamily: test\nsupport_level: simulateur\n\
             recognition:\n  - \"urn:ietf:params:netconf:base:1.0\"\n\
             modules:\n  source: get-schema\n  departure: [\"nos-wp124t\"]\n\
             target_datastore: {}\nacquire_lock: {}\nvalidate_before_commit: {}\n\
             read_filters:\n  - '<conf xmlns=\"{NS}\"/>'\n\
             timeouts:\n  connection_s: 10\n  response_s: {}\n",
            self.target, self.lock, self.validate, self.response_s
        )
    }
}

async fn start_sim(ids: &Credentials, params: &Params, outages: Vec<Failure>) -> SimulatorHandle {
    let mut cfg = ConfigSimulator::new_value(
        "sim-wp124t",
        AuthSim::Password {
            user: ids.user.clone(),
            password: ids.password.clone(),
        },
    );
    cfg.config_initial = Some(Arc::new(params.departure.clone()));
    cfg.schema = ok(LightSchema::from_yaml(LIGHT_SCHEMA), "schéma léger");
    cfg.modules = vec![ModuleYang {
        name: "nos-wp124t".to_owned(),
        revision: "2024-01-10".to_owned(),
        namespace_names: NS.to_owned(),
        text: MODULE_YANG.to_owned(),
    }];
    if params.validate {
        cfg.capabilities_additional = vec![URI_VALIDATE.to_owned()];
    }
    cfg.behaviors.outages = outages;
    ok(Simulator::start(cfg).await, "démarrage du simulateur")
}

/// Observable state of the store for `r1`.
#[derive(Debug, PartialEq)]
struct State {
    version: Option<CommitNumber>,
    commits: usize,
}

struct Bench {
    sim: &'static SimulatorHandle,
    store: &'static Store,
    schema: Arc<YangContext>,
    profile: DeviceProfile,
    ids: Credentials,
    ctx: Arc<Ctx>,
    clock: AtomicU64,
}

impl Bench {
    /// Testbed with a synchronized copy: a first simulator (no failure) is used for the
    /// synchronization, then the test simulator (with the requested failures, counters at zero)
    /// takes its place for the application.
    async fn create(ids: Credentials, params: Params) -> Bench {
        let sim_sync = start_sim(&ids, &params, Vec::new()).await;
        let sim = leak(start_sim(&ids, &params, params.outages.clone()).await);
        let store = leak(ok(Store::in_memory(), "magasin"));
        let profile = ok(DeviceProfile::from_yaml(&params.profile_yaml()), "profil");
        let r1 = ok(
            Device::new(
                "r1",
                "127.0.0.1",
                PROFILE_NAME,
                CredentialsSource::Environment {
                    user: VAR_USER.to_owned(),
                    password: VAR_PASSWORD.to_owned(),
                },
                &sim.fingerprint_host_key(),
            ),
            "équipement",
        )
        .with_port(sim.address().port());
        ok(
            Inventory::on(store).add(
                r1,
                &[PROFILE_NAME.to_owned()],
                "alice",
                Timestamp(1_700_000_000_000),
            ),
            "déclaration de r1",
        );
        let bench = Bench {
            sim,
            store,
            schema: schema(),
            profile,
            ids,
            ctx: Arc::new(Ctx::default()),
            clock: AtomicU64::new(1),
        };
        bench.sync_on(&sim_sync).await;
        sim_sync.stop().await;
        bench
    }

    fn id(&self) -> DeviceId {
        ok(DeviceId::new("r1"), "identifiant")
    }

    fn timestamp(&self) -> Timestamp {
        Timestamp(1_700_000_000_000 + self.clock.fetch_add(1, Ordering::Relaxed))
    }

    fn device(&self) -> Device {
        present(
            ok(Inventory::on(self.store).obtain(&self.id()), "obtenir r1"),
            "r1",
        )
    }

    fn target_of(&self, sim: &SimulatorHandle) -> SshTarget {
        let mut target = SshTarget::new_value(
            "127.0.0.1",
            &self.ids.user,
            Authentication::Password(Secret::new(self.ids.password.clone())),
            HostVerification::Fingerprint(sim.fingerprint_host_key()),
        );
        target.port = sim.address().port();
        target
    }

    fn connector(&self) -> NetconfConnector {
        NetconfConnector::per_profile(self.profile.clone())
    }

    /// Ordinary session (not spied) on the test simulator.
    async fn session(&self) -> ClientNetconf {
        ok(
            self.connector().open(&self.target_of(self.sim), None).await,
            "ouverture de la session",
        )
    }

    fn settings(&self) -> EffectiveSettings {
        let capabilities = ok(
            Capabilities::from_uris(&self.sim.capabilities()),
            "capacités du simulateur",
        );
        ok(self.profile.effective_settings(&capabilities), "réglages")
    }

    /// `sync-from` of `r1` from `sim` (the copy becomes the configuration of this simulator).
    async fn sync_on(&self, sim: &SimulatorHandle) {
        let mut session = ok(
            self.connector().open(&self.target_of(sim), None).await,
            "session de synchronisation",
        );
        ok(
            sync_on_session(
                &mut session,
                &self.device(),
                None,
                &self.schema,
                self.store,
                "alice",
                self.timestamp(),
            )
            .await,
            "synchronisation",
        );
        let _ = session.close().await;
    }

    /// `sync-from` from the test simulator; returns `true` if the copy has not changed.
    async fn resynchronize(&self) -> bool {
        let mut session = self.session().await;
        let report = ok(
            sync_on_session(
                &mut session,
                &self.device(),
                None,
                &self.schema,
                self.store,
                "alice",
                self.timestamp(),
            )
            .await,
            "nouvelle synchronisation",
        );
        let _ = session.close().await;
        report.unchanged
    }

    fn copy(&self) -> ConfigStored {
        present(
            ok(
                self.store.read_config(&self.id(), &self.schema),
                "lire la config",
            ),
            "copie de r1",
        )
    }

    fn state(&self) -> State {
        State {
            version: ok(
                self.store.read_config(&self.id(), &self.schema),
                "lire la config",
            )
            .map(|c| c.version),
            commits: ok(self.store.log(&LogFilter::default()), "journal").len(),
        }
    }

    /// Transaction marks in the log, from the most recent to the oldest.
    fn marks(&self) -> Vec<TransactionMark> {
        ok(self.store.log(&LogFilter::default()), "journal")
            .iter()
            .filter_map(|c| parse_message(&c.message))
            .collect()
    }

    /// Desired configuration (a `<data>`) decoded.
    fn tree(&self, root: &NodeXml) -> DataTree {
        tree_of(&self.schema, root)
    }

    /// Current configuration of the test simulator (roots `conf`).
    fn tree_sim(&self) -> DataTree {
        tree_of(&self.schema, &self.sim.config(Datastore::Running))
    }

    fn plan_to(&self, desired: &NodeXml) -> Plan {
        let copy = self.copy();
        ok(
            compute_plan(&self.id(), &copy, &self.tree(desired), &self.settings()),
            "calcul du plan",
        )
    }

    fn options(&self, author: &str, message: &str) -> OptionsApplication {
        OptionsApplication::new_items(
            author,
            message,
            self.timestamp(),
            Arc::clone(&self.schema),
            self.settings(),
        )
    }

    async fn apply(&self, plan: &Plan) -> Result<ApplicationReport, TxnError> {
        self.apply_with(plan, &self.options("alice", "j1")).await
    }

    async fn apply_with(
        &self,
        plan: &Plan,
        options: &OptionsApplication,
    ) -> Result<ApplicationReport, TxnError> {
        if let Ok(mut ops) = self.ctx.ops.lock() {
            ops.clear();
        }
        if let Ok(mut ops) = self.ctx.ops_ds.lock() {
            ops.clear();
        }
        self.ctx.reads.store(0, Ordering::SeqCst);
        let connector = SpyWatcher {
            inner: self.connector(),
            ctx: Arc::clone(&self.ctx),
        };
        apply_plan(plan, &connector, &self.device(), self.store, options).await
    }

    /// Operations of the last application with their datastore (`lock:candidate`,
    /// `validate:candidate`, `get-config:running`...), `commit` without datastore.
    fn ops_ds(&self) -> Vec<String> {
        self.ctx
            .ops_ds
            .lock()
            .map(|o| o.clone())
            .unwrap_or_default()
    }

    /// Operations sent by the last application, without the final `close-session`.
    fn ops(&self) -> Vec<String> {
        let mut ops = self.ctx.ops.lock().map(|o| o.clone()).unwrap_or_default();
        if ops.last().map(String::as_str) == Some("close-session") {
            ops.pop();
        }
        ops
    }

    /// Operations received by the simulator (the `<hello>` first), `validate` absent: the
    /// simulator never received it.
    fn ops_sim(&self) -> Vec<String> {
        self.sim
            .log()
            .into_iter()
            .filter(|m| matches!(m.direction, Direction::Received))
            .map(|m| operation_name(&m.xml))
            .collect()
    }

    /// Writes a commit without change (hand-made marker).
    fn marker(&self, message: &str) -> CommitNumber {
        ok(
            self.store.validate_commit(NewCommit {
                author: "alice".to_owned(),
                message: message.to_owned(),
                timestamp: self.timestamp(),
                changes: Vec::new(),
            }),
            "marqueur",
        )
    }
}

/// Expected operations of a plan: those of the steps, with the read-back (`get-config`) inserted
/// right after the effect point, before the `unlock`.
fn plan_ops(plan: &Plan) -> Vec<String> {
    let mut ops: Vec<String> = plan
        .steps
        .iter()
        .map(|e| e.operation_netconf().to_owned())
        .collect();
    let point = plan.steps.iter().position(|e| {
        matches!(
            e,
            nos_txn::plan::PlanStep::ValidateCandidate
                | nos_txn::plan::PlanStep::Edit(IdDatastore::Running)
        )
    });
    if let Some(i) = point {
        ops.insert(i + 1, "get-config".to_owned());
    }
    ops
}

// ---------------------------------------------------------------------------------------
// Event capture `tracing` (layer written here)
// ---------------------------------------------------------------------------------------

/// One event seen by the capture.
#[derive(Clone, Debug)]
struct SeenEvent {
    level: tracing::Level,
    fields: BTreeMap<String, String>,
}

#[derive(Default)]
struct CaptureState {
    events: Mutex<Vec<SeenEvent>>,
}

impl CaptureState {
    fn events(&self) -> Vec<SeenEvent> {
        self.events.lock().map(|e| e.clone()).unwrap_or_default()
    }
}

struct Visitor<'a>(&'a mut BTreeMap<String, String>);

impl tracing::field::Visit for Visitor<'_> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.0.insert(field.name().to_owned(), format!("{value:?}"));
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
    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let mut fields = BTreeMap::new();
        event.record(&mut Visitor(&mut fields));
        if let Ok(mut events) = self.0.events.lock() {
            events.push(SeenEvent {
                level: *event.metadata().level(),
                fields,
            });
        }
    }
}

/// Installs the capture for the current thread (the tests use the single-threaded engine); the
/// capture stops when the guard is dropped.
fn install_capture() -> (Arc<CaptureState>, tracing::subscriber::DefaultGuard) {
    use tracing_subscriber::layer::SubscriberExt;
    let state = Arc::new(CaptureState::default());
    let subscriber = tracing_subscriber::registry().with(CaptureLayer(Arc::clone(&state)));
    (state, tracing::subscriber::set_default(subscriber))
}

// ---------------------------------------------------------------------------------------
// Helpers specific to these tests
// ---------------------------------------------------------------------------------------

thread_local! {
    /// Write transaction kept open by a callback: as long as it is open, any store write made in this thread
    /// fails immediately (contract M3, `Store::writing`).
    static BLOCKER: RefCell<Option<TransactionWrite<'static>>> = const { RefCell::new(None) };
}

impl Bench {
    fn callback_after_commit(&self, callback: Callback) {
        if let Ok(mut g) = self.ctx.after_commit.lock() {
            *g = Some(callback);
        }
    }

    fn callback_before_reread(&self, callback: Callback) {
        if let Ok(mut g) = self.ctx.before_reread.lock() {
            *g = Some(callback);
        }
    }

    fn transactions(&self) -> Vec<UnfinishedTransaction> {
        ok(
            unfinished_transactions(self.store, Some(&self.id())),
            "transactions inachevées",
        )
    }

    fn close(&self, reason: &str) -> Vec<CommitNumber> {
        ok(
            close_transactions_unfinished(
                self.store,
                &self.id(),
                "alice",
                self.timestamp(),
                reason,
            ),
            "clôture",
        )
    }

    /// Simulator configuration changed by hand (outside the tool), within the profile's scope.
    ///
    /// A realistic write is the commit of another session: it changes `running` AND
    /// `candidate`. Changing `running` alone would leave `candidate` different, and the simulator
    /// would refuse `lock` on `candidate` (RFC 6241 §7.5) before the synchronization check.
    fn modify_out_of_band(&self) {
        for ds in [Datastore::Running, Datastore::Candidate] {
            self.sim.replace_config(
                ds,
                data(vec![conf(
                    "routeur",
                    &[
                        ("eth0", "modifiee a la main", 1500),
                        ("eth1", "fibre", 1500),
                    ],
                )]),
            );
        }
    }
}

/// The application must fail: returns the error.
fn failure(outcome: Result<ApplicationReport, TxnError>) -> TxnError {
    match outcome {
        Err(e) => e,
        Ok(report) => panic!("un échec était attendu, reçu {report:?}"),
    }
}

/// The application must succeed: returns the number of the final commit.
fn applied(outcome: Result<ApplicationReport, TxnError>) -> (ApplicationReport, CommitNumber) {
    let report = ok(outcome, "application");
    match report.outcome {
        ApplicationResult::Applied(n) => (report, n),
        ApplicationResult::NothingToDo => panic!("« appliqué » attendu, reçu « rien à faire »"),
    }
}

/// Step and effect of a `DeviceFailure`.
fn step_and_effect(e: &TxnError) -> Option<(&str, EffectOnDevice)> {
    match e {
        TxnError::DeviceFailure { step, effect, .. } => Some((step.as_str(), *effect)),
        _ => None,
    }
}

/// Expected messages in `ApplicationReport::sent`: the `<hello>`, the steps with the read-back
/// after the effect point, `close-session`.
fn expected_messages(plan: &Plan) -> Vec<Option<PlanStep>> {
    let mut messages: Vec<Option<PlanStep>> = vec![None];
    let point = effect_point_index(&plan.steps);
    for (i, e) in plan.steps.iter().enumerate() {
        messages.push(Some(*e));
        if point == Some(i) {
            messages.push(None);
        }
    }
    messages.push(None);
    messages
}

fn idea_text(message: &str) -> Option<TransactionMark> {
    parse_message(message)
}

// ---------------------------------------------------------------------------------------
// Tests: sequence and bytes
// ---------------------------------------------------------------------------------------

// exigence: RFC6241-8.3.4.1-MUST-2, NSO-TXN-ATOMIQUE-02
#[tokio::test]
async fn application_candidate_steps_in_order() {
    let Some(ids) = parent_or_child("application_candidate_steps_in_order") else {
        return;
    };
    let bench = Bench::create(ids, Params::candidate(config_departure())).await;
    let plan = bench.plan_to(&wanted_config());
    let (report, _) = applied(bench.apply(&plan).await);
    assert_eq!(
        bench.ops(),
        [
            "lock",
            "get-config",
            "edit-config",
            "validate",
            "commit",
            "get-config",
            "unlock"
        ],
        "la relecture est avant le déverrouillage"
    );
    assert_eq!(
        bench.ops_ds(),
        [
            "lock:candidate",
            "get-config:running",
            "edit-config:candidate",
            "validate:candidate",
            "commit",
            "get-config:running",
            "unlock:candidate"
        ],
        "chaque opération vise le bon datastore"
    );
    assert!(matches!(report.outcome, ApplicationResult::Applied(_)));
    // `running` of the simulator has taken the desired configuration
    assert!(
        ok(
            compare(&bench.tree_sim(), &plan.desired, plan.defaults_mode),
            "comparaison"
        )
        .is_empty()
    );
}

// exigence: BRIEF-SIG-1
#[tokio::test]
async fn application_running_step() {
    let Some(ids) = parent_or_child("application_running_step") else {
        return;
    };
    let bench = Bench::create(ids, Params::running(config_departure())).await;
    let plan = bench.plan_to(&wanted_config());
    applied(bench.apply(&plan).await);
    assert_eq!(bench.ops(), ["get-config", "edit-config", "get-config"]);
    assert!(!bench.ops_sim().contains(&"lock".to_owned()), "aucun lock");
}

// exigence: BRIEF-SIG-1
#[tokio::test]
async fn application_bytes_identical_to_plan() {
    let Some(ids) = parent_or_child("application_bytes_identical_to_plan") else {
        return;
    };
    // profile without `validate`: the simulator does not know it, `sent` would not contain it
    let bench = Bench::create(
        ids,
        Params::candidate(config_departure()).without_validate(),
    )
    .await;
    let plan = bench.plan_to(&wanted_config());
    assert!(!plan.load.is_empty());
    let (report, _) = applied(bench.apply(&plan).await);

    let editions: Vec<_> = bench
        .sim
        .log()
        .into_iter()
        .filter(|m| {
            matches!(m.direction, Direction::Received) && operation_name(&m.xml) == "edit-config"
        })
        .collect();
    assert_eq!(editions.len(), 1, "un seul edit-config");
    assert!(
        contains_bytes(&editions[0].bytes, &plan.load),
        "les octets du plan sont dans l'edit-config reçu"
    );
    assert_eq!(bench.ops(), plan_ops(&plan));
    let steps: Vec<Option<PlanStep>> = report.sent.iter().map(|m| m.step).collect();
    assert_eq!(steps, expected_messages(&plan));
    let edit = report.sent.iter().find(|m| {
        m.step
            .is_some_and(|e| e.operation_netconf() == "edit-config")
    });
    assert!(edit.is_some_and(|m| contains_bytes(&m.bytes, &plan.load)));
}

// exigence: NSO-TXN-DRYRUN-01
#[tokio::test]
async fn application_plan_empty_nothing_sent() {
    let Some(ids) = parent_or_child("application_plan_empty_nothing_sent") else {
        return;
    };
    let bench = Bench::create(ids, Params::candidate(config_departure())).await;
    let plan = bench.plan_to(&config_departure());
    assert!(plan.is_empty());
    let prior = bench.state();
    let report = ok(bench.apply(&plan).await, "application d'un plan vide");
    assert_eq!(report.outcome, ApplicationResult::NothingToDo);
    assert!(bench.sim.log().is_empty(), "aucune connexion");
    assert_eq!(bench.state(), prior, "aucun commit, pas même un marqueur");
}

// exigence: BRIEF-SIG-1, NSO-TXN-HORSBANDE-01
#[tokio::test]
async fn application_plan_expired() {
    let Some(ids) = parent_or_child("application_plan_expired") else {
        return;
    };
    let bench = Bench::create(ids, Params::candidate(config_departure())).await;
    let plan = bench.plan_to(&wanted_config());
    bench.modify_out_of_band();
    assert!(!bench.resynchronize().await, "la copie a changé");
    let version = bench.copy().version;
    bench.sim.clear_log();
    let prior = bench.state();
    let e = failure(bench.apply(&plan).await);
    assert!(
        matches!(&e, TxnError::ExpiredPlan { present, .. } if *present == Some(version)),
        "plan périmé : {e:?}"
    );
    assert!(bench.sim.log().is_empty(), "aucune connexion");
    assert_eq!(bench.state(), prior, "aucun commit, pas même un marqueur");
}

// ---------------------------------------------------------------------------------------
// Tests: step failures
// ---------------------------------------------------------------------------------------

// exigence: RFC6241-8.3.4.1-MUST-1, RFC6241-7.6-MUST-1
#[tokio::test]
async fn application_error_edit_config() {
    let Some(ids) = parent_or_child("application_error_edit_config") else {
        return;
    };
    let params = Params::candidate(config_departure())
        .with_failures(vec![failure_error_rpc("edit-config", Repetition::Always)]);
    let bench = Bench::create(ids, params).await;
    let plan = bench.plan_to(&wanted_config());
    let prior = bench.state();
    let e = failure(bench.apply(&plan).await);
    assert_eq!(
        step_and_effect(&e),
        Some(("envoi", EffectOnDevice::Unchanged))
    );
    assert_eq!(e.rpc_label(), Some("invalid-value"));
    assert_eq!(
        bench.ops(),
        [
            "lock",
            "get-config",
            "edit-config",
            "discard-changes",
            "unlock"
        ]
    );
    let after = bench.state();
    assert_eq!(after.version, prior.version, "aucun commit de config");
    assert_eq!(
        after.commits,
        prior.commits + 2,
        "marqueur de début et clôture"
    );
    let marks = bench.marks();
    assert!(matches!(&marks[0].kind, BrandKind::Failure { effect } if effect == "inchange"));
    assert!(matches!(marks[1].kind, BrandKind::Begin { .. }));
    assert_eq!(marks[0].id, marks[1].id);
}

// exigence: NSO-TXN-ATOMIQUE-02
#[tokio::test]
async fn application_error_validate() {
    let Some(ids) = parent_or_child("application_error_validate") else {
        return;
    };
    let bench = Bench::create(ids, Params::candidate(config_departure())).await;
    bench.ctx.validate_refused.store(true, Ordering::SeqCst);
    let plan = bench.plan_to(&wanted_config());
    let prior = bench.state();
    let e = failure(bench.apply(&plan).await);
    assert_eq!(
        step_and_effect(&e),
        Some(("validation", EffectOnDevice::Unchanged))
    );
    assert_eq!(
        bench.ops(),
        [
            "lock",
            "get-config",
            "edit-config",
            "validate",
            "discard-changes",
            "unlock"
        ]
    );
    assert!(!bench.ops().contains(&"commit".to_owned()), "pas de commit");
    assert_eq!(
        bench.state().version,
        prior.version,
        "aucun commit de config"
    );
}

// exigence: RFC6241-8.3.4.1-MUST-1
#[tokio::test]
async fn application_error_commit() {
    let Some(ids) = parent_or_child("application_error_commit") else {
        return;
    };
    let params = Params::candidate(config_departure())
        .with_failures(vec![failure_error_rpc("commit", Repetition::Always)]);
    let bench = Bench::create(ids, params).await;
    let plan = bench.plan_to(&wanted_config());
    let running_before = bench.sim.config(Datastore::Running).serialize();
    let prior = bench.state();
    let e = failure(bench.apply(&plan).await);
    assert_eq!(
        step_and_effect(&e),
        Some(("commit", EffectOnDevice::Unchanged))
    );
    assert_eq!(
        bench.sim.config(Datastore::Running).serialize(),
        running_before,
        "running inchangé"
    );
    assert_eq!(
        bench.ops(),
        [
            "lock",
            "get-config",
            "edit-config",
            "validate",
            "commit",
            "discard-changes",
            "unlock"
        ]
    );
    assert_eq!(
        bench.state().version,
        prior.version,
        "aucun commit de config"
    );
}

// exigence: RFC6241-7.5-MUST-1
#[tokio::test]
async fn application_lock_refused() {
    let Some(ids) = parent_or_child("application_lock_refused") else {
        return;
    };
    let bench = Bench::create(ids, Params::candidate(config_departure())).await;
    let plan = bench.plan_to(&wanted_config());
    let mut other = bench.session().await;
    ok(
        other.acquire_lock(IdDatastore::Candidate).await,
        "verrou de l'autre session",
    );
    bench.sim.clear_log();
    let prior = bench.state();
    let e = failure(bench.apply(&plan).await);
    assert_eq!(
        step_and_effect(&e),
        Some(("verrou", EffectOnDevice::Unchanged))
    );
    assert_eq!(bench.ops(), ["lock"], "pas d'unlock pour le lock refusé");
    assert!(!bench.ops_sim().contains(&"edit-config".to_owned()));
    assert_eq!(
        bench.state().version,
        prior.version,
        "aucun commit de config"
    );
    let _ = other.close().await;
}

// exigence: BRIEF-SIG-1
#[tokio::test]
async fn application_verification_failed() {
    let Some(ids) = parent_or_child("application_verification_failed") else {
        return;
    };
    let bench = Bench::create(ids, Params::candidate(config_departure())).await;
    // the device accepts then leaves a leaf aside: the read-back does not resemble it
    let sim = bench.sim;
    let lost = data(vec![conf(
        "routeur",
        &[
            ("eth0", "ignoree", 1500),
            ("eth1", "fibre", 1500),
            ("eth2", "backup", 1400),
        ],
    )]);
    bench.callback_after_commit(Arc::new(move || {
        sim.replace_config(Datastore::Running, lost.clone());
    }));
    let plan = bench.plan_to(&wanted_config());
    let prior = bench.state();
    let e = failure(bench.apply(&plan).await);
    assert!(
        matches!(&e, TxnError::VerificationFailed { difference, .. } if difference.changes().len() == 1),
        "vérification échouée : {e:?}"
    );
    assert_eq!(e.effect_on_device(), EffectOnDevice::Modified);
    assert_eq!(
        bench.state().version,
        prior.version,
        "aucun commit de config"
    );
    let marks = bench.marks();
    assert!(matches!(&marks[0].kind, BrandKind::Failure { effect } if effect == "modifie"));
}

// exigence: NSO-TXN-ATOMIQUE-02
#[tokio::test]
async fn application_device_unreachable() {
    let Some(ids) = parent_or_child("application_device_unreachable") else {
        return;
    };
    let params = Params::candidate(config_departure()).with_failures(vec![Failure {
        trigger: Trigger::Always,
        effect: Effect::RefuseConnection,
        repetition: Repetition::Always,
    }]);
    let bench = Bench::create(ids, params).await;
    let plan = bench.plan_to(&wanted_config());
    let prior = bench.state();
    let e = failure(bench.apply(&plan).await);
    assert_eq!(
        step_and_effect(&e),
        Some(("connexion", EffectOnDevice::Unchanged))
    );
    let after = bench.state();
    assert_eq!(after.version, prior.version, "aucun commit de config");
    assert_eq!(after.commits, prior.commits + 2, "marqueur puis clôture");
    let marks = bench.marks();
    assert!(matches!(&marks[0].kind, BrandKind::Failure { effect } if effect == "inchange"));
    assert!(matches!(marks[1].kind, BrandKind::Begin { .. }));
}

// exigence: NSO-TXN-ATOMIQUE-03
#[tokio::test]
async fn application_timeout_exceeded() {
    let Some(ids) = parent_or_child("application_timeout_exceeded") else {
        return;
    };
    let bench = Bench::create(ids, timeout_on_commit()).await;
    let plan = bench.plan_to(&wanted_config());
    let prior = bench.state();
    let e = failure(bench.apply(&plan).await);
    assert!(
        matches!(
            &e,
            TxnError::DeviceFailure { step, effect, source, .. }
                if step == "commit"
                    && *effect == EffectOnDevice::Uncertain
                    && matches!(**source, ConnectionError::TimeoutExceeded { .. })
        ),
        "délai dépassé au commit : {e:?}"
    );
    assert_eq!(
        bench.state().version,
        prior.version,
        "aucun commit de config"
    );
    let marks = bench.marks();
    assert!(matches!(&marks[0].kind, BrandKind::Failure { effect } if effect == "incertain"));
}

/// Testbed whose simulator never answers the `commit` (once), response delay of 2 s.
fn timeout_on_commit() -> Params {
    Params::candidate(config_departure())
        .with_failures(vec![Failure {
            trigger: Trigger::Operation("commit".to_owned()),
            effect: Effect::Silent,
            repetition: Repetition::Once,
        }])
        .with_timeout(2)
}

// ---------------------------------------------------------------------------------------
// Tests: success, history, drift detection
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-SIG-3
#[tokio::test]
async fn application_history_complete() {
    let Some(ids) = parent_or_child("application_history_complete") else {
        return;
    };
    let bench = Bench::create(ids, Params::candidate(config_departure())).await;
    let plan = bench.plan_to(&wanted_config());
    let n0 = bench.copy().version;
    let (report, n) = applied(bench.apply_with(&plan, &bench.options("alice", "j1")).await);
    assert_eq!(
        n,
        CommitNumber(n0.0 + 2),
        "le marqueur de début prend n + 1"
    );
    assert_eq!(bench.copy().version, n);
    assert_eq!(report.id, plan.id);

    let log = ok(bench.store.log(&LogFilter::default()), "journal");
    let last = &log[0];
    assert_eq!(last.number_value, n);
    assert_eq!(last.author, "alice");
    assert!(last.devices.contains(&bench.id()));
    assert!(last.message.starts_with("j1"), "{}", last.message);
    assert!(
        last.message
            .trim_end()
            .ends_with(&format!("transaction {}", report.id)),
        "{}",
        last.message
    );
    let brand = present(idea_text(&last.message), "marque de transaction");
    assert_eq!(brand.id, report.id);
    assert_eq!(brand.kind, BrandKind::Success);

    // the configuration at this version = the read-back = the desired configuration
    let version = present(
        ok(
            bench.store.read_version(&bench.id(), n, &bench.schema),
            "lire la version",
        ),
        "config à la version n",
    );
    let mut session = bench.session().await;
    let reread_entry = ok(
        read_device_config(&bench.id(), &mut session, &bench.settings(), &bench.schema).await,
        "relecture",
    );
    let _ = session.close().await;
    assert!(version == reread_entry, "version enregistrée = relecture");
    assert!(
        ok(
            compare(&reread_entry, &plan.desired, plan.defaults_mode),
            "comparaison"
        )
        .is_empty(),
        "relecture = config voulue"
    );
}

// exigence: BRIEF-SIG-1
#[tokio::test]
async fn application_two_successive_plans() {
    let Some(ids) = parent_or_child("application_two_successive_plans") else {
        return;
    };
    let bench = Bench::create(ids, Params::candidate(config_departure())).await;
    let n0 = bench.copy().version;
    let plan1 = bench.plan_to(&wanted_config());
    let (_, n1) = applied(bench.apply(&plan1).await);
    let plan2 = bench.plan_to(&wanted_config_second());
    assert_eq!(
        plan2.version_base, n1,
        "le second plan part de la version n + 2"
    );
    let (_, n2) = applied(bench.apply(&plan2).await);
    assert_eq!(n1, CommitNumber(n0.0 + 2));
    assert_eq!(n2, CommitNumber(n0.0 + 4));
}

// exigence: BRIEF-SIG-1
#[tokio::test]
async fn application_then_drifts_phase() {
    let Some(ids) = parent_or_child("application_then_drifts_phase") else {
        return;
    };
    let bench = Bench::create(ids, Params::candidate(config_departure())).await;
    let plan = bench.plan_to(&wanted_config());
    applied(bench.apply(&plan).await);
    let mut session = bench.session().await;
    let report = ok(
        verify_drifts_on_session(
            &mut session,
            &bench.device(),
            Some(&bench.settings()),
            &bench.schema,
            bench.store,
        )
        .await,
        "détection d'écart",
    );
    let _ = session.close().await;
    assert!(report.in_phase(), "en phase après l'application");
}

// exigence: NSO-TXN-HORSBANDE-01
#[tokio::test]
async fn application_out_of_sync() {
    let Some(ids) = parent_or_child("application_out_of_sync") else {
        return;
    };
    let bench = Bench::create(ids, Params::candidate(config_departure())).await;
    let plan = bench.plan_to(&wanted_config());
    bench.modify_out_of_band();
    let prior = bench.state();
    let e = failure(bench.apply(&plan).await);
    assert!(
        matches!(&e, TxnError::OutOfSync { difference, .. } if difference.changes().len() == 1),
        "hors synchro : {e:?}"
    );
    assert_eq!(bench.ops(), ["lock", "get-config", "unlock"]);
    let received_list = bench.ops_sim();
    assert!(!received_list.contains(&"edit-config".to_owned()));
    assert!(!received_list.contains(&"commit".to_owned()));
    assert_eq!(
        bench.state().version,
        prior.version,
        "aucun commit de config"
    );
    assert_eq!(e.effect_on_device(), EffectOnDevice::Unchanged);
}

// ---------------------------------------------------------------------------------------
// Tests: transactions to resolve
// ---------------------------------------------------------------------------------------

// exigence: NSO-TXN-HORSBANDE-01
#[tokio::test]
async fn application_transaction_unfinished() {
    let Some(ids) = parent_or_child("application_transaction_unfinished") else {
        return;
    };
    let bench = Bench::create(ids, Params::candidate(config_departure())).await;
    let plan = bench.plan_to(&wanted_config());
    let id = IdTransaction::new();
    bench.marker(&start_message(id, &bench.id(), &plan.fingerprint));
    let prior = bench.state();
    let e = failure(bench.apply(&plan).await);
    assert!(
        matches!(&e, TxnError::UnfinishedTransaction { transaction, .. } if *transaction == id),
        "transaction inachevée : {e:?}"
    );
    assert!(bench.sim.log().is_empty(), "aucune connexion");
    assert_eq!(bench.state(), prior, "aucun nouveau commit");
    let in_progress = bench.transactions();
    assert_eq!(in_progress.len(), 1);
    assert_eq!(in_progress[0].state, TransactionState::Opened);

    // explicit close: the application becomes possible again
    assert_eq!(bench.close("acquittement").len(), 1);
    applied(bench.apply(&plan).await);

    // sync-from (unchanged) then close: same result
    let plan2 = bench.plan_to(&wanted_config_second());
    bench.marker(&start_message(
        IdTransaction::new(),
        &bench.id(),
        &plan2.fingerprint,
    ));
    assert!(bench.resynchronize().await, "équipement et copie d'accord");
    assert_eq!(bench.close("sync-from r1").len(), 1);
    applied(bench.apply(&plan2).await);
}

// exigence: NSO-TXN-ATOMIQUE-02
#[tokio::test]
async fn application_marker_write_refused() {
    let Some(ids) = parent_or_child("application_marker_write_refused") else {
        return;
    };
    let bench = Bench::create(ids, Params::candidate(config_departure())).await;
    let plan = bench.plan_to(&wanted_config());
    // an open write in this thread: any store write fails immediately
    let block = ok(bench.store.writing(), "transaction d'écriture");
    let e = failure(bench.apply(&plan).await);
    drop(block);
    assert!(matches!(e, TxnError::Storage(_)), "stockage : {e:?}");
    assert!(
        bench.sim.log().is_empty(),
        "rien envoyé au simulateur (aucune connexion)"
    );
}

// exigence: NSO-TXN-ATOMIQUE-03
#[tokio::test]
async fn application_application_unverified() {
    let Some(ids) = parent_or_child("application_application_unverified") else {
        return;
    };
    // the simulator receives lock, get-config, edit-config, commit (validate is played by the spy):
    // the read-back is the fifth RPC, the one that triggers the cut
    let params = Params::candidate(config_departure()).with_failures(vec![Failure {
        trigger: Trigger::AfterMessages(4),
        effect: Effect::CutConnection,
        repetition: Repetition::Once,
    }]);
    let bench = Bench::create(ids, params).await;
    let plan = bench.plan_to(&wanted_config());
    let prior = bench.state();
    let e = failure(bench.apply(&plan).await);
    assert!(
        matches!(e, TxnError::UnverifiedApplication { .. }),
        "application non vérifiée : {e:?}"
    );
    assert_eq!(e.effect_on_device(), EffectOnDevice::Modified);
    assert_eq!(
        bench.state().version,
        prior.version,
        "aucun commit de config"
    );
    let marks = bench.marks();
    assert!(matches!(&marks[0].kind, BrandKind::Failure { effect } if effect == "modifie"));
    let to_resolve = bench.transactions();
    assert_eq!(to_resolve.len(), 1, "la transaction reste à résoudre");
    assert_eq!(to_resolve[0].state, TransactionState::ModifiedFailure);
}

// exigence: NSO-TXN-ATOMIQUE-02
#[tokio::test]
async fn application_copy_not_recorded() {
    let Some(ids) = parent_or_child("application_copy_not_recorded") else {
        return;
    };
    // (a) another write happens between the reading of the copy and the final commit: BaseObsolete
    let bench = Bench::create(ids.clone(), Params::candidate(config_departure())).await;
    let plan = bench.plan_to(&wanted_config());
    let a = bench.copy();
    let concurrent = bench.tree(&data(vec![conf("routeur", &[("eth0", "concurrent", 1)])]));
    let difference = ok(diff(&a.tree, &concurrent), "diff");
    let store = bench.store;
    let id = bench.id();
    let base = a.version;
    bench.callback_before_reread(Arc::new(move || {
        let _ = store.validate_commit(NewCommit {
            author: "bob".to_owned(),
            message: "concurrent".to_owned(),
            timestamp: Timestamp(1),
            changes: vec![DeviceChange::Config {
                device: id.clone(),
                base: Some(base),
                difference: difference.clone(),
            }],
        });
    }));
    let e = failure(bench.apply(&plan).await);
    assert!(
        matches!(&e, TxnError::UnrecordedCopy { source, .. }
            if matches!(**source, StorageError::BaseObsolete { .. })),
        "copie non enregistrée : {e:?}"
    );
    assert!(e.copy_certainly_unchanged());
    assert!(
        ok(
            compare(&bench.tree_sim(), &plan.desired, plan.defaults_mode),
            "comparaison"
        )
        .is_empty(),
        "l'équipement est modifié"
    );
    assert!(
        bench.copy().tree == concurrent,
        "la copie n'a pas de version intermédiaire"
    );

    // (b) the store fails at the final commit (write blocked in this thread): I/O error
    let bench = Bench::create(ids, Params::candidate(config_departure())).await;
    let plan = bench.plan_to(&wanted_config());
    let a = bench.copy();
    let store = bench.store;
    bench.callback_before_reread(Arc::new(move || {
        BLOCKER.with(|b| *b.borrow_mut() = store.writing().ok());
    }));
    let e = failure(bench.apply(&plan).await);
    BLOCKER.with(|b| drop(b.borrow_mut().take()));
    assert!(
        matches!(e, TxnError::UnrecordedCopy { .. }),
        "copie non enregistrée : {e:?}"
    );
    assert!(
        !e.copy_certainly_unchanged(),
        "une erreur du moteur laisse la copie à relire"
    );
    let after = bench.copy();
    assert_eq!(after.version, a.version);
    assert!(after.tree == a.tree, "la copie est celle d'avant");
    assert!(
        ok(
            compare(&bench.tree_sim(), &plan.desired, plan.defaults_mode),
            "comparaison"
        )
        .is_empty(),
        "l'équipement est modifié"
    );
}

// exigence: RFC6241-7.6-MUST-1
#[tokio::test]
async fn application_unlock_failed_after_reread() {
    let Some(ids) = parent_or_child("application_unlock_failed_after_reread") else {
        return;
    };
    let params = Params::candidate(config_departure())
        .with_failures(vec![failure_error_rpc("unlock", Repetition::Always)]);
    let bench = Bench::create(ids, params).await;
    let plan = bench.plan_to(&wanted_config());
    let (report, n) = applied(bench.apply(&plan).await);
    assert!(!report.warnings.is_empty(), "succès avec avertissement");
    assert_eq!(bench.copy().version, n, "la copie est écrite");
    assert!(bench.copy().tree == bench.tree_sim());
}

// ---------------------------------------------------------------------------------------
// Tests: pure functions
// ---------------------------------------------------------------------------------------

// exigence: NSO-TXN-ATOMIQUE-03
#[test]
fn application_for_failure_table() {
    use IdDatastore::{Candidate, Running};
    use PlanStep::*;
    let rpc = ConnectionError::Rpc {
        device: "r1".to_owned(),
        errors: Vec::new(),
    };
    let candidate = [
        LockAction(Candidate),
        CheckSync,
        Edit(Candidate),
        Validate(Candidate),
        ValidateCandidate,
        Unlock(Candidate),
    ];
    let on_running = [LockAction(Running), CheckSync, Edit(Running)];
    let without_effect = [CheckSync];
    let timeout = ConnectionError::TimeoutExceeded {
        operation: "commit".to_owned(),
        duration: Duration::from_secs(2),
    };
    let outage = ConnectionError::Network {
        host: "r1".to_owned(),
        message: "connexion coupée".to_owned(),
    };
    let frame = ConnectionError::InvalidFrame {
        reason: "trame".to_owned(),
    };
    let unreadable = ConnectionError::XmlInvalid {
        reason: "réponse illisible".to_owned(),
    };
    let capability = ConnectionError::AbsentCapability {
        capability: "candidate".to_owned(),
    };
    let denied = ConnectionError::DeniedOperation {
        reason: "refus".to_owned(),
    };
    let is_closed = ConnectionError::ClosedSession;

    // hint outside the plan, no effect point
    assert_eq!(
        EffectOnDevice::on_failure(&candidate, 99, &rpc),
        EffectOnDevice::Unchanged
    );
    assert_eq!(
        EffectOnDevice::on_failure(&without_effect, 0, &outage),
        EffectOnDevice::Unchanged
    );
    // before the effect point
    for i in 0..4 {
        assert_eq!(
            EffectOnDevice::on_failure(&candidate, i, &rpc),
            EffectOnDevice::Unchanged,
            "indice {i}"
        );
        assert_eq!(
            EffectOnDevice::on_failure(&candidate, i, &outage),
            EffectOnDevice::Unchanged,
            "indice {i}, coupure"
        );
    }
    // at the effect point, nothing has left
    for cause in [&capability, &denied, &is_closed] {
        assert_eq!(
            EffectOnDevice::on_failure(&candidate, 4, cause),
            EffectOnDevice::Unchanged
        );
    }
    // commit refused by an <rpc-error>
    assert_eq!(
        EffectOnDevice::on_failure(&candidate, 4, &rpc),
        EffectOnDevice::Unchanged
    );
    // commit without a usable response
    for cause in [&timeout, &outage, &frame, &unreadable] {
        assert_eq!(
            EffectOnDevice::on_failure(&candidate, 4, cause),
            EffectOnDevice::Uncertain
        );
    }
    // edit-config on running
    assert_eq!(
        EffectOnDevice::on_failure(&on_running, 2, &rpc),
        EffectOnDevice::Uncertain
    );
    assert_eq!(
        EffectOnDevice::on_failure(&on_running, 2, &outage),
        EffectOnDevice::Uncertain
    );
    assert_eq!(
        EffectOnDevice::on_failure(&on_running, 1, &rpc),
        EffectOnDevice::Unchanged
    );
    // after the effect point
    assert_eq!(
        EffectOnDevice::on_failure(&candidate, 5, &rpc),
        EffectOnDevice::Modified
    );
    assert_eq!(
        EffectOnDevice::on_failure(&candidate, 5, &outage),
        EffectOnDevice::Modified
    );
}

// exigence: RFC6241-7.6-MUST-1
#[test]
fn application_cleanup_after_failure_table() {
    use Cleanup::{Abandon, Unlock as ReleaseLock};
    use IdDatastore::{Candidate, Running};
    use PlanStep::*;
    // candidate, lock, validate
    let a = [
        LockAction(Candidate),
        CheckSync,
        Edit(Candidate),
        Validate(Candidate),
        ValidateCandidate,
        Unlock(Candidate),
    ];
    assert_eq!(cleanup_after_failure(&a, 0), vec![], "le lock a échoué");
    assert_eq!(cleanup_after_failure(&a, 1), vec![ReleaseLock(Candidate)]);
    for i in 2..5 {
        assert_eq!(
            cleanup_after_failure(&a, i),
            vec![Abandon, ReleaseLock(Candidate)],
            "indice {i}"
        );
    }
    assert_eq!(cleanup_after_failure(&a, 6), vec![], "indice hors plan");
    // candidate, lock, without validate
    let b = [
        LockAction(Candidate),
        CheckSync,
        Edit(Candidate),
        ValidateCandidate,
        Unlock(Candidate),
    ];
    assert_eq!(cleanup_after_failure(&b, 1), vec![ReleaseLock(Candidate)]);
    assert_eq!(
        cleanup_after_failure(&b, 2),
        vec![Abandon, ReleaseLock(Candidate)]
    );
    assert_eq!(
        cleanup_after_failure(&b, 3),
        vec![Abandon, ReleaseLock(Candidate)]
    );
    // running, lock: nothing to abort
    let c = [
        LockAction(Running),
        CheckSync,
        Edit(Running),
        Unlock(Running),
    ];
    assert_eq!(cleanup_after_failure(&c, 0), vec![]);
    assert_eq!(cleanup_after_failure(&c, 1), vec![ReleaseLock(Running)]);
    assert_eq!(cleanup_after_failure(&c, 2), vec![ReleaseLock(Running)]);
    assert_eq!(cleanup_after_failure(&c, 4), vec![]);
    // running, without lock: nothing to release
    let d = [CheckSync, Edit(Running)];
    for i in 0..3 {
        assert_eq!(cleanup_after_failure(&d, i), vec![], "indice {i}");
    }
}

// exigence: BRIEF-SEC-1
#[test]
fn application_debug_verification_without_value() {
    let schema = schema();
    let a = tree_of(
        &schema,
        &data(vec![conf("routeur", &[("eth0", "SECRET-AAA", 1500)])]),
    );
    let b = tree_of(
        &schema,
        &data(vec![conf("routeur", &[("eth0", "SECRET-BBB", 1500)])]),
    );
    let difference = ok(diff(&a, &b), "diff");
    let count = difference.changes().len();
    assert!(count >= 1);
    let r1 = ok(DeviceId::new("r1"), "identifiant");
    let errors = [
        TxnError::VerificationFailed {
            device: r1.clone(),
            difference: difference.clone(),
        },
        TxnError::OutOfSync {
            device: r1,
            difference,
        },
    ];
    for e in &errors {
        let debug = format!("{e:?}");
        assert!(debug.contains(&format!("changements: {count}")), "{debug}");
        assert!(
            !debug.contains("SECRET"),
            "valeur de config dans Debug : {debug}"
        );
        let displayed = e.to_string();
        assert!(
            !displayed.contains("SECRET"),
            "valeur dans Display : {displayed}"
        );
    }
}

// ---------------------------------------------------------------------------------------
// Tests: transactions to resolve (continued)
// ---------------------------------------------------------------------------------------

// exigence: NSO-TXN-ATOMIQUE-03
#[tokio::test]
async fn application_abandon_future_after_commit() {
    let Some(ids) = parent_or_child("application_abandon_future_after_commit") else {
        return;
    };
    let (capture, _guard) = install_capture();
    let bench = Bench::create(ids, Params::candidate(config_departure())).await;
    bench.ctx.freeze_after_commit.store(true, Ordering::SeqCst);
    let plan = bench.plan_to(&wanted_config());
    let prior = bench.state();
    let commit_sent = async {
        while !bench.ctx.commit_sent.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::select! {
        outcome = bench.apply(&plan) => panic!("l'application ne devait pas finir : {:?}", outcome.is_ok()),
        () = commit_sent => {}
    }
    // the future of apply_plan is abandoned here (end of the `select!`)
    let events = capture.events();
    assert!(
        events.iter().any(|e| e.level == tracing::Level::ERROR
            && e.fields.get("effect").map(String::as_str) == Some("incertain")),
        "un événement ERROR avec effet=incertain : {events:?}"
    );
    let in_progress = bench.transactions();
    assert_eq!(in_progress.len(), 1);
    assert_eq!(in_progress[0].state, TransactionState::Opened);
    assert!(
        matches!(bench.marks()[0].kind, BrandKind::Begin { .. }),
        "aucune clôture écrite"
    );
    assert_eq!(
        bench.state().version,
        prior.version,
        "aucun commit de config"
    );
}

// exigence: NSO-TXN-HORSBANDE-01
#[tokio::test]
async fn application_explicit_closure() {
    let Some(ids) = parent_or_child("application_explicit_closure") else {
        return;
    };
    let bench = Bench::create(ids, Params::candidate(config_departure())).await;
    let plan = bench.plan_to(&wanted_config());
    let case = [
        (None, TransactionState::Opened),
        (
            Some(EffectOnDevice::Uncertain),
            TransactionState::UncertainFailure,
        ),
        (
            Some(EffectOnDevice::Modified),
            TransactionState::ModifiedFailure,
        ),
    ];
    for (effect, state) in case {
        let id = IdTransaction::new();
        bench.marker(&start_message(id, &bench.id(), &plan.fingerprint));
        if let Some(effect) = effect {
            bench.marker(&failure_message(id, effect));
        }
        let in_progress = bench.transactions();
        assert_eq!(in_progress.len(), 1, "{state:?}");
        assert_eq!(in_progress[0].id, id);
        assert_eq!(in_progress[0].state, state);
        let prior = bench.state().commits;
        let commits = bench.close("acquittement");
        assert_eq!(commits.len(), 1, "{state:?}");
        let log = ok(bench.store.log(&LogFilter::default()), "journal");
        assert_eq!(log[0].number_value, commits[0], "numéros rendus");
        let brand = present(idea_text(&log[0].message), "marque de clôture");
        assert_eq!(brand.id, id);
        assert_eq!(
            brand.kind,
            BrandKind::Closure {
                reason: "acquittement".to_owned()
            }
        );
        assert_eq!(bench.state().commits, prior + 1);
        assert!(bench.transactions().is_empty(), "{state:?} est close");
    }
    let prior = bench.state();
    assert!(bench.close("acquittement").is_empty(), "idempotente");
    assert_eq!(bench.state(), prior, "aucun commit au deuxième appel");
    applied(bench.apply(&plan).await);
}

// exigence: NSO-TXN-HORSBANDE-01
#[tokio::test]
async fn application_remedy_sync_from_identical() {
    let Some(ids) = parent_or_child("application_remedy_sync_from_identical") else {
        return;
    };
    let bench = Bench::create(ids, Params::candidate(config_departure())).await;
    let plan = bench.plan_to(&wanted_config());
    let id = IdTransaction::new();
    bench.marker(&start_message(id, &bench.id(), &plan.fingerprint));
    bench.marker(&failure_message(id, EffectOnDevice::Uncertain));
    let e = failure(bench.apply(&plan).await);
    assert!(
        e.to_string().contains("sync-from"),
        "le remède dit par l'erreur : {e}"
    );
    // sync-from alone: the device has not changed, but nothing is closed
    assert!(bench.resynchronize().await, "synchronisation inchangée");
    assert_eq!(bench.transactions().len(), 1, "aucun texte ne clôt");
    // sync-from then explicit close
    assert_eq!(bench.close("sync-from r1").len(), 1);
    assert!(bench.transactions().is_empty());
}

// exigence: NSO-TXN-ATOMIQUE-03
#[tokio::test]
async fn application_uncertain_failure_remains_to_resolve() {
    let Some(ids) = parent_or_child("application_uncertain_failure_remains_to_resolve") else {
        return;
    };
    let bench = Bench::create(ids.clone(), timeout_on_commit()).await;
    let plan = bench.plan_to(&wanted_config());
    let e = failure(bench.apply(&plan).await);
    assert_eq!(e.effect_on_device(), EffectOnDevice::Uncertain);
    let in_progress = bench.transactions();
    assert_eq!(in_progress.len(), 1);
    assert_eq!(in_progress[0].state, TransactionState::UncertainFailure);
    let start = bench
        .marks()
        .into_iter()
        .find(|m| matches!(m.kind, BrandKind::Begin { .. }));
    assert_eq!(start.map(|m| m.id), Some(in_progress[0].id));
    // a second failure, more recent, moves to the top of the list
    let more_recent = IdTransaction::new();
    bench.marker(&start_message(more_recent, &bench.id(), &plan.fingerprint));
    bench.marker(&failure_message(more_recent, EffectOnDevice::Modified));
    let in_progress = bench.transactions();
    assert_eq!(in_progress.len(), 2);
    assert_eq!(in_progress[0].id, more_recent, "le plus récent en tête");
    assert_eq!(in_progress[0].state, TransactionState::ModifiedFailure);
    assert_eq!(in_progress[1].state, TransactionState::UncertainFailure);

    // an effect failure "unchanged" then a success leave nothing to resolve
    let params = Params::candidate(config_departure())
        .with_failures(vec![failure_error_rpc("edit-config", Repetition::Once)]);
    let bench = Bench::create(ids, params).await;
    let plan = bench.plan_to(&wanted_config());
    let e = failure(bench.apply(&plan).await);
    assert_eq!(e.effect_on_device(), EffectOnDevice::Unchanged);
    assert!(bench.transactions().is_empty(), "échec inchangé");
    applied(bench.apply(&plan).await);
    assert!(bench.transactions().is_empty(), "succès");
}

// exigence: RFC6241-7.6-MUST-1
#[tokio::test]
async fn application_cleanup_failed() {
    let Some(ids) = parent_or_child("application_cleanup_failed") else {
        return;
    };
    // `edit-config` refused, then the cleanup (`unlock`) refused too
    let params = Params::candidate(config_departure()).with_failures(vec![
        failure_error_rpc("edit-config", Repetition::Always),
        failure_error_rpc("unlock", Repetition::Always),
    ]);
    let bench = Bench::create(ids, params).await;
    let plan = bench.plan_to(&wanted_config());
    let copy_before = bench.copy();
    let prior = bench.state();
    let (capture, _guard) = install_capture();
    let e = failure(bench.apply(&plan).await);
    assert_eq!(
        step_and_effect(&e),
        Some(("envoi", EffectOnDevice::Unchanged))
    );
    assert_eq!(e.rpc_label(), Some("invalid-value"), "l'erreur d'origine");
    assert_eq!(
        bench.ops(),
        [
            "lock",
            "get-config",
            "edit-config",
            "discard-changes",
            "unlock"
        ]
    );
    let warnings = capture
        .events()
        .into_iter()
        .filter(|evnt| evnt.level == tracing::Level::WARN)
        .count();
    assert!(warnings >= 1, "un WARN pour le nettoyage qui échoue");
    assert_eq!(
        bench.state().version,
        prior.version,
        "aucun commit de config"
    );
    assert!(bench.copy().tree == copy_before.tree, "copie inchangée");
}

// exigence: NSO-TXN-ATOMIQUE-02
#[tokio::test]
async fn application_control_sync_unreadable() {
    let Some(ids) = parent_or_child("application_control_sync_unreadable") else {
        return;
    };
    // the simulator receives lock (normal), then the control read-back: cut
    let params = Params::candidate(config_departure()).with_failures(vec![Failure {
        trigger: Trigger::AfterMessages(1),
        effect: Effect::CutConnection,
        repetition: Repetition::Once,
    }]);
    let bench = Bench::create(ids, params).await;
    let plan = bench.plan_to(&wanted_config());
    let prior = bench.state();
    let e = failure(bench.apply(&plan).await);
    assert_eq!(
        step_and_effect(&e),
        Some(("controle_synchro", EffectOnDevice::Unchanged))
    );
    assert!(
        !bench.ops().contains(&"edit-config".to_owned()),
        "rien envoyé"
    );
    assert_eq!(
        bench.state().version,
        prior.version,
        "aucun commit de config"
    );
    let marks = bench.marks();
    assert!(matches!(&marks[0].kind, BrandKind::Failure { effect } if effect == "inchange"));
}

// exigence: NSO-TXN-HORSBANDE-01
#[tokio::test]
async fn application_refused_after_uncertain_failure() {
    let Some(ids) = parent_or_child("application_refused_after_uncertain_failure") else {
        return;
    };
    let bench = Bench::create(ids, timeout_on_commit()).await;
    let plan = bench.plan_to(&wanted_config());
    let first = failure(bench.apply(&plan).await);
    assert_eq!(first.effect_on_device(), EffectOnDevice::Uncertain);
    let plan = bench.plan_to(&wanted_config());
    bench.sim.clear_log();
    let prior = bench.state();
    let e = failure(bench.apply(&plan).await);
    assert!(
        matches!(e, TxnError::UnfinishedTransaction { .. }),
        "transaction inachevée : {e:?}"
    );
    assert!(bench.sim.log().is_empty(), "aucune connexion");
    assert_eq!(bench.state(), prior);
    assert_eq!(
        bench.transactions()[0].state,
        TransactionState::UncertainFailure
    );
    // the explicit close lifts the refusal (the simulator failure was unique)
    assert_eq!(bench.close("acquittement").len(), 1);
    applied(bench.apply(&plan).await);
}

// exigence: NSO-TXN-HORSBANDE-01
#[tokio::test]
async fn application_refused_after_failure_modified() {
    let Some(ids) = parent_or_child("application_refused_after_failure_modified") else {
        return;
    };
    let bench = Bench::create(ids, Params::candidate(config_departure())).await;
    let sim = bench.sim;
    let lost = data(vec![conf(
        "routeur",
        &[
            ("eth0", "ignoree", 1500),
            ("eth1", "fibre", 1500),
            ("eth2", "backup", 1400),
        ],
    )]);
    bench.callback_after_commit(Arc::new(move || {
        sim.replace_config(Datastore::Running, lost.clone());
    }));
    let plan = bench.plan_to(&wanted_config());
    let first = failure(bench.apply(&plan).await);
    assert!(matches!(first, TxnError::VerificationFailed { .. }));
    bench.sim.clear_log();
    let e = failure(bench.apply(&plan).await);
    assert!(
        matches!(e, TxnError::UnfinishedTransaction { .. }),
        "transaction inachevée : {e:?}"
    );
    assert!(bench.sim.log().is_empty(), "aucune connexion");
    assert_eq!(
        bench.transactions()[0].state,
        TransactionState::ModifiedFailure
    );
    assert_eq!(bench.close("acquittement").len(), 1);
    let after = failure(bench.apply(&plan).await);
    assert!(
        !matches!(after, TxnError::UnfinishedTransaction { .. }),
        "la clôture explicite a levé le refus : {after:?}"
    );
}
