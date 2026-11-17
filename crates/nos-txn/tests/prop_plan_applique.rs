//! Properties (WP124T, `proptest`) of applying a plan: "the plan equals what is
//! sent" and the failure guarantees (P1 to P4, P7 to P10 of the contract `nos-txn`, WP106).
//!
//! Written against the signatures and the documentation of the contract, without reading any implementation.
//! Peer device: the simulator of `nos-testkit` (real SSH, local). The device reads its
//! credentials from the environment, and the 2024 edition forbids `set_var` without `unsafe`: each
//! property re-runs the test binary on its own (`--exact`) with variables set by
//! `Command::env`; the parent checks that the child succeeded, the child executes `proptest` (with
//! `TestRunner`, `failure_persistence: None`, a `tokio` engine with a single thread per case). `validate`
//! is played by a session spy (the simulator does not know it); the properties that
//! compare the simulator log with the plan are placed in a profile without `validate`.

use nos_txn::application::ApplicationResult;
use nos_txn::errors::EffectOnDevice;
use nos_txn::plan::PlanFingerprint;
use nos_txn::tracked::{BrandKind, IdTransaction, start_message};
use proptest::prelude::{ProptestConfig, Strategy, prop_assert, prop_assert_eq, prop_assume};
use proptest::test_runner::TestRunner;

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

/// Random (hexadecimal) string prefixed with `path_prefix`.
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

/// The device reads its credentials from the environment, and the 2024 edition forbids `set_var` without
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

fn data(children: Vec<NodeXml>) -> NodeXml {
    let mut d = NodeXml::element(Some(NS_NETCONF_BASE), "data");
    for e in children {
        d = d.with_child(e);
    }
    d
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

    fn callback(location: &Mutex<Option<Callback>>) -> Option<Callback> {
        location.lock().ok().and_then(|g| g.clone())
    }
}

/// Wrapped real session (simulator): the simulator cannot answer `validate`, so
/// the spy plays it itself (without sending anything) and can refuse it.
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
        self.ctx.note("get-config");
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
        self.ctx.note("edit-config");
        self.inner.edit(target, config, options).await
    }

    async fn acquire_lock(&mut self, target: IdDatastore) -> Result<(), ConnectionError> {
        self.ctx.note("lock");
        self.inner.acquire_lock(target).await
    }

    async fn unlock(&mut self, target: IdDatastore) -> Result<(), ConnectionError> {
        self.ctx.note("unlock");
        self.inner.unlock(target).await
    }

    async fn validate(&mut self, _source: IdDatastore) -> Result<(), ConnectionError> {
        self.ctx.note("validate");
        if self.ctx.validate_refused.load(Ordering::SeqCst) {
            return Err(ConnectionError::Rpc {
                device: "r1".to_owned(),
                errors: vec![rpc_error_invalid_value()],
            });
        }
        Ok(())
    }

    async fn validate_candidate(&mut self) -> Result<(), ConnectionError> {
        self.ctx.note("commit");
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
        self.ctx.note("discard-changes");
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

    fn without_validate(mut self) -> Params {
        self.validate = false;
        self
    }

    fn with_failures(mut self, outages: Vec<Failure>) -> Params {
        self.outages = outages;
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
    /// Testbed with a synchronized copy: a first simulator (no faults) is used for
    /// synchronization, then the test simulator (with the requested faults, counters at zero)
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

    /// Ordinary (non-spied) session on the test simulator.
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

    /// `sync-from` of `r1` from `sim` (the copy becomes this simulator's config).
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

    /// Transaction marks in the log, from newest to oldest.
    fn marks(&self) -> Vec<TransactionMark> {
        ok(self.store.log(&LogFilter::default()), "journal")
            .iter()
            .filter_map(|c| parse_message(&c.message))
            .collect()
    }

    /// Desired config (a `<data>`) decoded.
    fn tree(&self, root: &NodeXml) -> DataTree {
        tree_of(&self.schema, root)
    }

    /// Current config of the test simulator (roots `conf`).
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
        self.ctx.reads.store(0, Ordering::SeqCst);
        let connector = SpyWatcher {
            inner: self.connector(),
            ctx: Arc::clone(&self.ctx),
        };
        apply_plan(plan, &connector, &self.device(), self.store, options).await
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

    /// Writes a commit with no change (hand-made marker).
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
/// just after the effect point, before the `unlock`.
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
// Generators and running a case
// ---------------------------------------------------------------------------------------

const DESCRIPTIONS: [&str; 4] = ["a", "b", "c", "d"];

/// Interfaces of a config: number (`eth<n>`) to (description, mtu).
type Interfaces = BTreeMap<u8, (u8, u32)>;

fn interfaces() -> impl Strategy<Value = Interfaces> {
    proptest::collection::btree_map(0u8..6, (0u8..4, 1200u32..9200), 0..5)
}

fn config_of(m: &Interfaces) -> NodeXml {
    let mut c = element("conf").with_child(element("nom").with_text("routeur"));
    for (k, (d, mtu)) in m {
        c = c.with_child(interface(
            &format!("eth{k}"),
            DESCRIPTIONS[usize::from(*d) % DESCRIPTIONS.len()],
            *mtu,
        ));
    }
    data(vec![c])
}

fn setting() -> ProptestConfig {
    ProptestConfig {
        cases: 32,
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

/// A case: a `tokio` engine with a single thread per case (the simulators of this case disappear with
/// it).
fn do_block<F: std::future::Future>(future: F) -> F::Output {
    ok(
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build(),
        "moteur tokio",
    )
    .block_on(future)
}

/// What an application left behind.
struct Execution {
    bench: Bench,
    plan: Plan,
    outcome: Result<ApplicationReport, TxnError>,
    prior: State,
    copy_before: ConfigStored,
    running_before: String,
}

/// Testbed (profile `candidate`, lock, no `validate` on the simulator side), plan towards `desired`, then
/// application.
async fn execute(ids: Credentials, params: Params, desired: &Interfaces) -> Execution {
    let bench = Bench::create(ids, params).await;
    let plan = bench.plan_to(&config_of(desired));
    let prior = bench.state();
    let copy_before = bench.copy();
    let running_before = bench.sim.config(Datastore::Running).serialize();
    let outcome = if plan.is_empty() {
        Err(TxnError::ExpiredPlan {
            device: bench.id(),
            base: plan.version_base,
            present: None,
        })
    } else {
        bench.apply(&plan).await
    };
    Execution {
        bench,
        plan,
        outcome,
        prior,
        copy_before,
        running_before,
    }
}

fn params_of(departure: &Interfaces) -> Params {
    Params::candidate(config_of(departure)).without_validate()
}

// ---------------------------------------------------------------------------------------
// Properties
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-SIG-1, BRIEF-TEST-2
#[test]
fn prop_bytes_sent_equal_to_plan() {
    let Some(ids) = parent_or_child("prop_bytes_sent_equal_to_plan") else {
        return;
    };
    let mut runner = TestRunner::new(setting());
    let outcome = runner.run(&(interfaces(), interfaces()), |(departure, desired)| {
        let example = do_block(execute(ids.clone(), params_of(&departure), &desired));
        prop_assume!(!example.plan.is_empty());
        prop_assert!(
            example.outcome.is_ok(),
            "application : {:?}",
            example.outcome
        );
        let mut expected = vec!["hello".to_owned()];
        expected.extend(plan_ops(&example.plan));
        expected.push("close-session".to_owned());
        prop_assert_eq!(example.bench.ops_sim(), expected);
        let editions: Vec<_> = example
            .bench
            .sim
            .log()
            .into_iter()
            .filter(|m| {
                matches!(m.direction, Direction::Received)
                    && operation_name(&m.xml) == "edit-config"
            })
            .collect();
        prop_assert_eq!(editions.len(), 1);
        prop_assert!(contains_bytes(&editions[0].bytes, &example.plan.load));
        Ok(())
    });
    assert!(outcome.is_ok(), "{outcome:?}");
}

// exigence: BRIEF-SIG-1, BRIEF-TEST-2
#[test]
fn prop_device_and_copy_equal_to_target() {
    let Some(ids) = parent_or_child("prop_device_and_copy_equal_to_target") else {
        return;
    };
    let mut runner = TestRunner::new(setting());
    let outcome = runner.run(&(interfaces(), interfaces()), |(departure, desired)| {
        let example = do_block(execute(ids.clone(), params_of(&departure), &desired));
        prop_assume!(!example.plan.is_empty());
        prop_assert!(
            example.outcome.is_ok(),
            "application : {:?}",
            example.outcome
        );
        let mode = example.plan.defaults_mode;
        let device = compare(&example.bench.tree_sim(), &example.plan.desired, mode);
        prop_assert!(device.is_ok_and(|d| d.is_empty()), "running = cible");
        let copy = compare(&example.bench.copy().tree, &example.plan.desired, mode);
        prop_assert!(copy.is_ok_and(|d| d.is_empty()), "copie = cible");
        Ok(())
    });
    assert!(outcome.is_ok(), "{outcome:?}");
}

// exigence: RFC6241-8.3.4.1-MUST-1, BRIEF-TEST-2
#[test]
fn prop_failure_changes_nothing() {
    let Some(ids) = parent_or_child("prop_failure_changes_nothing") else {
        return;
    };
    let mut runner = TestRunner::new(setting());
    let outcome = runner.run(
        &(interfaces(), interfaces(), 0usize..4),
        |(departure, desired, choice)| {
            // 0: lock, 1: edit-config, 2: validate (played by the spy), 3: commit
            let mut params = Params::candidate(config_of(&departure)).without_validate();
            match choice {
                0 => {
                    params =
                        params.with_failures(vec![failure_error_rpc("lock", Repetition::Always)])
                }
                1 => {
                    params = params
                        .with_failures(vec![failure_error_rpc("edit-config", Repetition::Always)]);
                }
                3 => {
                    params =
                        params.with_failures(vec![failure_error_rpc("commit", Repetition::Always)])
                }
                _ => params.validate = true,
            }
            let validate = choice == 2;
            let example = do_block(async {
                let bench = Bench::create(ids.clone(), params).await;
                bench.ctx.validate_refused.store(validate, Ordering::SeqCst);
                let plan = bench.plan_to(&config_of(&desired));
                let prior = bench.state();
                let copy_before = bench.copy();
                let running_before = bench.sim.config(Datastore::Running).serialize();
                let outcome = if plan.is_empty() {
                    Err(TxnError::ExpiredPlan {
                        device: bench.id(),
                        base: plan.version_base,
                        present: None,
                    })
                } else {
                    bench.apply(&plan).await
                };
                Execution {
                    bench,
                    plan,
                    outcome,
                    prior,
                    copy_before,
                    running_before,
                }
            });
            prop_assume!(!example.plan.is_empty());
            prop_assert!(example.outcome.is_err(), "l'étape refusée fait échouer");
            let after = example.bench.copy();
            prop_assert!(after.tree == example.copy_before.tree, "copie inchangée");
            prop_assert_eq!(after.version, example.copy_before.version);
            prop_assert_eq!(
                example.bench.sim.config(Datastore::Running).serialize(),
                example.running_before.clone(),
                "running inchangé"
            );
            prop_assert_eq!(
                example.bench.ops().contains(&"unlock".to_owned()),
                choice != 0,
                "le verrou pris est rendu, sauf si le lock lui-même est refusé"
            );
            let state = example.bench.state();
            prop_assert_eq!(
                state.version,
                example.prior.version,
                "aucun commit de config"
            );
            prop_assert_eq!(
                state.commits,
                example.prior.commits + 2,
                "marqueur de début et clôture"
            );
            let marks = example.bench.marks();
            prop_assert!(
                matches!(marks[0].kind, BrandKind::Failure { .. }),
                "clôture écrite"
            );
            prop_assert!(
                matches!(marks[1].kind, BrandKind::Begin { .. }),
                "début écrit"
            );
            Ok(())
        },
    );
    assert!(outcome.is_ok(), "{outcome:?}");
}

// exigence: BRIEF-SIG-1, BRIEF-TEST-2
#[test]
fn prop_copy_equal_to_reread() {
    let Some(ids) = parent_or_child("prop_copy_equal_to_reread") else {
        return;
    };
    let mut runner = TestRunner::new(setting());
    let outcome = runner.run(&(interfaces(), interfaces()), |(departure, desired)| {
        // A single runtime for both steps: the simulator started by `execute` dies with
        // its runtime.
        let (example, reread_entry, in_phase) = do_block(async {
            let example = execute(ids.clone(), params_of(&departure), &desired).await;
            if example.plan.is_empty() || example.outcome.is_err() {
                return (example, None, false);
            }
            let bench = &example.bench;
            let mut session = bench.session().await;
            let reread_entry = ok(
                read_device_config(&bench.id(), &mut session, &bench.settings(), &bench.schema)
                    .await,
                "relecture",
            );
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
            let in_phase = report.in_phase();
            (example, Some(reread_entry), in_phase)
        });
        prop_assume!(!example.plan.is_empty());
        prop_assert!(
            example.outcome.is_ok(),
            "application : {:?}",
            example.outcome
        );
        let bench = &example.bench;
        let Some(reread_entry) = reread_entry else {
            return Err(proptest::test_runner::TestCaseError::fail(
                "relecture absente",
            ));
        };
        prop_assert!(bench.copy().tree == reread_entry, "copie = relecture");
        prop_assert!(in_phase, "check-sync : en phase");
        Ok(())
    });
    assert!(outcome.is_ok(), "{outcome:?}");
}

// exigence: BRIEF-SIG-1, BRIEF-TEST-2
#[test]
fn prop_effect_coherent_with_simulator() {
    let Some(ids) = parent_or_child("prop_effect_coherent_with_simulator") else {
        return;
    };
    let mut runner = TestRunner::new(setting());
    let outcome = runner.run(
        &(interfaces(), interfaces(), 0usize..10),
        |(departure, desired, choice)| {
            // 0 to 6: cut at the (choice + 1)-th RPC (lock, get-config, edit-config, commit,
            // read-back, unlock, close-session); 7 to 9: <rpc-error> on lock, edit-config or commit
            let failure = match choice {
                0..=6 => Failure {
                    trigger: Trigger::AfterMessages(choice as u64),
                    effect: Effect::CutConnection,
                    repetition: Repetition::Once,
                },
                7 => failure_error_rpc("lock", Repetition::Always),
                8 => failure_error_rpc("edit-config", Repetition::Always),
                _ => failure_error_rpc("commit", Repetition::Always),
            };
            let params = params_of(&departure).with_failures(vec![failure]);
            let example = do_block(execute(ids.clone(), params, &desired));
            prop_assume!(!example.plan.is_empty());
            let changed =
                example.bench.sim.config(Datastore::Running).serialize() != example.running_before;
            match &example.outcome {
                Ok(_) => {
                    prop_assert!(
                        example.bench.copy().tree == example.bench.tree_sim(),
                        "une transaction sans erreur laisse copie et équipement d'accord"
                    );
                }
                Err(e) => {
                    let effect = e.effect_on_device();
                    prop_assert!(
                        effect != EffectOnDevice::Unchanged || !changed,
                        "effet inchangé alors que running a changé : {e:?}"
                    );
                    prop_assert!(
                        effect != EffectOnDevice::Modified || changed,
                        "effet modifié alors que running n'a pas changé : {e:?}"
                    );
                }
            }
            Ok(())
        },
    );
    assert!(outcome.is_ok(), "{outcome:?}");
}

// exigence: BRIEF-SIG-1, BRIEF-TEST-2
#[test]
fn prop_error_before_connection_sends_nothing() {
    let Some(ids) = parent_or_child("prop_error_before_connection_sends_nothing") else {
        return;
    };
    let mut runner = TestRunner::new(setting());
    let outcome = runner.run(
        &(interfaces(), interfaces(), 0usize..7),
        |(departure, desired, choice)| {
            let verdict = do_block(async {
                let bench = Bench::create(ids.clone(), params_of(&departure)).await;
                let to = if choice == 3 { &departure } else { &desired };
                let mut plan = bench.plan_to(&config_of(to));
                let mut options = bench.options("alice", "j1");
                let mut eq = bench.device();
                let mut _block = None;
                match choice {
                    // different device
                    0 => plan.device = ok(DeviceId::new("r2"), "identifiant"),
                    // different fingerprint
                    1 => {
                        options.fingerprint_expected = Some(PlanFingerprint::from_bytes([0xAA; 32]))
                    }
                    // stale plan
                    2 => plan.version_base = CommitNumber(bench.copy().version.0 + 1000),
                    // empty plan: `to` is the starting point
                    3 => {}
                    // unfinished transaction
                    4 => {
                        bench.marker(&start_message(
                            IdTransaction::new(),
                            &bench.id(),
                            &plan.fingerprint,
                        ));
                    }
                    // credentials absent from the environment
                    5 => {
                        eq = ok(
                            Device::new(
                                "r1",
                                "127.0.0.1",
                                PROFILE_NAME,
                                CredentialsSource::Environment {
                                    user: "NOS_WP124T_ABSENTE_U".to_owned(),
                                    password: "NOS_WP124T_ABSENTE_M".to_owned(),
                                },
                                &bench.sim.fingerprint_host_key(),
                            ),
                            "équipement sans identifiants",
                        )
                        .with_port(bench.sim.address().port());
                    }
                    // start marker refused by the store
                    _ => _block = Some(ok(bench.store.writing(), "écriture bloquée")),
                }
                if choice != 3 && plan.is_empty() {
                    return None;
                }
                let connector = SpyWatcher {
                    inner: bench.connector(),
                    ctx: Arc::clone(&bench.ctx),
                };
                bench.sim.clear_log();
                let res = apply_plan(&plan, &connector, &eq, bench.store, &options).await;
                let nothing_to_do =
                    matches!(&res, Ok(r) if r.outcome == ApplicationResult::NothingToDo);
                Some((res.is_err() || nothing_to_do, bench.sim.log().is_empty()))
            });
            prop_assume!(verdict.is_some());
            let (denial, silence) = verdict.unwrap_or((false, false));
            prop_assert!(
                denial,
                "un contrôle d'avant la connexion refuse (ou rien à faire)"
            );
            prop_assert!(silence, "le simulateur ne reçoit aucun message");
            Ok(())
        },
    );
    assert!(outcome.is_ok(), "{outcome:?}");
}

// exigence: NSO-TXN-HORSBANDE-01, BRIEF-TEST-2
#[test]
fn prop_out_of_sync_writes_nothing() {
    let Some(ids) = parent_or_child("prop_out_of_sync_writes_nothing") else {
        return;
    };
    let mut runner = TestRunner::new(setting());
    let outcome = runner.run(
        &(interfaces(), interfaces(), 0usize..3),
        |(departure, desired, choice)| {
            // change made outside the tool, in the profile root
            let mut out = departure.clone();
            match (choice, out.keys().next().copied()) {
                (0, Some(k)) => {
                    out.insert(k, (9, 1));
                }
                (1, _) => {
                    out.insert(9, (0, 1));
                }
                (_, Some(k)) => {
                    out.remove(&k);
                }
                (_, None) => {
                    out.insert(9, (0, 1));
                }
            }
            let verdict = do_block(async {
                let bench = Bench::create(ids.clone(), params_of(&departure)).await;
                let plan = bench.plan_to(&config_of(&desired));
                if plan.is_empty() {
                    return None;
                }
                // Realistic out-of-tool write (commit from another session): `running` AND
                // `candidate` change, otherwise `lock` on `candidate` is refused (RFC 6241 §7.5).
                for ds in [Datastore::Running, Datastore::Candidate] {
                    bench.sim.replace_config(ds, config_of(&out));
                }
                let prior = bench.state();
                let res = bench.apply(&plan).await;
                let ops = bench.ops();
                Some((
                    matches!(res, Err(TxnError::OutOfSync { .. })),
                    ops,
                    bench.state().version == prior.version,
                ))
            });
            prop_assume!(verdict.is_some());
            let (hors_synchro, ops, version_intacte) =
                verdict.unwrap_or((false, Vec::new(), false));
            prop_assert!(hors_synchro, "HorsSynchro attendu");
            prop_assert!(
                !ops.contains(&"edit-config".to_owned()),
                "aucun edit-config"
            );
            prop_assert!(!ops.contains(&"commit".to_owned()), "aucun commit");
            prop_assert!(ops.contains(&"unlock".to_owned()), "unlock rendu");
            prop_assert!(version_intacte, "aucun commit de config");
            Ok(())
        },
    );
    assert!(outcome.is_ok(), "{outcome:?}");
}
