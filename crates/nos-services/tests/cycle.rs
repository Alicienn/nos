//! Locked tests (WP316T): lifecycle of a service (`CycleServices::compute`, `schedule`,
//! `apply`) on protocol simulators, failures included (contract WP302 §5).
//!
//! Setup: that of `crates/nos-txn/tests/failures_annex.rs` (WP325T). Each test that needs the
//! simulators re-runs the binary on its own (credentials set by
//! `Command::env`). The pure-calculation tests (`compute`) open no simulator.
//!
//! The fault triggers of the simulator look only at their own step and are consumed at the
//! first pass: to target the confirmation (2nd `commit`), a first trigger consumes the provisional
//! commit.
//!
//! The module `tailf-ncs` below is a **minimal invented writing** (it only defines the extension
//! `servicepoint`); no Cisco model is read or versioned.
//!
//! These tests depend on WP316 (cycle body), WP315 (memory), WP313 / WP314 (templates), WP319
//! (registry), WP310 (`service_point` of `nos-yang`) and WP325 (transaction annexes): they fail as long as one of
//! these bodies is in `unimplemented!`.

use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, BTreeSet};
use std::hash::{BuildHasher, Hasher};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nos_connect::errors::ConnectionError;
use nos_connect::netconf_client::{
    Capabilities, ClientNetconf, Connector, ExchangeObserver, NetconfConnector,
};
use nos_connect::netconf_transport::SshTarget;
use nos_connect::profile::{DeviceProfile, EffectiveSettings};
use nos_data::codec_xml::{DecodingOptions, decoder_xml};
use nos_data::path::DataPath;
use nos_data::tree::DataTree;
use nos_data::value::DataValue;
use nos_devices::drifts::{SyncState, verify_drifts};
use nos_devices::inventory::{CredentialsSource, Device, Inventory};
use nos_devices::sync::sync_from;
use nos_services::cycle::{
    CycleEntry, CycleServices, OperationService, PlanService, ServiceResult, ServiceWarning,
    TransactionExecutor,
};
use nos_services::errors::ServiceError;
use nos_services::memory::{
    AnnexesService, DATA_ANNEX_PREFIX, DevicesState, IdInstance, MEMORY_ANNEX_PREFIX,
    MemoryStorage, ServiceFreshness, ServiceLoading, ServiceMemory, plan_annexes,
};
use nos_services::servicepoint::{Implementation, ServiceCallback, ServicePointRegistry};
use nos_services::template::evaluation::{DeviceEffect, Effects, SchemasProvider, TemplateContext};
use nos_services::template::{OperationTemplate, Template};
use nos_store::engine::{CommitNumber, ConfigStored, DeviceId, Store, Timestamp};
use nos_store::history_log::{CommitSummary, LogFilter};
use nos_testkit::sim_behaviors::{Effect, Failure, OperationStep, Repetition, Trigger};
use nos_testkit::sim_netconf::{
    Authentication as AuthSim, ConfigSimulator, Direction, ModuleYang, Simulator, SimulatorHandle,
};
use nos_testkit::sim_store::{Datastore, LightSchema, NS_NETCONF_BASE, NodeXml, TagError};
use nos_txn::errors::TxnError;
use nos_txn::locks::LockManager;
use nos_txn::plan::ModificationTarget;
use nos_txn::tracked::IdTransaction;
use nos_txn::transaction::{
    Clock, DeviceProvider, OptionsTransaction, PlanTransaction, Transaction, TransactionContext,
    TransactionReport, TransactionResult, TransactionSettings, multiple_unfinished_transactions,
    resume_transactions,
};
use nos_yang::context::{ContextBuilder, FormatSource, YangContext};

const NS: &str = "urn:nos:wp316t";
const NS_SVC: &str = "urn:nos:wp316t:svc";
const MODULE_NAME: &str = "nos-wp316t";
const VAR_USER: &str = "NOS_WP316T_UTILISATEUR";
const VAR_PASSWORD: &str = "NOS_WP316T_MOT_DE_PASSE";
const VAR_CHILD: &str = "NOS_WP316T_ENFANT";
const LIGHT_SCHEMA: &str =
    "lists:\n  - path: /{urn:nos:wp316t}conf/{urn:nos:wp316t}interface\n    keys: [nom]\n";
const DEPARTURE_MS: u64 = 1_700_000_000_000;
const PROFILE: &str = "p-candidate-valide";

/// Device model: `mtu` does not exceed 9000 (rule `must` checked by `validate_complete`).
const MODULE_YANG: &str = r#"module nos-wp316t {
  yang-version 1.1;
  namespace "urn:nos:wp316t";
  prefix w;
  revision 2024-01-10 { description "test"; }
  container conf {
    list interface {
      key "nom";
      leaf nom { type string; }
      leaf description { type string; }
      leaf mtu {
        type uint32;
        must ". <= 9000" { error-message "mtu trop grand"; }
      }
    }
  }
}
"#;

/// Minimal invented writing of the module that defines `servicepoint` (no Cisco model).
const MODULE_NCS: &str = r#"module tailf-ncs {
  yang-version 1.1;
  namespace "http://tail-f.com/ns/ncs";
  prefix ncs;
  extension servicepoint { argument name; }
}
"#;

/// Service model: `vpn` (template) and `cb` (Rust callback).
const MODULE_SVC: &str = r#"module svc-wp316t {
  yang-version 1.1;
  namespace "urn:nos:wp316t:svc";
  prefix s;
  import tailf-ncs { prefix ncs; }
  list vpn {
    key "name";
    ncs:servicepoint "vpn-p1";
    leaf name { type string; }
    leaf desc { type string; }
    list ep {
      key "device";
      leaf device { type string; }
      leaf iface { type string; }
      leaf mtu { type uint32; }
    }
  }
  list cb {
    key "name";
    ncs:servicepoint "cb-p1";
    leaf name { type string; }
  }
}
"#;

/// Template of point `vpn-p1`: one interface per termination.
const TEMPLATE_VPN: &str = r#"<config-template xmlns="http://tail-f.com/ns/config/1.0" servicepoint="vpn-p1">
  <devices xmlns="http://tail-f.com/ns/ncs">
    <?foreach {ep}?>
    <device>
      <name>{device}</name>
      <config>
        <conf xmlns="urn:nos:wp316t">
          <interface>
            <nom>{iface}</nom>
            <description>{../desc}</description>
            <mtu>{mtu}</mtu>
          </interface>
        </conf>
      </config>
    </device>
    <?end?>
  </devices>
</config-template>
"#;

/// Starting config of each device: (interface, description, mtu).
const DEPARTURE: [(&str, &str, u32); 2] = [("eth0", "old", 1500), ("eth1", "fiber", 1500)];

// ---------------------------------------------------------------------------------------
// General helpers (without unwrap or expect)
// ---------------------------------------------------------------------------------------

fn ok<T, E: std::fmt::Debug>(outcome: Result<T, E>, context: &str) -> T {
    outcome.unwrap_or_else(|e| panic!("{context} : {e:?}"))
}

fn present<T>(value: Option<T>, context: &str) -> T {
    value.unwrap_or_else(|| panic!("{context} : absent"))
}

/// The operation must fail: returns the error.
fn failure<T: std::fmt::Debug>(outcome: Result<T, ServiceError>) -> ServiceError {
    match outcome {
        Err(e) => e,
        Ok(v) => panic!("a failure was expected, got {v:?}"),
    }
}

/// Hexadecimal random string preceded by `path_prefix`.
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

/// Keeps the value for the whole process lifetime (test only).
fn leak<T>(value: T) -> &'static T {
    Box::leak(Box::new(value))
}

/// Credentials set by the parent in the child's environment.
#[derive(Clone)]
struct Credentials {
    user: String,
    password: String,
}

/// The devices read their credentials from the environment and edition 2024 forbids `set_var`
/// without `unsafe`: the test re-runs its own binary (`--exact`) with variables set by
/// `Command::env`. In the child: returns the credentials. In the parent: runs the child, checks that it
/// succeeded, returns `None`.
fn parent_or_child(test: &str) -> Option<Credentials> {
    if std::env::var(VAR_CHILD).as_deref() == Ok(test) {
        return Some(Credentials {
            user: ok(std::env::var(VAR_USER), "user variable"),
            password: ok(std::env::var(VAR_PASSWORD), "password variable"),
        });
    }
    let exe = ok(std::env::current_exe(), "test binary");
    let output: Output = ok(
        Command::new(exe)
            .args([test, "--exact", "--nocapture", "--test-threads=1"])
            .env(VAR_CHILD, test)
            .env(VAR_USER, random("u"))
            .env(VAR_PASSWORD, random("pwd"))
            .output(),
        "launch of the child test",
    );
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
        "the child test {test} failed :\n{text}"
    );
    None
}

fn contains_bytes(millstone: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && millstone.windows(needle.len()).any(|f| f == needle)
}

// ---------------------------------------------------------------------------------------
// Models, service data, device configs
// ---------------------------------------------------------------------------------------

fn compile(modules: &[&str]) -> Arc<YangContext> {
    let mut builder = ContextBuilder::new();
    for text in modules {
        builder = ok(
            builder.add_module_text(text, FormatSource::Yang),
            "test module",
        );
    }
    Arc::new(ok(builder.compile(), "module compilation"))
}

fn schema_device() -> Arc<YangContext> {
    compile(&[MODULE_YANG])
}

fn schema_service() -> Arc<YangContext> {
    compile(&[MODULE_NCS, MODULE_SVC])
}

fn decoder(schema: &Arc<YangContext>, xml: &str) -> DataTree {
    if xml.is_empty() {
        return DataTree::new(Arc::clone(schema));
    }
    ok(
        decoder_xml(schema, xml.as_bytes(), &DecodingOptions::default()),
        "decoding",
    )
}

/// Config of a device (XML text): one entry per (interface, description, mtu).
fn tree_conf(schema: &Arc<YangContext>, interfaces: &[(&str, &str, u32)]) -> DataTree {
    let mut xml = format!("<conf xmlns=\"{NS}\">");
    for (n, d, m) in interfaces {
        xml.push_str(&format!(
            "<interface><nom>{n}</nom><description>{d}</description><mtu>{m}</mtu></interface>"
        ));
    }
    xml.push_str("</conf>");
    decoder(schema, &xml)
}

/// A service instance `vpn`: name, description, terminations (device, interface, mtu).
struct Vpn {
    name: String,
    desc: String,
    eps: Vec<(String, String, u32)>,
}

fn vpn(name: &str, desc: &str, eps: &[(&str, &str, u32)]) -> Vpn {
    Vpn {
        name: name.to_owned(),
        desc: desc.to_owned(),
        eps: eps
            .iter()
            .map(|(d, i, m)| ((*d).to_owned(), (*i).to_owned(), *m))
            .collect(),
    }
}

/// NSO data view that contains these instances.
fn data_vpn(schema: &Arc<YangContext>, vpns: &[Vpn]) -> DataTree {
    let mut xml = String::new();
    for v in vpns {
        xml.push_str(&format!(
            "<vpn xmlns=\"{NS_SVC}\"><name>{}</name><desc>{}</desc>",
            v.name, v.desc
        ));
        for (d, i, m) in &v.eps {
            xml.push_str(&format!(
                "<ep><device>{d}</device><iface>{i}</iface><mtu>{m}</mtu></ep>"
            ));
        }
        xml.push_str("</vpn>");
    }
    decoder(schema, &xml)
}

/// Data view that contains these instances `cb` (service point with Rust callback).
fn data_cb(schema: &Arc<YangContext>, names: &[&str]) -> DataTree {
    let xml: String = names
        .iter()
        .map(|n| format!("<cb xmlns=\"{NS_SVC}\"><name>{n}</name></cb>"))
        .collect();
    decoder(schema, &xml)
}

fn path(text: &str) -> DataPath {
    ok(DataPath::parse(text), "path")
}

fn id(name: &str) -> IdInstance {
    IdInstance::from_path(&path(&format!("/svc-wp316t:vpn[name='{name}']")))
}

fn id_cb(name: &str) -> IdInstance {
    IdInstance::from_path(&path(&format!("/svc-wp316t:cb[name='{name}']")))
}

fn create(name: &str) -> OperationService {
    OperationService::Create {
        instance: id(name),
        point: "vpn-p1".to_owned(),
    }
}

fn modify(name: &str) -> OperationService {
    OperationService::Modify {
        instance: id(name),
        point: "vpn-p1".to_owned(),
    }
}

fn delete(name: &str) -> OperationService {
    OperationService::Delete { instance: id(name) }
}

fn memory_key(name: &str) -> String {
    format!("{MEMORY_ANNEX_PREFIX}{}", id(name).text())
}

fn data_key(name: &str) -> String {
    format!("{DATA_ANNEX_PREFIX}{}", id(name).text())
}

/// Path of an interface in a device's config.
fn interface_path(name: &str) -> DataPath {
    path(&format!("/nos-wp316t:conf/interface[nom='{name}']"))
}

fn names(list: &[&str]) -> BTreeSet<String> {
    list.iter().map(|n| (*n).to_owned()).collect()
}

/// Apply the plan to configs, as the device would: the targets replace the copies.
fn with_targets(configs: &DevicesState, plan: &PlanService) -> DevicesState {
    let mut sequence = configs.clone();
    for (device, target) in plan.targets() {
        sequence.insert(device.clone(), target.clone());
    }
    sequence
}

// ---------------------------------------------------------------------------------------
// Schemas, registry, cycle
// ---------------------------------------------------------------------------------------

struct SchemasTest {
    schema: Arc<YangContext>,
    names: Vec<String>,
}

impl SchemasTest {
    fn new(names: &[&str]) -> Arc<SchemasTest> {
        Arc::new(SchemasTest {
            schema: schema_device(),
            names: names.iter().map(|n| (*n).to_owned()).collect(),
        })
    }
}

impl SchemasProvider for SchemasTest {
    fn schema(&self, device: &str) -> Option<Arc<YangContext>> {
        self.names
            .iter()
            .any(|n| n == device)
            .then(|| Arc::clone(&self.schema))
    }

    fn profile(&self, device: &str) -> Option<String> {
        self.names
            .iter()
            .any(|n| n == device)
            .then(|| PROFILE.to_owned())
    }

    fn devices(&self) -> Vec<String> {
        self.names.clone()
    }
}

fn vpn_registry() -> Arc<ServicePointRegistry> {
    let registry = ServicePointRegistry::new();
    let template = ok(Template::parse("vpn", TEMPLATE_VPN), "template vpn");
    ok(
        registry.record("vpn-p1", Implementation::OnlyTemplate(Arc::new(template))),
        "recording of point vpn-p1",
    );
    Arc::new(registry)
}

/// Rust test callback: counts its calls, notes the received instance, may fail.
struct TestCallback {
    calls: AtomicUsize,
    instances: Mutex<Vec<String>>,
    failure: AtomicBool,
}

impl ServiceCallback for TestCallback {
    fn create(&self, context: &TemplateContext<'_>) -> Result<Effects, ServiceError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if let Ok(mut g) = self.instances.lock() {
            g.push(context.instance().to_string());
        }
        if self.failure.load(Ordering::SeqCst) {
            return Err(ServiceError::CallbackFailed {
                point: "cb-p1".to_owned(),
                reason: "test refusal".to_owned(),
            });
        }
        Ok(Effects::new(vec![DeviceEffect {
            device: "r1".to_owned(),
            path: path("/nos-wp316t:conf/interface[nom='cb1']/mtu"),
            operation: OperationTemplate::Merge,
            value: Some(DataValue::Uint32(1234)),
            insertion: None,
        }]))
    }
}

/// Pure-calculation setup: no simulator.
struct Pure {
    cycle: CycleServices,
    eq: Arc<YangContext>,
    svc: Arc<YangContext>,
    names: Vec<String>,
}

fn pure(devices: &[&str], registry: Arc<ServicePointRegistry>) -> Pure {
    let schemas: Arc<dyn SchemasProvider> = SchemasTest::new(devices);
    Pure {
        cycle: CycleServices::new(registry, schemas),
        eq: schema_device(),
        svc: schema_service(),
        names: devices.iter().map(|n| (*n).to_owned()).collect(),
    }
}

impl Pure {
    /// Starting config of each device.
    fn configs(&self) -> DevicesState {
        self.names
            .iter()
            .map(|n| (n.clone(), tree_conf(&self.eq, &DEPARTURE)))
            .collect()
    }

    fn data(&self, vpns: &[Vpn]) -> DataTree {
        data_vpn(&self.svc, vpns)
    }

    fn compute(
        &self,
        data: &DataTree,
        configs: &DevicesState,
        memory: &ServiceMemory,
        operations: &[OperationService],
    ) -> Result<PlanService, ServiceError> {
        self.cycle.compute(&CycleEntry {
            data,
            configs,
            memory,
            operations,
        })
    }
}

// ---------------------------------------------------------------------------------------
// Clock, device provider, testbed connector
// ---------------------------------------------------------------------------------------

/// Test clock: each read advances by one second.
struct TestClock(AtomicU64);

impl Clock for TestClock {
    fn now(&self) -> Timestamp {
        Timestamp(self.0.fetch_add(1000, Ordering::SeqCst))
    }
}

/// A single device module; settings taken from the profile and the stored capabilities.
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
            Ok(c) => {
                self.profile
                    .effective_settings(&c)
                    .map_err(|_| TxnError::DeviceNotSynchronized {
                        device: device.id.clone(),
                    })
            }
            Err(_) => Err(TxnError::DeviceNotSynchronized {
                device: device.id.clone(),
            }),
        }
    }
}

type Condition = Arc<dyn Fn() -> bool + Send + Sync>;

/// Waits (at most 10 s) for a condition to become true.
async fn wait(condition: &Condition) {
    for _ in 0..5000 {
        if condition() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

/// Testbed connector: a real session (simulator) per device, plus test commands: counting
/// connections, holding a connection until a condition.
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
                message: "port unknown to the bench".to_owned(),
            }),
        }
    }
}

// ---------------------------------------------------------------------------------------
// Testbed: simulators, store, inventory (type A devices: `candidate`, confirmed commit 1.1,
// `validate`)
// ---------------------------------------------------------------------------------------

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

/// `r1`, `r2`... without fault.
fn specs(n: usize) -> Vec<Spec> {
    (1..=n).map(|i| Spec::new(&format!("r{i}"))).collect()
}

fn element(name: &str) -> NodeXml {
    NodeXml::element(Some(NS), name)
}

fn config_departure_xml() -> NodeXml {
    let mut c = element("conf");
    for (n, d, m) in DEPARTURE {
        c = c.with_child(
            element("interface")
                .with_child(element("nom").with_text(n))
                .with_child(element("description").with_text(d))
                .with_child(element("mtu").with_text(&m.to_string())),
        );
    }
    NodeXml::element(Some(NS_NETCONF_BASE), "data").with_child(c)
}

/// Data tree of the roots `conf` of a `<data>`.
fn tree_of(schema: &Arc<YangContext>, root: &NodeXml) -> DataTree {
    let xml: String = root
        .children
        .iter()
        .filter(|e| e.name == "conf" && e.namespace_names.as_deref() == Some(NS))
        .map(|e| e.serialize())
        .collect();
    decoder(schema, &xml)
}

async fn start_sim(ids: &Credentials, spec: &Spec) -> SimulatorHandle {
    let mut cfg = ConfigSimulator::new_j2(
        &format!("sim-{}", spec.name),
        AuthSim::Password {
            user: ids.user.clone(),
            password: ids.password.clone(),
        },
    );
    cfg.config_initial = Some(Arc::new(config_departure_xml()));
    cfg.schema = ok(LightSchema::from_yaml(LIGHT_SCHEMA), "light schema");
    cfg.modules = vec![ModuleYang {
        name: MODULE_NAME.to_owned(),
        revision: "2024-01-10".to_owned(),
        namespace_names: NS.to_owned(),
        text: MODULE_YANG.to_owned(),
    }];
    cfg.manual_clock = true;
    cfg.behaviors.outages = spec.outages.clone();
    ok(Simulator::start(cfg).await, "simulator start")
}

/// A fault at a precise step, only once. The trigger only looks at **its** step and is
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

struct Bench {
    sims: BTreeMap<String, SimulatorHandle>,
    store: Store,
    schema: Arc<YangContext>,
    schema_svc: Arc<YangContext>,
    schemas: Arc<SchemasTest>,
    connector: BenchConnector,
    provider: BenchProvider,
    locks: LockManager,
    clock: TestClock,
    base: CommitNumber,
}

impl Bench {
    /// Starts the simulators, declares the devices and synchronizes them.
    async fn create(ids: Credentials, specs: Vec<Spec>) -> &'static Bench {
        let store = ok(Store::in_memory(), "store");
        let schema = schema_device();
        let profile = ok(DeviceProfile::from_yaml(&profile_yaml()), "profile");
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
                "device",
            )
            .with_port(port);
            ok(
                Inventory::on(&store).add(eq, &profile_names, "alice", Timestamp(DEPARTURE_MS)),
                "device declaration",
            );
            sims.insert(spec.name.clone(), sim);
        }
        let connector = BenchConnector {
            by_port,
            openings: AtomicUsize::new(0),
            retained_items: Mutex::new(BTreeMap::new()),
        };
        for (i, spec) in specs.iter().enumerate() {
            let id = ok(DeviceId::new(&spec.name), "identifier");
            let eq = present(
                ok(Inventory::on(&store).obtain(&id), "get the device"),
                "declared device",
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
                "initial sync",
            );
        }
        for sim in sims.values() {
            sim.clear_log();
        }
        connector.openings.store(0, Ordering::SeqCst);
        let base = present(
            ok(store.last_commit(), "last commit"),
            "at least one commit",
        );
        let names: Vec<&str> = specs.iter().map(|s| s.name.as_str()).collect();
        leak(Bench {
            sims,
            store,
            schema: Arc::clone(&schema),
            schema_svc: schema_service(),
            schemas: SchemasTest::new(&names),
            connector,
            provider: BenchProvider { schema, profile },
            locks: LockManager::new(),
            clock: TestClock(AtomicU64::new(DEPARTURE_MS)),
            base,
        })
    }

    fn id(&self, name: &str) -> DeviceId {
        ok(DeviceId::new(name), "identifier")
    }

    fn sim(&self, name: &str) -> &SimulatorHandle {
        match self.sims.get(name) {
            Some(s) => s,
            None => panic!("unknown simulator {name}"),
        }
    }

    fn ctx(&self) -> TransactionContext<'_, BenchConnector> {
        TransactionContext::new(
            &self.store,
            &self.connector,
            &self.locks,
            &self.provider,
            &self.clock,
        )
    }

    fn conf(&self, interfaces: &[(&str, &str, u32)]) -> DataTree {
        tree_conf(&self.schema, interfaces)
    }

    fn departure(&self) -> DataTree {
        self.conf(&DEPARTURE)
    }

    fn data(&self, vpns: &[Vpn]) -> DataTree {
        data_vpn(&self.schema_svc, vpns)
    }

    fn copy(&self, name: &str) -> ConfigStored {
        present(
            ok(
                self.store.read_config(&self.id(name), &self.schema),
                "read the copy",
            ),
            "copy",
        )
    }

    /// Current config (`running`) of the simulated device, decoded.
    fn running(&self, name: &str) -> DataTree {
        tree_of(&self.schema, &self.sim(name).config(Datastore::Running))
    }

    /// Kept copies of all devices.
    fn configs(&self) -> DevicesState {
        self.sims
            .keys()
            .map(|n| (n.clone(), self.copy(n).tree))
            .collect()
    }

    /// Freshness seen by `compute`: copies of the touched devices, memory annexes of the known or
    /// targeted instances.
    fn freshness(
        &self,
        memory: &ServiceMemory,
        operations: &[OperationService],
        plan: &PlanService,
    ) -> ServiceFreshness {
        let mut f = ServiceFreshness::default();
        for name in plan.touched_devices() {
            f.copies.insert(name.clone(), self.copy(&name).version);
        }
        let mut instances: BTreeSet<IdInstance> = memory.instances().into_iter().collect();
        for o in operations {
            instances.insert(o.instance().clone());
        }
        for i in instances {
            let key = format!("{MEMORY_ANNEX_PREFIX}{}", i.text());
            let number_value = ok(self.store.commit_number_annex(&key), "annex number");
            f.annexes.insert(key, number_value);
        }
        f
    }

    /// Commits written since the start of the testbed, from oldest to newest.
    fn commits(&self) -> Vec<CommitSummary> {
        let mut commits: Vec<CommitSummary> = ok(self.store.log(&LogFilter::default()), "journal")
            .into_iter()
            .filter(|c| c.number_value > self.base)
            .collect();
        commits.reverse();
        commits
    }

    /// **Configuration** commits (those that touch a device).
    fn commits_config(&self) -> Vec<CommitSummary> {
        self.commits()
            .into_iter()
            .filter(|c| !c.devices.is_empty())
            .collect()
    }

    fn annex(&self, key: &str) -> Option<Vec<u8>> {
        ok(self.store.read_annex(key), "reading the annex")
    }

    /// No annex in the store (all keys combined).
    fn no_annex(&self) -> bool {
        ok(self.store.annex_keys(""), "annex keys").is_empty()
    }

    fn openings(&self) -> usize {
        self.connector.openings.load(Ordering::SeqCst)
    }

    /// `true` if no simulator has received any message.
    fn no_message(&self) -> bool {
        self.sims.values().all(|s| s.log().is_empty())
    }

    fn clear_logs(&self) {
        for sim in self.sims.values() {
            sim.clear_log();
        }
        self.connector.openings.store(0, Ordering::SeqCst);
    }

    fn retain(&self, name: &str, condition: Condition) {
        let port = self.sim(name).address().port();
        if let Ok(mut g) = self.connector.retained_items.lock() {
            g.insert(port, condition);
        }
    }

    /// Condition "the device has finished its preparation": the sync check is done (a read `get-config`
    /// of `running`; the log is emptied after the initial synchronization, and the transaction waits
    /// for all devices before writing).
    fn condition_prepare(&'static self, name: &str) -> Condition {
        let sim = self.sim(name);
        Arc::new(move || {
            ops_of(sim)
                .iter()
                .any(|o| o.as_str() == "get-config:running")
        })
    }

    /// Another author (outside the service) changes the description of `eth1` on `name`: the device's
    /// copy moves on, without going through the service cycle.
    async fn writing_out_of_service(&self, name: &str, desired: &[(&str, &str, u32)]) {
        let mut t = Transaction::new_value();
        ok(
            t.modify(
                self.id(name),
                ModificationTarget::Wanted(self.conf(desired)),
            ),
            "modify outside the service",
        );
        let ctx = self.ctx();
        let options = OptionsTransaction::new_items("bob", "outside service");
        let plan = ok(t.schedule(&ctx, &options), "plan outside service");
        let report = ok(t.apply(&ctx, &plan, &options).await, "application");
        assert!(matches!(
            report.outcome,
            TransactionResult::WasApplied { .. }
        ));
    }
}

// ---------------------------------------------------------------------------------------
// Simulator log: what each device has received
// ---------------------------------------------------------------------------------------

/// Name of the operation of a received message, with its datastore.
fn operation_name(xml: &str) -> String {
    let Ok(root) = NodeXml::parse(xml) else {
        return "unreadable".to_owned();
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

/// Bytes of each `edit-config` received by the simulator.
fn revisions_of(sim: &SimulatorHandle) -> Vec<Vec<u8>> {
    sim.log()
        .into_iter()
        .filter(|m| {
            m.direction == Direction::Received && operation_name(&m.xml).starts_with("edit-config")
        })
        .map(|m| m.bytes)
        .collect()
}

// ---------------------------------------------------------------------------------------
// Workshop: the cycle, an executor and a store on top of the testbed
// ---------------------------------------------------------------------------------------

/// Memory store: the store's annexes. `record` prepares the annexes of the plan (`plan_annexes`) and notes
/// the received transaction identifier; a refusal may be requested.
struct BenchStorage {
    bench: &'static Bench,
    denial: AtomicBool,
    ids: Mutex<Vec<IdTransaction>>,
}

fn store_error(e: impl std::fmt::Display) -> ServiceError {
    ServiceError::MemoryStorage {
        reason: e.to_string(),
    }
}

impl BenchStorage {
    fn identifiers(&self) -> Vec<IdTransaction> {
        self.ids.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

impl MemoryStorage for BenchStorage {
    async fn do_load(&self) -> Result<ServiceLoading, ServiceError> {
        let store = &self.bench.store;
        let mut annexes = Vec::new();
        let mut freshness = ServiceFreshness::default();
        for key in store.annex_keys(MEMORY_ANNEX_PREFIX).map_err(store_error)? {
            let bytes = store
                .read_annex(&key)
                .map_err(store_error)?
                .ok_or_else(|| store_error("annex missing"))?;
            let number_value = store.commit_number_annex(&key).map_err(store_error)?;
            let text = key.trim_start_matches(MEMORY_ANNEX_PREFIX);
            let path = DataPath::parse(text).map_err(|e| ServiceError::Data(Box::new(e)))?;
            annexes.push((IdInstance::from_path(&path), bytes));
            freshness.annexes.insert(key, number_value);
        }
        let memory = ServiceMemory::since_annexes(&annexes)?;
        let mut data = BTreeMap::new();
        for key in store.annex_keys(DATA_ANNEX_PREFIX).map_err(store_error)? {
            let bytes = store
                .read_annex(&key)
                .map_err(store_error)?
                .ok_or_else(|| store_error("annex missing"))?;
            let text = key.trim_start_matches(DATA_ANNEX_PREFIX);
            let path = DataPath::parse(text).map_err(|e| ServiceError::Data(Box::new(e)))?;
            data.insert(
                IdInstance::from_path(&path),
                String::from_utf8_lossy(&bytes).into_owned(),
            );
        }
        Ok(ServiceLoading {
            memory,
            data,
            freshness,
        })
    }

    async fn record(
        &self,
        plan: &PlanService,
        transaction: &IdTransaction,
    ) -> Result<AnnexesService, ServiceError> {
        if let Ok(mut g) = self.ids.lock() {
            g.push(*transaction);
        }
        if self.denial.load(Ordering::SeqCst) {
            return Err(ServiceError::MemoryStorage {
                reason: "disk refused for the test".to_owned(),
            });
        }
        plan_annexes(plan)
    }
}

/// Executor on top of the testbed (what `nos-server` performs): instance locks (one lock per key, taken
/// in order), scheduling, freshness check then application, annex only. It notes what it
/// receives.
struct ExecBench {
    bench: &'static Bench,
    settings: TransactionSettings,
    locks: Mutex<BTreeMap<String, Arc<tokio::sync::Mutex<()>>>>,
    events: Mutex<Vec<String>>,
    ids: Mutex<Vec<IdTransaction>>,
    id_annex_only: Mutex<Option<IdTransaction>>,
}

fn service(e: TxnError) -> ServiceError {
    ServiceError::Transaction(Box::new(e))
}

impl ExecBench {
    fn note(&self, event: String) {
        if let Ok(mut g) = self.events.lock() {
            g.push(event);
        }
    }

    fn events(&self) -> Vec<String> {
        self.events.lock().map(|g| g.clone()).unwrap_or_default()
    }

    fn ids(&self) -> Vec<IdTransaction> {
        self.ids.lock().map(|g| g.clone()).unwrap_or_default()
    }

    fn id_annex(&self) -> Option<IdTransaction> {
        self.id_annex_only.lock().map(|g| *g).unwrap_or_default()
    }

    fn ctx(&self) -> TransactionContext<'_, BenchConnector> {
        self.bench.ctx().with_settings(self.settings.clone())
    }

    /// Freshness under the locks: copies of devices and annexes read by `compute`.
    fn check(&self, freshness: &ServiceFreshness) -> Result<(), ServiceError> {
        for (device, seen) in &freshness.copies {
            let id = DeviceId::new(device).map_err(|e| ServiceError::InvalidDevice {
                device: device.clone(),
                reason: e.to_string(),
            })?;
            let current = self
                .bench
                .store
                .read_config(&id, &self.bench.schema)
                .map_err(store_error)?
                .map(|c| c.version);
            if current != Some(*seen) {
                return Err(ServiceError::ServiceConflict {
                    element: format!("device {device}"),
                });
            }
        }
        for (key, seen) in &freshness.annexes {
            let current = self
                .bench
                .store
                .commit_number_annex(key)
                .map_err(store_error)?;
            if current != *seen {
                return Err(ServiceError::ServiceConflict {
                    element: format!("annex {key}"),
                });
            }
        }
        Ok(())
    }
}

impl TransactionExecutor for ExecBench {
    type Guard = Vec<tokio::sync::OwnedMutexGuard<()>>;

    async fn lock_instances(&self, keys: &[String]) -> Result<Self::Guard, ServiceError> {
        self.note(format!("locks {}", keys.join(",")));
        let mut guards = Vec::new();
        for key in keys {
            let lock = {
                let mut table = self.locks.lock().unwrap_or_else(|e| e.into_inner());
                Arc::clone(table.entry(key.clone()).or_default())
            };
            guards.push(lock.lock_owned().await);
        }
        Ok(guards)
    }

    fn schedule(
        &self,
        transaction: &Transaction,
        options: &OptionsTransaction,
        _annexes: &AnnexesService,
    ) -> Result<PlanTransaction, TxnError> {
        self.note("schedule".to_owned());
        if let Ok(mut g) = self.ids.lock() {
            g.push(transaction.id());
        }
        transaction.schedule(&self.ctx(), options)
    }

    async fn apply(
        &self,
        transaction: &Transaction,
        plan: &PlanTransaction,
        options: &OptionsTransaction,
        _annexes: &AnnexesService,
        freshness: &ServiceFreshness,
    ) -> Result<TransactionReport, ServiceError> {
        self.note("apply".to_owned());
        if let Ok(mut g) = self.ids.lock() {
            g.push(transaction.id());
        }
        self.check(freshness)?;
        let ctx = self.ctx();
        transaction
            .apply(&ctx, plan, options)
            .await
            .map_err(service)
    }

    async fn write_annex_only(
        &self,
        id: IdTransaction,
        options: &OptionsTransaction,
        annexes: &AnnexesService,
        freshness: &ServiceFreshness,
    ) -> Result<TransactionReport, ServiceError> {
        self.note("annexe_seule".to_owned());
        if let Ok(mut g) = self.id_annex_only.lock() {
            *g = Some(id);
        }
        self.check(freshness)?;
        let mut t = Transaction::new_value();
        for a in &annexes.writes {
            t.write_annex(&a.key, a.bytes.clone());
        }
        for key in &annexes.removals {
            t.remove_annex(key);
        }
        let ctx = self.ctx();
        let plan = t.schedule(&ctx, options).map_err(service)?;
        t.apply(&ctx, &plan, options).await.map_err(service)
    }
}

struct Workshop {
    bench: &'static Bench,
    cycle: CycleServices,
    exec: ExecBench,
    storage: BenchStorage,
}

impl Workshop {
    fn new(bench: &'static Bench) -> Workshop {
        Workshop::with_settings(bench, TransactionSettings::default())
    }

    fn with_settings(bench: &'static Bench, settings: TransactionSettings) -> Workshop {
        let schemas: Arc<dyn SchemasProvider> = Arc::clone(&bench.schemas) as _;
        Workshop {
            bench,
            cycle: CycleServices::new(vpn_registry(), schemas),
            exec: ExecBench {
                bench,
                settings,
                locks: Mutex::new(BTreeMap::new()),
                events: Mutex::new(Vec::new()),
                ids: Mutex::new(Vec::new()),
                id_annex_only: Mutex::new(None),
            },
            storage: BenchStorage {
                bench,
                denial: AtomicBool::new(false),
                ids: Mutex::new(Vec::new()),
            },
        }
    }

    fn options(&self) -> OptionsTransaction {
        OptionsTransaction::new_items("alice", "service vpn")
    }

    async fn memory(&self) -> ServiceMemory {
        ok(self.storage.do_load().await, "load").memory
    }

    /// A complete operation, as `nos-server` would do it: instance locks, memory loading, copies, `compute`,
    /// freshness, `apply`. The locks remain held until the end.
    async fn operate(
        &self,
        operations: &[OperationService],
        data: &DataTree,
    ) -> Result<(PlanService, ServiceResult), ServiceError> {
        let keys = self.cycle.lock_keys(data, operations)?;
        let _guard = self.exec.lock_instances(&keys).await?;
        let memory = self.storage.do_load().await?.memory;
        let configs = self.bench.configs();
        let plan = self.cycle.compute(&CycleEntry {
            data,
            configs: &configs,
            memory: &memory,
            operations,
        })?;
        let freshness = self.bench.freshness(&memory, operations, &plan);
        let outcome = self
            .cycle
            .apply(&plan, &self.exec, self.options(), &self.storage, &freshness)
            .await?;
        Ok((plan, outcome))
    }

    /// Calculates only (copies and memory read now): plan and freshness seen.
    async fn compute(
        &self,
        operations: &[OperationService],
        data: &DataTree,
    ) -> Result<(PlanService, ServiceFreshness), ServiceError> {
        let memory = self.storage.do_load().await?.memory;
        let configs = self.bench.configs();
        let plan = self.cycle.compute(&CycleEntry {
            data,
            configs: &configs,
            memory: &memory,
            operations,
        })?;
        let freshness = self.bench.freshness(&memory, operations, &plan);
        Ok((plan, freshness))
    }
}

/// A service `v1` on `r1` and `r2`, interface `svc1`.
fn vpn_v1(mtu_r1: u32, mtu_r2: u32) -> Vpn {
    vpn(
        "v1",
        "vpn-a",
        &[("r1", "svc1", mtu_r1), ("r2", "svc1", mtu_r2)],
    )
}

fn departure_with_svc1(mtu: u32) -> Vec<(&'static str, &'static str, u32)> {
    vec![DEPARTURE[0], DEPARTURE[1], ("svc1", "vpn-a", mtu)]
}

// ---------------------------------------------------------------------------------------
// Creation, modification, deletion
// ---------------------------------------------------------------------------------------

// exigence: NSO-SERVICE-CREATE-01
// exigence: NSO-SERVICE-MULTI-01
#[tokio::test]
async fn cycle_creation_two_devices() {
    let Some(ids) = parent_or_child("cycle_creation_two_devices") else {
        return;
    };
    let bench = Bench::create(ids, specs(2)).await;
    let at = Workshop::new(bench);
    let data = bench.data(&[vpn_v1(1400, 1400)]);
    let (plan, res) = ok(at.operate(&[create("v1")], &data).await, "creation");
    // two differences, a single transaction
    assert_eq!(plan.touched_devices(), names(&["r1", "r2"]));
    assert_eq!(plan.differences().len(), 2);
    assert!(matches!(
        res.transaction,
        TransactionResult::WasApplied { .. }
    ));
    assert_eq!(bench.commits_config().len(), 1, "a single config commit");
    assert_eq!(at.exec.events().iter().filter(|e| *e == "apply").count(), 1);
    // both devices and their copy have the config
    let expected = bench.conf(&departure_with_svc1(1400));
    for name in ["r1", "r2"] {
        assert!(bench.running(name) == expected, "{name} : running");
        assert!(bench.copy(name).tree == expected, "{name}: copy");
    }
    // memory contains the instance, in the store and in the result
    assert!(res.memory.contains(&id("v1")));
    let reread_entry = at.memory().await;
    assert!(
        reread_entry == res.memory,
        "the memory reread is that of the result"
    );
    assert_eq!(reread_entry.instances(), vec![id("v1")]);
    // both annexes of the instance are in the store
    assert!(bench.annex(&memory_key("v1")).is_some());
    assert!(bench.annex(&data_key("v1")).is_some());
    assert!(bench.locks.state().is_empty());
}

// exigence: NSO-SERVICE-MODIFY-01
// exigence: NSO-SERVICE-MODIFY-02
// exigence: BRIEF-PERF-5
#[tokio::test]
async fn cycle_modification_delta_minimal() {
    let Some(ids) = parent_or_child("cycle_modification_delta_minimal") else {
        return;
    };
    let bench = Bench::create(ids, specs(2)).await;
    let at = Workshop::new(bench);
    ok(
        at.operate(&[create("v1")], &bench.data(&[vpn_v1(1400, 1400)]))
            .await,
        "creation",
    );
    bench.clear_logs();
    // the parameter only changes the termination of r2
    let after = bench.data(&[vpn_v1(1400, 1450)]);
    let (plan, res) = ok(at.operate(&[modify("v1")], &after).await, "modification");
    assert_eq!(plan.touched_devices(), names(&["r2"]));
    assert!(matches!(
        res.transaction,
        TransactionResult::WasApplied { .. }
    ));
    // r1: no message, no lock, no connection
    assert!(bench.sim("r1").log().is_empty(), "r1 received nothing");
    assert_eq!(bench.openings(), 1, "a single connection (r2)");
    // r2: a single edit-config, carrying only the difference
    let editions = revisions_of(bench.sim("r2"));
    assert_eq!(editions.len(), 1);
    assert!(contains_bytes(&editions[0], b"1450"));
    for absent in ["vpn-a", "old", "fiber", "eth1"] {
        assert!(
            !contains_bytes(&editions[0], absent.as_bytes()),
            "the edit-config must not contain {absent}"
        );
    }
    // final state
    let expected_r2 = bench.conf(&departure_with_svc1(1450));
    assert!(bench.running("r2") == expected_r2);
    assert!(bench.running("r1") == bench.conf(&departure_with_svc1(1400)));
}

// exigence: NSO-SERVICE-MODIFY-03
#[tokio::test]
async fn cycle_modification_without_change_nothing_to_do() {
    let Some(ids) = parent_or_child("cycle_modification_without_change_nothing_to_do") else {
        return;
    };
    let bench = Bench::create(ids, specs(2)).await;
    let at = Workshop::new(bench);
    let data = bench.data(&[vpn_v1(1400, 1400)]);
    ok(at.operate(&[create("v1")], &data).await, "creation");
    bench.clear_logs();
    let events_before = at.exec.events().len();
    let commit_count = bench.commits().len();
    // same data: empty plan, memory unchanged
    let (plan, res) = ok(at.operate(&[modify("v1")], &data).await, "modification");
    assert!(plan.is_empty());
    assert!(!plan.memory_modified());
    assert_eq!(res.transaction, TransactionResult::NothingToDo);
    assert!(res.report.is_none());
    // no call to the executor after the locks, no commit, nothing sent
    assert_eq!(at.exec.events().len(), events_before + 1, "the locks only");
    assert_eq!(bench.commits().len(), commit_count);
    assert!(bench.no_message());
    assert_eq!(bench.openings(), 0);
}

// exigence: NSO-SERVICE-DELETE-01
// exigence: NSO-SERVICE-DELETE-03
// exigence: NSO-SERVICE-FASTMAP-04
#[tokio::test]
async fn cycle_deletion_reset_state() {
    let Some(ids) = parent_or_child("cycle_deletion_reset_state") else {
        return;
    };
    let bench = Bench::create(ids, specs(2)).await;
    let at = Workshop::new(bench);
    ok(
        at.operate(&[create("v1")], &bench.data(&[vpn_v1(1400, 1400)]))
            .await,
        "creation",
    );
    assert!(bench.running("r1") != bench.departure());
    let (plan, res) = ok(
        at.operate(&[delete("v1")], &bench.data(&[])).await,
        "deletion",
    );
    assert_eq!(plan.touched_devices(), names(&["r1", "r2"]));
    assert!(matches!(
        res.transaction,
        TransactionResult::WasApplied { .. }
    ));
    // exactly the configs from before the creation
    for name in ["r1", "r2"] {
        assert!(bench.running(name) == bench.departure(), "{name} : running");
        assert!(bench.copy(name).tree == bench.departure(), "{name}: copy");
    }
    // the memory and the two annexes of the instance have disappeared
    assert!(!res.memory.contains(&id("v1")));
    assert!(at.memory().await == ServiceMemory::new_value());
    assert!(bench.no_annex(), "memory and data annexes removed");
}

// exigence: NSO-SERVICE-DELETE-01
#[test]
fn cycle_deletion_instance_still_present_accepted() {
    let p = pure(&["r1", "r2"], vpn_registry());
    let configs = p.configs();
    let data = p.data(&[vpn_v1(1400, 1400)]);
    let creation = ok(
        p.compute(
            &data,
            &configs,
            &ServiceMemory::new_value(),
            &[create("v1")],
        ),
        "creation",
    );
    let after_creation = with_targets(&configs, &creation);
    // the data is still in the view: Delete accepts it anyway (the view is not consulted)
    let deletion = ok(
        p.compute(
            &data,
            &after_creation,
            creation.memory_after(),
            &[delete("v1")],
        ),
        "deletion",
    );
    assert_eq!(with_targets(&after_creation, &deletion), configs);
    assert!(deletion.memory_after() == &ServiceMemory::new_value());
}

// exigence: NSO-SERVICE-CREATE-02
#[tokio::test]
async fn cycle_creation_identical_plan_empty() {
    let Some(ids) = parent_or_child("cycle_creation_identical_plan_empty") else {
        return;
    };
    let bench = Bench::create(ids, specs(2)).await;
    let at = Workshop::new(bench);
    let v1 = vpn("v1", "vpn-a", &[("r1", "svc1", 1400), ("r2", "svc1", 1400)]);
    ok(
        at.operate(&[create("v1")], &bench.data(&[v1])).await,
        "creation de v1",
    );
    bench.clear_logs();
    let commits_before = bench.commits().len();
    let config_before = bench.commits_config().len();
    let ids_service_before = at.storage.identifiers().len();
    // v2: same effects as v1
    let v1 = vpn("v1", "vpn-a", &[("r1", "svc1", 1400), ("r2", "svc1", 1400)]);
    let v2 = vpn("v2", "vpn-a", &[("r1", "svc1", 1400), ("r2", "svc1", 1400)]);
    let data = bench.data(&[v1, v2]);
    let (plan, res) = ok(at.operate(&[create("v2")], &data).await, "creation de v2");
    // empty device plan, memory modified
    assert!(plan.is_empty());
    assert!(plan.touched_devices().is_empty());
    assert!(plan.memory_modified());
    // no transaction to a device: no connection, no message, no config commit
    assert_eq!(bench.openings(), 0);
    assert!(bench.no_message());
    assert_eq!(bench.commits_config().len(), config_before);
    // one more commit only, containing only the annexes of v2
    let commits = bench.commits();
    assert_eq!(commits.len(), commits_before + 1);
    assert!(commits[commits.len() - 1].devices.is_empty());
    assert!(matches!(
        res.transaction,
        TransactionResult::WasApplied { .. }
    ));
    assert!(res.report.is_some());
    assert!(bench.annex(&memory_key("v2")).is_some());
    assert!(bench.annex(&data_key("v2")).is_some());
    // new transaction identifier: that of the store, that of the executor, that of the report
    let ids_storage = at.storage.identifiers();
    assert_eq!(ids_storage.len(), ids_service_before + 1);
    let new = ids_storage[ids_storage.len() - 1];
    assert_eq!(at.exec.id_annex(), Some(new));
    assert!(
        !at.exec.ids().contains(&new),
        "it is the identifier of no built Transaction"
    );
    // memory contains both instances, the shared node is counted twice
    let reread_entry = at.memory().await;
    assert!(reread_entry == res.memory);
    assert_eq!(reread_entry.instances(), vec![id("v1"), id("v2")]);
    assert_eq!(reread_entry.counter("r1", &interface_path("svc1")), Some(2));
    assert_eq!(reread_entry.counter("r2", &interface_path("svc1")), Some(2));
}

// exigence: NSO-SERVICE-MODIFY-01
#[test]
fn cycle_conflict_modify_and_delete() {
    let p = pure(&["r1", "r2"], vpn_registry());
    let configs = p.configs();
    let data = p.data(&[vpn_v1(1400, 1400)]);
    let creation = ok(
        p.compute(
            &data,
            &configs,
            &ServiceMemory::new_value(),
            &[create("v1")],
        ),
        "creation",
    );
    let configs_after = with_targets(&configs, &creation);
    let memory = creation.memory_after().clone();
    for operations in [[modify("v1"), delete("v1")], [delete("v1"), modify("v1")]] {
        let e = failure(p.compute(&data, &configs_after, &memory, &operations));
        assert!(
            matches!(&e, ServiceError::OperationsConflict { instance } if *instance == id("v1")),
            "{e:?}"
        );
    }
    // nothing was calculated or modified
    assert!(memory == *creation.memory_after());
    assert_eq!(configs_after, with_targets(&configs, &creation));
}

// exigence: NSO-TXN-ATOMIQUE-09
// exigence: NSO-SERVICE-CREATE-01
#[tokio::test]
async fn cycle_local_commit_refused_nothing_sent() {
    let Some(ids) = parent_or_child("cycle_local_commit_refused_nothing_sent") else {
        return;
    };
    let bench = Bench::create(ids, specs(2)).await;
    let at = Workshop::new(bench);
    let last = ok(bench.store.last_commit(), "last commit");
    // r2's mtu 9100 violates the `must` of the device model
    let data = bench.data(&[vpn_v1(1400, 9100)]);
    let e = failure(at.operate(&[create("v1")], &data).await);
    match e {
        ServiceError::Transaction(t) => match *t {
            TxnError::DeviceValidationDenied { device, .. } => {
                assert_eq!(device.as_str(), "r2", "the error names the faulty device");
            }
            other => panic!("ValidationRefuseeEquipement expected, got {other:?}"),
        },
        other => panic!("Transaction expected, got {other:?}"),
    }
    // no connection, no message, no commit, no annex, memory unchanged
    assert_eq!(bench.openings(), 0);
    assert!(bench.no_message());
    assert_eq!(ok(bench.store.last_commit(), "last commit"), last);
    assert!(bench.no_annex());
    assert!(at.memory().await == ServiceMemory::new_value());
    assert!(bench.locks.state().is_empty());
}

// exigence: NSO-SERVICE-FASTMAP-03
#[test]
fn cycle_commutativity_creations() {
    let p = pure(&["r1", "r2"], vpn_registry());
    let configs = p.configs();
    // two instances that set `mtu` differently on the same node
    let data = p.data(&[
        vpn("va", "d", &[("r1", "eth0", 1400)]),
        vpn("vb", "d", &[("r1", "eth0", 9000), ("r2", "svc1", 1300)]),
    ]);
    let memory = ServiceMemory::new_value();
    let direct = ok(
        p.compute(&data, &configs, &memory, &[create("va"), create("vb")]),
        "direct order",
    );
    let inverse = ok(
        p.compute(&data, &configs, &memory, &[create("vb"), create("va")]),
        "inverse order",
    );
    assert_eq!(direct.operations(), inverse.operations());
    assert_eq!(direct.operations(), [create("va"), create("vb")]);
    assert_eq!(direct.targets(), inverse.targets());
    assert!(direct.memory_after() == inverse.memory_after());
    assert_eq!(direct.warnings(), inverse.warnings());
    assert_eq!(direct.touched_devices(), inverse.touched_devices());
    for (device, difference) in direct.differences() {
        let other = present(inverse.differences().get(device), "difference");
        assert_eq!(difference.changes(), other.changes());
    }
    // the last instance (identifier order) wins
    let expected = tree_conf(&p.eq, &[("eth0", "d", 9000), DEPARTURE[1]]);
    assert_eq!(direct.targets().get("r1"), Some(&expected));
}

// exigence: BRIEF-SIG-1
// exigence: NSO-SERVICE-FASTMAP-03
#[tokio::test]
async fn cycle_preview_equal_send() {
    let Some(ids) = parent_or_child("cycle_preview_equal_send") else {
        return;
    };
    let bench = Bench::create(ids, specs(2)).await;
    let at = Workshop::new(bench);
    let data = bench.data(&[vpn_v1(1400, 1400)]);
    let (plan, freshness) = ok(at.compute(&[create("v1")], &data).await, "compute");
    let annexes = ok(plan_annexes(&plan), "plan annexes");
    // the preview: planning twice gives the same fingerprint and the same loads
    let preview = ok(
        at.cycle.schedule(&plan, &at.exec, &at.options(), &annexes),
        "preview",
    );
    let other = ok(
        at.cycle.schedule(&plan, &at.exec, &at.options(), &annexes),
        "second preview",
    );
    assert_eq!(preview.fingerprint, other.fingerprint);
    assert_eq!(preview.devices.len(), 2);
    for (a, b) in preview.devices.iter().zip(&other.devices) {
        assert!(!a.plan.load.is_empty());
        assert_eq!(a.plan.load, b.plan.load);
    }
    // annexes are carried from planning
    let mut keys: Vec<String> = annexes.writes.iter().map(|a| a.key.clone()).collect();
    keys.sort();
    let scopes: Vec<String> = preview.annexes().into_iter().map(|(c, _)| c).collect();
    assert_eq!(scopes, keys);
    assert_eq!(bench.openings(), 0, "schedule connects to nothing");
    assert!(bench.no_message());
    // an expected fingerprint that differs is refused before any connection
    let (plan_other, _) = ok(
        at.compute(&[create("v1")], &bench.data(&[vpn_v1(1500, 1500)]))
            .await,
        "other plan",
    );
    let fingerprint_other = ok(
        at.cycle.schedule(
            &plan_other,
            &at.exec,
            &at.options(),
            &ok(plan_annexes(&plan_other), "annexes"),
        ),
        "other preview",
    )
    .fingerprint;
    let mut options = at.options();
    options.fingerprint_expected = Some(fingerprint_other);
    let e = failure(
        at.cycle
            .apply(&plan, &at.exec, options, &at.storage, &freshness)
            .await,
    );
    assert!(
        matches!(&e, ServiceError::Transaction(t) if matches!(**t, TxnError::DifferentFingerprint { .. })),
        "{e:?}"
    );
    assert_eq!(bench.openings(), 0);
    assert!(bench.no_message());
    // the seen fingerprint is accepted; what leaves is exactly what was announced
    let mut options = at.options();
    options.fingerprint_expected = Some(preview.fingerprint);
    let res = ok(
        at.cycle
            .apply(&plan, &at.exec, options, &at.storage, &freshness)
            .await,
        "application",
    );
    assert!(matches!(
        res.transaction,
        TransactionResult::WasApplied { .. }
    ));
    for announcement in &preview.devices {
        let name = announcement.sequence.device.as_str();
        let editions = revisions_of(bench.sim(name));
        assert_eq!(editions.len(), 1, "{name} : a single edit-config");
        assert!(
            contains_bytes(&editions[0], &announcement.plan.load),
            "{name} : the announced payload is the one sent, byte for byte"
        );
    }
}

// exigence: NSO-SERVICE-MODIFY-04
#[test]
fn cycle_concurrent_write_warning() {
    let p = pure(&["r1", "r2"], vpn_registry());
    let configs = p.configs();
    let data = p.data(&[
        vpn("va", "d", &[("r1", "eth0", 1400)]),
        vpn("vb", "d", &[("r1", "eth0", 9000)]),
    ]);
    let plan = ok(
        p.compute(
            &data,
            &configs,
            &ServiceMemory::new_value(),
            &[create("vb"), create("va")],
        ),
        "compute",
    );
    // the last (identifier order) wins
    let expected = tree_conf(&p.eq, &[("eth0", "d", 9000), DEPARTURE[1]]);
    assert_eq!(plan.targets().get("r1"), Some(&expected));
    // one warning per conflicting node, with both instances
    match plan.warnings() {
        [
            ServiceWarning::ConcurrentWrite {
                device,
                path,
                instances,
            },
        ] => {
            assert_eq!(device, "r1");
            assert!(path.to_string().ends_with("mtu"), "{path}");
            assert_eq!(instances, &vec![id("va"), id("vb")]);
        }
        other => panic!("a single warning expected, got {other:?}"),
    }
}

// exigence: BRIEF-SIG-1
// exigence: NSO-SERVICE-FASTMAP-03
#[tokio::test]
async fn cycle_pure_calculation_without_entry_output() {
    let Some(ids) = parent_or_child("cycle_pure_calculation_without_entry_output") else {
        return;
    };
    let bench = Bench::create(ids, specs(2)).await;
    let at = Workshop::new(bench);
    let data = bench.data(&[vpn_v1(1400, 1400)]);
    let configs = bench.configs();
    let memory = ServiceMemory::new_value();
    let last = ok(bench.store.last_commit(), "last commit");
    let prior = configs.clone();
    let operations = [create("v1")];
    let plan = ok(
        at.cycle.compute(&CycleEntry {
            data: &data,
            configs: &configs,
            memory: &memory,
            operations: &operations,
        }),
        "compute",
    );
    assert_eq!(plan.touched_devices(), names(&["r1", "r2"]));
    // neither connection, nor message, nor store write, inputs unchanged
    assert_eq!(bench.openings(), 0);
    assert!(bench.no_message());
    assert_eq!(ok(bench.store.last_commit(), "last commit"), last);
    assert!(bench.no_annex());
    assert_eq!(configs, prior);
    assert!(memory == ServiceMemory::new_value());
    assert!(at.exec.events().is_empty());
    assert!(bench.running("r1") == bench.departure());
}

// exigence: NSO-SERVICE-MULTI-01
#[test]
fn cycle_unknown_device() {
    // the template targets r9, absent from the device view
    let p = pure(&["r1"], vpn_registry());
    let configs = p.configs();
    let prior = configs.clone();
    let data = p.data(&[vpn(
        "v1",
        "vpn-a",
        &[("r1", "svc1", 1400), ("r9", "svc1", 1400)],
    )]);
    let memory = ServiceMemory::new_value();
    let e = failure(p.compute(&data, &configs, &memory, &[create("v1")]));
    assert!(
        matches!(&e, ServiceError::AbsentDeviceSchema { device } if device == "r9"),
        "{e:?}"
    );
    // nothing is kept
    assert_eq!(configs, prior);
    assert!(memory == ServiceMemory::new_value());
}

// exigence: NSO-SERVICE-MAPPING-06
// exigence: NSO-SERVICE-MAPPING-08
#[test]
fn cycle_callback_rust_used() {
    let callback = Arc::new(TestCallback {
        calls: AtomicUsize::new(0),
        instances: Mutex::new(Vec::new()),
        failure: AtomicBool::new(false),
    });
    let registry = ServicePointRegistry::new();
    ok(
        registry.record(
            "cb-p1",
            Implementation::Callback(Arc::clone(&callback) as _),
        ),
        "recording of the callback",
    );
    let p = pure(&["r1"], Arc::new(registry));
    let configs = p.configs();
    let data = data_cb(&p.svc, &["c1"]);
    let operation = OperationService::Create {
        instance: id_cb("c1"),
        point: "cb-p1".to_owned(),
    };
    let memory = ServiceMemory::new_value();
    // called once, with the instance's context; its effects are applied
    let plan = ok(
        p.compute(&data, &configs, &memory, std::slice::from_ref(&operation)),
        "compute",
    );
    assert_eq!(callback.calls.load(Ordering::SeqCst), 1);
    let views = callback
        .instances
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default();
    assert_eq!(views, vec![id_cb("c1").text().to_owned()]);
    assert_eq!(plan.touched_devices(), names(&["r1"]));
    let target = present(plan.targets().get("r1"), "target of r1");
    let mtu = target
        .obtain(&path("/nos-wp316t:conf/interface[nom='cb1']/mtu"))
        .and_then(|v| v.value().cloned());
    assert_eq!(mtu, Some(DataValue::Uint32(1234)));
    // a callback that fails: RappelEchoue, no effect, no plan
    callback.failure.store(true, Ordering::SeqCst);
    let e = failure(p.compute(&data, &configs, &memory, &[operation]));
    assert!(
        matches!(&e, ServiceError::CallbackFailed { point, .. } if point == "cb-p1"),
        "{e:?}"
    );
    assert_eq!(callback.calls.load(Ordering::SeqCst), 2);
    assert!(memory == ServiceMemory::new_value());
}

/// Callback that records whether it sees the device configs given to the cycle.
struct ConfigsSeen(AtomicBool);

impl ServiceCallback for ConfigsSeen {
    fn create(&self, context: &TemplateContext<'_>) -> Result<Effects, ServiceError> {
        let seen = context
            .configs()
            .and_then(|configs| configs.get("r1"))
            .is_some_and(|tree| !tree.is_empty());
        self.0.store(seen, Ordering::SeqCst);
        Ok(Effects::new(Vec::new()))
    }
}

// Review fix: on a create the template/callback sees the devices' current configs, like on a modify.
#[test]
fn cycle_create_sees_current_device_configs() {
    let seen = Arc::new(ConfigsSeen(AtomicBool::new(false)));
    let registry = ServicePointRegistry::new();
    ok(
        registry.record("cb-p1", Implementation::Callback(Arc::clone(&seen) as _)),
        "recording of the callback",
    );
    let p = pure(&["r1"], Arc::new(registry));
    let configs = p.configs();
    let data = data_cb(&p.svc, &["c1"]);
    let operation = OperationService::Create {
        instance: id_cb("c1"),
        point: "cb-p1".to_owned(),
    };
    let memory = ServiceMemory::new_value();
    ok(p.compute(&data, &configs, &memory, &[operation]), "compute");
    assert!(seen.0.load(Ordering::SeqCst), "create saw empty configs");
}

// exigence: NSO-SERVICE-CREATE-01
// exigence: NSO-SERVICE-MODIFY-01
#[test]
fn cycle_service_point_and_lock_keys() {
    let p = pure(&["r1"], vpn_registry());
    let data = p.data(&[vpn("va", "d", &[("r1", "svc1", 1400)])]);
    // sorted keys, no duplicates, `service:<point>/<instance>`; the point is the one of the schema
    let keys = ok(
        p.cycle.lock_keys(
            &data,
            &[create("vb"), create("va"), delete("vc"), create("va")],
        ),
        "lock keys",
    );
    let expected: Vec<String> = ["va", "vb", "vc"]
        .iter()
        .map(|n| format!("service:vpn-p1/{}", id(n).text()))
        .collect();
    assert_eq!(keys, expected);
    // an operation point different from the schema's: PointServiceInconnu, at the lock as at the calculation
    let other_point = OperationService::Create {
        instance: id("va"),
        point: "cb-p1".to_owned(),
    };
    let e = failure(p.cycle.lock_keys(&data, std::slice::from_ref(&other_point)));
    assert!(
        matches!(&e, ServiceError::UnknownServicePoint { point } if point == "cb-p1"),
        "{e:?}"
    );
    let e = failure(p.compute(
        &data,
        &p.configs(),
        &ServiceMemory::new_value(),
        &[other_point],
    ));
    assert!(
        matches!(&e, ServiceError::UnknownServicePoint { point } if point == "cb-p1"),
        "{e:?}"
    );
}

// ---------------------------------------------------------------------------------------
// Device refusal, stale copy, concurrent operations
// ---------------------------------------------------------------------------------------

// exigence: NSO-TXN-ATOMIQUE-01
// exigence: NSO-SERVICE-MULTI-01
#[tokio::test]
async fn cycle_one_device_refused_all_restored() {
    let Some(ids) = parent_or_child("cycle_one_device_refused_all_restored") else {
        return;
    };
    let denial = Failure {
        trigger: Trigger::Operation("edit-config".to_owned()),
        effect: Effect::RpcError {
            tag: TagError::InvalidValue,
            message: "refused for the test".to_owned(),
        },
        repetition: Repetition::Once,
    };
    let bench = Bench::create(
        ids,
        vec![Spec::new("r1"), Spec::new("r2").with_failures(vec![denial])],
    )
    .await;
    let at = Workshop::new(bench);
    let e = failure(
        at.operate(&[create("v1")], &bench.data(&[vpn_v1(1400, 1400)]))
            .await,
    );
    match e {
        ServiceError::Transaction(t) => match *t {
            TxnError::DeviceFailure { device, .. } => {
                assert_eq!(device.as_str(), "r2");
            }
            other => panic!("EchecEquipement expected, got {other:?}"),
        },
        other => panic!("Transaction expected, got {other:?}"),
    }
    // r1 returned to its previous config, r2 kept nothing; memory not recorded; no commit
    for name in ["r1", "r2"] {
        assert!(bench.running(name) == bench.departure(), "{name} : running");
        assert!(bench.copy(name).tree == bench.departure(), "{name}: copy");
    }
    assert!(bench.commits_config().is_empty());
    assert!(bench.no_annex());
    assert!(at.memory().await == ServiceMemory::new_value());
    assert!(bench.locks.state().is_empty());
}

// exigence: NSO-TXN-ATOMIQUE-09
// exigence: BRIEF-TEST-1
#[tokio::test]
async fn cycle_expired_copy_conflict_nothing_written() {
    let Some(ids) = parent_or_child("cycle_expired_copy_conflict_nothing_written") else {
        return;
    };
    let bench = Bench::create(ids, specs(2)).await;
    let at = Workshop::new(bench);
    ok(
        at.operate(&[create("v1")], &bench.data(&[vpn_v1(1400, 1400)]))
            .await,
        "creation",
    );
    // the modification's plan is calculated on today's copies
    let (plan, freshness) = ok(
        at.compute(&[modify("v1")], &bench.data(&[vpn_v1(1450, 1450)]))
            .await,
        "compute",
    );
    assert_eq!(plan.touched_devices(), names(&["r1", "r2"]));
    // then r1's copy changes outside the service cycle (sync, rollback...)
    bench
        .writing_out_of_service(
            "r1",
            &[
                DEPARTURE[0],
                ("eth1", "out-of-band", 1500),
                ("svc1", "vpn-a", 1400),
            ],
        )
        .await;
    let memory_before = at.memory().await;
    let annex_before = ok(bench.store.commit_number_annex(&memory_key("v1")), "number");
    let commits_before = bench.commits().len();
    bench.clear_logs();
    let e = failure(
        at.cycle
            .apply(&plan, &at.exec, at.options(), &at.storage, &freshness)
            .await,
    );
    assert!(
        matches!(&e, ServiceError::ServiceConflict { element } if element.contains("r1")),
        "{e:?}"
    );
    // nothing is written or sent: no commit, no annex, no message
    assert_eq!(bench.commits().len(), commits_before);
    assert!(bench.no_message());
    assert_eq!(bench.openings(), 0);
    assert!(at.memory().await == memory_before);
    assert_eq!(
        ok(bench.store.commit_number_annex(&memory_key("v1")), "number"),
        annex_before
    );
    assert!(bench.running("r2") == bench.conf(&departure_with_svc1(1400)));
    assert!(bench.locks.state().is_empty());
}

// exigence: NSO-TXN-ATOMIQUE-09
// exigence: NSO-SERVICE-MODIFY-01
#[tokio::test]
async fn cycle_two_calculations_without_lock_second_is_refused() {
    let Some(ids) = parent_or_child("cycle_two_calculations_without_lock_second_is_refused") else {
        return;
    };
    let bench = Bench::create(ids, specs(2)).await;
    let at = Workshop::new(bench);
    ok(
        at.operate(&[create("v1")], &bench.data(&[vpn_v1(1400, 1400)]))
            .await,
        "creation",
    );
    // two operations on the same instance computed on the same state, without serializing
    let (plan_a, fraicheur_a) = ok(
        at.compute(&[modify("v1")], &bench.data(&[vpn_v1(1450, 1450)]))
            .await,
        "compute A",
    );
    let (plan_b, fraicheur_b) = ok(
        at.compute(&[modify("v1")], &bench.data(&[vpn_v1(1480, 1480)]))
            .await,
        "compute B",
    );
    ok(
        at.cycle
            .apply(&plan_a, &at.exec, at.options(), &at.storage, &fraicheur_a)
            .await,
        "application of A",
    );
    let commits_after_a = bench.commits().len();
    let memory_after_a = at.memory().await;
    let e = failure(
        at.cycle
            .apply(&plan_b, &at.exec, at.options(), &at.storage, &fraicheur_b)
            .await,
    );
    assert!(matches!(e, ServiceError::ServiceConflict { .. }), "{e:?}");
    // the state is that of A, entirely
    assert_eq!(bench.commits().len(), commits_after_a);
    assert!(at.memory().await == memory_after_a);
    for name in ["r1", "r2"] {
        assert!(
            bench.running(name) == bench.conf(&departure_with_svc1(1450)),
            "{name}"
        );
        assert!(
            bench.copy(name).tree == bench.conf(&departure_with_svc1(1450)),
            "{name}"
        );
    }
}

// exigence: NSO-SERVICE-MODIFY-01
// exigence: NSO-TXN-ATOMIQUE-01
#[tokio::test]
async fn cycle_two_concurrent_operations_same_instance_serialized() {
    let Some(ids) = parent_or_child("cycle_two_concurrent_operations_same_instance_serialized")
    else {
        return;
    };
    let bench = Bench::create(ids, specs(2)).await;
    let at = Workshop::new(bench);
    ok(
        at.operate(&[create("v1")], &bench.data(&[vpn_v1(1400, 1400)]))
            .await,
        "creation",
    );
    // two modifications of the same instance at the same time: the instance lock serializes them,
    // the second recalculates on the state of the first (no freshness conflict)
    let data_a = bench.data(&[vpn_v1(1450, 1450)]);
    let data_b = bench.data(&[vpn_v1(1480, 1480)]);
    let operations = [modify("v1")];
    let (a, b) = tokio::join!(
        at.operate(&operations, &data_a),
        at.operate(&operations, &data_b)
    );
    ok(a, "operation A");
    ok(b, "operation B");
    // creation + two modifications, each in one config commit
    assert_eq!(bench.commits_config().len(), 3);
    // the final state is that of one of the two operations, entirely, everywhere, memory consistent
    let ultimate_a = bench.conf(&departure_with_svc1(1450));
    let ultimate_b = bench.conf(&departure_with_svc1(1480));
    let r1 = bench.running("r1");
    assert!(r1 == ultimate_a || r1 == ultimate_b, "mixed value");
    assert!(bench.running("r2") == r1);
    assert!(bench.copy("r1").tree == r1);
    assert!(bench.copy("r2").tree == r1);
    let memory = at.memory().await;
    assert_eq!(memory.instances(), vec![id("v1")]);
    assert_eq!(memory.counter("r1", &interface_path("svc1")), Some(1));
    // both operations took the same end-of-instance lock
    let key = format!("service:vpn-p1/{}", id("v1").text());
    let locks: Vec<String> = at
        .exec
        .events()
        .into_iter()
        .filter(|e| e.starts_with("locks"))
        .collect();
    assert_eq!(locks.len(), 3);
    assert!(locks.iter().all(|v| *v == format!("locks {key}")));
    assert!(bench.locks.state().is_empty());
}

// ---------------------------------------------------------------------------------------
// Failures
// ---------------------------------------------------------------------------------------

/// Devices still "to be resolved" (start marker without end), sorted.
fn unfinished_names(bench: &Bench) -> Vec<String> {
    let mut names: Vec<String> = ok(
        multiple_unfinished_transactions(&bench.store),
        "unfinished transactions",
    )
    .iter()
    .map(|t| t.device.as_str().to_owned())
    .collect();
    names.sort();
    names.dedup();
    names
}

/// Starts the creation of `v1` (r1 and r2) in a task, waits for the condition, then abandons it
/// abruptly (without a clean end, like a process that dies).
async fn abrupt_stop_creation(bench: &'static Bench, condition: Condition) {
    let data = bench.data(&[vpn_v1(1400, 1400)]);
    let task = tokio::spawn(async move {
        let at = Workshop::new(bench);
        let _ = at.operate(&[create("v1")], &data).await;
    });
    wait(&condition).await;
    assert!(condition(), "the condition of the abrupt stop never came");
    task.abort();
    let _ = task.await;
}

/// New context on the same store (the process restarted): resumption of transactions.
async fn resumption(bench: &'static Bench) {
    let ctx = TransactionContext::new(
        &bench.store,
        &bench.connector,
        leak(LockManager::new()),
        &bench.provider,
        &bench.clock,
    );
    ok(resume_transactions(&ctx, "alice", false).await, "resume");
}

/// Are the devices "in phase" with their copy?
async fn in_phase(bench: &'static Bench, name: &str) -> bool {
    let eq = present(
        ok(
            Inventory::on(&bench.store).obtain(&bench.id(name)),
            "get the device",
        ),
        "declared device",
    );
    let report = ok(
        verify_drifts(&bench.connector, &eq, None, &bench.schema, &bench.store).await,
        "checking the differences",
    );
    report.state == SyncState::InPhase
}

/// The device and its copy are at the starting config.
fn has_copied(bench: &Bench, name: &str) -> bool {
    bench.running(name) == bench.departure() && bench.copy(name).tree == bench.departure()
}

// exigence: BRIEF-TEST-6
// exigence: NSO-TXN-ATOMIQUE-09
#[tokio::test]
async fn failure_abrupt_stop_during_creation_then_resumption() {
    let Some(ids) = parent_or_child("failure_abrupt_stop_during_creation_then_resumption") else {
        return;
    };
    let bench = Bench::create(
        ids,
        vec![
            Spec::new("r1"),
            // r2's provisional commit remains unanswered: the task is abandoned at this moment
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
    abrupt_stop_creation(bench, received).await;
    // end locks released, markers still open, nothing in config, no memory
    assert!(bench.locks.state().is_empty(), "locks released on drop");
    assert_eq!(unfinished_names(bench), ["r1", "r2"]);
    assert!(bench.commits_config().is_empty());
    assert!(bench.no_annex());
    // new context on the same store, then resumption: return to the copy
    resumption(bench).await;
    for name in ["r1", "r2"] {
        assert!(has_copied(bench, name), "{name} : back to the copy");
        assert!(in_phase(bench, name).await, "{name}: in phase");
    }
    assert!(unfinished_names(bench).is_empty(), "markers closed");
    assert!(bench.commits_config().is_empty());
    assert!(bench.no_annex(), "no instance memory recorded");
    assert!(Workshop::new(bench).memory().await == ServiceMemory::new_value());
}

// exigence: BRIEF-TEST-6
// exigence: NSO-TXN-ATOMIQUE-09
#[tokio::test]
async fn failure_abrupt_stop_during_confirmation_then_resumption() {
    let Some(ids) = parent_or_child("failure_abrupt_stop_during_confirmation_then_resumption")
    else {
        return;
    };
    // the confirmations are applied, but their replies never arrive: the server dies before having
    // been able to write the final commit (the first trigger consumes the provisional commit, the
    // second hits the confirmation)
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
    let applied_all: Condition = {
        let (s1, s2) = (bench.sim("r1"), bench.sim("r2"));
        Arc::new(move || {
            [s1, s2].iter().all(|s| {
                ops_of(s).iter().any(|o| o == "commit-confirmation")
                    && s.confirmation_pending().is_none()
            })
        })
    };
    abrupt_stop_creation(bench, applied_all).await;
    // both devices have the desired config, the copy does not: no final commit, no annex
    assert!(bench.commits_config().is_empty());
    assert!(bench.no_annex());
    for name in ["r1", "r2"] {
        assert!(
            bench.running(name) == bench.conf(&departure_with_svc1(1400)),
            "{name}"
        );
        assert!(
            bench.copy(name).tree == bench.departure(),
            "{name} : copy unchanged"
        );
    }
    assert_eq!(unfinished_names(bench), ["r1", "r2"]);
    resumption(bench).await;
    for name in ["r1", "r2"] {
        assert!(has_copied(bench, name), "{name} : back to the copy");
        assert!(in_phase(bench, name).await, "{name}: in phase");
    }
    assert!(unfinished_names(bench).is_empty(), "markers closed");
    assert!(bench.commits_config().is_empty());
    assert!(bench.no_annex());
    assert!(Workshop::new(bench).memory().await == ServiceMemory::new_value());
}

// exigence: BRIEF-TEST-6
// exigence: NSO-TXN-ATOMIQUE-09
#[tokio::test]
async fn failure_abrupt_stop_during_preparation_then_resumption() {
    let Some(ids) = parent_or_child("failure_abrupt_stop_during_preparation_then_resumption")
    else {
        return;
    };
    let bench = Bench::create(ids, specs(2)).await;
    // r2 is not yet connected when r1 has finished its preparation: the stop falls between the two
    bench.retain("r2", Arc::new(|| false));
    abrupt_stop_creation(bench, bench.condition_prepare("r1")).await;
    assert!(bench.commits_config().is_empty());
    assert!(bench.no_annex());
    resumption(bench).await;
    for name in ["r1", "r2"] {
        assert!(has_copied(bench, name), "{name} : nothing changed");
    }
    assert!(unfinished_names(bench).is_empty());
    assert!(bench.commits_config().is_empty());
    assert!(bench.no_annex());
    assert!(Workshop::new(bench).memory().await == ServiceMemory::new_value());
}

// exigence: BRIEF-TEST-6
// exigence: NSO-TXN-ATOMIQUE-01
#[tokio::test]
async fn failure_outage_network_during_commit() {
    let Some(ids) = parent_or_child("failure_outage_network_during_commit") else {
        return;
    };
    let bench = Bench::create(
        ids,
        vec![
            Spec::new("r1"),
            // r2's provisional commit is applied, the reply never arrives
            Spec::new("r2").with_failures(vec![failing_step(
                "commit",
                OperationStep::Applied,
                Effect::CutConnection,
            )]),
        ],
    )
    .await;
    bench.retain("r2", bench.condition_prepare("r1"));
    let at = Workshop::new(bench);
    let e = failure(
        at.operate(&[create("v1")], &bench.data(&[vpn_v1(1400, 1400)]))
            .await,
    );
    assert!(
        matches!(&e, ServiceError::Transaction(t) if matches!(**t, TxnError::DeviceFailure { .. })),
        "{e:?}"
    );
    // abandonment: everything has come back, the copy is the earlier one, no memory
    for name in ["r1", "r2"] {
        assert!(has_copied(bench, name), "{name} : back to the copy");
    }
    assert!(bench.sim("r2").confirmation_pending().is_none());
    assert!(bench.commits_config().is_empty());
    assert!(bench.no_annex());
    assert!(at.memory().await == ServiceMemory::new_value());
    assert!(bench.locks.state().is_empty());
}

// exigence: BRIEF-TEST-6
// exigence: NSO-TXN-ATOMIQUE-09
#[tokio::test]
async fn failure_device_silent_timeout_abandon() {
    let Some(ids) = parent_or_child("failure_device_silent_timeout_abandon") else {
        return;
    };
    let bench = Bench::create(
        ids,
        vec![
            Spec::new("r1"),
            Spec::new("r2").with_failures(vec![failing_step(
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
    let at = Workshop::with_settings(bench, settings);
    let e = failure(
        at.operate(&[create("v1")], &bench.data(&[vpn_v1(1400, 1400)]))
            .await,
    );
    match e {
        ServiceError::Transaction(t) => match *t {
            TxnError::DeviceFailure { device, source, .. } => {
                assert_eq!(device.as_str(), "r2", "the error names the silent device");
                assert!(
                    matches!(source.cause(), ConnectionError::TimeoutExceeded { duration, .. }
                        if *duration == Duration::from_millis(500)),
                    "{source:?}"
                );
            }
            other => panic!("EchecEquipement expected, got {other:?}"),
        },
        other => panic!("Transaction expected, got {other:?}"),
    }
    for name in ["r1", "r2"] {
        assert!(has_copied(bench, name), "{name} : back to the copy");
    }
    assert!(bench.commits_config().is_empty());
    assert!(bench.no_annex());
    assert!(at.memory().await == ServiceMemory::new_value());
    assert!(bench.locks.state().is_empty());
}

// exigence: BRIEF-TEST-6
// exigence: NSO-TXN-ATOMIQUE-09
#[tokio::test]
async fn failure_storage_memory_refused_abandoned_all() {
    let Some(ids) = parent_or_child("failure_storage_memory_refused_abandoned_all") else {
        return;
    };
    let bench = Bench::create(ids, specs(2)).await;
    let at = Workshop::new(bench);
    at.storage.denial.store(true, Ordering::SeqCst);
    let e = failure(
        at.operate(&[create("v1")], &bench.data(&[vpn_v1(1400, 1400)]))
            .await,
    );
    assert!(matches!(e, ServiceError::MemoryStorage { .. }), "{e:?}");
    // the refusal is returned before any connection: all devices are intact, no commit
    assert_eq!(bench.openings(), 0);
    assert!(bench.no_message());
    for name in ["r1", "r2"] {
        assert!(has_copied(bench, name), "{name} : intact");
    }
    assert!(bench.commits_config().is_empty());
    assert!(bench.commits().is_empty());
    // the store's memory is the earlier one
    assert!(bench.no_annex());
    assert!(at.memory().await == ServiceMemory::new_value());
    assert!(bench.locks.state().is_empty());
}
