//! Locked acceptance tests (WP616T): a service point served by **external** code (the
//! Python, in a separate process) follows exactly the lifecycle of a J3 service (service
//! memory, partial recalculation, preview, sandbox), according to WP601 contract § 5.
//!
//! The "Python" is simulated by `Fake`, a test implementation of `ExternalServiceCallback`: it
//! writes to devices through `ServiceTransactionAccess`, applies a template, fails, waits,
//! returns properties, counts its calls. No process, no socket, no network: the
//! devices are in-memory configs (the "fake device" receives the target configs of the plan).
//!
//! The registry is that of J3 (`ServicePointRegistry`), the lifecycle is `CycleServices::compute`.
//!
//! **Execution**: `compute` is synchronous and the adapter waits for the external future via
//! `block_in_place` + `Handle::block_on` (contract § 5.1.1). This pair requires a **worker** thread of the
//! multi-threaded runtime: the main thread of a `#[tokio::test]` is not one. Each call of
//! `compute` therefore goes through `tokio::spawn` (as in production); the tests are written in
//! `#[tokio::test(flavor = "multi_thread")]`.
//!
//! Interpretation choices (contract silent or ambiguous, the most cautious option is kept; see the report):
//!
//! - access paths: contract form (`/ncs:devices/device{r1}/config/<module>:conf/mtu`);
//! - writes are validated on the content of the target configs and on `ServiceMemory::modifications`
//!   (no J3 API shows the auxiliary data or the properties: they are observed through their
//!   effects);
//! - a template applied by name from a callback is looked up in the same registry (`record_template`,
//!   by `Template::name()`): the contract does not say where the adapter finds the templates;
//! - a removed callback gives `UnknownServicePoint` or `CallbackFailed` "no callback" (both are accepted).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use nos_data::codec_xml::{DecodingOptions, decoder_xml};
use nos_data::diff::diff;
use nos_data::path::DataPath;
use nos_data::tree::DataTree;
use nos_data::value::DataValue;
use nos_services::cycle::{CycleEntry, CycleServices, OperationService, PlanService};
use nos_services::errors::ServiceError;
use nos_services::memory::{DevicesState, IdInstance, ServiceMemory};
use nos_services::preview::{PreviewFormat, PreviewOptions, make_preview};
use nos_services::recalculation::RecalculationEngine;
use nos_services::redeployment::redeploy;
use nos_services::sandbox::Sandbox;
use nos_services::servicepoint::{
    CallbackCapabilities, CallbackContext, CallbackResult, ChangeContext, ExternalCallbackError,
    ExternalServiceCallback, FutureCallback, Implementation, Properties, ServiceCallback,
    ServicePointRegistry, ServiceTransactionAccess, TemplateParameters,
};
use nos_services::template::evaluation::{DeviceEffect, Effects, SchemasProvider, TemplateContext};
use nos_services::template::{OperationTemplate, Template};
use nos_yang::context::{ContextBuilder, FormatSource, YangContext};

const NS_DEVICE: &str = "urn:nos:wp616t:eq";
const NS_SVC: &str = "urn:nos:wp616t:svc";
const MOD_DEVICE: &str = "nos-wp616t-eq";
const MOD_SVC: &str = "svc-wp616t";

/// Invented minimal write-up of the module that defines `servicepoint` (no Cisco model).
const YANG_NCS: &str = r#"module tailf-ncs {
  yang-version 1.1;
  namespace "http://tail-f.com/ns/ncs";
  prefix ncs;
  extension servicepoint { argument name; }
}
"#;

/// Device model (invented): five leaves under `conf`.
const YANG_DEV: &str = r#"module nos-wp616t-eq {
  yang-version 1.1;
  namespace "urn:nos:wp616t:eq";
  prefix e;
  container conf {
    leaf mtu { type uint32; }
    leaf description { type string; }
    leaf hote { type string; }
    leaf serveur { type string; }
    leaf vitesse { type uint32; }
  }
}
"#;

/// Service model (invented): five points; `masked` is an auxiliary data item (`config false`).
const YANG_SVC: &str = r#"module svc-wp616t {
  yang-version 1.1;
  namespace "urn:nos:wp616t:svc";
  prefix s;
  import tailf-ncs { prefix ncs; }
  container globaux { leaf valeur { type uint32; } }
  container reserve { leaf note { type string; } }
  list vpn {
    key name;
    ncs:servicepoint "vpn-ext-p";
    leaf name { type string; }
    leaf debit { type uint32; }
    leaf masque { type string; config false; }
  }
  list lien {
    key name;
    ncs:servicepoint "lien-ext-p";
    leaf name { type string; }
    leaf debit { type uint32; }
  }
  list natif {
    key name;
    ncs:servicepoint "natif-p";
    leaf name { type string; }
    leaf debit { type uint32; }
  }
  list partage {
    key name;
    ncs:servicepoint "partage-ext-p";
    leaf name { type string; }
    leaf debit { type uint32; }
  }
  list prive {
    key name;
    ncs:servicepoint "prive-ext-p";
    leaf name { type string; }
    leaf debit { type uint32; }
  }
}
"#;

/// The leaves of `conf`, in model order.
const LEAVES: [&str; 5] = ["mtu", "description", "hote", "serveur", "vitesse"];
const DEVICES: [&str; 4] = ["r1", "r2", "r3", "r4"];

// ---------------------------------------------------------------------------------------
// General helpers (the assertions are in the tests)
// ---------------------------------------------------------------------------------------

fn ok<T, E: Debug>(outcome: Result<T, E>, context: &str) -> T {
    outcome.unwrap_or_else(|e| panic!("{context} : {e:?}"))
}

fn present<T>(value: Option<T>, context: &str) -> T {
    value.unwrap_or_else(|| panic!("{context} : absent"))
}

/// The operation must fail: it returns the error.
fn expect_failure<T: Debug>(outcome: Result<T, ServiceError>) -> ServiceError {
    match outcome {
        Err(e) => e,
        Ok(v) => panic!("a failure was expected, got {v:?}"),
    }
}

fn path(text: &str) -> DataPath {
    ok(DataPath::parse(text), "path")
}

fn set_of(elements: &[&str]) -> BTreeSet<String> {
    elements.iter().map(|e| (*e).to_owned()).collect()
}

fn pairs(elements: &[(&str, &str)]) -> BTreeSet<(String, String)> {
    elements
        .iter()
        .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
        .collect()
}

/// Waits (up to 20 s) for a condition to become true.
async fn wait_on(condition: impl Fn() -> bool) {
    for _ in 0..4000 {
        if condition() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("condition never reached");
}

fn compile(modules: &[&str]) -> Arc<YangContext> {
    let mut builder = ContextBuilder::new();
    for text in modules {
        builder = ok(
            builder.add_module_text(text, FormatSource::Yang),
            "test module",
        );
    }
    Arc::new(ok(builder.compile(), "compilation"))
}

fn schema_dev() -> Arc<YangContext> {
    static S: OnceLock<Arc<YangContext>> = OnceLock::new();
    Arc::clone(S.get_or_init(|| compile(&[YANG_DEV])))
}

fn schema_svc() -> Arc<YangContext> {
    static S: OnceLock<Arc<YangContext>> = OnceLock::new();
    Arc::clone(S.get_or_init(|| compile(&[YANG_NCS, YANG_SVC])))
}

fn decoder(schema: &Arc<YangContext>, xml: &str) -> DataTree {
    ok(
        decoder_xml(schema, xml.as_bytes(), &DecodingOptions::default()),
        "decoding",
    )
}

// ---------------------------------------------------------------------------------------
// Device configs: values per leaf
// ---------------------------------------------------------------------------------------

/// Leaf values of `conf`, per device.
type Values = BTreeMap<String, BTreeMap<&'static str, String>>;

/// Starting config: `description = base`, `speed = 100` on each device.
fn departure() -> Values {
    DEVICES
        .iter()
        .map(|e| {
            let mut f = BTreeMap::new();
            f.insert("description", "base".to_owned());
            f.insert("vitesse", "100".to_owned());
            ((*e).to_owned(), f)
        })
        .collect()
}

/// `base` where the writes (device, leaf, value) apply, the last one winning.
fn with(mut base: Values, writes: &[(&str, &str, &str)]) -> Values {
    for (device, leaf, value) in writes {
        let name = present(
            LEAVES.iter().find(|f| **f == *leaf),
            "leaf known to the model",
        );
        base.entry((*device).to_owned())
            .or_default()
            .insert(name, (*value).to_owned());
    }
    base
}

fn tree_device(values: &BTreeMap<&'static str, String>) -> DataTree {
    let mut xml = format!("<conf xmlns=\"{NS_DEVICE}\">");
    for leaf in LEAVES {
        if let Some(v) = values.get(leaf) {
            xml.push_str(&format!("<{leaf}>{v}</{leaf}>"));
        }
    }
    xml.push_str("</conf>");
    decoder(&schema_dev(), &xml)
}

fn configs(values: &Values) -> DevicesState {
    values
        .iter()
        .map(|(e, v)| (e.clone(), tree_device(v)))
        .collect()
}

/// Value of a leaf of `conf` in a device config.
fn leaf(tree: &DataTree, name: &str) -> Option<String> {
    tree.obtain(&path(&format!("/{MOD_DEVICE}:conf/{name}")))
        .and_then(|v| v.value().map(|x| x.canonical_form()))
}

fn last_name(c: &DataPath) -> String {
    c.steps().last().map(|e| e.name.clone()).unwrap_or_default()
}

/// (device, leaf) written by the instance, from the plan's memory.
fn modifications(plan: &PlanService, instance: &IdInstance) -> BTreeSet<(String, String)> {
    ok(plan.memory_after().modifications(instance), "modifications")
        .iter()
        .map(|m| (m.device.clone(), last_name(&m.path)))
        .filter(|(_, name)| LEAVES.contains(&name.as_str()))
        .collect()
}

/// The plan's target configs are exactly `expected` for `touches`, and touch nothing else.
fn verify_plan(plan: &PlanService, expected: &Values, touches: &[&str]) {
    assert_eq!(plan.touched_devices(), set_of(touches), "touched devices");
    for device in touches {
        let wanted = tree_device(present(expected.get(*device), "expected values"));
        assert!(
            plan.targets().get(*device) == Some(&wanted),
            "target config of {device} unexpected"
        );
    }
}

// ---------------------------------------------------------------------------------------
// World: schemas, registry, cycle; service data
// ---------------------------------------------------------------------------------------

struct Schemas;

impl SchemasProvider for Schemas {
    fn schema(&self, device: &str) -> Option<Arc<YangContext>> {
        DEVICES.contains(&device).then(schema_dev)
    }

    fn profile(&self, device: &str) -> Option<String> {
        DEVICES
            .contains(&device)
            .then(|| "profil-wp616t".to_owned())
    }

    fn devices(&self) -> Vec<String> {
        DEVICES.iter().map(|e| (*e).to_owned()).collect()
    }
}

struct World {
    cycle: CycleServices,
    registry: Arc<ServicePointRegistry>,
}

fn world() -> Arc<World> {
    let registry = Arc::new(ServicePointRegistry::new());
    let schemas: Arc<dyn SchemasProvider> = Arc::new(Schemas);
    Arc::new(World {
        cycle: CycleServices::new(Arc::clone(&registry), schemas),
        registry,
    })
}

fn point_of(list: &str) -> &'static str {
    match list {
        "vpn" => "vpn-ext-p",
        "lien" => "lien-ext-p",
        "natif" => "natif-p",
        "partage" => "partage-ext-p",
        "prive" => "prive-ext-p",
        other => panic!("unknown list {other}"),
    }
}

fn id(list: &str, name: &str) -> IdInstance {
    IdInstance::from_path(&path(&format!("/{MOD_SVC}:{list}[name='{name}']")))
}

fn create(list: &str, name: &str) -> OperationService {
    OperationService::Create {
        instance: id(list, name),
        point: point_of(list).to_owned(),
    }
}

fn modify(list: &str, name: &str) -> OperationService {
    OperationService::Modify {
        instance: id(list, name),
        point: point_of(list).to_owned(),
    }
}

fn delete(list: &str, name: &str) -> OperationService {
    OperationService::Delete {
        instance: id(list, name),
    }
}

/// Service data view: instances (list, name, bandwidth) and, if given, `/global_values/value`.
fn data_with(elements: &[(&str, &str, u32)], global_values: Option<u32>) -> DataTree {
    let mut xml = String::new();
    if let Some(v) = global_values {
        xml.push_str(&format!(
            "<globaux xmlns=\"{NS_SVC}\"><valeur>{v}</valeur></globaux>"
        ));
    }
    for (list, name, throughput) in elements {
        xml.push_str(&format!(
            "<{list} xmlns=\"{NS_SVC}\"><name>{name}</name><debit>{throughput}</debit></{list}>"
        ));
    }
    decoder(&schema_svc(), &xml)
}

fn data(elements: &[(&str, &str, u32)]) -> DataTree {
    data_with(elements, None)
}

/// Service state between two operations: data, device configs, memory.
#[derive(Clone)]
struct State {
    data: DataTree,
    configs: DevicesState,
    memory: ServiceMemory,
}

fn initial_state(data: DataTree) -> State {
    State {
        data,
        configs: configs(&departure()),
        memory: ServiceMemory::new_value(),
    }
}

/// State after applying the plan (the fake device receives the target configs).
fn next(state: &State, data: DataTree, plan: &PlanService) -> State {
    let mut configs = state.configs.clone();
    for (device, target) in plan.targets() {
        configs.insert(device.clone(), target.clone());
    }
    State {
        data,
        configs,
        memory: plan.memory_after().clone(),
    }
}

/// These tests model "compute then apply": once a plan is computed, it counts as applied, so the
/// callbacks are told (`CycleServices::apply` does this in production; `compute` alone is a dry run
/// that must not change what a callback keeps with its instances).
fn commit(m: &World, plan: &PlanService) {
    for operation in plan.operations() {
        match operation {
            OperationService::Create { instance, point }
            | OperationService::Modify { instance, point } => {
                m.registry.notify_committed(Some(point), instance, false);
            }
            OperationService::Delete { instance } => {
                m.registry.notify_committed(None, instance, true);
            }
        }
    }
}

/// `compute` in a runtime task (worker thread): see the file header.
async fn compute(
    m: &Arc<World>,
    state: &State,
    operations: Vec<OperationService>,
) -> Result<PlanService, ServiceError> {
    let m_world = Arc::clone(m);
    let (m, e) = (Arc::clone(m), state.clone());
    match tokio::spawn(async move {
        m.cycle.compute(&CycleEntry {
            data: &e.data,
            configs: &e.configs,
            memory: &e.memory,
            operations: &operations,
        })
    })
    .await
    {
        Ok(outcome) => {
            if let Ok(plan) = &outcome {
                commit(&m_world, plan);
            }
            outcome
        }
        Err(e) => panic!("the calculation task failed : {e}"),
    }
}

async fn redeploy_instance(
    m: &Arc<World>,
    state: &State,
    instance: &IdInstance,
) -> Result<PlanService, ServiceError> {
    let m_world = Arc::clone(m);
    let (m, e, i) = (Arc::clone(m), state.clone(), instance.clone());
    match tokio::spawn(async move {
        redeploy(
            &m.cycle,
            &CycleEntry {
                data: &e.data,
                configs: &e.configs,
                memory: &e.memory,
                operations: &[],
            },
            &i,
        )
    })
    .await
    {
        Ok(outcome) => {
            if let Ok(plan) = &outcome {
                commit(&m_world, plan);
            }
            outcome
        }
        Err(e) => panic!("the redeployment task failed : {e}"),
    }
}

// ---------------------------------------------------------------------------------------
// The fake external callback
// ---------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fault {
    Exception,
    Absent,
    Timeout,
    VmDead,
}

impl Fault {
    fn error(self) -> ExternalCallbackError {
        match self {
            Fault::Exception => ExternalCallbackError::Exception {
                class_name: "ValueError".to_owned(),
                message: "bad value".to_owned(),
                trace: "Traceback (test)".to_owned(),
            },
            Fault::Absent => ExternalCallbackError::Absent,
            Fault::Timeout => ExternalCallbackError::TimeoutExceeded { timeout_ms: 100 },
            Fault::VmDead => ExternalCallbackError::VmDead {
                vm: "vm-test".to_owned(),
            },
        }
    }
}

/// Test checkpoint: the callback signals that it has entered, then waits for release.
struct Pause {
    between: AtomicBool,
    released: AtomicBool,
}

impl Pause {
    fn new_value() -> Arc<Pause> {
        Arc::new(Pause {
            between: AtomicBool::new(false),
            released: AtomicBool::new(false),
        })
    }

    async fn pass(&self) {
        self.between.store(true, Ordering::SeqCst);
        for _ in 0..4000 {
            if self.released.load(Ordering::SeqCst) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}

/// Rendezvous: each callback waits (up to 8 s) for the others to have entered.
struct Rendezvous {
    arrived: AtomicUsize,
    expected_all: usize,
    joined: AtomicBool,
}

impl Rendezvous {
    fn new(expected_all: usize) -> Arc<Rendezvous> {
        Arc::new(Rendezvous {
            arrived: AtomicUsize::new(0),
            expected_all,
            joined: AtomicBool::new(false),
        })
    }

    async fn join(&self) {
        self.arrived.fetch_add(1, Ordering::SeqCst);
        for _ in 0..1600 {
            if self.arrived.load(Ordering::SeqCst) >= self.expected_all {
                self.joined.store(true, Ordering::SeqCst);
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}

/// What the callback saw on entry.
#[derive(Clone, Debug)]
struct View {
    service_path: String,
    properties: Properties,
    exists: bool,
    throughput: Option<String>,
    mtu_at_departure: Option<String>,
}

type Write = (String, String, String);

fn writing(device: &str, leaf: &str, value: &str) -> Write {
    (device.to_owned(), leaf.to_owned(), value.to_owned())
}

fn dev_path(device: &str, leaf: &str) -> String {
    format!("/ncs:devices/device{{{device}}}/config/{MOD_DEVICE}:conf/{leaf}")
}

fn service(e: ServiceError) -> ExternalCallbackError {
    ExternalCallbackError::Service(Box::new(e))
}

async fn write_device(
    access: &Arc<dyn ServiceTransactionAccess>,
    writing: &Write,
) -> Result<(), ExternalCallbackError> {
    access
        .write(&dev_path(&writing.0, &writing.1), &writing.2)
        .await
        .map_err(service)
}

/// Fake "Python" callback. By default, for each device of `devices`: `mtu` = service bandwidth
/// (read in its transaction) and `description` = `brand`.
struct Fake {
    brand: &'static str,
    devices: Vec<String>,
    /// Read this absolute path instead of the service's `throughput`.
    source_mtu: Option<String>,
    extras: Vec<Write>,
    /// Written only by a call that fails after its writes.
    ghosts: Vec<Write>,
    writes_pre: Vec<Write>,
    writes_post: Vec<Write>,
    capabilities: CallbackCapabilities,
    dependencies: Vec<String>,
    auxiliary_mask: Option<String>,
    template: Option<TemplateParameters>,
    latency: Duration,
    pause: Option<Arc<Pause>>,
    rendezvous: Option<Arc<Rendezvous>>,
    failure: Mutex<Option<Fault>>,
    after_writes: AtomicBool,
    properties: Mutex<Properties>,
    calls: AtomicUsize,
    terminated: AtomicBool,
    views: Mutex<Vec<View>>,
    log: Mutex<Vec<String>>,
}

impl Fake {
    fn new(brand: &'static str, devices: &[&str]) -> Fake {
        Fake {
            brand,
            devices: devices.iter().map(|e| (*e).to_owned()).collect(),
            source_mtu: None,
            extras: Vec::new(),
            ghosts: Vec::new(),
            writes_pre: Vec::new(),
            writes_post: Vec::new(),
            capabilities: CallbackCapabilities::default(),
            dependencies: vec!["/".to_owned()],
            auxiliary_mask: None,
            template: None,
            latency: Duration::ZERO,
            pause: None,
            rendezvous: None,
            failure: Mutex::new(None),
            after_writes: AtomicBool::new(false),
            properties: Mutex::new(Vec::new()),
            calls: AtomicUsize::new(0),
            terminated: AtomicBool::new(false),
            views: Mutex::new(Vec::new()),
            log: Mutex::new(Vec::new()),
        }
    }

    fn set(&self, failure: Option<Fault>) {
        if let Ok(mut g) = self.failure.lock() {
            *g = failure;
        }
    }

    fn render_properties(&self, properties: &[(&str, &str)]) {
        if let Ok(mut g) = self.properties.lock() {
            *g = properties
                .iter()
                .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
                .collect();
        }
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    fn views(&self) -> Vec<View> {
        self.views.lock().map(|g| g.clone()).unwrap_or_default()
    }

    fn log(&self) -> Vec<String> {
        self.log.lock().map(|g| g.clone()).unwrap_or_default()
    }

    fn note(&self, event: &str) {
        if let Ok(mut g) = self.log.lock() {
            g.push(event.to_owned());
        }
    }

    async fn execute(
        &self,
        ctx: &CallbackContext,
    ) -> Result<CallbackResult, ExternalCallbackError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.note("creer");
        let access = &ctx.access;
        let exists = access.exists(&ctx.service_path).await.map_err(service)?;
        let throughput = access
            .read(&format!("{}/debit", ctx.service_path))
            .await
            .map_err(service)?;
        let mtu_at_departure = match self.devices.first() {
            Some(first) => access
                .read(&dev_path(first, "mtu"))
                .await
                .map_err(service)?,
            None => None,
        };
        if let Ok(mut g) = self.views.lock() {
            g.push(View {
                service_path: ctx.service_path.clone(),
                properties: ctx.properties.clone(),
                exists,
                throughput: throughput.clone(),
                mtu_at_departure,
            });
        }
        if let Some(rendezvous) = &self.rendezvous {
            rendezvous.join().await;
        }
        let failure = self.failure.lock().ok().and_then(|g| *g);
        let after = self.after_writes.load(Ordering::SeqCst);
        if let Some(d) = failure
            && !after
        {
            tokio::time::sleep(self.latency).await;
            return Err(d.error());
        }
        let value_mtu = match &self.source_mtu {
            Some(chemin_source) => access.read(chemin_source).await.map_err(service)?,
            None => throughput,
        }
        .unwrap_or_else(|| "0".to_owned());
        for (i, device) in self.devices.iter().enumerate() {
            write_device(access, &writing(device, "mtu", &value_mtu)).await?;
            write_device(access, &writing(device, "description", self.brand)).await?;
            if i == 0
                && let Some(pause) = &self.pause
            {
                pause.pass().await;
            }
        }
        for e in &self.extras {
            write_device(access, e).await?;
        }
        if let Some(masked) = &self.auxiliary_mask {
            access
                .write(&format!("{}/masque", ctx.service_path), masked)
                .await
                .map_err(service)?;
        }
        if let Some(parameters) = &self.template {
            access.apply_template(parameters).await.map_err(service)?;
        }
        if let Some(d) = failure {
            for e in &self.ghosts {
                write_device(access, e).await?;
            }
            tokio::time::sleep(self.latency).await;
            return Err(d.error());
        }
        let properties = self
            .properties
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        Ok(CallbackResult { properties })
    }
}

impl ExternalServiceCallback for Fake {
    fn create(
        &self,
        context: CallbackContext,
    ) -> FutureCallback<'_, Result<CallbackResult, ExternalCallbackError>> {
        Box::pin(async move {
            let outcome = self.execute(&context).await;
            self.terminated.store(true, Ordering::SeqCst);
            outcome
        })
    }

    fn pre_modification(
        &self,
        context: ChangeContext,
    ) -> FutureCallback<'_, Result<(), ExternalCallbackError>> {
        Box::pin(async move {
            self.note(&format!("pre:{:?}", context.operation));
            for e in &self.writes_pre {
                write_device(&context.access, e).await?;
            }
            Ok(())
        })
    }

    fn post_modification(
        &self,
        context: ChangeContext,
    ) -> FutureCallback<'_, Result<(), ExternalCallbackError>> {
        Box::pin(async move {
            self.note(&format!("post:{:?}", context.operation));
            for e in &self.writes_post {
                write_device(&context.access, e).await?;
            }
            Ok(())
        })
    }

    fn capabilities(&self) -> CallbackCapabilities {
        self.capabilities
    }

    fn dependencies(&self) -> Vec<String> {
        self.dependencies.clone()
    }
}

/// Registers a fake callback on a point.
fn record(m: &World, point: &str, bogus: &Arc<Fake>) {
    let callback: Arc<dyn ExternalServiceCallback> = bogus.clone();
    ok(
        m.registry.record_external_callback(point, callback),
        "recording of the external callback",
    );
}

/// Default fake callback, ready to register.
fn bogus(brand: &'static str, devices: &[&str]) -> Arc<Fake> {
    Arc::new(Fake::new(brand, devices))
}

// ---------------------------------------------------------------------------------------
// J3 Rust callback (for R19) and templates
// ---------------------------------------------------------------------------------------

struct NativeCallback {
    calls: AtomicUsize,
}

impl ServiceCallback for NativeCallback {
    fn create(&self, _context: &TemplateContext<'_>) -> Result<Effects, ServiceError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(Effects::new(vec![DeviceEffect {
            device: "r3".to_owned(),
            path: path(&format!("/{MOD_DEVICE}:conf/serveur")),
            operation: OperationTemplate::Merge,
            value: Some(DataValue::Chain("natif".to_owned())),
            insertion: None,
        }]))
    }
}

/// Point template: writes `server = {masked}` to `r1`.
fn source_template(point: &str) -> String {
    format!(
        r#"<config-template xmlns="http://tail-f.com/ns/config/1.0" servicepoint="{point}">
  <devices xmlns="http://tail-f.com/ns/ncs">
    <device>
      <name>r1</name>
      <config>
        <conf xmlns="{NS_DEVICE}"><serveur>{{masque}}</serveur></conf>
      </config>
    </device>
  </devices>
</config-template>
"#
    )
}

fn template(name: &str, point: &str) -> Template {
    ok(Template::parse(name, &source_template(point)), "template")
}

fn params_template(name: &str) -> TemplateParameters {
    TemplateParameters {
        name: name.to_owned(),
        variables: Vec::new(),
        context_path: None,
        flags: 0,
    }
}

// ---------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------

// exigence: NSO-SERVICE-MAPPING-06, NSO-SERVICE-MAPPING-07, NSO-SERVICE-CREATE-01, NSO-PYAPI-CBCREATE-01
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r01_external_callback_called_once_on_creation() {
    let m = world();
    let f = bogus("a", &["r1"]);
    record(&m, "vpn-ext-p", &f);
    let state = initial_state(data(&[("vpn", "v1", 1400)]));
    let plan = ok(
        compute(&m, &state, vec![create("vpn", "v1")]).await,
        "creation",
    );
    // called once, with the service node, the transaction (read) and empty properties
    assert_eq!(f.calls(), 1);
    let views = f.views();
    assert_eq!(views.len(), 1);
    assert!(views[0].service_path.contains("vpn") && views[0].service_path.contains("v1"));
    assert!(views[0].properties.is_empty());
    assert!(
        views[0].exists,
        "the service node exists in the transaction"
    );
    assert_eq!(views[0].throughput.as_deref(), Some("1400"));
    // creation is validated in the transaction: the desired config carries the value read
    let expected = with(
        departure(),
        &[("r1", "mtu", "1400"), ("r1", "description", "a")],
    );
    verify_plan(&plan, &expected, &["r1"]);
    assert!(plan.memory_after().contains(&id("vpn", "v1")));
}

// exigence: NSO-SERVICE-FASTMAP-02, NSO-PYAPI-CBCREATE-01, BRIEF-SIG-1
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r02_writes_to_two_devices_go_to_memory() {
    let m = world();
    let f = bogus("a", &["r1", "r2"]);
    record(&m, "vpn-ext-p", &f);
    let state = initial_state(data(&[("vpn", "v1", 1400)]));
    let plan = ok(
        compute(&m, &state, vec![create("vpn", "v1")]).await,
        "creation",
    );
    // the plan is exactly what the callback wrote, and nothing else
    let expected = with(
        departure(),
        &[
            ("r1", "mtu", "1400"),
            ("r1", "description", "a"),
            ("r2", "mtu", "1400"),
            ("r2", "description", "a"),
        ],
    );
    verify_plan(&plan, &expected, &["r1", "r2"]);
    assert!(plan.targets().get("r3").is_none(), "r3 is not touched");
    // the writes are in the service memory, per device, with the inverse
    let v1 = id("vpn", "v1");
    assert_eq!(
        modifications(&plan, &v1),
        pairs(&[
            ("r1", "mtu"),
            ("r1", "description"),
            ("r2", "mtu"),
            ("r2", "description")
        ])
    );
    let inverse_items = ok(plan.memory_after().inverse_modifications(&v1), "inverse");
    assert_eq!(
        inverse_items.len(),
        ok(plan.memory_after().modifications(&v1), "direct").len()
    );
}

// exigence: NSO-TEMPLATE-API-03, NSO-SERVICE-DELETE-03, NSO-SERVICE-MAPPING-03
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r03_template_and_leaf_in_same_memory() {
    let m = world();
    // the template is registered in the same registry, under its own point
    ok(
        m.registry
            .record_template(template("templates/mask", "template-p")),
        "template",
    );
    let mut f = Fake::new("a", &["r2"]);
    f.auxiliary_mask = Some("255.255.255.0".to_owned());
    f.template = Some(params_template("templates/mask"));
    let f = Arc::new(f);
    record(&m, "vpn-ext-p", &f);
    let state = initial_state(data(&[("vpn", "v1", 1400)]));
    let plan = ok(
        compute(&m, &state, vec![create("vpn", "v1")]).await,
        "creation",
    );
    // the template sees the auxiliary data written by the callback
    let expected = with(
        departure(),
        &[
            ("r2", "mtu", "1400"),
            ("r2", "description", "a"),
            ("r1", "serveur", "255.255.255.0"),
        ],
    );
    verify_plan(&plan, &expected, &["r1", "r2"]);
    // the callback's direct write and the template's write are in the same service memory
    let v1 = id("vpn", "v1");
    let sources = modifications(&plan, &v1);
    assert!(
        sources.contains(&("r1".to_owned(), "serveur".to_owned())),
        "template"
    );
    assert!(
        sources.contains(&("r2".to_owned(), "mtu".to_owned())),
        "direct write"
    );
    // the deletion removes both
    let sequence = next(&state, data(&[("vpn", "v1", 1400)]), &plan);
    let after = ok(
        compute(&m, &sequence, vec![delete("vpn", "v1")]).await,
        "deletion",
    );
    let end = next(&sequence, data(&[]), &after);
    assert_eq!(end.configs, state.configs);
    assert!(!after.memory_after().contains(&v1));
}

// exigence: NSO-SERVICE-DELETE-01, NSO-SERVICE-DELETE-03, NSO-SERVICE-REFCOUNT-03
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r04_deletion_reverts_config_to_initial_state() {
    let m = world();
    let mut f = Fake::new("a", &["r1", "r2"]);
    f.extras = vec![writing("r1", "hote", "common")];
    let f = Arc::new(f);
    record(&m, "vpn-ext-p", &f);
    record(&m, "lien-ext-p", &f);
    let prior = initial_state(data(&[("vpn", "v1", 1400), ("lien", "l1", 1400)]));
    let plan = ok(
        compute(&m, &prior, vec![create("vpn", "v1"), create("lien", "l1")]).await,
        "creations",
    );
    let created = next(
        &prior,
        data(&[("vpn", "v1", 1400), ("lien", "l1", 1400)]),
        &plan,
    );
    assert_eq!(f.calls(), 2);
    // deleting the first instance: the shared resource stays, there is nothing to send
    let p1 = ok(
        compute(&m, &created, vec![delete("vpn", "v1")]).await,
        "deletion 1",
    );
    assert!(p1.is_empty(), "the last instance keeps the shared resource");
    let middle = next(&created, data(&[("lien", "l1", 1400)]), &p1);
    assert!(!middle.memory.contains(&id("vpn", "v1")));
    assert_eq!(
        leaf(present(middle.configs.get("r1"), "r1"), "hote").as_deref(),
        Some("common")
    );
    // deleting the last: the config returns exactly to its state before the creation
    let p2 = ok(
        compute(&m, &middle, vec![delete("lien", "l1")]).await,
        "deletion 2",
    );
    let end = next(&middle, data(&[]), &p2);
    assert_eq!(end.configs, prior.configs);
    assert!(end.memory.instances().is_empty());
}

// exigence: NSO-SERVICE-MODIFY-01, NSO-SERVICE-MODIFY-02, NSO-SERVICE-FASTMAP-04
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r05_modification_recalls_create_from_zero_and_sends_only_difference() {
    let m = world();
    let mut f = Fake::new("a", &["r1", "r2"]);
    f.extras = vec![writing("r1", "hote", "fixed")];
    let f = Arc::new(f);
    record(&m, "vpn-ext-p", &f);
    let prior = initial_state(data(&[("vpn", "v1", 1400)]));
    let creation = ok(
        compute(&m, &prior, vec![create("vpn", "v1")]).await,
        "creation",
    );
    let created = next(&prior, data(&[("vpn", "v1", 1400)]), &creation);
    // modification of the single parameter
    let after = data(&[("vpn", "v1", 1500)]);
    let new_value = State {
        data: after.clone(),
        ..created.clone()
    };
    let plan = ok(
        compute(&m, &new_value, vec![modify("vpn", "v1")]).await,
        "modification",
    );
    assert_eq!(f.calls(), 2, "create called back");
    // create starts from a blank page: it does not see its own previous effect
    let views = f.views();
    assert_eq!(views[0].mtu_at_departure, None);
    assert_eq!(views[1].mtu_at_departure, None);
    assert_eq!(views[1].throughput.as_deref(), Some("1500"));
    // only the difference is sent: leaf `mtu` of each device
    assert_eq!(plan.touched_devices(), set_of(&["r1", "r2"]));
    for device in ["r1", "r2"] {
        let d = present(plan.differences().get(device), "difference");
        let names: Vec<String> = d.touched_paths().iter().map(last_name).collect();
        assert_eq!(
            names,
            vec!["mtu".to_owned()],
            "{device}: only the mtu leaf changes"
        );
    }
    let expected = with(
        departure(),
        &[
            ("r1", "mtu", "1500"),
            ("r1", "description", "a"),
            ("r1", "hote", "fixed"),
            ("r2", "mtu", "1500"),
            ("r2", "description", "a"),
        ],
    );
    verify_plan(&plan, &expected, &["r1", "r2"]);
}

// exigence: NSO-SERVICE-REDEPLOY-01, NSO-SERVICE-REDEPLOY-05, NSO-SERVICE-CREATE-02
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r06_redeployment_without_change_empty_plan() {
    let m = world();
    let f = bogus("a", &["r1", "r2"]);
    record(&m, "vpn-ext-p", &f);
    let prior = initial_state(data(&[("vpn", "v1", 1400)]));
    let creation = ok(
        compute(&m, &prior, vec![create("vpn", "v1")]).await,
        "creation",
    );
    let created = next(&prior, data(&[("vpn", "v1", 1400)]), &creation);
    // re-deploy: the code is re-run, nothing to send
    let plan = ok(
        redeploy_instance(&m, &created, &id("vpn", "v1")).await,
        "re-deploy",
    );
    assert_eq!(f.calls(), 2, "create called back by the re-deploy");
    assert!(plan.is_empty());
    // idempotent: a second re-deploy gives the same result
    let still = ok(
        redeploy_instance(&m, &created, &id("vpn", "v1")).await,
        "re-deploy 2",
    );
    assert_eq!(f.calls(), 3);
    assert!(still.is_empty());
    // modification without parameter change: same result
    let modification = ok(
        compute(&m, &created, vec![modify("vpn", "v1")]).await,
        "modification",
    );
    assert!(modification.is_empty());
    assert_eq!(f.calls(), 4);
}

// exigence: NSO-SERVICE-MAPPING-12, NSO-PYAPI-CBCREATE-02
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r07_properties_preserved_and_retransmitted() {
    let m = world();
    let f = bogus("a", &["r1"]);
    record(&m, "vpn-ext-p", &f);
    f.render_properties(&[("etat", "42"), ("clé", "é;=x")]);
    let d1 = data(&[("vpn", "v1", 1400)]);
    let e0 = initial_state(d1.clone());
    let p1 = ok(
        compute(&m, &e0, vec![create("vpn", "v1")]).await,
        "creation",
    );
    let e1 = next(&e0, d1, &p1);
    // creation receives no properties
    assert!(f.views()[0].properties.is_empty());
    // the following modification receives those of the creation, intact
    let p2 = ok(
        compute(&m, &e1, vec![modify("vpn", "v1")]).await,
        "modification",
    );
    let expected_values: Properties = vec![
        ("etat".to_owned(), "42".to_owned()),
        ("clé".to_owned(), "é;=x".to_owned()),
    ];
    assert_eq!(f.views()[1].properties, expected_values);
    // another instance does not inherit those of v1
    let d2 = data(&[("vpn", "v1", 1400), ("vpn", "v2", 1400)]);
    let e2 = State {
        data: d2.clone(),
        ..next(&e1, e1.data.clone(), &p2)
    };
    let p3 = ok(
        compute(&m, &e2, vec![create("vpn", "v2")]).await,
        "creation de v2",
    );
    assert!(f.views()[2].properties.is_empty());
    // the callback changes the properties: the next re-deploy receives them in turn
    f.render_properties(&[("etat", "43")]);
    let e3 = next(&e2, d2, &p3);
    ok(
        redeploy_instance(&m, &e3, &id("vpn", "v1")).await,
        "re-deploy",
    );
    assert_eq!(f.views()[3].properties, expected_values);
    ok(
        redeploy_instance(&m, &e3, &id("vpn", "v1")).await,
        "re-deploy 2",
    );
    assert_eq!(
        f.views()[4].properties,
        vec![("etat".to_owned(), "43".to_owned())]
    );
}

// exigence: NSO-SERVICE-MAPPING-09, NSO-SERVICE-MAPPING-10, NSO-SERVICE-DELETE-04, NSO-PYAPI-CBCREATE-03
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r08_pre_and_post_modification_out_of_memory() {
    let m = world();
    let mut f = Fake::new("a", &["r1"]);
    f.capabilities = CallbackCapabilities {
        pre_modification: true,
        post_modification: true,
    };
    f.writes_pre = vec![writing("r1", "hote", "pre")];
    f.writes_post = vec![writing("r1", "serveur", "post")];
    let f = Arc::new(f);
    record(&m, "vpn-ext-p", &f);
    let d1 = data(&[("vpn", "v1", 1400)]);
    let e0 = initial_state(d1.clone());
    let plan = ok(
        compute(&m, &e0, vec![create("vpn", "v1")]).await,
        "creation",
    );
    // before, then after, create; the writes of pre and post are in the plan
    assert_eq!(f.log(), vec!["pre:Creation", "creer", "post:Creation"]);
    let expected = with(
        departure(),
        &[
            ("r1", "mtu", "1400"),
            ("r1", "description", "a"),
            ("r1", "hote", "pre"),
            ("r1", "serveur", "post"),
        ],
    );
    verify_plan(&plan, &expected, &["r1"]);
    // but outside the tracked scope: memory only knows the writes of create
    assert_eq!(
        modifications(&plan, &id("vpn", "v1")),
        pairs(&[("r1", "mtu"), ("r1", "description")])
    );
    // modification: same calls, with the operation `Modification`
    let e1 = next(&e0, d1, &plan);
    let d2 = data(&[("vpn", "v1", 1500)]);
    let e1b = State {
        data: d2.clone(),
        ..e1
    };
    let modification = ok(
        compute(&m, &e1b, vec![modify("vpn", "v1")]).await,
        "modification",
    );
    let log = f.log();
    assert_eq!(log[3..], ["pre:Modification", "creer", "post:Modification"]);
    // deletion: the pre/post config remains, the create config disappears
    let e2 = next(&e1b, d2, &modification);
    let deletion = ok(
        compute(&m, &e2, vec![delete("vpn", "v1")]).await,
        "deletion",
    );
    let remains = with(
        departure(),
        &[("r1", "hote", "pre"), ("r1", "serveur", "post")],
    );
    verify_plan(&deletion, &remains, &["r1"]);
    // a create that fails: no post_modification, the error propagates
    let mut g = Fake::new("b", &["r2"]);
    g.capabilities = f.capabilities;
    let g = Arc::new(g);
    g.set(Some(Fault::Exception));
    record(&m, "lien-ext-p", &g);
    let e3 = initial_state(data(&[("lien", "l1", 1400)]));
    let error = expect_failure(compute(&m, &e3, vec![create("lien", "l1")]).await);
    assert!(
        matches!(error, ServiceError::CallbackFailed { .. }),
        "{error:?}"
    );
    assert_eq!(g.log(), vec!["pre:Creation", "creer"]);
}

// exigence: BRIEF-PROD-1
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r09_point_without_callback_refused() {
    let m = world();
    let f = bogus("a", &["r1"]);
    record(&m, "vpn-ext-p", &f);
    let state = initial_state(data(&[("vpn", "v1", 1400)]));
    // the callback itself reports that it recorded nothing: the transaction is refused
    f.set(Some(Fault::Absent));
    let e = expect_failure(compute(&m, &state, vec![create("vpn", "v1")]).await);
    assert!(
        matches!(&e, ServiceError::CallbackFailed { point, reason }
            if point == "vpn-ext-p" && reason.contains("no callback registered")),
        "{e:?}"
    );
    // the callback is removed: nothing is called anymore and the transaction is refused
    f.set(None);
    ok(m.registry.remove_external_callback("vpn-ext-p"), "removal");
    assert!(m.registry.obtain_external_callback("vpn-ext-p").is_none());
    let calls = f.calls();
    let e = expect_failure(compute(&m, &state, vec![create("vpn", "v1")]).await);
    assert!(
        matches!(&e, ServiceError::UnknownServicePoint { .. })
            || matches!(&e, ServiceError::CallbackFailed { reason, .. } if reason.contains("no callback registered")),
        "{e:?}"
    );
    assert_eq!(f.calls(), calls, "the removed callback is no longer called");
    // nothing was kept: the starting state is intact and a new callback works
    let g = bogus("n", &["r1"]);
    record(&m, "vpn-ext-p", &g);
    let plan = ok(
        compute(&m, &state, vec![create("vpn", "v1")]).await,
        "creation",
    );
    assert_eq!(plan.touched_devices(), set_of(&["r1"]));
}

// exigence: BRIEF-PROD-1, BRIEF-TEST-6
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r10_callback_in_error_aborts_whole_transaction() {
    let m = world();
    let good = bogus("a", &["r1"]);
    let bad = bogus("b", &["r2"]);
    record(&m, "vpn-ext-p", &good);
    record(&m, "lien-ext-p", &bad);
    let state = initial_state(data(&[("vpn", "v1", 1400), ("lien", "l1", 1500)]));
    let case = [
        (Fault::Exception, "ValueError"),
        (Fault::Absent, "no callback registered"),
        (Fault::Timeout, "timeout exceeded"),
        (Fault::VmDead, "vm-test"),
    ];
    for (failure, text) in case {
        bad.set(Some(failure));
        // two services in the same transaction: the failure of one aborts everything
        let e = expect_failure(
            compute(&m, &state, vec![create("vpn", "v1"), create("lien", "l1")]).await,
        );
        match &e {
            ServiceError::CallbackFailed { point, reason } => {
                assert_eq!(point, "lien-ext-p", "the error names the service point");
                assert!(reason.contains(text), "{failure:?} : {reason}");
            }
            other => panic!("RappelEchoue expected, got {other:?}"),
        }
    }
    let exception = expect_failure({
        bad.set(Some(Fault::Exception));
        compute(&m, &state, vec![create("lien", "l1")]).await
    });
    assert!(
        matches!(&exception, ServiceError::CallbackFailed { reason, .. }
            if reason.contains("ValueError") && reason.contains("bad value")),
        "class and message in the error : {exception:?}"
    );
    // the fault lifted, the same transaction passes
    bad.set(None);
    let plan = ok(
        compute(&m, &state, vec![create("vpn", "v1"), create("lien", "l1")]).await,
        "after the fault",
    );
    assert_eq!(plan.touched_devices(), set_of(&["r1", "r2"]));
}

// exigence: BRIEF-PROD-1, BRIEF-SIG-1
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r11_error_after_partial_writes_nothing_is_kept() {
    let m = world();
    let mut f = Fake::new("a", &["r1", "r2"]);
    f.ghosts = vec![
        writing("r2", "hote", "ghost"),
        writing("r3", "serveur", "ghost"),
    ];
    let f = Arc::new(f);
    record(&m, "vpn-ext-p", &f);
    let state = initial_state(data(&[("vpn", "v1", 1400)]));
    f.after_writes.store(true, Ordering::SeqCst);
    f.set(Some(Fault::Exception));
    let e = expect_failure(compute(&m, &state, vec![create("vpn", "v1")]).await);
    assert!(matches!(e, ServiceError::CallbackFailed { .. }), "{e:?}");
    assert_eq!(f.calls(), 1);
    // the entry state has not moved (configs and memory)
    assert_eq!(state.configs, configs(&departure()));
    assert!(state.memory == ServiceMemory::new_value());
    // the callback then succeeds: the plan contains no trace of the failed writes
    f.set(None);
    let plan = ok(
        compute(&m, &state, vec![create("vpn", "v1")]).await,
        "new attempt",
    );
    let expected = with(
        departure(),
        &[
            ("r1", "mtu", "1400"),
            ("r1", "description", "a"),
            ("r2", "mtu", "1400"),
            ("r2", "description", "a"),
        ],
    );
    verify_plan(&plan, &expected, &["r1", "r2"]);
    assert_eq!(
        modifications(&plan, &id("vpn", "v1")),
        pairs(&[
            ("r1", "mtu"),
            ("r1", "description"),
            ("r2", "mtu"),
            ("r2", "description")
        ])
    );
}

// exigence: BRIEF-PROD-1, BRIEF-TEST-6
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r12_timeout_exceeded_abandoned_and_others_advance() {
    let m = world();
    let mut slow = Fake::new("lent", &[]);
    slow.latency = Duration::from_millis(1500);
    let slow = Arc::new(slow);
    slow.set(Some(Fault::Timeout));
    let fast = bogus("rapide", &["r2"]);
    record(&m, "vpn-ext-p", &slow);
    record(&m, "lien-ext-p", &fast);
    let e_slow = initial_state(data(&[("vpn", "v1", 1400)]));
    let e_fast = initial_state(data(&[("lien", "l1", 1500)]));
    let task = {
        let (m2, e2) = (Arc::clone(&m), e_slow.clone());
        tokio::spawn(async move { compute(&m2, &e2, vec![create("vpn", "v1")]).await })
    };
    wait_on(|| slow.calls() == 1).await;
    // while waiting for the first, another transaction on another device advances
    let plan = ok(
        compute(&m, &e_fast, vec![create("lien", "l1")]).await,
        "fast transaction",
    );
    assert!(
        !slow.terminated.load(Ordering::SeqCst),
        "the other transaction must not wait for the late callback"
    );
    assert_eq!(plan.touched_devices(), set_of(&["r2"]));
    // the late callback aborts its transaction, with the timeout in the error
    let outcome = ok(task.await, "slow task");
    let e = expect_failure(outcome);
    assert!(
        matches!(&e, ServiceError::CallbackFailed { point, reason }
            if point == "vpn-ext-p" && reason.contains("timeout exceeded")),
        "{e:?}"
    );
}

// exigence: BRIEF-SIG-1, NSO-SERVICE-CREATE-04
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r13_preview_equal_application() {
    let m = world();
    let f = bogus("a", &["r1", "r2"]);
    record(&m, "vpn-ext-p", &f);
    let state = initial_state(data(&[("vpn", "v1", 1400)]));
    // dry-run: the callback runs and the plan is returned, but nothing is applied or kept
    let plan = ok(
        compute(&m, &state, vec![create("vpn", "v1")]).await,
        "dry-run",
    );
    assert_eq!(f.calls(), 1);
    assert!(!plan.is_empty());
    let text = ok(
        make_preview(&plan, None, PreviewFormat::Diff, &PreviewOptions::default()),
        "preview",
    );
    assert!(text.contains("mtu") && text.contains("1400"), "{text}");
    assert_eq!(state.configs, configs(&departure()), "nothing is applied");
    assert!(
        state.memory == ServiceMemory::new_value(),
        "nothing is kept"
    );
    // the apply that follows sends exactly the announced plan
    let real = ok(
        compute(&m, &state, vec![create("vpn", "v1")]).await,
        "application",
    );
    assert_eq!(f.calls(), 2);
    assert_eq!(real.targets(), plan.targets());
    assert!(real.memory_after() == plan.memory_after());
    let real_text = ok(
        make_preview(&real, None, PreviewFormat::Diff, &PreviewOptions::default()),
        "real text",
    );
    assert_eq!(real_text, text);
    let expected = with(
        departure(),
        &[
            ("r1", "mtu", "1400"),
            ("r1", "description", "a"),
            ("r2", "mtu", "1400"),
            ("r2", "description", "a"),
        ],
    );
    verify_plan(&real, &expected, &["r1", "r2"]);
}

// exigence: BRIEF-SIG-2
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r14_sandbox_without_device() {
    let m = world();
    let f = bogus("a", &["r1", "r2"]);
    record(&m, "vpn-ext-p", &f);
    let eq = schema_dev();
    let mut sandbox = Sandbox::with_data_schema(Arc::clone(&m.registry), schema_svc());
    for device in ["r1", "r2"] {
        // the tree must be built on the schema supplied to the bench
        let config = decoder(
            &eq,
            &format!(
                "<conf xmlns=\"{NS_DEVICE}\"><description>base</description><vitesse>100</vitesse></conf>"
            ),
        );
        ok(
            sandbox.add_device(device, "profil-wp616t", Arc::clone(&eq), config),
            "virtual device",
        );
    }
    sandbox.load_data(data(&[("vpn", "v1", 1400)]));
    // the bench runs in a task: the external callback is awaited as in production
    let (sandbox, outcome) = ok(
        tokio::spawn(async move {
            let r = sandbox.execute(&[create("vpn", "v1")]);
            (sandbox, r.map(|r| r.plan.touched_devices()))
        })
        .await,
        "bin task",
    );
    assert_eq!(ok(outcome, "execution"), set_of(&["r1", "r2"]));
    assert_eq!(f.calls(), 1);
    let expected = with(
        departure(),
        &[
            ("r1", "mtu", "1400"),
            ("r1", "description", "a"),
            ("r2", "mtu", "1400"),
            ("r2", "description", "a"),
        ],
    );
    for device in ["r1", "r2"] {
        let wanted = tree_device(present(expected.get(device), "expected"));
        assert!(
            sandbox.config(device) == Some(&wanted),
            "config of {device}"
        );
    }
    assert!(sandbox.memory().contains(&id("vpn", "v1")));
}

// exigence: BRIEF-PERF-5
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r15_recalculation_partial_three_instances_of_five_hundred() {
    let m = world();
    let mut shared = Fake::new("p", &["r1", "r2", "r3"]);
    shared.source_mtu = Some(format!("/{MOD_SVC}:globaux/valeur"));
    shared.dependencies = vec!["/globaux/valeur".to_owned()];
    let shared = Arc::new(shared);
    let mut private = Fake::new("q", &[]);
    private.extras = vec![writing("r4", "hote", "common")];
    private.dependencies = vec!["/reserve/note".to_owned()];
    let private = Arc::new(private);
    record(&m, "partage-ext-p", &shared);
    record(&m, "prive-ext-p", &private);
    // 3 `shared` instances and 497 `private` instances
    let private_names: Vec<String> = (0..497).map(|i| format!("q{i:03}")).collect();
    let mut elements: Vec<(&str, &str, u32)> = vec![
        ("partage", "p1", 1),
        ("partage", "p2", 1),
        ("partage", "p3", 1),
    ];
    elements.extend(private_names.iter().map(|n| ("prive", n.as_str(), 1)));
    let prior = data_with(&elements, Some(10));
    let e0 = initial_state(prior.clone());
    let operations: Vec<OperationService> = elements.iter().map(|(l, n, _)| create(l, n)).collect();
    let creation = ok(
        compute(&m, &e0, operations).await,
        "creation of the 500 instances",
    );
    assert_eq!(creation.memory_after().instances().len(), 500);
    assert_eq!((shared.calls(), private.calls()), (3, 497));
    let e1 = next(&e0, prior.clone(), &creation);
    // recompute index: the dependencies come from the callback registered for each point
    let mut engine = RecalculationEngine::new();
    for (list, name, _) in &elements {
        let dependencies = match ok(m.registry.obtain(point_of(list)), "point") {
            Implementation::Callback(r) => r.dependencies(),
            other => panic!("callback expected, got {other:?}"),
        };
        engine.index(&id(list, name), &dependencies);
    }
    // the shared parameter changes: only the 3 instances that read it are re-evaluated
    let after = data_with(&elements, Some(20));
    let difference = ok(diff(&prior, &after), "difference");
    let touched = engine.touched_instances(&difference, &e1.memory);
    assert_eq!(
        touched,
        [
            id("partage", "p1"),
            id("partage", "p2"),
            id("partage", "p3")
        ]
        .into_iter()
        .collect::<BTreeSet<_>>()
    );
    let engine = Arc::new(engine);
    let plan = {
        let (m2, model, e2, d2) = (
            Arc::clone(&m),
            Arc::clone(&engine),
            e1.clone(),
            after.clone(),
        );
        match tokio::spawn(async move {
            model.recalculate(
                &m2.cycle,
                &CycleEntry {
                    data: &d2,
                    configs: &e2.configs,
                    memory: &e2.memory,
                    operations: &[],
                },
                &difference,
            )
        })
        .await
        {
            Ok(r) => ok(r, "recalculation"),
            Err(e) => panic!("recalculation task : {e}"),
        }
    };
    assert_eq!(shared.calls(), 6, "create called back for the 3 instances");
    assert_eq!(private.calls(), 497, "none of the other 497 is called back");
    assert_eq!(plan.operations().len(), 3);
    assert_eq!(plan.touched_devices(), set_of(&["r1", "r2", "r3"]));
    for device in ["r1", "r2", "r3"] {
        let target = present(plan.targets().get(device), "target");
        assert_eq!(leaf(target, "mtu").as_deref(), Some("20"), "{device}");
    }
}

// exigence: BRIEF-TEST-6, NSO-SERVICE-MAPPING-06
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r16_two_services_in_parallel() {
    let m = world();
    let rendezvous = Rendezvous::new(2);
    let mut a = Fake::new("a", &["r1"]);
    a.rendezvous = Some(Arc::clone(&rendezvous));
    let a = Arc::new(a);
    let mut b = Fake::new("b", &["r2"]);
    b.rendezvous = Some(Arc::clone(&rendezvous));
    let b = Arc::new(b);
    record(&m, "vpn-ext-p", &a);
    record(&m, "lien-ext-p", &b);
    let ea = initial_state(data(&[("vpn", "v1", 1400)]));
    let eb = initial_state(data(&[("lien", "l1", 1500)]));
    let start = Instant::now();
    let (pa, problem) = tokio::join!(
        compute(&m, &ea, vec![create("vpn", "v1")]),
        compute(&m, &eb, vec![create("lien", "l1")])
    );
    let (pa, problem) = (ok(pa, "service a"), ok(problem, "service b"));
    // the two callbacks were in progress at the same time
    assert!(
        rendezvous.joined.load(Ordering::SeqCst),
        "concurrent callbacks"
    );
    assert!(start.elapsed() < Duration::from_secs(7));
    // independent results, each instance's memory kept separate
    verify_plan(
        &pa,
        &with(
            departure(),
            &[("r1", "mtu", "1400"), ("r1", "description", "a")],
        ),
        &["r1"],
    );
    verify_plan(
        &problem,
        &with(
            departure(),
            &[("r2", "mtu", "1500"), ("r2", "description", "b")],
        ),
        &["r2"],
    );
    assert_eq!(pa.memory_after().instances(), vec![id("vpn", "v1")]);
    assert_eq!(problem.memory_after().instances(), vec![id("lien", "l1")]);
    assert_eq!(a.views()[0].throughput.as_deref(), Some("1400"));
    assert_eq!(b.views()[0].throughput.as_deref(), Some("1500"));
}

// exigence: NSO-SERVICE-MAPPING-03, NSO-TEMPLATE-API-03
#[test]
fn r17_template_and_callback_on_same_point_refused() {
    let m = world();
    let f = bogus("a", &["r1"]);
    let already = |e: &ServiceError, expected: &str| matches!(e, ServiceError::ServicePointAlreadyRecorded { point } if point == expected);
    // template first: the external callback is refused, the template stays in service
    ok(
        m.registry
            .record_template(template("templates/one", "point-one")),
        "template",
    );
    let callback: Arc<dyn ExternalServiceCallback> = f.clone();
    let e = expect_failure(
        m.registry
            .record_external_callback("point-one", callback.clone()),
    );
    assert!(already(&e, "point-one"), "{e:?}");
    assert!(m.registry.obtain_external_callback("point-one").is_none());
    assert!(matches!(
        ok(m.registry.obtain("point-one"), "point"),
        Implementation::OnlyTemplate(t) if t.name() == "templates/one"
    ));
    let e = expect_failure(
        m.registry
            .replace_external_callback("point-one", callback.clone()),
    );
    assert!(already(&e, "point-one"), "{e:?}");
    // external callback first: the template is refused, the callback stays
    ok(
        m.registry
            .record_external_callback("point-deux", callback.clone()),
        "external",
    );
    let e = expect_failure(
        m.registry
            .record_template(template("gabarits/deux", "point-deux")),
    );
    assert!(already(&e, "point-deux"), "{e:?}");
    let remains = present(
        m.registry.obtain_external_callback("point-deux"),
        "callback in service",
    );
    assert!(Arc::ptr_eq(&remains, &callback));
    // two external callbacks: the second is refused, the first stays
    let other: Arc<dyn ExternalServiceCallback> = bogus("b", &["r2"]);
    let e = expect_failure(m.registry.record_external_callback("point-deux", other));
    assert!(already(&e, "point-deux"), "{e:?}");
    let remains = present(
        m.registry.obtain_external_callback("point-deux"),
        "first callback",
    );
    assert!(Arc::ptr_eq(&remains, &callback));
    // J3 Rust callback then external callback: refused
    let native: Arc<dyn ServiceCallback> = Arc::new(NativeCallback {
        calls: AtomicUsize::new(0),
    });
    ok(
        m.registry
            .record("point-trois", Implementation::Callback(native)),
        "Rust callback",
    );
    let e = expect_failure(m.registry.record_external_callback("point-trois", callback));
    assert!(already(&e, "point-trois"), "{e:?}");
    assert!(m.registry.obtain_external_callback("point-trois").is_none());
}

// exigence: BRIEF-PROD-1
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r18_callback_replacement_on_reload() {
    let m = world();
    let pause = Pause::new_value();
    let mut old = Fake::new("old", &["r1", "r2"]);
    old.pause = Some(Arc::clone(&pause));
    let old = Arc::new(old);
    let new = bogus("new", &["r1", "r2"]);
    record(&m, "vpn-ext-p", &old);
    let d1 = data(&[("vpn", "v1", 1400)]);
    let e0 = initial_state(d1.clone());
    // a create in flight, stopped between the write of r1 and that of r2
    let task = {
        let (m2, e2) = (Arc::clone(&m), e0.clone());
        tokio::spawn(async move { compute(&m2, &e2, vec![create("vpn", "v1")]).await })
    };
    wait_on(|| pause.between.load(Ordering::SeqCst)).await;
    let substitute: Arc<dyn ExternalServiceCallback> = new.clone();
    ok(
        m.registry
            .replace_external_callback("vpn-ext-p", substitute.clone()),
        "replacement",
    );
    pause.released.store(true, Ordering::SeqCst);
    // the in-flight create ends with the old callback, never a mixed state
    let plan = ok(ok(task.await, "task"), "create in flight");
    let expected = with(
        departure(),
        &[
            ("r1", "mtu", "1400"),
            ("r1", "description", "old"),
            ("r2", "mtu", "1400"),
            ("r2", "description", "old"),
        ],
    );
    verify_plan(&plan, &expected, &["r1", "r2"]);
    assert_eq!((old.calls(), new.calls()), (1, 0));
    // the next one uses the new one
    let e1 = next(&e0, d1, &plan);
    let e1b = State {
        data: data(&[("vpn", "v1", 1500)]),
        ..e1
    };
    let sequence = ok(compute(&m, &e1b, vec![modify("vpn", "v1")]).await, "next");
    let expected = with(
        departure(),
        &[
            ("r1", "mtu", "1500"),
            ("r1", "description", "new"),
            ("r2", "mtu", "1500"),
            ("r2", "description", "new"),
        ],
    );
    verify_plan(&sequence, &expected, &["r1", "r2"]);
    assert_eq!((old.calls(), new.calls()), (1, 1));
    let service = present(m.registry.obtain_external_callback("vpn-ext-p"), "callback");
    assert!(Arc::ptr_eq(&service, &substitute));
    // removing then registering remains possible (outside a reload)
    ok(m.registry.remove_external_callback("vpn-ext-p"), "removal");
    assert!(m.registry.obtain_external_callback("vpn-ext-p").is_none());
    record(&m, "vpn-ext-p", &old);
    assert!(m.registry.obtain_external_callback("vpn-ext-p").is_some());
}

// exigence: NSO-SERVICE-MAPPING-06, NSO-SERVICE-MAPPING-03
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r19_external_and_rust_callbacks_coexist() {
    let m = world();
    let external = bogus("a", &["r1"]);
    record(&m, "vpn-ext-p", &external);
    let native = Arc::new(NativeCallback {
        calls: AtomicUsize::new(0),
    });
    let callback: Arc<dyn ServiceCallback> = native.clone();
    ok(
        m.registry
            .record("natif-p", Implementation::Callback(callback)),
        "Rust callback",
    );
    let state = initial_state(data(&[("vpn", "v1", 1400), ("natif", "n1", 1)]));
    // the two points in the same transaction: a single plan
    let plan = ok(
        compute(&m, &state, vec![create("vpn", "v1"), create("natif", "n1")]).await,
        "creation",
    );
    assert_eq!(external.calls(), 1);
    assert_eq!(native.calls.load(Ordering::SeqCst), 1);
    let expected = with(
        departure(),
        &[
            ("r1", "mtu", "1400"),
            ("r1", "description", "a"),
            ("r3", "serveur", "natif"),
        ],
    );
    verify_plan(&plan, &expected, &["r1", "r3"]);
    assert_eq!(
        plan.memory_after().instances(),
        vec![id("natif", "n1"), id("vpn", "v1")]
    );
}

// exigence: NSO-SERVICE-MAPPING-08, NSO-SERVICE-REDEPLOY-11, NSO-SERVICE-FASTMAP-03
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r20_callback_called_several_times_same_result() {
    let m = world();
    let f = bogus("a", &["r1", "r2"]);
    record(&m, "vpn-ext-p", &f);
    let d = data(&[("vpn", "v1", 1400)]);
    let e0 = initial_state(d.clone());
    let creation = ok(
        compute(&m, &e0, vec![create("vpn", "v1")]).await,
        "creation",
    );
    let e1 = next(&e0, d, &creation);
    let v1 = id("vpn", "v1");
    // re-deploy and modification without change: same parameters, same result
    let a = ok(redeploy_instance(&m, &e1, &v1).await, "re-deploy");
    let b = ok(
        compute(&m, &e1, vec![modify("vpn", "v1")]).await,
        "modification",
    );
    let c = ok(redeploy_instance(&m, &e1, &v1).await, "re-deploy 2");
    assert_eq!(f.calls(), 4);
    for plan in [&a, &b, &c] {
        assert!(plan.is_empty());
        // no side effect on M7: the instance memory is what it was before
        assert_eq!(plan.memory_after().instances(), e1.memory.instances());
        assert_eq!(
            ok(plan.memory_after().modifications(&v1), "after"),
            ok(e1.memory.modifications(&v1), "before")
        );
    }
    // the callback received the same request on each call
    let views = f.views();
    assert_eq!(views.len(), 4);
    for view in &views[1..] {
        assert_eq!(view.service_path, views[0].service_path);
        assert_eq!(view.throughput, views[0].throughput);
        assert_eq!(view.properties, views[0].properties);
        assert_eq!(view.mtu_at_departure, None, "still a blank page");
    }
}

// exigence: NSO-SERVICE-MAPPING-06, BRIEF-PROD-1
#[tokio::test(flavor = "current_thread")]
async fn r21_runtime_not_multithreaded_refused_cleanly() {
    let m = world();
    let f = bogus("a", &["r1"]);
    record(&m, "vpn-ext-p", &f);
    let state = initial_state(data(&[("vpn", "v1", 1400)]));
    // direct call, on a single-thread runtime: a clear error, neither panic nor block
    let e = expect_failure(m.cycle.compute(&CycleEntry {
        data: &state.data,
        configs: &state.configs,
        memory: &state.memory,
        operations: &[create("vpn", "v1")],
    }));
    assert!(
        matches!(&e, ServiceError::CallbackFailed { point, reason }
            if point == "vpn-ext-p" && reason.contains("multi-fils")),
        "{e:?}"
    );
    assert_eq!(f.calls(), 0, "the callback was not launched");
}

// exigence: NSO-SERVICE-MAPPING-06, BRIEF-PROD-1
#[test]
fn r22_without_runtime_refused_cleanly() {
    let m = world();
    let f = bogus("a", &["r1"]);
    record(&m, "vpn-ext-p", &f);
    let state = initial_state(data(&[("vpn", "v1", 1400)]));
    let e = expect_failure(m.cycle.compute(&CycleEntry {
        data: &state.data,
        configs: &state.configs,
        memory: &state.memory,
        operations: &[create("vpn", "v1")],
    }));
    assert!(
        matches!(&e, ServiceError::CallbackFailed { point, reason }
            if point == "vpn-ext-p" && reason.contains("no tokio runtime")),
        "{e:?}"
    );
    assert_eq!(f.calls(), 0);
}

// Example cases of the three properties of `prop_servicepoint.rs` (the line `done_when` of WP616T looks for these
// names in this file; the full properties, with randomly drawn writes, are in the other one).

/// Common setup: a fake callback that writes to three devices, including a shared leaf.
fn mount_example() -> (Arc<World>, Arc<Fake>, State) {
    let m = world();
    let mut f = Fake::new("a", &["r1", "r2", "r3"]);
    f.extras = vec![writing("r3", "hote", "x"), writing("r1", "serveur", "y")];
    let f = Arc::new(f);
    record(&m, "vpn-ext-p", &f);
    (m, f, initial_state(data(&[("vpn", "v1", 7)])))
}

// exigence: NSO-SERVICE-DELETE-01, NSO-SERVICE-REFCOUNT-03, BRIEF-TEST-2
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p01_create_then_delete_is_identity() {
    let (m, _f, prior) = mount_example();
    let creation = ok(
        compute(&m, &prior, vec![create("vpn", "v1")]).await,
        "creation",
    );
    let created = next(&prior, data(&[("vpn", "v1", 7)]), &creation);
    let deletion = ok(
        compute(&m, &created, vec![delete("vpn", "v1")]).await,
        "deletion",
    );
    let end = next(&created, data(&[]), &deletion);
    assert_eq!(end.configs, prior.configs);
}

// exigence: BRIEF-SIG-1, BRIEF-TEST-2
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p02_plan_announcement_equal_writes_sent() {
    let (m, _f, prior) = mount_example();
    let announcement = ok(
        compute(&m, &prior, vec![create("vpn", "v1")]).await,
        "dry-run",
    );
    let real = ok(
        compute(&m, &prior, vec![create("vpn", "v1")]).await,
        "application",
    );
    assert_eq!(announcement.targets(), real.targets());
    let expected = with(
        departure(),
        &[
            ("r1", "mtu", "7"),
            ("r1", "description", "a"),
            ("r1", "serveur", "y"),
            ("r2", "mtu", "7"),
            ("r2", "description", "a"),
            ("r3", "mtu", "7"),
            ("r3", "description", "a"),
            ("r3", "hote", "x"),
        ],
    );
    verify_plan(&real, &expected, &["r1", "r2", "r3"]);
}

// exigence: NSO-SERVICE-FASTMAP-03, NSO-SERVICE-CREATE-02, BRIEF-TEST-2
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p03_create_is_idempotent() {
    let (m, _f, prior) = mount_example();
    let first = ok(
        compute(&m, &prior, vec![create("vpn", "v1")]).await,
        "first create",
    );
    let created = next(&prior, data(&[("vpn", "v1", 7)]), &first);
    let second = ok(
        compute(&m, &created, vec![modify("vpn", "v1")]).await,
        "second create",
    );
    assert!(second.is_empty());
}
