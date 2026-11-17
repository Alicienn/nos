//! Properties (WP318T) of the partial recalculation: `RecalculationEngine::{touched_instances, recalculate}`
//! (contract WP302, §7, invariants `R1` and `R2`).
//!
//! Written against the signatures and the documentation of the final contract, without reading `recalculation.rs`. The
//! test services are those of `recalculation.rs` (Rust callbacks that declare their dependencies as
//! `Template::dependencies()` would), with four kinds of instances chosen so that `R1` is false
//! if a rule is missing:
//!
//! - `vpn`: reads `/global_values/as` (dependency by absolute path);
//! - `tunnel`: changes root to read a class of `/politiques/qos`: "everything" dependency
//!   (`"/"`), otherwise a modified class would be forgotten;
//! - `bridge`: reads an entry of `/links/link` designated by its key: dependency = the list entry, otherwise
//!   a modified `throughput` would be forgotten;
//! - `opaque`: declares nothing (`"/"` by default).
//!
//! Each case generates 1 to 12 devices, 1 to 6 instances and 1 to 3 data changes
//! (change of the AS, of a class, of a global link, of a vpn bandwidth, addition or removal of a
//! vpn link, instance deleted...). Each property calls `RecalculationEngine::index` first.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, OnceLock};

use nos_data::diff::{Difference, diff};
use nos_data::path::DataPath;
use nos_data::tree::DataTree;
use nos_data::value::DataValue;
use nos_services::cycle::{CycleEntry, CycleServices, OperationService, PlanService};
use nos_services::errors::ServiceError;
use nos_services::memory::{DevicesState, IdInstance, ServiceMemory};
use nos_services::recalculation::RecalculationEngine;
use nos_services::servicepoint::{Implementation, ServiceCallback, ServicePointRegistry};
use nos_services::template::OperationTemplate;
use nos_services::template::evaluation::{DeviceEffect, Effects, SchemasProvider, TemplateContext};
use nos_yang::context::{ContextBuilder, FormatSource, YangContext};
use proptest::prelude::*;

const MODULE_SVC: &str = "nos-wp318t-svc";
const MODULE_DEVICE: &str = "nos-wp318t-eq";
const POINT_VPN: &str = "wp318t-vpn";
const POINT_TUNNEL: &str = "wp318t-tunnel";
const BRIDGE_PROBE: &str = "wp318t-pont";
const POINT_OPAQUE: &str = "wp318t-opaque";

const YANG_NCS: &str = r#"module tailf-ncs {
  yang-version 1.1;
  namespace "http://tail-f.com/ns/ncs";
  prefix ncs;
  extension servicepoint { argument name; }
}
"#;

const YANG_SVC: &str = r#"module nos-wp318t-svc {
  yang-version 1.1;
  namespace "urn:nos:wp318t:svc";
  prefix s;
  import tailf-ncs { prefix ncs; }
  container globaux { leaf as { type uint32; } }
  container politiques {
    container qos {
      list classe { key nom; leaf nom { type string; } leaf debit { type uint32; } }
    }
  }
  container reserve { leaf note { type string; } }
  container liens {
    list lien { key nom; leaf nom { type string; } leaf debit { type uint32; } }
  }
  list vpn {
    key name;
    ncs:servicepoint "wp318t-vpn";
    leaf name { type string; }
    list lien { key equipement; leaf equipement { type string; } leaf debit { type uint32; } }
  }
  list tunnel {
    key name;
    ncs:servicepoint "wp318t-tunnel";
    leaf name { type string; }
    leaf equipement { type string; }
    leaf classe { type string; }
  }
  list pont {
    key name;
    ncs:servicepoint "wp318t-pont";
    leaf name { type string; }
    leaf equipement { type string; }
    leaf lien { type string; }
  }
  list opaque {
    key name;
    ncs:servicepoint "wp318t-opaque";
    leaf name { type string; }
    leaf equipement { type string; }
  }
}
"#;

const YANG_DEV: &str = r#"module nos-wp318t-eq {
  yang-version 1.1;
  namespace "urn:nos:wp318t:eq";
  prefix e;
  container conf {
    leaf as { type uint32; }
    list interface { key nom; leaf nom { type string; } leaf debit { type uint32; } }
  }
}
"#;

fn ok<T, E: std::fmt::Debug>(outcome: Result<T, E>, context: &str) -> T {
    outcome.unwrap_or_else(|e| panic!("{context} : {e:?}"))
}

fn path(text: &str) -> DataPath {
    ok(DataPath::parse(text), text)
}

fn id_of(list: &str, name: &str) -> IdInstance {
    IdInstance::from_path(&path(&format!("/{MODULE_SVC}:{list}[name='{name}']")))
}

fn dependencies_text(texts: &[&str]) -> Vec<String> {
    texts.iter().map(|t| (*t).to_owned()).collect()
}

// ---------------------------------------------------------------------------------------
// Test services (Rust callbacks)
// ---------------------------------------------------------------------------------------

fn failure(point: &str, reason: impl std::fmt::Display) -> ServiceError {
    ServiceError::CallbackFailed {
        point: point.to_owned(),
        reason: reason.to_string(),
    }
}

fn effect(
    point: &str,
    device: &str,
    text: &str,
    value: Option<DataValue>,
) -> Result<DeviceEffect, ServiceError> {
    Ok(DeviceEffect {
        device: device.to_owned(),
        path: DataPath::parse(text).map_err(|e| failure(point, e))?,
        operation: OperationTemplate::Merge,
        value,
        insertion: None,
    })
}

fn read_u32(point: &str, data: &DataTree, text: &str) -> Result<Option<u32>, ServiceError> {
    let c = DataPath::parse(text).map_err(|e| failure(point, e))?;
    Ok(match data.obtain(&c).and_then(|v| v.value().cloned()) {
        Some(DataValue::Uint32(n)) => Some(n),
        _ => None,
    })
}

/// Text values of the leaves `name`, `device`, `class_name`, `link` of the instance.
fn leaves_text(
    point: &str,
    context: &TemplateContext<'_>,
) -> Result<BTreeMap<String, String>, ServiceError> {
    let view = context
        .data()
        .obtain(context.instance())
        .ok_or_else(|| failure(point, "instance absente des données"))?;
    let mut leaves = BTreeMap::new();
    for child in view.children() {
        if let Some(DataValue::Chain(text)) = child.value() {
            leaves.insert(child.name().to_owned(), text.clone());
        }
    }
    Ok(leaves)
}

fn field<'a>(
    point: &str,
    leaves: &'a BTreeMap<String, String>,
    name: &str,
) -> Result<&'a String, ServiceError> {
    leaves
        .get(name)
        .ok_or_else(|| failure(point, format!("feuille {name} absente")))
}

/// `vpn`: one interface `<name du vpn>` per device of its `link`, plus the common AS. Reads
/// `/global_values/as`.
struct VpnCallback;

impl ServiceCallback for VpnCallback {
    fn create(&self, context: &TemplateContext<'_>) -> Result<Effects, ServiceError> {
        let data = context.data();
        let view = data
            .obtain(context.instance())
            .ok_or_else(|| failure(POINT_VPN, "instance absente des données"))?;
        let mut name = None;
        let mut links = Vec::new();
        for child in view.children() {
            match (child.name(), child.value()) {
                ("name", Some(DataValue::Chain(text))) => name = Some(text.clone()),
                ("lien", _) => {
                    let mut device = None;
                    let mut throughput = None;
                    for f in child.children() {
                        match (f.name(), f.value()) {
                            ("equipement", Some(DataValue::Chain(t))) => device = Some(t.clone()),
                            ("debit", Some(DataValue::Uint32(n))) => throughput = Some(*n),
                            _ => {}
                        }
                    }
                    if let Some(e) = device {
                        links.push((e, throughput));
                    }
                }
                _ => {}
            }
        }
        let name = name.ok_or_else(|| failure(POINT_VPN, "nom absent"))?;
        let as_global = read_u32(POINT_VPN, data, &format!("/{MODULE_SVC}:globaux/as"))?;
        let mut effects = Vec::new();
        for (device, throughput) in links {
            if let Some(a) = as_global {
                effects.push(effect(
                    POINT_VPN,
                    &device,
                    &format!("/{MODULE_DEVICE}:conf/as"),
                    Some(DataValue::Uint32(a)),
                )?);
            }
            let interface = format!("/{MODULE_DEVICE}:conf/interface[nom='{name}']");
            effects.push(effect(POINT_VPN, &device, &interface, None)?);
            if let Some(d) = throughput {
                effects.push(effect(
                    POINT_VPN,
                    &device,
                    &format!("{interface}/debit"),
                    Some(DataValue::Uint32(d)),
                )?);
            }
        }
        Ok(Effects::new(effects))
    }

    fn dependencies(&self) -> Vec<String> {
        dependencies_text(&["/globaux/as", "debit"])
    }
}

/// `tunnel`: reads the class `/politiques/qos/class_name[name=<class_name>]/throughput` after a change of
/// root. A template that does this declares the "everything" dependency (`"/"`, §7, decision B3).
struct TunnelCallback;

impl ServiceCallback for TunnelCallback {
    fn create(&self, context: &TemplateContext<'_>) -> Result<Effects, ServiceError> {
        let leaves = leaves_text(POINT_TUNNEL, context)?;
        let name = field(POINT_TUNNEL, &leaves, "name")?;
        let device = field(POINT_TUNNEL, &leaves, "equipement")?;
        let class_name = field(POINT_TUNNEL, &leaves, "classe")?;
        let throughput = read_u32(
            POINT_TUNNEL,
            context.data(),
            &format!("/{MODULE_SVC}:politiques/qos/classe[nom='{class_name}']/debit"),
        )?;
        let interface = format!("/{MODULE_DEVICE}:conf/interface[nom='t-{name}']");
        let mut effects = vec![effect(POINT_TUNNEL, device, &interface, None)?];
        if let Some(d) = throughput {
            effects.push(effect(
                POINT_TUNNEL,
                device,
                &format!("{interface}/debit"),
                Some(DataValue::Uint32(d)),
            )?);
        }
        Ok(Effects::new(effects))
    }

    fn dependencies(&self) -> Vec<String> {
        dependencies_text(&["classe", "/"])
    }
}

/// `bridge`: reads `throughput` in the entry `/links/link[name=<link>]` designated by its key. The equivalent
/// template reads the key `/links/link/name` (the context moves to the entry) then `throughput` relatively.
struct BridgeCallback;

impl ServiceCallback for BridgeCallback {
    fn create(&self, context: &TemplateContext<'_>) -> Result<Effects, ServiceError> {
        let leaves = leaves_text(BRIDGE_PROBE, context)?;
        let name = field(BRIDGE_PROBE, &leaves, "name")?;
        let device = field(BRIDGE_PROBE, &leaves, "equipement")?;
        let link = field(BRIDGE_PROBE, &leaves, "lien")?;
        let throughput = read_u32(
            BRIDGE_PROBE,
            context.data(),
            &format!("/{MODULE_SVC}:liens/lien[nom='{link}']/debit"),
        )?;
        let interface = format!("/{MODULE_DEVICE}:conf/interface[nom='p-{name}']");
        let mut effects = vec![effect(BRIDGE_PROBE, device, &interface, None)?];
        if let Some(d) = throughput {
            effects.push(effect(
                BRIDGE_PROBE,
                device,
                &format!("{interface}/debit"),
                Some(DataValue::Uint32(d)),
            )?);
        }
        Ok(Effects::new(effects))
    }

    fn dependencies(&self) -> Vec<String> {
        dependencies_text(&["/liens/lien/nom", "lien"])
    }
}

/// `opaque`: declares **no** dependency (default value of the trait: `["/"]`); always writes
/// the same thing.
struct OpaqueCallback;

impl ServiceCallback for OpaqueCallback {
    fn create(&self, context: &TemplateContext<'_>) -> Result<Effects, ServiceError> {
        let leaves = leaves_text(POINT_OPAQUE, context)?;
        let name = field(POINT_OPAQUE, &leaves, "name")?;
        let device = field(POINT_OPAQUE, &leaves, "equipement")?;
        let interface = format!("/{MODULE_DEVICE}:conf/interface[nom='o-{name}']");
        Ok(Effects::new(vec![
            effect(POINT_OPAQUE, device, &interface, None)?,
            effect(
                POINT_OPAQUE,
                device,
                &format!("{interface}/debit"),
                Some(DataValue::Uint32(1)),
            )?,
        ]))
    }
}

// ---------------------------------------------------------------------------------------
// The service data, as a description that is modified and then built
// ---------------------------------------------------------------------------------------

#[derive(Clone, Default)]
struct Data {
    as_global: Option<u32>,
    classes: BTreeMap<String, u32>,
    links: BTreeMap<String, u32>,
    note: Option<String>,
    vpns: BTreeMap<String, BTreeMap<String, u32>>,
    tunnels: BTreeMap<String, (String, String)>,
    bridges: BTreeMap<String, (String, String)>,
    opaque_items: BTreeMap<String, String>,
}

impl Data {
    /// Adds the vpn `name` to the `devices`, all with the same bandwidth.
    /// Data view tree.
    fn tree(&self, svc: &Arc<YangContext>) -> DataTree {
        let mut a = DataTree::new(Arc::clone(svc));
        if let Some(v) = self.as_global {
            ok(
                a.define_leaf(
                    &path(&format!("/{MODULE_SVC}:globaux/as")),
                    DataValue::Uint32(v),
                ),
                "as",
            );
        }
        for (class_name, throughput) in &self.classes {
            let c = path(&format!(
                "/{MODULE_SVC}:politiques/qos/classe[nom='{class_name}']/debit"
            ));
            ok(a.define_leaf(&c, DataValue::Uint32(*throughput)), "classe");
        }
        for (link, throughput) in &self.links {
            let c = path(&format!("/{MODULE_SVC}:liens/lien[nom='{link}']/debit"));
            ok(
                a.define_leaf(&c, DataValue::Uint32(*throughput)),
                "lien global",
            );
        }
        if let Some(note) = &self.note {
            let c = path(&format!("/{MODULE_SVC}:reserve/note"));
            ok(a.define_leaf(&c, DataValue::Chain(note.clone())), "note");
        }
        for (name, links) in &self.vpns {
            ok(
                a.create(&path(&format!("/{MODULE_SVC}:vpn[name='{name}']"))),
                "vpn",
            );
            for (device, throughput) in links {
                let c = path(&format!(
                    "/{MODULE_SVC}:vpn[name='{name}']/lien[equipement='{device}']/debit"
                ));
                ok(
                    a.define_leaf(&c, DataValue::Uint32(*throughput)),
                    "lien du vpn",
                );
            }
        }
        for (name, (device, class_name)) in &self.tunnels {
            let base = format!("/{MODULE_SVC}:tunnel[name='{name}']");
            ok(
                a.define_leaf(
                    &path(&format!("{base}/equipement")),
                    DataValue::Chain(device.clone()),
                ),
                "tunnel",
            );
            ok(
                a.define_leaf(
                    &path(&format!("{base}/classe")),
                    DataValue::Chain(class_name.clone()),
                ),
                "tunnel",
            );
        }
        for (name, (device, link)) in &self.bridges {
            let base = format!("/{MODULE_SVC}:pont[name='{name}']");
            ok(
                a.define_leaf(
                    &path(&format!("{base}/equipement")),
                    DataValue::Chain(device.clone()),
                ),
                "pont",
            );
            ok(
                a.define_leaf(
                    &path(&format!("{base}/lien")),
                    DataValue::Chain(link.clone()),
                ),
                "pont",
            );
        }
        for (name, device) in &self.opaque_items {
            let c = path(&format!("/{MODULE_SVC}:opaque[name='{name}']/equipement"));
            ok(
                a.define_leaf(&c, DataValue::Chain(device.clone())),
                "opaque",
            );
        }
        a
    }

    /// Described service instances, with their point.
    fn instances(&self) -> Vec<(IdInstance, &'static str)> {
        let mut v = Vec::new();
        v.extend(self.vpns.keys().map(|n| (id_of("vpn", n), POINT_VPN)));
        v.extend(
            self.tunnels
                .keys()
                .map(|n| (id_of("tunnel", n), POINT_TUNNEL)),
        );
        v.extend(
            self.bridges
                .keys()
                .map(|n| (id_of("pont", n), BRIDGE_PROBE)),
        );
        v.extend(
            self.opaque_items
                .keys()
                .map(|n| (id_of("opaque", n), POINT_OPAQUE)),
        );
        v
    }

    /// The `Create` operations of all instances.
    fn operations_create(&self) -> Vec<OperationService> {
        self.instances()
            .into_iter()
            .map(|(instance, point)| OperationService::Create {
                instance,
                point: point.to_owned(),
            })
            .collect()
    }

    /// Dependencies declared by the implementation of each instance.
    fn dependencies(&self) -> Vec<(IdInstance, Vec<String>)> {
        let mut v = Vec::new();
        v.extend(
            self.vpns
                .keys()
                .map(|n| (id_of("vpn", n), VpnCallback.dependencies())),
        );
        v.extend(
            self.tunnels
                .keys()
                .map(|n| (id_of("tunnel", n), TunnelCallback.dependencies())),
        );
        v.extend(
            self.bridges
                .keys()
                .map(|n| (id_of("pont", n), BridgeCallback.dependencies())),
        );
        v.extend(
            self.opaque_items
                .keys()
                .map(|n| (id_of("opaque", n), OpaqueCallback.dependencies())),
        );
        v
    }
}

/// Engine whose index tracks the dependencies declared by the callbacks of the described instances. First
/// call of the service in each test.
fn engine_for(data: &Data) -> RecalculationEngine {
    let mut engine = RecalculationEngine::new();
    for (instance, dependencies) in data.dependencies() {
        engine.index(&instance, &dependencies);
    }
    engine
}

// ---------------------------------------------------------------------------------------
// The world: schemas, registry, lifecycle
// ---------------------------------------------------------------------------------------

struct Provider {
    schema: Arc<YangContext>,
    names: Vec<String>,
}

impl SchemasProvider for Provider {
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
            .then(|| "profil-wp318t".to_owned())
    }

    fn devices(&self) -> Vec<String> {
        self.names.clone()
    }
}

fn yang_context(modules: &[&str]) -> Arc<YangContext> {
    let mut builder = ContextBuilder::new();
    for text in modules {
        builder = ok(
            builder.add_module_text(text, FormatSource::Yang),
            "module YANG",
        );
    }
    Arc::new(ok(builder.compile(), "compilation YANG"))
}

static CONTEXTS: OnceLock<(Arc<YangContext>, Arc<YangContext>)> = OnceLock::new();

struct World {
    svc: Arc<YangContext>,
    eq: Arc<YangContext>,
    cycle: CycleServices,
    names: Vec<String>,
}

impl World {
    fn new(names: Vec<String>) -> World {
        let (svc, eq) = CONTEXTS
            .get_or_init(|| {
                (
                    yang_context(&[YANG_NCS, YANG_SVC]),
                    yang_context(&[YANG_DEV]),
                )
            })
            .clone();
        let registry = Arc::new(ServicePointRegistry::new());
        ok(
            registry.record(POINT_VPN, Implementation::Callback(Arc::new(VpnCallback))),
            "point vpn",
        );
        ok(
            registry.record(
                POINT_TUNNEL,
                Implementation::Callback(Arc::new(TunnelCallback)),
            ),
            "point tunnel",
        );
        ok(
            registry.record(
                BRIDGE_PROBE,
                Implementation::Callback(Arc::new(BridgeCallback)),
            ),
            "point pont",
        );
        ok(
            registry.record(
                POINT_OPAQUE,
                Implementation::Callback(Arc::new(OpaqueCallback)),
            ),
            "point opaque",
        );
        let schemas: Arc<dyn SchemasProvider> = Arc::new(Provider {
            schema: Arc::clone(&eq),
            names: names.clone(),
        });
        World {
            svc,
            eq,
            cycle: CycleServices::new(registry, schemas),
            names,
        }
    }

    /// One empty config per device.
    fn empty_configs(&self) -> DevicesState {
        self.names
            .iter()
            .map(|n| (n.clone(), DataTree::new(Arc::clone(&self.eq))))
            .collect()
    }
}

/// Copy of the configs `base` where the plan's devices take their desired config.
fn with_targets(base: &DevicesState, plan: &PlanService) -> DevicesState {
    let mut configs = base.clone();
    for (device, target) in plan.targets() {
        configs.insert(device.clone(), target.clone());
    }
    configs
}

/// Service state after a cycle: data, configs and memory.
struct State {
    data: DataTree,
    spec: Data,
    configs: DevicesState,
    memory: ServiceMemory,
}

/// Creates all instances of `spec` (a single `compute`), with in-process simulators.
fn create_all(world: &World, spec: Data) -> (State, PlanService) {
    let data = spec.tree(&world.svc);
    let configs = world.empty_configs();
    let memory = ServiceMemory::new_value();
    let operations = spec.operations_create();
    let plan = ok(
        world.cycle.compute(&CycleEntry {
            data: &data,
            configs: &configs,
            memory: &memory,
            operations: &operations,
        }),
        "calculer (création)",
    );
    let state = State {
        configs: with_targets(&configs, &plan),
        memory: plan.memory_after().clone(),
        data,
        spec,
    };
    (state, plan)
}

// ---------------------------------------------------------------------------------------
// The generated case
// ---------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum Inst {
    Vpn(Vec<(u8, u32)>),
    Tunnel(u8, u8),
    Bridge(u8, u8),
    Opaque(u8),
}

#[derive(Debug, Clone)]
enum Modification {
    SetAs(Option<u32>),
    SetClass(u8, u32),
    RemoveClass(u8),
    SetGlobalLink(u8, u32),
    RemoveGlobalLink(u8),
    SetNote(u8),
    VpnThroughput(u8, u8, u32),
    VpnAdd(u8, u8, u32),
    VpnRemoval(u8, u8),
    SetTunnel(u8, u8),
    SetBridge(u8, u8),
    Delete(u8),
}

#[derive(Debug, Clone)]
struct Case {
    devices: usize,
    as_global: Option<u32>,
    classes: Vec<u32>,
    links: Vec<u32>,
    instances: Vec<Inst>,
    modifications: Vec<Modification>,
}

fn device_name(n: usize, i: u8) -> String {
    format!("r{:05}", usize::from(i) % n + 1)
}

fn nth<V>(m: &BTreeMap<String, V>, i: u8) -> Option<String> {
    if m.is_empty() {
        None
    } else {
        m.keys().nth(usize::from(i) % m.len()).cloned()
    }
}

impl Case {
    fn names(&self) -> Vec<String> {
        (1..=self.devices).map(|i| format!("r{i:05}")).collect()
    }

    /// Data before the changes.
    fn prior(&self) -> Data {
        let n = self.devices;
        let mut d = Data {
            as_global: self.as_global,
            note: Some("a".to_owned()),
            ..Data::default()
        };
        for (k, v) in self.classes.iter().enumerate() {
            d.classes.insert(format!("c{k}"), *v);
        }
        for (k, v) in self.links.iter().enumerate() {
            d.links.insert(format!("l{k}"), *v);
        }
        for (k, inst) in self.instances.iter().enumerate() {
            let name = format!("i{k}");
            match inst {
                Inst::Vpn(links) => {
                    let table = links
                        .iter()
                        .map(|(e, throughput)| (device_name(n, *e), *throughput))
                        .collect();
                    d.vpns.insert(name, table);
                }
                Inst::Tunnel(e, c) => {
                    d.tunnels.insert(
                        name,
                        (device_name(n, *e), format!("c{}", usize::from(*c) % 4)),
                    );
                }
                Inst::Bridge(e, l) => {
                    d.bridges.insert(
                        name,
                        (device_name(n, *e), format!("l{}", usize::from(*l) % 4)),
                    );
                }
                Inst::Opaque(e) => {
                    d.opaque_items.insert(name, device_name(n, *e));
                }
            }
        }
        d
    }

    /// Data after the changes (no effect when a change does not apply).
    fn after(&self, prior: &Data) -> Data {
        let n = self.devices;
        let mut d = prior.clone();
        for m in &self.modifications {
            match m {
                Modification::SetAs(v) => d.as_global = *v,
                Modification::SetClass(k, v) => {
                    d.classes.insert(format!("c{}", usize::from(*k) % 4), *v);
                }
                Modification::RemoveClass(k) => {
                    d.classes.remove(&format!("c{}", usize::from(*k) % 4));
                }
                Modification::SetGlobalLink(k, v) => {
                    d.links.insert(format!("l{}", usize::from(*k) % 4), *v);
                }
                Modification::RemoveGlobalLink(k) => {
                    d.links.remove(&format!("l{}", usize::from(*k) % 4));
                }
                Modification::SetNote(k) => d.note = Some(format!("n{k}")),
                Modification::VpnThroughput(i, j, v) => {
                    if let Some(name) = nth(&d.vpns, *i)
                        && let Some(links) = d.vpns.get_mut(&name)
                        && let Some(e) = nth(links, *j)
                    {
                        links.insert(e, *v);
                    }
                }
                Modification::VpnAdd(i, e, v) => {
                    if let Some(name) = nth(&d.vpns, *i)
                        && let Some(links) = d.vpns.get_mut(&name)
                    {
                        links.insert(device_name(n, *e), *v);
                    }
                }
                Modification::VpnRemoval(i, j) => {
                    if let Some(name) = nth(&d.vpns, *i)
                        && let Some(links) = d.vpns.get_mut(&name)
                        && links.len() > 1
                        && let Some(e) = nth(links, *j)
                    {
                        links.remove(&e);
                    }
                }
                Modification::SetTunnel(i, c) => {
                    if let Some(name) = nth(&d.tunnels, *i)
                        && let Some(t) = d.tunnels.get_mut(&name)
                    {
                        t.1 = format!("c{}", usize::from(*c) % 4);
                    }
                }
                Modification::SetBridge(i, l) => {
                    if let Some(name) = nth(&d.bridges, *i)
                        && let Some(p) = d.bridges.get_mut(&name)
                    {
                        p.1 = format!("l{}", usize::from(*l) % 4);
                    }
                }
                Modification::Delete(i) => delete_instance(&mut d, usize::from(*i)),
            }
        }
        d
    }
}

/// Deletes the `i`-th instance (modulo their count) as long as at least one other remains.
fn delete_instance(d: &mut Data, i: usize) {
    let total = d.vpns.len() + d.tunnels.len() + d.bridges.len() + d.opaque_items.len();
    if total < 2 {
        return;
    }
    let mut rank = i % total;
    if rank < d.vpns.len() {
        if let Some(key) = d.vpns.keys().nth(rank).cloned() {
            d.vpns.remove(&key);
        }
        return;
    }
    rank -= d.vpns.len();
    if rank < d.tunnels.len() {
        if let Some(key) = d.tunnels.keys().nth(rank).cloned() {
            d.tunnels.remove(&key);
        }
        return;
    }
    rank -= d.tunnels.len();
    if rank < d.bridges.len() {
        if let Some(key) = d.bridges.keys().nth(rank).cloned() {
            d.bridges.remove(&key);
        }
        return;
    }
    rank -= d.bridges.len();
    if let Some(key) = d.opaque_items.keys().nth(rank).cloned() {
        d.opaque_items.remove(&key);
    }
}

fn instance_strategy() -> impl Strategy<Value = Inst> {
    prop_oneof![
        3 => prop::collection::vec((any::<u8>(), 1u32..6), 1..4).prop_map(Inst::Vpn),
        3 => (any::<u8>(), any::<u8>()).prop_map(|(e, c)| Inst::Tunnel(e, c)),
        3 => (any::<u8>(), any::<u8>()).prop_map(|(e, l)| Inst::Bridge(e, l)),
        1 => any::<u8>().prop_map(Inst::Opaque),
    ]
}

fn modification_strategy() -> impl Strategy<Value = Modification> {
    prop_oneof![
        2 => prop::option::of(65000u32..65003).prop_map(Modification::SetAs),
        3 => (any::<u8>(), 1u32..8).prop_map(|(k, v)| Modification::SetClass(k, v)),
        1 => any::<u8>().prop_map(Modification::RemoveClass),
        3 => (any::<u8>(), 1u32..8).prop_map(|(k, v)| Modification::SetGlobalLink(k, v)),
        1 => any::<u8>().prop_map(Modification::RemoveGlobalLink),
        2 => any::<u8>().prop_map(Modification::SetNote),
        2 => (any::<u8>(), any::<u8>(), 1u32..8).prop_map(|(i, j, v)| Modification::VpnThroughput(i, j, v)),
        1 => (any::<u8>(), any::<u8>(), 1u32..8).prop_map(|(i, e, v)| Modification::VpnAdd(i, e, v)),
        1 => (any::<u8>(), any::<u8>()).prop_map(|(i, j)| Modification::VpnRemoval(i, j)),
        1 => (any::<u8>(), any::<u8>()).prop_map(|(i, c)| Modification::SetTunnel(i, c)),
        1 => (any::<u8>(), any::<u8>()).prop_map(|(i, l)| Modification::SetBridge(i, l)),
        1 => any::<u8>().prop_map(Modification::Delete),
    ]
}

fn case_strategy() -> impl Strategy<Value = Case> {
    (
        1usize..=12,
        prop::option::of(65000u32..65003),
        prop::collection::vec(1u32..8, 4),
        prop::collection::vec(1u32..8, 4),
        prop::collection::vec(instance_strategy(), 1..=6),
        prop::collection::vec(modification_strategy(), 1..=3),
    )
        .prop_map(
            |(devices, as_global, classes, links, instances, modifications)| Case {
                devices,
                as_global,
                classes,
                links,
                instances,
                modifications,
            },
        )
}

// ---------------------------------------------------------------------------------------
// Running a case
// ---------------------------------------------------------------------------------------

struct Execution {
    world: World,
    prior: State,
    /// State obtained by creating all instances at once on the data after (reference).
    complete: State,
    touched: BTreeSet<IdInstance>,
    plan: PlanService,
}

fn execute(case: &Case) -> Execution {
    let prior = case.prior();
    let after = case.after(&prior);
    // First service call: the dependency index.
    let engine = engine_for(&prior);
    let world = World::new(case.names());
    let (state, _) = create_all(&world, prior);
    let tree_after = after.tree(&world.svc);
    let difference: Difference = ok(diff(&state.data, &tree_after), "différence des données");
    let touched = engine.touched_instances(&difference, &state.memory);
    let plan = ok(
        engine.recalculate(
            &world.cycle,
            &CycleEntry {
                data: &tree_after,
                configs: &state.configs,
                memory: &state.memory,
                operations: &[],
            },
            &difference,
        ),
        "recalculer",
    );
    let (complete, _) = create_all(&world, after);
    Execution {
        world,
        prior: state,
        complete,
        touched,
        plan,
    }
}

fn config_of(configs: &DevicesState, world: &World, device: &str) -> DataTree {
    configs
        .get(device)
        .cloned()
        .unwrap_or_else(|| DataTree::new(Arc::clone(&world.eq)))
}

fn same_configs(world: &World, a: &DevicesState, b: &DevicesState) -> bool {
    world.names.iter().all(|name| {
        let (x, y) = (config_of(a, world, name), config_of(b, world, name));
        ok(diff(&x, &y), "différence de configs").is_empty()
    })
}

/// Desired configs by the instance alone (created on empty devices); empty if the instance
/// does not exist in `state`.
fn evaluate_only(world: &World, state: &State, instance: &IdInstance, point: &str) -> DevicesState {
    if !state.spec.instances().iter().any(|(i, _)| i == instance) {
        return DevicesState::new();
    }
    let configs = world.empty_configs();
    let memory = ServiceMemory::new_value();
    let operations = [OperationService::Create {
        instance: instance.clone(),
        point: point.to_owned(),
    }];
    let plan = ok(
        world.cycle.compute(&CycleEntry {
            data: &state.data,
            configs: &configs,
            memory: &memory,
            operations: &operations,
        }),
        "calculer (instance seule)",
    );
    plan.targets().clone()
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, failure_persistence: None, ..ProptestConfig::default() })]

    // exigence: BRIEF-TEST-2, BRIEF-PERF-5
    #[test]
    fn prop_recalcul_seuls_equipements_concernes(case in case_strategy()) {
        let e = execute(&case);
        // The plan's devices are exactly those whose config really changes.
        let expected_all: BTreeSet<String> = e
            .world
            .names
            .iter()
            .filter(|name| {
                let prior = config_of(&e.prior.configs, &e.world, name);
                let after = config_of(&e.complete.configs, &e.world, name);
                !ok(diff(&prior, &after), "différence").is_empty()
            })
            .cloned()
            .collect();
        prop_assert_eq!(e.plan.touched_devices(), expected_all.clone());
        let targets: BTreeSet<String> = e.plan.targets().keys().cloned().collect();
        prop_assert_eq!(targets, expected_all);
        for (name, difference) in e.plan.differences() {
            prop_assert!(!difference.is_empty(), "différence vide pour {}", name);
        }
    }

    // exigence: BRIEF-TEST-2, NSO-SERVICE-REDEPLOY-05
    #[test]
    fn prop_recalcul_partiel_egal_complet(case in case_strategy()) {
        let e = execute(&case);
        let finales = with_targets(&e.prior.configs, &e.plan);
        prop_assert!(
            same_configs(&e.world, &finales, &e.complete.configs),
            "le recalcul partiel diffère du recalcul complet"
        );
    }

    // exigence: BRIEF-TEST-2, NSO-SERVICE-REDEPLOY-02
    #[test]
    fn prop_instances_touchees_exhaustif(case in case_strategy()) {
        let e = execute(&case);
        for (instance, point) in e.prior.spec.instances() {
            let prior = evaluate_only(&e.world, &e.prior, &instance, point);
            let after = evaluate_only(&e.world, &e.complete, &instance, point);
            if !same_configs(&e.world, &prior, &after) {
                prop_assert!(
                    e.touched.contains(&instance),
                    "instance {} oubliée alors que son plan change",
                    instance
                );
            }
        }
        // Only the instances in memory are returned.
        for instance in &e.touched {
            prop_assert!(e.prior.memory.contains(instance));
        }
    }
}
