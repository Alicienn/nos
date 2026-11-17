//! Locked tests (WP1012T): a top-node service (CFS) writes, through a template, into the imported
//! service model of a lower node (RFS), and the target devices are grouped by lower node
//! (`LsaDispatcher`, contract WP1001 section 4).
//!
//! Everything is invented and lives in `tests/fixtures/lsa/`:
//! - `example-cfs-vlan` (top) carries the service list `vlan-cfs` (service point `vlan-cfs-p1`);
//! - `example-rfs-vlan` (lower) is the model imported by the top node: the top node sees it as the
//!   configuration of the device `lower-N`;
//! - `vlan-cfs.xml` writes under `/devices/device[name={$LOWER_NODE}]/config/vlan-rfs`;
//! - `lsa-two-nodes.yaml` places `edge-*` devices on `lower-1` and `core-*` devices on `lower-2`.
//! - `nos-services-stub` is a minimal invented stub that only defines the `servicepoint` extension.
//!
//! The lower instance key is the one derived by `LsaDispatcher::derive_lower_instance_key`.
//!
//! Choices left open by the contract and fixed here:
//! - `plan_cycle` is called for `Delete` with the same `targets_by_instance` as for `Create`;
//! - the preview format used is `PreviewFormat::Diff`, and only the node keys and the device names
//!   found in each text are checked (not the exact layout);
//! - a lower node name never depends on the top instance, so the key is checked for stability and
//!   shape, not for dependence on the node.
//!
//! These tests fail as long as `lsa_dispatch.rs` is in `unimplemented!` (WP1013).

use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;
use std::hash::{BuildHasher, Hasher};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use nos_data::codec_xml::{DecodingOptions, decoder_xml};
use nos_data::path::DataPath;
use nos_data::tree::DataTree;
use nos_devices::lsa::{LowerNodeId, LowerNodeMap, LsaError};
use nos_services::cycle::{CycleEntry, OperationService, PlanService};
use nos_services::errors::TemplateError;
use nos_services::lsa_dispatch::{
    DispatchReport, DispatchRequest, LowerNodeEffects, LsaDispatchError, LsaDispatcher,
};
use nos_services::memory::{DevicesState, IdInstance, ServiceMemory};
use nos_services::preview::PreviewFormat;
use nos_services::servicepoint::{Implementation, ServicePointRegistry};
use nos_services::template::Template;
use nos_services::template::evaluation::SchemasProvider;
use nos_store::engine::DeviceId;
use nos_yang::context::{ContextBuilder, FormatSource, YangContext};

const SERVICES_STUB: &str = include_str!("fixtures/lsa/nos-services-stub.yang");
const CFS_MODEL: &str = include_str!("fixtures/lsa/example-cfs-vlan.yang");
const RFS_MODEL: &str = include_str!("fixtures/lsa/example-rfs-vlan.yang");
const TEMPLATE_XML: &str = include_str!("fixtures/lsa/vlan-cfs.xml");
const MAP_YAML: &str = include_str!("fixtures/lsa/lsa-two-nodes.yaml");

const NS_CFS: &str = "urn:example:cfs-vlan";
const POINT: &str = "vlan-cfs-p1";
const NODE_1: &str = "lower-1";
const NODE_2: &str = "lower-2";

// ---------------------------------------------------------------------------------------
// General helpers (no assertion)
// ---------------------------------------------------------------------------------------

/// Expected success, otherwise the test stops with the detail.
fn ok<T, E: Debug>(outcome: Result<T, E>, context: &str) -> T {
    outcome.unwrap_or_else(|e| panic!("{context} : {e:?}"))
}

/// Expected failure, otherwise the test stops.
fn failure<T: Debug>(outcome: Result<T, LsaDispatchError>) -> LsaDispatchError {
    match outcome {
        Err(e) => e,
        Ok(v) => panic!("an error was expected, got {v:?}"),
    }
}

/// 32 hexadecimal random characters preceded by `prefix`.
fn random(prefix: &str) -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut output = String::from(prefix);
    for _ in 0..2 {
        let mut h = RandomState::new().build_hasher();
        h.write_u64(COUNTER.fetch_add(1, Ordering::Relaxed));
        h.write_u128(nanos);
        output.push_str(&format!("{:016x}", h.finish()));
    }
    output
}

/// A random device name such as `edge-1a2b3c4d`.
fn device(prefix: &str) -> String {
    format!("{prefix}-{}", &random("")[..8])
}

/// A random VLAN number in `1..=4000` (valid for the lower model).
fn random_vlan() -> u32 {
    let n = ok(u32::from_str_radix(&random("")[..3], 16), "hex");
    n % 4000 + 1
}

fn compile(modules: &[&str]) -> Arc<YangContext> {
    let mut builder = ContextBuilder::new();
    for text in modules {
        builder = ok(
            builder.add_module_text(text, FormatSource::Yang),
            "test module",
        );
    }
    Arc::new(ok(builder.compile(), "schema compilation"))
}

fn path(text: &str) -> DataPath {
    ok(DataPath::parse(text), "path")
}

/// Identifier of a top service instance.
fn instance(name: &str) -> IdInstance {
    IdInstance::from_path(&path(&format!("/example-cfs-vlan:vlan-cfs[name='{name}']")))
}

fn node_id(name: &str) -> LowerNodeId {
    ok(LowerNodeId::new(name), "lower node id")
}

fn device_ids(names: &[&str]) -> Vec<DeviceId> {
    names
        .iter()
        .map(|n| ok(DeviceId::new(n), "device id"))
        .collect()
}

fn names(list: &[&str]) -> BTreeSet<String> {
    list.iter().map(|n| (*n).to_owned()).collect()
}

/// The imported lower service model, as seen by the top node for each lower node.
struct LowerSchemas {
    schema: Arc<YangContext>,
}

impl SchemasProvider for LowerSchemas {
    fn schema(&self, device: &str) -> Option<Arc<YangContext>> {
        (device == NODE_1 || device == NODE_2).then(|| Arc::clone(&self.schema))
    }

    fn profile(&self, device: &str) -> Option<String> {
        (device == NODE_1 || device == NODE_2).then(|| "nos-lower".to_owned())
    }

    fn devices(&self) -> Vec<String> {
        vec![NODE_1.to_owned(), NODE_2.to_owned()]
    }
}

/// Everything a test needs: dispatcher, template, registry, schemas.
struct Bench {
    dispatcher: LsaDispatcher,
    template: Template,
    registry: ServicePointRegistry,
    schemas: Arc<LowerSchemas>,
    top_schema: Arc<YangContext>,
}

impl Bench {
    fn new() -> Bench {
        let map = ok(LowerNodeMap::from_yaml(MAP_YAML), "placement map");
        let registry = ServicePointRegistry::new();
        let for_registry = ok(Template::parse("vlan-cfs", TEMPLATE_XML), "template");
        ok(
            registry.record(POINT, Implementation::OnlyTemplate(Arc::new(for_registry))),
            "service point registration",
        );
        Bench {
            dispatcher: LsaDispatcher::new(map),
            template: ok(Template::parse("vlan-cfs", TEMPLATE_XML), "template"),
            registry,
            schemas: Arc::new(LowerSchemas {
                schema: compile(&[RFS_MODEL]),
            }),
            top_schema: compile(&[SERVICES_STUB, CFS_MODEL]),
        }
    }

    fn schemas_dyn(&self) -> Arc<dyn SchemasProvider> {
        Arc::clone(&self.schemas) as Arc<dyn SchemasProvider>
    }

    /// Top data view holding one `vlan-cfs` instance with its endpoints `(device, port)`.
    fn data(&self, name: &str, vlan: u32, endpoints: &[(&str, &str)]) -> DataTree {
        let mut xml =
            format!("<vlan-cfs xmlns=\"{NS_CFS}\"><name>{name}</name><vlan-id>{vlan}</vlan-id>");
        for (d, p) in endpoints {
            xml.push_str(&format!(
                "<endpoint><device>{d}</device><port>{p}</port></endpoint>"
            ));
        }
        xml.push_str("</vlan-cfs>");
        ok(
            decoder_xml(
                &self.top_schema,
                xml.as_bytes(),
                &DecodingOptions::default(),
            ),
            "top data",
        )
    }

    /// Dispatch of one service; `targets` may differ from the endpoints (order, duplicates).
    fn dispatch(
        &self,
        name: &str,
        vlan: u32,
        endpoints: &[(&str, &str)],
        targets: &[&str],
    ) -> Result<DispatchReport, LsaDispatchError> {
        let data = self.data(name, vlan, endpoints);
        let top = instance(name);
        let devices = device_ids(targets);
        self.dispatcher.dispatch(&DispatchRequest {
            top_instance: &top,
            target_devices: &devices,
            template: &self.template,
            data: &data,
            schemas: self.schemas_dyn(),
            configs: None,
            extra_variables: BTreeMap::new(),
        })
    }

    /// Empty configs of both lower nodes.
    fn empty_configs(&self) -> DevicesState {
        let mut configs = DevicesState::new();
        for node in [NODE_1, NODE_2] {
            configs.insert(
                node.to_owned(),
                DataTree::new(Arc::clone(&self.schemas.schema)),
            );
        }
        configs
    }

    /// One FASTMAP cycle step through the dispatcher.
    fn plan(
        &self,
        data: &DataTree,
        configs: &DevicesState,
        memory: &ServiceMemory,
        operations: &[OperationService],
        placement: &BTreeMap<IdInstance, Vec<DeviceId>>,
    ) -> Result<PlanService, LsaDispatchError> {
        self.dispatcher.plan_cycle(
            &self.registry,
            &CycleEntry {
                data,
                configs,
                memory,
                operations,
            },
            placement,
        )
    }
}

fn create(name: &str) -> OperationService {
    OperationService::Create {
        instance: instance(name),
        point: POINT.to_owned(),
    }
}

fn modify(name: &str) -> OperationService {
    OperationService::Modify {
        instance: instance(name),
        point: POINT.to_owned(),
    }
}

fn delete(name: &str) -> OperationService {
    OperationService::Delete {
        instance: instance(name),
    }
}

fn placement(name: &str, targets: &[&str]) -> BTreeMap<IdInstance, Vec<DeviceId>> {
    BTreeMap::from([(instance(name), device_ids(targets))])
}

/// Apply the plan to the configs, as the lower nodes would: the targets replace the copies.
fn with_targets(configs: &DevicesState, plan: &PlanService) -> DevicesState {
    let mut next = configs.clone();
    for (node, target) in plan.targets() {
        next.insert(node.clone(), target.clone());
    }
    next
}

/// One line per effect of a lower node: `node Operation path[ = value]`.
fn lines(node: &LowerNodeEffects) -> Vec<String> {
    node.effects
        .effects()
        .iter()
        .map(|x| {
            let value = x
                .value
                .as_ref()
                .map(|v| format!(" = {}", v.canonical_form()))
                .unwrap_or_default();
            format!("{} {:?} {}{value}", x.device, x.operation, x.path)
        })
        .collect()
}

/// Path of the lower service entry of a node.
fn base(node: &LowerNodeEffects) -> String {
    format!(
        "/example-rfs-vlan:vlan-rfs[name='{}']",
        node.lower_instance_key
    )
}

/// Full transcript of a report, for byte-for-byte comparison.
fn transcript(report: &DispatchReport) -> String {
    let mut text = format!("{}\n", report.top_instance.text());
    for node in &report.per_node {
        let devices: Vec<&str> = node.target_devices.iter().map(DeviceId::as_str).collect();
        text.push_str(&format!(
            "node {} devices {} key {}\n",
            node.lower_node,
            devices.join(","),
            node.lower_instance_key
        ));
        for line in lines(node) {
            text.push_str(&line);
            text.push('\n');
        }
    }
    text
}

fn target_names(node: &LowerNodeEffects) -> Vec<&str> {
    node.target_devices.iter().map(DeviceId::as_str).collect()
}

// ---------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------

// exigence: NSO-HA-LSA-04
#[test]
fn lds_template_writes_the_lower_service_model_under_the_lower_node_device() {
    let bench = Bench::new();
    let name = random("svc");
    let vlan = random_vlan();
    let edge = device("edge");
    let report = ok(
        bench.dispatch(&name, vlan, &[(&edge, "p1")], &[&edge]),
        "dispatch",
    );
    assert_eq!(report.top_instance, instance(&name));
    assert_eq!(report.per_node.len(), 1);
    let node = &report.per_node[0];
    assert_eq!(node.lower_node.as_str(), NODE_1);
    // every effect is written under the device of the lower node, in the imported model
    assert!(!node.effects.effects().is_empty());
    assert!(node.effects.effects().iter().all(|x| x.device == NODE_1));
    let key = LsaDispatcher::derive_lower_instance_key(&instance(&name), &node_id(NODE_1));
    assert_eq!(node.lower_instance_key, key);
    let rendered = lines(node);
    assert!(
        rendered.contains(&format!(
            "lower-1 Merge /example-rfs-vlan:vlan-rfs[name='{key}']/vlan-id = {vlan}"
        )),
        "{rendered:?}"
    );
    assert!(!report.is_empty());
}

// exigence: NSO-HA-LSA-03
#[test]
fn lds_devices_on_two_lower_nodes_give_two_effects() {
    let bench = Bench::new();
    let name = random("svc");
    let vlan = random_vlan();
    let (edge_a, edge_b, core) = (device("edge"), device("edge"), device("core"));
    let report = ok(
        bench.dispatch(
            &name,
            vlan,
            &[(&edge_a, "p1"), (&edge_b, "p2"), (&core, "p3")],
            &[&edge_a, &core, &edge_b],
        ),
        "dispatch",
    );
    // nodes in order of first appearance of a device, devices in order of first appearance
    assert_eq!(report.per_node.len(), 2);
    let (first, second) = (&report.per_node[0], &report.per_node[1]);
    assert_eq!(first.lower_node.as_str(), NODE_1);
    assert_eq!(target_names(first), [edge_a.as_str(), edge_b.as_str()]);
    assert_eq!(second.lower_node.as_str(), NODE_2);
    assert_eq!(target_names(second), [core.as_str()]);
    // each effect holds the devices of its node only
    let first_lines = lines(first);
    let second_lines = lines(second);
    for (d, p) in [(&edge_a, "p1"), (&edge_b, "p2")] {
        let expected = format!(
            "lower-1 Merge {}/member[device='{d}']/port = {p}",
            base(first)
        );
        assert!(first_lines.contains(&expected), "{first_lines:?}");
    }
    assert!(first_lines.iter().all(|l| !l.contains(&core)));
    let expected = format!(
        "lower-2 Merge {}/member[device='{core}']/port = p3",
        base(second)
    );
    assert!(second_lines.contains(&expected), "{second_lines:?}");
    assert!(second_lines.iter().all(|l| !l.contains("edge-")));
    assert!(first.effects.effects().iter().all(|x| x.device == NODE_1));
    assert!(second.effects.effects().iter().all(|x| x.device == NODE_2));
}

// exigence: NSO-HA-LSA-04
#[test]
fn lds_lower_service_receives_the_original_device_names() {
    let bench = Bench::new();
    let name = random("svc");
    let (edge_a, edge_b) = (device("edge"), device("edge"));
    let report = ok(
        bench.dispatch(
            &name,
            random_vlan(),
            &[(&edge_a, "p1"), (&edge_b, "p2")],
            &[&edge_a, &edge_b],
        ),
        "dispatch",
    );
    let node = &report.per_node[0];
    assert_eq!(target_names(node), [edge_a.as_str(), edge_b.as_str()]);
    let rendered = lines(node);
    // the members are the original device names, never the name of the lower node
    for d in [&edge_a, &edge_b] {
        let entry = format!("member[device='{d}']");
        assert!(rendered.iter().any(|l| l.contains(&entry)), "{rendered:?}");
    }
    assert!(
        rendered
            .iter()
            .all(|l| !l.contains("member[device='lower-1']")),
        "{rendered:?}"
    );
    assert!(
        rendered
            .iter()
            .all(|l| !l.ends_with("= lower-1") && !l.ends_with("= lower-2")),
        "{rendered:?}"
    );
}

// exigence: NSO-HA-LSA-03
#[test]
fn lds_unplaced_device_fails_the_service_and_writes_nothing() {
    let bench = Bench::new();
    let name = random("svc");
    let edge = device("edge");
    let unplaced = device("lab");
    let endpoints = [(edge.as_str(), "p1"), (unplaced.as_str(), "p2")];
    let targets = [edge.as_str(), unplaced.as_str()];

    // dispatch: the whole service fails, no effect, the message names the device
    let error = failure(bench.dispatch(&name, random_vlan(), &endpoints, &targets));
    match &error {
        LsaDispatchError::Placement(LsaError::NoLowerNode { device }) => {
            assert_eq!(device.as_str(), unplaced);
        }
        other => panic!("Placement(NoLowerNode) expected: {other:?}"),
    }
    assert!(error.to_string().contains(&unplaced), "{error}");

    // plan_cycle: same failure, inputs untouched
    let data = bench.data(&name, random_vlan(), &endpoints);
    let configs = bench.empty_configs();
    let prior = configs.clone();
    let memory = ServiceMemory::new_value();
    let operations = [create(&name)];
    let error = failure(bench.plan(
        &data,
        &configs,
        &memory,
        &operations,
        &placement(&name, &targets),
    ));
    assert!(
        matches!(&error, LsaDispatchError::Placement(LsaError::NoLowerNode { device }) if device.as_str() == unplaced),
        "{error:?}"
    );
    assert_eq!(configs, prior);
    assert!(memory == ServiceMemory::new_value());
}

// exigence: NSO-HA-LSA-04
#[test]
fn lds_value_is_checked_against_the_imported_lower_model() {
    let bench = Bench::new();
    let edge = device("edge");
    // 5000 is a valid top value (uint32) but outside the lower type (1..4094)
    let error = failure(bench.dispatch(&random("svc"), 5000, &[(&edge, "p1")], &[&edge]));
    match &error {
        LsaDispatchError::Template(TemplateError::InvalidValue { path, .. }) => {
            assert!(path.to_string().ends_with("/vlan-id"), "{path}");
        }
        other => panic!("Template(InvalidValue) expected: {other:?}"),
    }
    assert!(!error.to_string().contains("5000"), "{error}");
    // the upper bound of the lower type is accepted
    let report = ok(
        bench.dispatch(&random("svc"), 4094, &[(&edge, "p1")], &[&edge]),
        "boundary value",
    );
    assert!(
        lines(&report.per_node[0])
            .iter()
            .any(|l| l.ends_with("/vlan-id = 4094"))
    );
}

// exigence: NSO-SERVICE-DELETE-01
#[test]
fn lds_service_removal_removes_the_lower_instances() {
    let bench = Bench::new();
    let name = random("svc");
    let (edge, core) = (device("edge"), device("core"));
    let endpoints = [(edge.as_str(), "p1"), (core.as_str(), "p2")];
    let targets = placement(&name, &[&edge, &core]);
    let data = bench.data(&name, random_vlan(), &endpoints);
    let start = bench.empty_configs();
    let memory = ServiceMemory::new_value();
    let created = ok(
        bench.plan(&data, &start, &memory, &[create(&name)], &targets),
        "create",
    );
    assert_eq!(created.touched_devices(), names(&[NODE_1, NODE_2]));
    assert!(created.memory_after().contains(&instance(&name)));
    let configs = with_targets(&start, &created);
    assert!(
        configs != start,
        "the creation must change the lower configs"
    );

    // the top service is removed: the lower configs return to their exact departure state
    let top_after = DataTree::new(Arc::clone(&bench.top_schema));
    let removed = ok(
        bench.plan(
            &top_after,
            &configs,
            created.memory_after(),
            &[delete(&name)],
            &targets,
        ),
        "delete",
    );
    assert_eq!(removed.touched_devices(), names(&[NODE_1, NODE_2]));
    assert_eq!(with_targets(&configs, &removed), start);
    assert!(removed.memory_after().instances().is_empty());
    assert!(!removed.memory_after().contains(&instance(&name)));
}

// exigence: NSO-SERVICE-MODIFY-02
#[test]
fn lds_changing_one_device_changes_only_its_lower_node() {
    let bench = Bench::new();
    let name = random("svc");
    let vlan = random_vlan();
    let (edge, core) = (device("edge"), device("core"));
    let targets = placement(&name, &[&edge, &core]);
    let before = bench.data(&name, vlan, &[(&edge, "p1"), (&core, "p2")]);
    let start = bench.empty_configs();
    let created = ok(
        bench.plan(
            &before,
            &start,
            &ServiceMemory::new_value(),
            &[create(&name)],
            &targets,
        ),
        "create",
    );
    let configs = with_targets(&start, &created);

    // only the port of the `core` device changes
    let after = bench.data(&name, vlan, &[(&edge, "p1"), (&core, "p9")]);
    let modified = ok(
        bench.plan(
            &after,
            &configs,
            created.memory_after(),
            &[modify(&name)],
            &targets,
        ),
        "modify",
    );
    assert_eq!(modified.touched_devices(), names(&[NODE_2]));
    assert!(modified.targets().get(NODE_1).is_none());
    let lower_2 = present(modified.targets().get(NODE_2), "lower-2 target");
    assert!(Some(lower_2) != configs.get(NODE_2));

    // the per-node modifications handed to the queue concern the touched node only
    let per_node = ok(
        bench.dispatcher.to_lower_modifications(&modified),
        "modifications",
    );
    let keys: Vec<&str> = per_node.keys().map(LowerNodeId::as_str).collect();
    assert_eq!(keys, [NODE_2]);
}

// exigence: NSO-SERVICE-CREATE-04
#[test]
fn lds_dry_run_shows_the_lower_node_changes_without_applying() {
    let bench = Bench::new();
    let name = random("svc");
    let (edge, core) = (device("edge"), device("core"));
    let targets = placement(&name, &[&edge, &core]);
    let data = bench.data(&name, random_vlan(), &[(&edge, "p1"), (&core, "p2")]);
    let configs = bench.empty_configs();
    let prior = configs.clone();
    let memory = ServiceMemory::new_value();
    let plan = ok(
        bench.plan(&data, &configs, &memory, &[create(&name)], &targets),
        "plan",
    );
    let planned = plan.targets().clone();

    let preview = ok(
        bench
            .dispatcher
            .preview_by_lower_node(&plan, bench.schemas.as_ref(), PreviewFormat::Diff),
        "preview",
    );
    let keys: Vec<&str> = preview.keys().map(LowerNodeId::as_str).collect();
    assert_eq!(keys, [NODE_1, NODE_2]);
    let first = present(preview.get(&node_id(NODE_1)), "preview of lower-1");
    let second = present(preview.get(&node_id(NODE_2)), "preview of lower-2");
    assert!(first.contains(&edge) && !first.contains(&core), "{first}");
    assert!(
        second.contains(&core) && !second.contains(&edge),
        "{second}"
    );

    // nothing is applied: configs, memory and plan are as before
    assert_eq!(configs, prior);
    assert!(memory == ServiceMemory::new_value());
    assert_eq!(plan.targets(), &planned);
}

// exigence: NSO-SERVICE-FASTMAP-03
#[test]
fn lds_dispatch_is_deterministic() {
    let name = random("svc");
    let vlan = random_vlan();
    let (edge_a, edge_b, core) = (device("edge"), device("edge"), device("core"));
    let endpoints = [
        (edge_a.as_str(), "p1"),
        (edge_b.as_str(), "p2"),
        (core.as_str(), "p3"),
    ];
    // `core` first, and `edge_a` repeated: the order of first appearance rules
    let targets = [
        edge_a.as_str(),
        core.as_str(),
        edge_b.as_str(),
        edge_a.as_str(),
    ];
    let mut transcripts = Vec::new();
    let mut reports = Vec::new();
    for _ in 0..3 {
        let bench = Bench::new();
        let report = ok(
            bench.dispatch(&name, vlan, &endpoints, &targets),
            "dispatch",
        );
        transcripts.push(transcript(&report));
        reports.push(report);
    }
    assert_eq!(transcripts[0], transcripts[1]);
    assert_eq!(transcripts[1], transcripts[2]);
    assert!(reports[0] == reports[1] && reports[1] == reports[2]);
    let nodes: Vec<&str> = reports[0]
        .per_node
        .iter()
        .map(|n| n.lower_node.as_str())
        .collect();
    assert_eq!(nodes, [NODE_1, NODE_2]);
    // a repeated device appears once
    assert_eq!(
        target_names(&reports[0].per_node[0]),
        [edge_a.as_str(), edge_b.as_str()]
    );
    // the combined effects are deterministic too and hold every per-node effect
    let total: usize = reports[0]
        .per_node
        .iter()
        .map(|n| n.effects.effects().len())
        .sum();
    let first = reports[0].clone().into_combined_effects();
    let second = reports[1].clone().into_combined_effects();
    assert_eq!(first.effects().len(), total);
    assert!(first == second);
}

// exigence: NSO-SERVICE-FASTMAP-03
#[test]
fn lds_lower_instance_key_comes_from_the_top_instance_key() {
    let bench = Bench::new();
    let name = random("svc");
    let other = random("svc");
    let top = instance(&name);
    let node = node_id(NODE_1);
    let key = LsaDispatcher::derive_lower_instance_key(&top, &node);
    // stable, valid for a lower key, built from the top key value and a 16-digit hexadecimal suffix
    assert_eq!(key, LsaDispatcher::derive_lower_instance_key(&top, &node));
    assert!(!key.is_empty() && key.len() <= 64, "{key}");
    assert!(
        key.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')),
        "{key}"
    );
    let prefix = format!("{name}-");
    assert!(key.starts_with(&prefix), "{key}");
    let suffix = &key[prefix.len()..];
    assert_eq!(suffix.len(), 16);
    assert!(suffix.chars().all(|c| c.is_ascii_hexdigit()), "{key}");
    // two distinct top instances never share a key
    assert!(key != LsaDispatcher::derive_lower_instance_key(&instance(&other), &node));

    // the dispatched effects use that key, and a recalculation with other data keeps it
    let edge = device("edge");
    let first = ok(
        bench.dispatch(&name, random_vlan(), &[(&edge, "p1")], &[&edge]),
        "first dispatch",
    );
    let second = ok(
        bench.dispatch(&name, random_vlan(), &[(&edge, "p7")], &[&edge]),
        "second dispatch",
    );
    assert_eq!(first.per_node[0].lower_instance_key, key);
    assert_eq!(second.per_node[0].lower_instance_key, key);
    let rendered = lines(&first.per_node[0]);
    assert!(
        rendered
            .iter()
            .any(|l| l.contains(&format!("vlan-rfs[name='{key}']"))),
        "{rendered:?}"
    );
}

/// The value must be present, otherwise the test stops.
fn present<T>(value: Option<T>, context: &str) -> T {
    value.unwrap_or_else(|| panic!("{context} : absent"))
}
