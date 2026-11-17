//! Locked acceptance tests (WP317T): preview (`dry-run`) of services, J3 contract (WP302, §6.1):
//! `make_preview` in the three formats, `PreviewFormat`, options.
//!
//! Written against the signatures and the documentation of the contract, without reading any
//! implementation. Invented YANG models, written below.
//!
//! Design notes:
//!
//! - **Plans written by hand.** `PlanService::from_parts` and the public fields of `Plan` and of
//!   `PlanTransaction` (J1, J2) are functions and fields already written: the formatting tests therefore
//!   depend neither on FASTMAP (WP316) nor on the service point registry (WP319). Only
//!   the tests that need counters and back pointers go through
//!   `ServiceMemory::record` (WP315).
//! - **"Sending".** `nos-services` does not have `nos-connect` (WP302 contract, §5.4): an integration test
//!   cannot name the connector of `nos-txn`. Sending is therefore represented by a `edit-config`
//!   message built with the `Plan::load` of each device, as `apply_plan`
//!   (WP106) does; identity with the real sending of `nos-txn` is verified by WP316T
//!   (`cycle_preview_equal_send`) and by WP324T.
//! - The formats are written in full in the tests (contract text, §6.1); the lines of a device
//!   with `PlanTransaction` are compared to `Plan::summary()` (invariant `C7`).
//! - No `proptest-regressions/` file: a regression case found becomes an ordinary test.

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use nos_data::tree::{DataTree, IdDatastore};
use nos_data::path::DataPath;
use nos_data::codec_xml::{
    DecodingOptions, EncodingOptions, decoder_edition_xml, encoder_edition_xml,
};
use nos_data::defaults::DefaultMode;
use nos_data::diff::diff;
use nos_data::merge::{DefaultOperation, Deletion};
use nos_data::value::DataValue;
use nos_services::cycle::{ServiceWarning, OperationService, PlanService};
use nos_services::errors::ServiceError;
use nos_services::memory::{DevicesState, IdInstance, ServiceMemory};
use nos_services::preview::{
    PreviewFormat, PreviewOptions, make_preview,
};
use nos_services::template::OperationTemplate;
use nos_services::template::evaluation::{DeviceEffect, Effects};
use nos_store::engine::{DeviceId, CommitNumber};
use nos_txn::plan::{PlanFingerprint, PlanStep, Plan};
use nos_txn::tracked::IdTransaction;
use nos_txn::transaction::{ModeProtection, DevicePlan, PlanTransaction, DeviceSequence};
use nos_yang::context::{ContextBuilder, YangContext, FormatSource};
use proptest::prelude::*;

/// Invented device model: a list of interfaces and a list of routes `ordered-by user`.
const MODULE_DEVICE: &str = r#"module ex-eq {
  yang-version 1.1;
  namespace "urn:nos-test:ex-eq";
  prefix eq;
  container conf {
    list interface {
      key "nom";
      leaf nom { type string; }
      leaf mtu { type uint32; }
      leaf description { type string; }
    }
  }
}
"#;

// ---------------------------------------------------------------------------------------
// Helpers (no unwrap or expect; no hidden assertion)
// ---------------------------------------------------------------------------------------

fn ok<T, E: std::fmt::Debug>(outcome: Result<T, E>, context: &str) -> T {
    outcome.unwrap_or_else(|e| panic!("{context} : {e:?}"))
}

/// Device schema, compiled only once.
fn schema() -> Arc<YangContext> {
    static SCHEMA: OnceLock<Arc<YangContext>> = OnceLock::new();
    SCHEMA
        .get_or_init(|| {
            let builder = ok(
                ContextBuilder::new().add_module_text(MODULE_DEVICE, FormatSource::Yang),
                "module ex-eq",
            );
            Arc::new(ok(builder.compile(), "compilation du schéma"))
        })
        .clone()
}

fn path(text: &str) -> DataPath {
    ok(DataPath::parse(text), "chemin")
}

fn instance(name: &str) -> IdInstance {
    IdInstance::from_path(&path(&format!("/ex-svc:vpn[name='{name}']")))
}

/// Device config: each (path, text) pair is set; `entries` are interface entries
/// created with no leaf other than their key.
fn config(leaves: &[(&str, &str)], entries: &[&str]) -> DataTree {
    let mut tree = DataTree::new(schema());
    for (c, v) in leaves {
        ok(tree.define_text(&path(c), v), "feuille");
    }
    for name in entries {
        ok(
            tree.create(&path(&format!("/ex-eq:conf/interface[nom='{name}']"))),
            "entrée",
        );
    }
    tree
}

/// A device in the plan: its name, its config before, its desired config.
type Device<'a> = (&'a str, &'a DataTree, &'a DataTree);

/// Service plan built by hand: a device is included only if its diff is not empty.
fn plan_service(
    devices: &[Device<'_>],
    operations: Vec<OperationService>,
    warnings: Vec<ServiceWarning>,
    memory: ServiceMemory,
) -> PlanService {
    let mut differences = BTreeMap::new();
    let mut targets = DevicesState::new();
    for (name, prior, after) in devices {
        let difference = ok(diff(prior, after), "différence");
        if difference.is_empty() {
            continue;
        }
        differences.insert((*name).to_owned(), difference);
        targets.insert((*name).to_owned(), (*after).clone());
    }
    let altered = !operations.is_empty();
    PlanService::from_parts(
        operations,
        differences,
        targets,
        memory,
        altered,
        warnings,
        BTreeMap::new(),
    )
}

/// The `DevicePlan` of a device, with the payload of a real J1 plan (`Plan::load` is
/// the compact encoding, without envelope, of the net edit).
fn plan_device(
    name: &str,
    prior: &DataTree,
    after: &DataTree,
) -> Option<DevicePlan> {
    let difference = ok(diff(prior, after), "différence");
    if difference.is_empty() {
        return None;
    }
    let edition = difference.in_revision(Deletion::Delete);
    let load = ok(
        encoder_edition_xml(&edition, &EncodingOptions::default()),
        "encodage",
    )
    .into_bytes();
    let id = ok(DeviceId::new(name), "identifiant d'équipement");
    let plan = Plan {
        id: IdTransaction::new(),
        device: id.clone(),
        version_base: CommitNumber(1),
        target: IdDatastore::Running,
        difference,
        desired: after.clone(),
        revision_sent: edition,
        load,
        steps: vec![PlanStep::Edit(IdDatastore::Running)],
        fingerprint: PlanFingerprint::from_bytes([1; 32]),
        default_operation: DefaultOperation::default(),
        fingerprint_schema: after.fingerprint_schema(),
        defaults_mode: DefaultMode::Reduce,
    };
    Some(DevicePlan {
        plan,
        sequence: DeviceSequence {
            device: id,
            mode: ModeProtection::RunningOnly,
            preparation: Vec::new(),
            decision: Vec::new(),
            end: Vec::new(),
        },
    })
}

fn plan_transaction_of(plans: Vec<DevicePlan>) -> PlanTransaction {
    PlanTransaction {
        id: IdTransaction::new(),
        devices: plans,
        fingerprint: PlanFingerprint::from_bytes([7; 32]),
        confirmed: None,
        token: "nos-test".to_owned(),
        decision_timeout: Duration::from_secs(120),
        annexes: BTreeMap::new(),
    }
}

/// `PlanTransaction` sorted by device name, like that of `nos-txn`.
fn plan_transaction(devices: &[Device<'_>]) -> PlanTransaction {
    let mut plans: Vec<DevicePlan> = devices
        .iter()
        .filter_map(|(name, prior, after)| plan_device(name, prior, after))
        .collect();
    plans.sort_by(|a, b| a.sequence.device.cmp(&b.sequence.device));
    plan_transaction_of(plans)
}

fn create(name: &str) -> OperationService {
    OperationService::Create {
        instance: instance(name),
        point: "vpn-p".to_owned(),
    }
}

fn write(
    options: &PreviewOptions,
    plan: &PlanService,
    point: Option<&PlanTransaction>,
    f: PreviewFormat,
) -> String {
    ok(make_preview(plan, point, f, options), "previsualiser")
}

/// `edit-config` message as the device simulator receives it: the plan payload is the
/// content of `<config>` (`apply_plan`, WP106).
fn message_edit_config(load: &[u8]) -> Vec<u8> {
    let mut message = Vec::new();
    message.extend_from_slice(
        b"<rpc message-id=\"1\" xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><edit-config><target><running/></target><config>",
    );
    message.extend_from_slice(load);
    message.extend_from_slice(b"</config></edit-config></rpc>");
    message
}

/// The content of `<config>` of a received `edit-config` message.
fn load_received(message: &[u8]) -> Vec<u8> {
    let start = b"<config>";
    let end = b"</config>";
    let i = message
        .windows(start.len())
        .position(|f| f == start)
        .map_or(0, |p| p + start.len());
    let j = message
        .windows(end.len())
        .rposition(|f| f == end)
        .unwrap_or(message.len());
    message[i..j].to_vec()
}

/// What each device receives when the plan is applied (name -> received payload).
fn received_bytes(point: &PlanTransaction) -> BTreeMap<String, Vec<u8>> {
    point.devices
        .iter()
        .map(|e| {
            let message = message_edit_config(&e.plan.load);
            (e.sequence.device.to_string(), load_received(&message))
        })
        .collect()
}

/// Expected `Native` output (contract text, §6.1): for each device with a non-empty plan, in
/// alphabetical order, `équipement : <name>\n`, the bytes received, `\n`.
fn expected_native(received_list: &BTreeMap<String, Vec<u8>>) -> Vec<u8> {
    let mut output = Vec::new();
    for (name, bytes) in received_list {
        output.extend_from_slice(format!("équipement : {name}\n").as_bytes());
        output.extend_from_slice(bytes);
        output.push(b'\n');
    }
    output
}

/// Expected `Diff` output with `PlanTransaction`: `Plan::summary` of each device, one blank line
/// between two devices.
fn diff_expected(point: &PlanTransaction) -> String {
    let mut sorted_list: Vec<&DevicePlan> = point.devices.iter().collect();
    sorted_list.sort_by(|a, b| a.sequence.device.cmp(&b.sequence.device));
    sorted_list
        .iter()
        .map(|e| {
            format!(
                "équipement : {}\n{}",
                e.sequence.device,
                e.plan.summary()
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn position(text: &str, pattern: &str) -> usize {
    text
        .find(pattern)
        .unwrap_or_else(|| panic!("« {pattern} » absent de :\n{text}"))
}

fn three_formats() -> [PreviewFormat; 3] {
    [
        PreviewFormat::Native,
        PreviewFormat::Xml,
        PreviewFormat::Diff,
    ]
}

const MTU_R1: &str = "/ex-eq:conf/interface[nom='eth0']/mtu";
const DESC_R1: &str = "/ex-eq:conf/interface[nom='eth0']/description";

/// Three starting configs and their desired configs: `r1` changes an MTU, `r2` creates an interface and
/// removes one, `r3` does not change.
struct Network {
    prior: [DataTree; 3],
    after: [DataTree; 3],
}

fn network() -> Network {
    let r1_before = config(&[(MTU_R1, "1500"), (DESC_R1, "uplink")], &[]);
    let r1_after = config(&[(MTU_R1, "9000"), (DESC_R1, "uplink")], &[]);
    let r2_before = config(
        &[("/ex-eq:conf/interface[nom='eth0']/mtu", "1500")],
        &["eth5"],
    );
    let r2_after = config(
        &[("/ex-eq:conf/interface[nom='eth0']/mtu", "1500")],
        &["eth1"],
    );
    let r3 = config(&[("/ex-eq:conf/interface[nom='eth0']/mtu", "1500")], &[]);
    Network {
        prior: [r1_before, r2_before, r3.clone()],
        after: [r1_after, r2_after, r3],
    }
}

fn devices(r: &Network) -> Vec<Device<'_>> {
    vec![
        ("r1", &r.prior[0], &r.after[0]),
        ("r2", &r.prior[1], &r.after[1]),
        ("r3", &r.prior[2], &r.after[2]),
    ]
}

fn warning_mtu() -> ServiceWarning {
    ServiceWarning::ConcurrentWrite {
        device: "r1".to_owned(),
        path: path(MTU_R1),
        instances: vec![instance("v1"), instance("v2")],
    }
}

const LINE_WARNING: &str = "avertissement : écriture concurrente sur r1 /ex-eq:conf/interface[nom='eth0']/mtu : /ex-svc:vpn[name='v1'], /ex-svc:vpn[name='v2']\n";

// ---------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------

// exigence: NSO-SERVICE-DRYRUN-01, NSO-TXN-DRYRUN-01, NSO-SERVICE-CREATE-04
#[test]
fn dry_run_without_connection_nor_write() {
    let r = network();
    let devs = devices(&r);
    let plan = plan_service(
        &devs,
        vec![create("v1")],
        vec![warning_mtu()],
        ServiceMemory::new_value(),
    );
    let point = plan_transaction(&devs);
    // Snapshot of everything the preview receives.
    let changes_before: Vec<_> = plan
        .differences()
        .iter()
        .map(|(n, d)| (n.clone(), d.changes().to_vec()))
        .collect();
    let targets_before = plan.targets().clone();
    let memory_before = plan.memory_after().clone();
    let warnings_before = plan.warnings().to_vec();
    let fingerprint_before = point.fingerprint;
    let loads_before: Vec<Vec<u8>> = point
        .devices
        .iter()
        .map(|e| e.plan.load.clone())
        .collect();

    let options = PreviewOptions {
        with_meta_data: true,
    };
    for format in three_formats() {
        let text = write(&options, &plan, Some(&point), format);
        assert!(
            text.contains("r1"),
            "le format {format} doit parler de r1 :\n{text}"
        );
    }

    let changes_after: Vec<_> = plan
        .differences()
        .iter()
        .map(|(n, d)| (n.clone(), d.changes().to_vec()))
        .collect();
    assert_eq!(changes_before, changes_after);
    assert_eq!(&targets_before, plan.targets());
    assert_eq!(&memory_before, plan.memory_after());
    assert_eq!(warnings_before.as_slice(), plan.warnings());
    assert_eq!(fingerprint_before, point.fingerprint);
    let loads_after: Vec<Vec<u8>> = point
        .devices
        .iter()
        .map(|e| e.plan.load.clone())
        .collect();
    assert_eq!(loads_before, loads_after);
    // No device without a diff is touched: r3 is in neither the plan nor the outputs.
    assert_eq!(
        plan.touched_devices().into_iter().collect::<Vec<_>>(),
        vec!["r1".to_owned(), "r2".to_owned()]
    );
    for format in three_formats() {
        let text = write(&options, &plan, Some(&point), format);
        assert!(!text.contains("r3"), "r3 n'a aucune différence :\n{text}");
    }
}

// exigence: BRIEF-SIG-1, NSO-TXN-DRYRUN-03
#[test]
fn dry_run_native_identical_payload_sent() {
    let r = network();
    let devs = devices(&r);
    let plan = plan_service(
        &devs,
        vec![create("v1")],
        Vec::new(),
        ServiceMemory::new_value(),
    );
    let point = plan_transaction(&devs);
    let received_list = received_bytes(&point);
    assert_eq!(received_list.len(), 2, "r1 et r2 reçoivent un edit-config, pas r3");

    let text = write(
        &PreviewOptions::default(),
        &plan,
        Some(&point),
        PreviewFormat::Native,
    );
    // Alphabetical order, payload without any transformation (no indentation, no line break
    // added to the payload), each block followed by a single `\n`.
    assert_eq!(text.as_bytes(), expected_native(&received_list).as_slice());
    for (name, bytes) in &received_list {
        let block = [
            format!("équipement : {name}\n").into_bytes(),
            bytes.clone(),
            b"\n".to_vec(),
        ]
        .concat();
        assert!(
            text
                .as_bytes()
                .windows(block.len())
                .any(|f| f == block.as_slice()),
            "le bloc de {name} doit contenir exactement les octets reçus"
        );
    }
    assert!(position(&text, "équipement : r1") < position(&text, "équipement : r2"));
    // The payload received by r1 carries the new MTU.
    assert!(text.contains("<mtu>9000</mtu>"), "{text}");
}

// exigence: NSO-TXN-DRYRUN-02
#[test]
fn dryrun_format_diff() {
    let r = network();
    let devs = devices(&r);
    let plan = plan_service(
        &devs,
        vec![create("v1")],
        Vec::new(),
        ServiceMemory::new_value(),
    );
    let options = PreviewOptions::default();
    // Without `PlanTransaction`: contract rule (sort by path, `-` / `+`, one blank line between two
    // devices, no device without a diff).
    let expected = "équipement : r1\n\
- /ex-eq:conf/interface[nom='eth0']/mtu = 1500\n\
+ /ex-eq:conf/interface[nom='eth0']/mtu = 9000\n\
\n\
équipement : r2\n\
+ /ex-eq:conf/interface[nom='eth1']/nom = eth1\n\
- /ex-eq:conf/interface[nom='eth5']/nom = eth5\n";
    let text = write(&options, &plan, None, PreviewFormat::Diff);
    assert_eq!(text, expected);
    // Two identical calls give the same text.
    assert_eq!(
        text,
        write(&options, &plan, None, PreviewFormat::Diff)
    );
}

// exigence: NSO-TXN-DRYRUN-02, BRIEF-SIG-1
#[test]
fn dry_run_format_diff_equal_transaction_plan_summary() {
    let r = network();
    let devs = devices(&r);
    // The plan of `nos-txn` normalized the default values: for `r1`, it kept only the MTU
    // (the description stayed at its default), whereas the service diff shows both
    // of them. With a `PlanTransaction`, the lines are **exactly** `Plan::summary()`.
    let r1_after_complete = config(&[(MTU_R1, "9000"), (DESC_R1, "backbone")], &[]);
    let devs_service: Vec<Device<'_>> = vec![
        ("r1", &r.prior[0], &r1_after_complete),
        ("r2", &r.prior[1], &r.after[1]),
    ];
    let plan = plan_service(
        &devs_service,
        vec![create("v1")],
        Vec::new(),
        ServiceMemory::new_value(),
    );
    let point = plan_transaction(&devs);
    let options = PreviewOptions::default();

    let with = write(&options, &plan, Some(&point), PreviewFormat::Diff);
    assert_eq!(with, diff_expected(&point));
    assert!(
        !with.contains("description"),
        "la description est normalisée :\n{with}"
    );
    assert!(
        with.contains("+ /ex-eq:conf/interface[nom='eth0']/mtu = 9000\n"),
        "{with}"
    );

    // Without `PlanTransaction`, the text comes from the service plan diffs: the description is there.
    let without = write(&options, &plan, None, PreviewFormat::Diff);
    assert!(
        without.contains("+ /ex-eq:conf/interface[nom='eth0']/description = backbone\n"),
        "{without}"
    );
    assert_ne!(with, without);
}

// exigence: NSO-TXN-DRYRUN-02
#[test]
fn dryrun_format_xml() {
    let r = network();
    let devs = devices(&r);
    let plan = plan_service(
        &devs,
        vec![create("v1")],
        Vec::new(),
        ServiceMemory::new_value(),
    );
    let text = write(
        &PreviewOptions::default(),
        &plan,
        None,
        PreviewFormat::Xml,
    );
    assert!(text.starts_with("<plan-service>\n"), "{text}");
    assert!(text.ends_with("</plan-service>\n"), "{text}");
    assert_eq!(text.matches("<equipement nom=").count(), 2, "{text}");
    assert!(
        position(&text, "<equipement nom=\"r1\">") < position(&text, "<equipement nom=\"r2\">")
    );
    assert!(!text.contains("r3"), "{text}");

    // The content of each `<device>` is read back with `decoder_edition_xml` against the device
    // schema; it is the net edit `in_revision(Delete)` of the device.
    for (name, difference) in plan.differences() {
        let opening = format!("<equipement nom=\"{name}\">");
        let start = position(&text, &opening) + opening.len();
        let end = start + position(&text[start..], "</equipement>");
        let reread_entry = ok(
            decoder_edition_xml(
                &schema(),
                text[start..end].trim().as_bytes(),
                &DecodingOptions::default(),
            ),
            "relecture de l'édition",
        );
        let expected_value = difference.in_revision(Deletion::Delete);
        assert_eq!(
            ok(
                encoder_edition_xml(&reread_entry, &EncodingOptions::default()),
                "encodage relu"
            ),
            ok(
                encoder_edition_xml(&expected_value, &EncodingOptions::default()),
                "encodage attendu"
            ),
            "édition de {name}"
        );
    }
    // The edits of `r1` and `r2` do carry their change.
    assert!(text.contains("9000"), "{text}");
    assert!(text.contains("eth1"), "{text}");
}

// exigence: NSO-TXN-DRYRUN-07, NSO-SERVICE-REFCOUNT-06, NSO-SERVICE-CREATE-04
#[test]
fn dry_run_with_metadata() {
    // Two instances write the same interface `eth9` of `r1` (same values): the node is shared.
    let base = config(&[(MTU_R1, "1500")], &[]);
    let effects = |instance_name: &str| {
        let _ = instance_name;
        Effects::new(vec![
            DeviceEffect {
                device: "r1".to_owned(),
                path: path("/ex-eq:conf/interface[nom='eth9']"),
                operation: OperationTemplate::Merge,
                value: None,
                insertion: None,
            },
            DeviceEffect {
                device: "r1".to_owned(),
                path: path("/ex-eq:conf/interface[nom='eth9']/mtu"),
                operation: OperationTemplate::Merge,
                value: Some(DataValue::Uint32(9000)),
                insertion: None,
            },
        ])
    };
    let mut configs = DevicesState::new();
    configs.insert("r1".to_owned(), base.clone());
    let mut memory = ServiceMemory::new_value();
    for name in ["v1", "v2"] {
        let _net = ok(
            memory.record(&instance(name), &mut configs, &effects(name)),
            "enregistrer",
        );
    }
    let after = configs
        .get("r1")
        .cloned()
        .unwrap_or_else(|| panic!("r1 disparu"));
    let devs: Vec<Device<'_>> = vec![("r1", &base, &after)];
    let plan = plan_service(&devs, vec![create("v1"), create("v2")], Vec::new(), memory);

    let without = write(
        &PreviewOptions::default(),
        &plan,
        None,
        PreviewFormat::Diff,
    );
    let with = write(
        &PreviewOptions {
            with_meta_data: true,
        },
        &plan,
        None,
        PreviewFormat::Diff,
    );
    assert!(
        !without.lines().any(|l| l.starts_with('#')),
        "sans l'option, rien de tel :\n{without}"
    );

    let entry = "# /ex-eq:conf/interface[nom='eth9'] compteur 2 pointeurs /ex-svc:vpn[name='v1'], /ex-svc:vpn[name='v2']\n";
    let leaf = "# /ex-eq:conf/interface[nom='eth9']/mtu compteur 2 pointeurs /ex-svc:vpn[name='v1'], /ex-svc:vpn[name='v2']\n";
    assert!(with.contains(entry), "{with}");
    assert!(with.contains(leaf), "{with}");
    // Sorted by path, after the device's lines.
    assert!(position(&with, entry) < position(&with, leaf));
    let last_line_diff = with.lines().take_while(|l| !l.starts_with('#')).count();
    assert!(
        with.lines()
            .skip(last_line_diff)
            .all(|l| l.starts_with('#')),
        "{with}"
    );
    // All nodes referenced by both instances have counter 2 and both pointers.
    for line in with.lines().filter(|l| l.starts_with('#')) {
        assert!(
            line.contains(" compteur 2 pointeurs /ex-svc:vpn[name='v1'], /ex-svc:vpn[name='v2']"),
            "{line}"
        );
    }
    // The option only adds `#` lines.
    let without_meta: String = with
        .lines()
        .filter(|l| !l.starts_with('#'))
        .map(|l| format!("{l}\n"))
        .collect();
    assert_eq!(without_meta, without);
}

// exigence: NSO-SERVICE-DRYRUN-02
#[test]
fn dry_run_plan_empty() {
    let options = PreviewOptions::default();
    // Plan with no device: empty string defined by the contract, even without `PlanTransaction`, without error.
    let empty = plan_service(&[], Vec::new(), Vec::new(), ServiceMemory::new_value());
    assert!(empty.is_empty());
    assert_eq!(
        write(&options, &empty, None, PreviewFormat::Native),
        "aucun changement\n"
    );
    assert_eq!(
        write(&options, &empty, None, PreviewFormat::Diff),
        "aucun changement\n"
    );
    assert_eq!(
        write(&options, &empty, None, PreviewFormat::Xml),
        "<plan-service/>\n"
    );

    // Warnings follow, in all three formats.
    let r = network();
    let devs = devices(&r);
    let identical: Vec<Device<'_>> = vec![("r1", &r.prior[0], &r.prior[0])];
    let empty_with_warning = plan_service(
        &identical,
        vec![create("v1")],
        vec![warning_mtu()],
        ServiceMemory::new_value(),
    );
    assert!(empty_with_warning.is_empty());
    assert!(empty_with_warning.memory_modified());
    assert_eq!(
        write(
            &options,
            &empty_with_warning,
            None,
            PreviewFormat::Native
        ),
        format!("aucun changement\n{LINE_WARNING}")
    );
    assert_eq!(
        write(
            &options,
            &empty_with_warning,
            None,
            PreviewFormat::Diff
        ),
        format!("aucun changement\n{LINE_WARNING}")
    );
    assert_eq!(
        write(
            &options,
            &empty_with_warning,
            None,
            PreviewFormat::Xml
        ),
        format!("<plan-service/>\n{LINE_WARNING}")
    );

    // Creation identical to an existing instance: only the memory would change.
    let mut configs = DevicesState::new();
    configs.insert("r1".to_owned(), r.prior[0].clone());
    let effects = Effects::new(vec![DeviceEffect {
        device: "r1".to_owned(),
        path: path(MTU_R1),
        operation: OperationTemplate::Merge,
        value: Some(DataValue::Uint32(9000)),
        insertion: None,
    }]);
    let mut memory = ServiceMemory::new_value();
    let _first = ok(
        memory.record(&instance("v1"), &mut configs, &effects),
        "première instance",
    );
    let before_v2 = configs
        .get("r1")
        .cloned()
        .unwrap_or_else(|| panic!("r1 disparu"));
    let _second = ok(
        memory.record(&instance("v2"), &mut configs, &effects),
        "instance identique",
    );
    let after_v2 = configs
        .get("r1")
        .cloned()
        .unwrap_or_else(|| panic!("r1 disparu"));
    let devs_identical: Vec<Device<'_>> = vec![("r1", &before_v2, &after_v2)];
    let plan = plan_service(&devs_identical, vec![create("v2")], Vec::new(), memory);
    assert!(plan.is_empty() && plan.memory_modified());
    assert_eq!(
        write(&options, &plan, None, PreviewFormat::Diff),
        "aucun changement\n"
    );
    assert_eq!(
        write(&options, &plan, None, PreviewFormat::Xml),
        "<plan-service/>\n"
    );
    let _ = devs;
}

// exigence: NSO-TXN-DRYRUN-03
#[test]
fn dry_run_native_without_transaction_plan_unavailable() {
    let r = network();
    let devs = devices(&r);
    let plan = plan_service(
        &devs,
        vec![create("v1")],
        Vec::new(),
        ServiceMemory::new_value(),
    );
    let options = PreviewOptions::default();

    let error = make_preview(&plan, None, PreviewFormat::Native, &options);
    assert!(
        matches!(
            error,
            Err(ServiceError::UnavailableFormat {
                format: PreviewFormat::Native
            })
        ),
        "attendu FormatIndisponible {{ Natif }}, obtenu {error:?}"
    );
    // `Xml` and `Diff` work without `PlanTransaction`.
    let xml = write(&options, &plan, None, PreviewFormat::Xml);
    let diff_text = write(&options, &plan, None, PreviewFormat::Diff);
    assert!(xml.starts_with("<plan-service>"), "{xml}");
    assert!(diff_text.starts_with("équipement : r1\n"), "{diff_text}");

    // A payload that is not UTF-8: same error.
    let mut point = plan_transaction(&devs);
    if let Some(e) = point.devices.first_mut() {
        e.plan.load = vec![0xff, 0xfe, 0xfd];
    }
    let error = make_preview(&plan, Some(&point), PreviewFormat::Native, &options);
    assert!(
        matches!(
            error,
            Err(ServiceError::UnavailableFormat {
                format: PreviewFormat::Native
            })
        ),
        "attendu FormatIndisponible {{ Natif }}, obtenu {error:?}"
    );
}

// exigence: NSO-SERVICE-DRYRUN-01
#[test]
fn dry_run_concurrent_write_visible() {
    // Two instances set the same MTU to different values: the last one wins and
    // the warning is listed with both instances.
    let prior = config(&[(MTU_R1, "1500")], &[]);
    let after = config(&[(MTU_R1, "9000")], &[]);
    let devs: Vec<Device<'_>> = vec![("r1", &prior, &after)];
    let plan = plan_service(
        &devs,
        vec![create("v1"), create("v2")],
        vec![warning_mtu()],
        ServiceMemory::new_value(),
    );
    assert_eq!(plan.warnings().len(), 1);
    let text = write(
        &PreviewOptions::default(),
        &plan,
        None,
        PreviewFormat::Diff,
    );
    let expected = format!(
        "équipement : r1\n\
- /ex-eq:conf/interface[nom='eth0']/mtu = 1500\n\
+ /ex-eq:conf/interface[nom='eth0']/mtu = 9000\n\
{LINE_WARNING}"
    );
    assert_eq!(text, expected);
}

// exigence: BRIEF-TEST-1
#[test]
fn dry_run_devices_sorted() {
    // Devices touched out of order: `r3`, `r1`, `r2` (including in the `PlanTransaction`).
    let a3 = config(&[(MTU_R1, "1500")], &[]);
    let b3 = config(&[(MTU_R1, "3000")], &[]);
    let a1 = config(&[(MTU_R1, "1500")], &[]);
    let b1 = config(&[(MTU_R1, "1000")], &[]);
    let a2 = config(&[(MTU_R1, "1500")], &[]);
    let b2 = config(&[(MTU_R1, "2000")], &[]);
    let devs: Vec<Device<'_>> = vec![("r3", &a3, &b3), ("r1", &a1, &b1), ("r2", &a2, &b2)];
    let plan = plan_service(
        &devs,
        vec![create("v1")],
        Vec::new(),
        ServiceMemory::new_value(),
    );
    let mut plans: Vec<DevicePlan> = devs
        .iter()
        .filter_map(|(name, prior, after)| plan_device(name, prior, after))
        .collect();
    assert_eq!(
        plans.first().map(|p| p.sequence.device.to_string()),
        Some("r3".to_owned())
    );
    let point_disorder = plan_transaction_of(std::mem::take(&mut plans));
    let options = PreviewOptions::default();

    for format in three_formats() {
        let text = write(&options, &plan, Some(&point_disorder), format);
        let (p1, p2, p3) = match format {
            PreviewFormat::Xml => (
                position(&text, "nom=\"r1\""),
                position(&text, "nom=\"r2\""),
                position(&text, "nom=\"r3\""),
            ),
            _ => (
                position(&text, "équipement : r1"),
                position(&text, "équipement : r2"),
                position(&text, "équipement : r3"),
            ),
        };
        assert!(
            p1 < p2 && p2 < p3,
            "sections dans l'ordre r1, r2, r3 ({format}) :\n{text}"
        );
        assert_eq!(
            text,
            write(&options, &plan, Some(&point_disorder), format),
            "deux appels identiques ({format})"
        );
    }
    let native = write(
        &options,
        &plan,
        Some(&point_disorder),
        PreviewFormat::Native,
    );
    assert_eq!(
        native.as_bytes(),
        expected_native(&received_bytes(&point_disorder)).as_slice()
    );
}

// exigence: BRIEF-TEST-1
#[test]
fn formats_from_text() {
    assert_eq!(
        "natif".parse::<PreviewFormat>(),
        Ok(PreviewFormat::Native)
    );
    assert_eq!(
        "xml".parse::<PreviewFormat>(),
        Ok(PreviewFormat::Xml)
    );
    assert_eq!(
        "diff".parse::<PreviewFormat>(),
        Ok(PreviewFormat::Diff)
    );
    for refused in ["NATIF", "autre", ""] {
        let error = match refused.parse::<PreviewFormat>() {
            Ok(f) => panic!("« {refused} » ne doit pas être accepté, obtenu {f}"),
            Err(e) => e,
        };
        for choice in ["natif", "xml", "diff"] {
            assert!(
                error.contains(choice),
                "l'erreur doit citer le choix « {choice} » : {error}"
            );
        }
        if !refused.is_empty() {
            assert!(
                error.contains(refused),
                "l'erreur doit nommer la valeur « {refused} » : {error}"
            );
        }
    }
    // `Display` re-parsable: the round trip gives back the format.
    for format in three_formats() {
        assert_eq!(
            format.to_string().parse::<PreviewFormat>(),
            Ok(format)
        );
    }
}

// ---------------------------------------------------------------------------------------
// Property
// ---------------------------------------------------------------------------------------

/// 1 to 3 devices, each with 1 to 4 interfaces (so 1 to 4 instances); each interface goes from
/// MTU `prior` to an MTU `after` that is always different.
fn case() -> impl Strategy<Value = Vec<Vec<(u32, u32)>>> {
    prop::collection::vec(
        prop::collection::vec((1u32..5000, 5001u32..9000), 1..=4),
        1..=3,
    )
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, max_shrink_iters: 64, failure_persistence: None, ..ProptestConfig::default() })]

    // exigence: BRIEF-SIG-1, BRIEF-TEST-2
    #[test]
    fn prop_plan_identique_envoi_services(c in case()) {
        let mut prior = Vec::new();
        let mut after = Vec::new();
        for interfaces in &c {
            let mut a = Vec::new();
            let mut b = Vec::new();
            for (i, (former, new_value)) in interfaces.iter().enumerate() {
                let chemin_mtu = format!("/ex-eq:conf/interface[nom='eth{i}']/mtu");
                a.push((chemin_mtu.clone(), former.to_string()));
                b.push((chemin_mtu, new_value.to_string()));
            }
            let a_ref: Vec<(&str, &str)> = a.iter().map(|(x, y)| (x.as_str(), y.as_str())).collect();
            let b_ref: Vec<(&str, &str)> = b.iter().map(|(x, y)| (x.as_str(), y.as_str())).collect();
            prior.push(config(&a_ref, &[]));
            after.push(config(&b_ref, &[]));
        }
        let names: Vec<String> = (1..=c.len()).map(|i| format!("r{i}")).collect();
        let devs: Vec<Device<'_>> = names
            .iter()
            .zip(prior.iter().zip(after.iter()))
            .map(|(n, (a, b))| (n.as_str(), a, b))
            .collect();
        let instances = c.iter().map(Vec::len).max().unwrap_or(1);
        let operations: Vec<OperationService> = (1..=instances).map(|i| create(&format!("v{i}"))).collect();
        let plan = plan_service(&devs, operations, Vec::new(), ServiceMemory::new_value());
        let point = plan_transaction(&devs);
        let received_list = received_bytes(&point);
        prop_assert_eq!(received_list.len(), c.len());

        let options = PreviewOptions::default();
        let native = ok(make_preview(&plan, Some(&point), PreviewFormat::Native, &options), "natif");
        let attendu_natif = expected_native(&received_list);
        prop_assert_eq!(native.as_bytes(), attendu_natif.as_slice());
        let lines = ok(make_preview(&plan, Some(&point), PreviewFormat::Diff, &options), "diff");
        prop_assert_eq!(lines, diff_expected(&point));
    }
}
