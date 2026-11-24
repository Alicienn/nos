//! Acceptance tests (WP311T): compatible `ncs` models, inventory view and path translation of
//! `nos_compat::ncs_models` (contract WP301, § 3).
//!
//! Embedded compatibility models are the default under test. Replacement-folder validation is
//! tested separately with temporary project-authored model shells.
//!
//! The test service model (`example-vpn`) is a string from this file: no `.yang` is versioned.
//!
//! Readings of the contract that these tests fix:
//! - `Internal` carries the path given, unchanged;
//! - the checks of `project_inventory` are done line by line, in line order.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use nos_compat::errors::CompatError;
use nos_compat::ncs_models::{
    InventoryLine, NcsModelSource, PROVENANCE_HEADER, PathTarget, project_inventory,
    project_inventory_with_ned_ids, translate_path,
};
use nos_data::errors::{ValidationKind, ValidationReport};
use nos_data::path::{DataPath, Predicate, Step};
use nos_data::tree::DataTree;
use nos_data::validation::{OptionsValidationComplete, validate_complete};
use nos_data::value::DataValue;
use nos_yang::context::{ContextBuilder, FormatSource, VersionYang, YangContext};

/// Test service model: written for these tests, it only imitates the shape of a service.
const EXAMPLE_VPN: &str = r#"
module ex-vpn {
  yang-version 1.1;
  namespace "urn:nos:test:ex-vpn";
  prefix exv;
  import tailf-ncs { prefix ncs; }
  list vpn {
    key name;
    leaf name { type string; }
    uses ncs:service-data;
    ncs:servicepoint "ex-vpn-sp";
    leaf equipement { type leafref { path "/ncs:devices/ncs:device/ncs:name"; } }
    leaf mtu { type uint16; }
  }
}
"#;

/// Module unrelated to `ncs` (for `ModelsAbsent`).
const EXAMPLE_OTHER: &str = r#"
module ex-autre {
  namespace "urn:nos:test:ex-autre";
  prefix exa;
  container c { leaf x { type string; } }
}
"#;

// ---------------------------------------------------------------------------------------
// Helpers (without unwrap or expect)
// ---------------------------------------------------------------------------------------

fn succeeded<T, E: std::fmt::Debug>(r: Result<T, E>, what: &str) -> T {
    match r {
        Ok(v) => v,
        Err(e) => panic!("{what} : {e:?}"),
    }
}

/// Embedded project-authored models, independent of the host environment.
fn source() -> NcsModelSource {
    NcsModelSource::embedded()
}

fn cur_path(text: &str) -> DataPath {
    succeeded(DataPath::parse(text), text)
}

/// Context `tailf-common` + `tailf-ncs` + `example-vpn`.
fn vpn_context(source: &NcsModelSource) -> Arc<YangContext> {
    let b = succeeded(
        source.add_to_builder(ContextBuilder::new()),
        "adding the ncs models",
    );
    let b = succeeded(
        b.add_module_text(EXAMPLE_VPN, FormatSource::Yang),
        "module ex-vpn",
    );
    Arc::new(succeeded(b.compile(), "compilation with ex-vpn"))
}

/// Context `tailf-common` + `tailf-ncs` only.
fn ncs_context(source: &NcsModelSource) -> Arc<YangContext> {
    let b = succeeded(
        source.add_to_builder(ContextBuilder::new()),
        "adding the ncs models",
    );
    Arc::new(succeeded(b.compile(), "compilation of the ncs models"))
}

#[test]
fn ncs_model_exposes_device_and_bulk_ned_migration_actions() {
    let context = ncs_context(&source());
    for path in [
        "/tailf-ncs:devices/device/migrate",
        "/tailf-ncs:devices/migrate",
    ] {
        let action = context
            .node(path)
            .unwrap_or_else(|error| panic!("expected migration action {path}: {error}"));
        assert_eq!(action.kind(), nos_yang::schema::NodeKind::Action, "{path}");
        let input = action
            .children()
            .into_iter()
            .find(|node| node.kind() == nos_yang::schema::NodeKind::Entry)
            .unwrap_or_else(|| panic!("expected input for {path}"));
        assert!(
            input
                .children()
                .iter()
                .any(|node| node.name() == "new-ned-id")
        );
    }
}

fn line(name: &str, address: &str, port: u16) -> InventoryLine {
    InventoryLine {
        name: name.to_owned(),
        address: address.to_owned(),
        port,
        profile: "sros".to_owned(),
    }
}

fn three_lines() -> Vec<InventoryLine> {
    vec![
        line("r3", "192.0.2.3", 65535),
        line("r1", "192.0.2.1", 830),
        line("r2", "r2.exemple.test", 22),
    ]
}

/// Text (canonical form) of the value of the designated leaf.
fn text_of(a: &DataTree, path: &str) -> Option<String> {
    a.obtain(&cur_path(path))
        .and_then(|v| v.value().map(DataValue::canonical_form))
}

/// Names of the devices in the view, in tree order.
fn device_names(a: &DataTree) -> Vec<String> {
    let Some(devices) = a.obtain(&cur_path("/tailf-ncs:devices")) else {
        return Vec::new();
    };
    devices
        .children()
        .iter()
        .filter_map(|e| {
            e.child(&Step::simple(None, "name"))
                .and_then(|n| n.value().map(DataValue::canonical_form))
        })
        .collect()
}

fn options() -> OptionsValidationComplete {
    OptionsValidationComplete::default()
}

fn report_of(r: Result<(), ValidationReport>, what: &str) -> ValidationReport {
    match r {
        Err(r) => r,
        Ok(()) => panic!("{what} : validation wrongly accepted"),
    }
}

fn inventory_error(r: Result<DataTree, CompatError>) -> (String, String) {
    match r {
        Err(CompatError::InventoryInvalid { device, reason }) => (device, reason),
        Err(e) => panic!("other error than InventoryInvalid: {e:?}"),
        Ok(_) => panic!("inventory wrongly accepted"),
    }
}

/// Temporary folder deleted at the end of the test.
struct TempFolder(PathBuf);

impl TempFolder {
    fn new(label: &str) -> TempFolder {
        static N: AtomicUsize = AtomicUsize::new(0);
        let p = std::env::temp_dir().join(format!(
            "nos-wp311t-{}-{}-{}",
            std::process::id(),
            label,
            N.fetch_add(1, Ordering::SeqCst)
        ));
        succeeded(fs::create_dir_all(&p), "temporary folder");
        TempFolder(p)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn write(&self, name: &str, content: &[u8]) {
        succeeded(fs::write(self.0.join(name), content), name);
    }
}

impl Drop for TempFolder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Test shell: the provenance header then a module that only imitates the shape.
fn typo(name: &str) -> Vec<u8> {
    format!(
        "{PROVENANCE_HEADER}\n// License: test\nmodule {name} {{ namespace \"urn:nos:test:{name}\"; prefix t; }}\n"
    )
    .into_bytes()
}

fn without_header(name: &str) -> Vec<u8> {
    format!("module {name} {{ namespace \"urn:nos:test:{name}\"; prefix t; }}\n").into_bytes()
}

fn missing_file(r: Result<NcsModelSource, CompatError>) -> PathBuf {
    match r {
        Err(CompatError::ModelMissing { file }) => file,
        other => panic!("ModelMissing expected, got {other:?}"),
    }
}

fn file_without_header(r: Result<NcsModelSource, CompatError>) -> PathBuf {
    match r {
        Err(CompatError::AbsentProvenanceHeader { file }) => file,
        other => panic!("AbsentProvenanceHeader expected, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------------------
// Loading the models and test service
// ---------------------------------------------------------------------------------------

// exigence: NSO-SERVICE-MODELE-04, BRIEF-JUR-2
#[test]
fn ncs_models_autonomous_loading() {
    let source = source();
    let ctx = succeeded(
        succeeded(source.add_to_builder(ContextBuilder::new()), "adding").compile(),
        "standalone compilation",
    );
    let modules = ctx.modules();
    let names: Vec<&str> = modules.iter().map(|m| m.name.as_str()).collect();
    let common = names.iter().position(|n| *n == "tailf-common");
    let ncs = names.iter().position(|n| *n == "tailf-ncs");
    assert!(common.is_some(), "tailf-common missing: {names:?}");
    assert!(ncs.is_some(), "tailf-ncs missing: {names:?}");
    assert!(
        common < ncs,
        "tailf-common must come before tailf-ncs: {names:?}"
    );
    let info = ctx.module("tailf-ncs");
    assert_eq!(info.as_ref().map(|m| m.path_prefix.as_str()), Some("ncs"));
    assert_eq!(
        info.as_ref().map(|m| m.namespace.as_str()),
        Some("http://tail-f.com/ns/ncs")
    );
    assert_eq!(info.as_ref().map(|m| m.version), Some(VersionYang::V1_1));
    assert_eq!(info.as_ref().map(|m| m.implemented), Some(true));
    let common = ctx.module("tailf-common");
    assert_eq!(
        common.as_ref().map(|m| m.path_prefix.as_str()),
        Some("tailf")
    );
    assert_eq!(common.as_ref().map(|m| m.implemented), Some(true));
}

// exigence: BRIEF-TEST-1
#[test]
fn environment_source_compiles_default_or_selected_replacement() {
    let replacement = std::env::var_os("NOS_MODELES_NCS").filter(|value| !value.is_empty());
    let source = match succeeded(
        NcsModelSource::from_environment(),
        "selecting NSO compatibility models",
    ) {
        Some(source) => source,
        None => panic!("embedded models are always available by default"),
    };
    match replacement {
        Some(_) => assert!(source.folder().is_some()),
        None => assert!(source.folder().is_none()),
    }
    let context = succeeded(
        succeeded(
            source.add_to_builder(ContextBuilder::new()),
            "adding selected models",
        )
        .compile(),
        "compiling selected models",
    );
    assert!(context.module("tailf-common").is_some());
    assert!(context.module("tailf-ncs").is_some());
}

// exigence: NSO-SERVICE-MODELE-03, NSO-SERVICE-MODELE-04
#[test]
fn service_yang_import_ncs() {
    let source = source();
    let ctx = vpn_context(&source);
    let vpn = succeeded(ctx.node("/ex-vpn:vpn"), "vpn node");
    assert_eq!(vpn.service_point().as_deref(), Some("ex-vpn-sp"));
    let points = ctx.service_points();
    let seen_items: Vec<(String, String)> = points
        .iter()
        .map(|(p, n)| (p.clone(), n.schema_path()))
        .collect();
    assert_eq!(
        seen_items,
        vec![("ex-vpn-sp".to_owned(), "/ex-vpn:vpn".to_owned())]
    );
    assert!(ctx.module("ex-vpn").is_some_and(|m| m.implemented));
}

// exigence: NSO-SERVICE-MODELE-04, BRIEF-TEST-1
#[test]
fn embedded_models_compile_common_package_annotations_and_service_augment() {
    let embedded = NcsModelSource::embedded();
    let package = r#"
module ex-compat-sample {
  yang-version 1.1;
  namespace "urn:nos:test:compat-sample";
  prefix sample;
  import tailf-common { prefix tailf; }
  import tailf-ncs { prefix ncs; }
  augment "/ncs:services" {
    list x {
      key name;
      tailf:info "Example service";
      tailf:cli-compact-syntax;
      tailf:cli-sequence-commands;
      tailf:cli-incomplete-command;
      tailf:cli-suppress-mode;
      tailf:cli-flatten-container;
      tailf:cli-hide-in-submode;
      tailf:cli-allow-join-with-key;
      tailf:cli-show-no;
      tailf:cli-full-command;
      tailf:cli-diff-dependency "/ncs:devices/ncs:device";
      tailf:cli-boolean-no;
      tailf:cli-remove-before-change;
      tailf:cli-break-sequence-commands;
      tailf:cli-optional-in-sequence;
      tailf:cli-prefix-key;
      tailf:cli-suppress-list-no;
      tailf:cli-delete-when-empty;
      tailf:cli-range-list-syntax;
      tailf:cli-multi-value;
      tailf:cli-multi-word-key;
      tailf:cli-run-template "show $(name)";
      tailf:cli-preformatted;
      tailf:cli-trim-default;
      tailf:callpoint "sample-callpoint";
      tailf:actionpoint "sample-actionpoint";
      tailf:action "sample-action";
      tailf:validate "sample-validator";
      tailf:link "sample-link";
      tailf:alt-name "sample-alternate";
      tailf:display-when "../enabled = 'true'";
      tailf:display-groups "operators";
      tailf:sort-order "ascending";
      tailf:non-strict-leafref;
      tailf:key-default "default";
      tailf:code-name "sample";
      tailf:cdb-oper;
      tailf:export "sample-export";
      tailf:annotation-module "sample-annotation";
      tailf:id "sample-id";
      tailf:id-value "sample-value";
      tailf:java-class-name "Sample";
      tailf:unique-selector "child";
      tailf:unique-leaf "name";
      tailf:snmp-mib-module-name "SAMPLE-MIB";
      tailf:snmp-name "sampleObject";
      tailf:snmp-oid ".1.3.6.1.4.1.99999";
      tailf:snmp-index "1";
      leaf name {
        type string;
        tailf:info-html "Service name";
        tailf:hidden "full";
        tailf:cli-drop-node-name;
        tailf:cli-expose-key-name;
      }
      leaf address { type tailf:ip-address-and-prefix-length; }
      leaf fingerprint { type tailf:sha-256-digest-string; tailf:suppress-echo; }
      uses ncs:service-data;
      ncs:servicepoint "sample-service";
    }
  }
}
"#;
    let builder = succeeded(
        embedded.add_to_builder(ContextBuilder::new()),
        "adding embedded models",
    );
    let ctx = succeeded(
        succeeded(
            builder.add_module_text(package, FormatSource::Yang),
            "adding service package sample",
        )
        .compile(),
        "compiling service package sample",
    );
    let points = ctx.service_points();
    assert_eq!(points.len(), 1);
    assert_eq!(points[0].0, "sample-service");
    assert_eq!(
        points[0].1.service_point().as_deref(),
        Some("sample-service")
    );
    assert_eq!(
        points[0].1.schema_path(),
        "/tailf-ncs:services/ex-compat-sample:x"
    );
}

// exigence: BRIEF-TEST-1
#[test]
fn replacement_folder_is_used_instead_of_embedded_models() {
    let folder = TempFolder::new("replacement");
    let common = format!(
        "{PROVENANCE_HEADER}\nmodule tailf-common {{ namespace \"urn:nos:test:replacement-common\"; prefix tailf; }}\n"
    );
    folder.write("tailf-common.yang", common.as_bytes());
    let ncs = format!(
        "{PROVENANCE_HEADER}\nmodule tailf-ncs {{ namespace \"urn:nos:test:replacement-ncs\"; prefix ncs; import tailf-common {{ prefix tailf; }} extension servicepoint {{ argument name; }} container services {{}} }}\n"
    );
    folder.write("tailf-ncs.yang", ncs.as_bytes());
    let replacement = succeeded(
        NcsModelSource::from_folder(folder.path()),
        "validating replacement models",
    );
    let context = succeeded(
        succeeded(
            replacement.add_to_builder(ContextBuilder::new()),
            "adding replacement models",
        )
        .compile(),
        "compiling replacement models",
    );
    assert_eq!(
        context
            .module("tailf-common")
            .map(|module| module.namespace),
        Some("urn:nos:test:replacement-common".to_owned())
    );
    assert!(context.module("tailf-kicker").is_some());
}

// exigence: NSO-SERVICE-MODELE-06
#[test]
fn service_leafref_to_devices() {
    let source = source();
    let ctx = vpn_context(&source);
    let leaf = succeeded(ctx.node("/ex-vpn:vpn/equipement"), "leaf equipement");
    let Some(leaf_type) = leaf.leaf_type() else {
        panic!("equipement has no leaf type");
    };
    assert_eq!(
        leaf_type.leafref_path().as_deref(),
        Some("/ncs:devices/ncs:device/ncs:name")
    );
    assert!(leaf_type.requires_instance());
    let target = leaf_type.leafref_target();
    assert_eq!(
        target.as_ref().map(|n| n.schema_path()).as_deref(),
        Some("/tailf-ncs:devices/device/name")
    );
}

// ---------------------------------------------------------------------------------------
// Inventory view
// ---------------------------------------------------------------------------------------

// exigence: NSO-SERVICE-MODELE-06, BRIEF-PROD-7
#[test]
fn inventory_view_projection() {
    let source = source();
    let ctx = ncs_context(&source);
    let a = succeeded(project_inventory(&ctx, &three_lines()), "projection");
    for (name, address, port) in [
        ("r1", "192.0.2.1", "830"),
        ("r2", "r2.exemple.test", "22"),
        ("r3", "192.0.2.3", "65535"),
    ] {
        let base = format!("/tailf-ncs:devices/device[name='{name}']");
        assert_eq!(text_of(&a, &format!("{base}/name")).as_deref(), Some(name));
        assert_eq!(
            text_of(&a, &format!("{base}/address")).as_deref(),
            Some(address)
        );
        assert_eq!(text_of(&a, &format!("{base}/port")).as_deref(), Some(port));
        assert!(
            a.obtain(&cur_path(&format!("{base}/device-type/netconf")))
                .is_some(),
            "device-type/netconf missing for {name}"
        );
        // The profile is not projected: no ned-id nor config (N6).
        let entry = a.obtain(&cur_path(&base));
        let mut children: Vec<String> = entry
            .map(|e| e.children().iter().map(|c| c.name().to_owned()).collect())
            .unwrap_or_default();
        children.sort();
        assert_eq!(children, vec!["address", "device-type", "name", "port"]);
    }
}

#[test]
fn inventory_projection_includes_a_netconf_ned_identity() {
    let builder = succeeded(source().add_to_builder(ContextBuilder::new()), "NCS models");
    let builder = succeeded(
        builder.add_module_text(
            r#"module x-nc-1.0 { yang-version 1.1; namespace "http://tail-f.com/ns/ned-id/x-nc-1.0"; prefix xnc; import tailf-ncs { prefix ncs; } identity x-nc-1.0 { base ncs:netconf-ned-id; } }"#,
            FormatSource::Yang,
        ),
        "generated NED identity",
    );
    let ctx = Arc::new(succeeded(builder.compile(), "context with NED identity"));
    let entry = line("r1", "192.0.2.1", 830);
    let ned_ids = std::collections::BTreeMap::from([(
        "r1".to_owned(),
        "http://tail-f.com/ns/ned-id/x-nc-1.0:x-nc-1.0".to_owned(),
    )]);
    let tree = succeeded(
        project_inventory_with_ned_ids(&ctx, &[entry], &ned_ids),
        "projection with NED identity",
    );
    assert_eq!(
        text_of(
            &tree,
            "/tailf-ncs:devices/device[name='r1']/device-type/netconf/ned-id"
        ),
        Some("x-nc-1.0:x-nc-1.0".to_owned())
    );
}

// exigence: BRIEF-TEST-1
#[test]
fn inventory_view_sorted_by_name() {
    let source = source();
    let ctx = ncs_context(&source);
    let lines = vec![
        line("r3", "192.0.2.3", 830),
        line("r1", "192.0.2.1", 830),
        line("r2", "192.0.2.2", 830),
    ];
    let a = succeeded(project_inventory(&ctx, &lines), "projection");
    assert_eq!(device_names(&a), vec!["r1", "r2", "r3"]);
    let b = succeeded(project_inventory(&ctx, &lines), "second projection");
    assert!(a == b, "two calls must return the same tree");
    let mut sorted_entries = lines.clone();
    sorted_entries.sort_by(|x, y| x.name.cmp(&y.name));
    let c = succeeded(project_inventory(&ctx, &sorted_entries), "sorted lines");
    assert!(a == c, "the order of the lines does not change the tree");
}

// exigence: NSO-SERVICE-MODELE-06
#[test]
fn inventory_view_valid_leafref() {
    let source = source();
    let ctx = vpn_context(&source);
    let mut a = succeeded(project_inventory(&ctx, &three_lines()), "projection");
    succeeded(
        a.define_text(&cur_path("/ex-vpn:vpn[name='v1']/equipement"), "r1"),
        "equipement",
    );
    succeeded(
        a.define_text(&cur_path("/ex-vpn:vpn[name='v1']/mtu"), "1500"),
        "mtu",
    );
    assert!(validate_complete(&a, &options()).is_ok());
}

// exigence: NSO-SERVICE-MODELE-06
#[test]
fn inventory_view_invalid_leafref() {
    let source = source();
    let ctx = vpn_context(&source);
    let mut a = succeeded(project_inventory(&ctx, &three_lines()), "projection");
    succeeded(
        a.define_text(&cur_path("/ex-vpn:vpn[name='v1']/equipement"), "r9"),
        "equipement",
    );
    let r = report_of(
        validate_complete(&a, &options()),
        "r9 missing from the view",
    );
    let found_entry = r.errors.iter().find(|e| {
        e.path.to_string() == "/ex-vpn:vpn[name='v1']/equipement"
            && e.kind
                == ValidationKind::InstanceRequired {
                    value: "r9".to_owned(),
                }
    });
    assert!(found_entry.is_some(), "InstanceRequired expected: {r:?}");
}

// exigence: NSO-SERVICE-MODELE-06
#[test]
fn inventory_view_leafref_without_device() {
    let source = source();
    let ctx = vpn_context(&source);
    let mut a = succeeded(project_inventory(&ctx, &[]), "empty view");
    succeeded(
        a.define_text(&cur_path("/ex-vpn:vpn[name='v1']/equipement"), "r1"),
        "equipement",
    );
    let r = report_of(validate_complete(&a, &options()), "empty view");
    assert!(
        r.errors
            .iter()
            .any(|e| matches!(e.kind, ValidationKind::InstanceRequired { .. })),
        "InstanceRequired expected: {r:?}"
    );
}

// exigence: BRIEF-TEST-1
#[test]
fn inventory_view_empty_list() {
    let source = source();
    let ctx = ncs_context(&source);
    let a = succeeded(project_inventory(&ctx, &[]), "empty list");
    assert!(a.is_empty());
    assert!(device_names(&a).is_empty());
}

// exigence: BRIEF-TEST-1
#[test]
fn inventory_view_invalid_lines() {
    let source = source();
    let ctx = ncs_context(&source);

    let (device, reason) = inventory_error(project_inventory(&ctx, &[line("", "192.0.2.1", 830)]));
    assert_eq!(device, "");
    assert!(!reason.is_empty());

    let duplicate = [line("r1", "192.0.2.1", 830), line("r1", "192.0.2.2", 830)];
    let (device, reason) = inventory_error(project_inventory(&ctx, &duplicate));
    assert_eq!(device, "r1");
    assert!(!reason.is_empty());

    let (device, reason) = inventory_error(project_inventory(&ctx, &[line("r1", "192.0.2.1", 0)]));
    assert_eq!(device, "r1");
    assert!(!reason.is_empty());

    let (device, reason) = inventory_error(project_inventory(&ctx, &[line("r1", "", 830)]));
    assert_eq!(device, "r1");
    assert!(!reason.is_empty());
}

// exigence: BRIEF-TEST-1
#[test]
fn inventory_view_first_failure_in_order() {
    let source = source();
    let ctx = ncs_context(&source);
    // Port 0 of "a" (line 1) comes before the empty name on line 2.
    let lines = [line("a", "192.0.2.1", 0), line("", "192.0.2.2", 830)];
    let (device, _) = inventory_error(project_inventory(&ctx, &lines));
    assert_eq!(device, "a");
    // A valid line does not hide the error of the next one.
    let lines = [line("ok", "192.0.2.1", 830), line("", "192.0.2.2", 830)];
    let (device, _) = inventory_error(project_inventory(&ctx, &lines));
    assert_eq!(device, "");
}

// exigence: BRIEF-TEST-1
#[test]
fn inventory_view_names_and_port_limits() {
    let source = source();
    let ctx = ncs_context(&source);
    let lines = vec![
        line("o'brien", "192.0.2.1", 65535),
        line("guillemet\"é", "192.0.2.2", 1),
    ];
    let a = succeeded(project_inventory(&ctx, &lines), "boundary names");
    for (name, port) in [("o'brien", "65535"), ("guillemet\"é", "1")] {
        let path = DataPath::from_steps(vec![
            Step::simple(Some("tailf-ncs"), "devices"),
            Step::new_value(
                Some("tailf-ncs"),
                "device",
                Predicate::Keys(vec![("name".to_owned(), name.to_owned())]),
            ),
            Step::simple(Some("tailf-ncs"), "port"),
        ]);
        assert_eq!(
            a.obtain(&path)
                .and_then(|v| v.value().map(DataValue::canonical_form))
                .as_deref(),
            Some(port),
            "device {name}"
        );
    }
}

// exigence: BRIEF-TEST-1
#[test]
fn inventory_view_absent_models() {
    let ctx = Arc::new(succeeded(
        succeeded(
            ContextBuilder::new().add_module_text(EXAMPLE_OTHER, FormatSource::Yang),
            "other module",
        )
        .compile(),
        "compilation without ncs",
    ));
    let r = project_inventory(&ctx, &[line("r1", "192.0.2.1", 830)]);
    assert!(
        matches!(r, Err(CompatError::ModelsAbsent)),
        "ModelsAbsent expected"
    );
}

// ---------------------------------------------------------------------------------------
// Path translation
// ---------------------------------------------------------------------------------------

// exigence: NSO-TEMPLATE-STRUCTURE-12
#[test]
fn translation_path_config_native() {
    let c =
        cur_path("/ncs:devices/ncs:device[name='r1']/ncs:config/interfaces/interface[name='eth0']");
    assert_eq!(
        translate_path(&c),
        Ok(PathTarget::Device {
            device: "r1".to_owned(),
            native_path: "/interfaces/interface[name='eth0']".to_owned(),
        })
    );
}

// exigence: NSO-TEMPLATE-STRUCTURE-12
#[test]
fn translation_path_outside_config() {
    let c = cur_path("/ncs:devices/ncs:device[name='r1']/ncs:address");
    assert_eq!(translate_path(&c), Ok(PathTarget::Internal(c.clone())));
}

// exigence: BRIEF-TEST-1
#[test]
fn translation_path_outside_devices() {
    let c = cur_path("/ex-vpn:vpn[name='v1']/mtu");
    assert_eq!(translate_path(&c), Ok(PathTarget::Internal(c.clone())));
}

// exigence: NSO-TEMPLATE-STRUCTURE-12
#[test]
fn translation_path_others_internal() {
    for text in [
        "/",
        "/ncs:devices",
        "/ncs:devices/ncs:device[name='r1']",
        "/ncs:devices/ncs:device/ncs:address",
        // same shape, but a module other than ncs (the first step of a path always has a module)
        "/ex:devices/device[name='r1']/config/x",
    ] {
        let c = cur_path(text);
        assert_eq!(
            translate_path(&c),
            Ok(PathTarget::Internal(c.clone())),
            "{text}"
        );
    }
}

// exigence: NSO-TEMPLATE-STRUCTURE-12
#[test]
fn translation_path_config_without_sequence() {
    let c = cur_path("/ncs:devices/ncs:device[name='r1']/ncs:config");
    assert_eq!(
        translate_path(&c),
        Ok(PathTarget::Device {
            device: "r1".to_owned(),
            native_path: "/".to_owned(),
        })
    );
}

// exigence: NSO-TEMPLATE-STRUCTURE-12
#[test]
fn translation_path_explicit_module_guard() {
    let c = cur_path("/ncs:devices/ncs:device[name='r1']/ncs:config/ex:interface[nom='eth0']");
    assert_eq!(
        translate_path(&c),
        Ok(PathTarget::Device {
            device: "r1".to_owned(),
            native_path: "/ex:interface[nom='eth0']".to_owned(),
        })
    );
}

// exigence: NSO-TEMPLATE-STRUCTURE-12
#[test]
fn translation_path_module_inherits_omitted() {
    // A remaining step written with ncs: or tailf-ncs: loses its module; the other steps are unchanged.
    for text in [
        "/ncs:devices/ncs:device[name='r1']/ncs:config/ncs:x/y",
        "/ncs:devices/ncs:device[name='r1']/ncs:config/tailf-ncs:x/y",
    ] {
        assert_eq!(
            translate_path(&cur_path(text)),
            Ok(PathTarget::Device {
                device: "r1".to_owned(),
                native_path: "/x/y".to_owned(),
            }),
            "{text}"
        );
    }
}

// exigence: NSO-TEMPLATE-STRUCTURE-12
#[test]
fn translation_path_module_tailf_ncs_and_without_module() {
    // devices with tailf-ncs, device and config without module.
    let c = cur_path("/tailf-ncs:devices/device[name='r2']/config/ex:a/b[k='v']");
    assert_eq!(
        translate_path(&c),
        Ok(PathTarget::Device {
            device: "r2".to_owned(),
            native_path: "/ex:a/b[k='v']".to_owned(),
        })
    );
}

// exigence: NSO-TEMPLATE-STRUCTURE-12
#[test]
fn translation_path_name_with_apostrophe() {
    let c = cur_path("/ncs:devices/ncs:device[name=\"o'brien\"]/ncs:config/x[k=\"a'b\"]");
    assert_eq!(
        translate_path(&c),
        Ok(PathTarget::Device {
            device: "o'brien".to_owned(),
            native_path: "/x[k=\"a'b\"]".to_owned(),
        })
    );
}

// exigence: NSO-TEMPLATE-STRUCTURE-12
#[test]
fn translation_path_config_without_valid_name() {
    for text in [
        "/ncs:devices/ncs:device/ncs:config/x",
        "/ncs:devices/ncs:device/ncs:config",
        "/ncs:devices/ncs:device[name='']/ncs:config/x",
        "/ncs:devices/ncs:device[.='r1']/ncs:config/x",
        "/ncs:devices/ncs:device[id='r1']/ncs:config/x",
    ] {
        let r = translate_path(&cur_path(text));
        assert!(
            matches!(&r, Err(CompatError::InvalidPath { reason, .. }) if !reason.is_empty()),
            "InvalidPath expected for {text}, got {r:?}"
        );
    }
}

// ---------------------------------------------------------------------------------------
// Provenance and incomplete folder
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-JUR-2, BRIEF-JUR-3
#[test]
fn provenance_header_mandatory() {
    let common = include_str!("../yang/ncs/ncs-common-compat.yang");
    let ncs = include_str!("../yang/ncs/ncs-core-compat.yang");
    assert_eq!(common.lines().next(), Some(PROVENANCE_HEADER));
    assert_eq!(ncs.lines().next(), Some(PROVENANCE_HEADER));

    let d = TempFolder::new("no-header");
    d.write("tailf-common.yang", &without_header("tailf-common"));
    d.write("tailf-ncs.yang", &without_header("tailf-ncs"));
    let file = file_without_header(NcsModelSource::from_folder(d.path()));
    assert_eq!(file, d.path().join("tailf-common.yang"));

    // tailf-common is good, tailf-ncs without header: it is the one named.
    d.write("tailf-common.yang", &typo("tailf-common"));
    let file = file_without_header(NcsModelSource::from_folder(d.path()));
    assert_eq!(file, d.path().join("tailf-ncs.yang"));

    // The header on the second line does not count: only the first line is read.
    let mut shifted = b"// something else\n".to_vec();
    shifted.extend_from_slice(&typo("tailf-ncs"));
    d.write("tailf-ncs.yang", &shifted);
    let file = file_without_header(NcsModelSource::from_folder(d.path()));
    assert_eq!(file, d.path().join("tailf-ncs.yang"));

    // Content that is not UTF-8 has no header.
    d.write("tailf-ncs.yang", &[0xff, 0xfe, 0x00, 0x41, 0x0a, 0x42]);
    let file = file_without_header(NcsModelSource::from_folder(d.path()));
    assert_eq!(file, d.path().join("tailf-ncs.yang"));
}

// exigence: BRIEF-JUR-2, BRIEF-JUR-3
#[test]
fn provenance_comparison_tolerant() {
    let d = TempFolder::new("tolerant");
    // Initial BOM, typographic apostrophe, spaces and carriage return at end of line.
    let mut bom = vec![0xef, 0xbb, 0xbf];
    bom.extend_from_slice(PROVENANCE_HEADER.replace('\'', "’").as_bytes());
    bom.extend_from_slice(
        b"  \r\nmodule tailf-common { namespace \"urn:nos:test:c\"; prefix t; }\r\n",
    );
    d.write("tailf-common.yang", &bom);
    d.write("tailf-ncs.yang", &typo("tailf-ncs"));
    let r = NcsModelSource::from_folder(d.path());
    assert_eq!(
        r.as_ref().ok().and_then(NcsModelSource::folder),
        Some(d.path())
    );
    // A line that merely starts like the header is not the header.
    let mut long = PROVENANCE_HEADER.as_bytes().to_vec();
    long.extend_from_slice(b" and something else\nmodule x {}\n");
    d.write("tailf-common.yang", &long);
    let file = file_without_header(NcsModelSource::from_folder(d.path()));
    assert_eq!(file, d.path().join("tailf-common.yang"));
}

// exigence: BRIEF-TEST-1
#[test]
fn folder_models_incomplete() {
    let d = TempFolder::new("incomplete");
    d.write("tailf-ncs.yang", &typo("tailf-ncs"));
    let file = missing_file(NcsModelSource::from_folder(d.path()));
    assert_eq!(file, d.path().join("tailf-common.yang"));

    let e = TempFolder::new("incomplete-ncs");
    e.write("tailf-common.yang", &typo("tailf-common"));
    let file = missing_file(NcsModelSource::from_folder(e.path()));
    assert_eq!(file, e.path().join("tailf-ncs.yang"));
}

// exigence: BRIEF-TEST-1
#[test]
fn folder_models_absent_or_empty() {
    let d = TempFolder::new("absent");
    let absent = d.path().join("does-not-exist");
    let file = missing_file(NcsModelSource::from_folder(&absent));
    assert_eq!(file, absent);

    // An empty file counts as missing.
    d.write("tailf-common.yang", b"");
    d.write("tailf-ncs.yang", &typo("tailf-ncs"));
    let file = missing_file(NcsModelSource::from_folder(d.path()));
    assert_eq!(file, d.path().join("tailf-common.yang"));
}

// exigence: BRIEF-TEST-1
#[test]
fn folder_models_checked_in_order() {
    let d = TempFolder::new("order");
    // Both files exist before any header read.
    d.write("tailf-common.yang", &without_header("tailf-common"));
    let file = missing_file(NcsModelSource::from_folder(d.path()));
    assert_eq!(file, d.path().join("tailf-ncs.yang"));
    // Both files present and complete: accepted, folder kept as given.
    d.write("tailf-common.yang", &typo("tailf-common"));
    d.write("tailf-ncs.yang", &typo("tailf-ncs"));
    let r = NcsModelSource::from_folder(d.path());
    assert_eq!(
        r.as_ref().ok().and_then(NcsModelSource::folder),
        Some(d.path())
    );
}

// exigence: BRIEF-TEST-1
#[test]
fn embedded_kicker_model_compiles_a_package_import_and_exposes_expected_paths() {
    let package = r#"module kicker-package {
      yang-version 1.1;
      namespace "urn:nos:test:kicker-package";
      prefix kp;
      import tailf-kicker { prefix kicker; }
      container service { leaf name { type string; } }
    }"#;
    let builder = NcsModelSource::embedded()
        .add_to_builder(ContextBuilder::new())
        .expect("compatibility models added");
    let schema = builder
        .add_module_text(package, FormatSource::Yang)
        .expect("package module added")
        .compile()
        .expect("package compiles with kicker compatibility model");

    assert!(schema.node("/tailf-kicker:kickers/data-kicker").is_ok());
    assert!(
        schema
            .node("/tailf-kicker:kickers/notification-kicker")
            .is_ok()
    );
}
