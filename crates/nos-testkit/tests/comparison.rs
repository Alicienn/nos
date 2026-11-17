//! Acceptance tests of the comparison tool with NSO (WP018T).
//!
//! They rely only on the public signatures of the contract `nos-testkit` (§9 and
//! §13: paths without root, sibling matching by first leaf child,
//! exchanges compared on the `xml` field only, YAML keys of the report).
//! The example files of `tests/fixtures/comparison/` are dummies, written for these tests.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use nos_testkit::comparison::{
    Aspect, Capture, ComparisonError, ComparisonReport, ComparisonRules, Difference, IgnoreRule,
    Nature, Side, canonicalize, compare_captures, compare_xml,
};
use nos_testkit::scenario::{OptionsExecution, Scenario, ScenarioReport, StepStatus};
use nos_testkit::sim_netconf::{Direction, LogMessage};
use nos_testkit::sim_store::{NodeXml, XmlAttribute};
use proptest::prelude::*;
use yaml_serde::Value;

const NS_BASE: &str = "urn:ietf:params:xml:ns:netconf:base:1.0";
const DEVICE: &str = "sim-00001";
const CLOCK_REASON: &str = "valeur lue sur l'horloge, varie a chaque lecture";
const ALL: [Aspect; 3] = [Aspect::Config, Aspect::Exchanges, Aspect::Plan];

const GET_CONFIG: &str = "<get-config><source><running/></source></get-config>";
const LOCK: &str = "<lock><target><running/></target></lock>";
const GET_SCHEMA: &str = "<get-schema xmlns=\"urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring\"><identifier>mod-test</identifier></get-schema>";

// ---------------------------------------------------------------- tools

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("comparaison")
}

fn fixture_path(relative: &str) -> String {
    fixtures().join(relative).to_string_lossy().into_owned()
}

fn read(path: &Path) -> String {
    match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) => panic!("lecture de {path:?} impossible : {e}"),
    }
}

fn xml(text: &str) -> NodeXml {
    match NodeXml::parse(text) {
        Ok(node) => node,
        Err(e) => panic!("XML de test invalide ({e:?}) : {text}"),
    }
}

fn default_rules() -> ComparisonRules {
    ComparisonRules::default()
}

fn rules_from(file: &str) -> ComparisonRules {
    let text = read(&fixtures().join("regles").join(file));
    match ComparisonRules::from_yaml(&text) {
        Ok(rules) => rules,
        Err(e) => panic!("règles {file} refusées : {e:?}"),
    }
}

fn do_load(relative: &str) -> Capture {
    match Capture::do_load(&fixtures().join(relative)) {
        Ok(capture) => capture,
        Err(e) => panic!("capture {relative} illisible : {e:?}"),
    }
}

fn tmp(name: &str) -> PathBuf {
    let folder =
        std::env::temp_dir().join(format!("nos-testkit-wp018t-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    folder
}

fn clean(folder: &Path) {
    let _ = std::fs::remove_dir_all(folder);
}

fn config_ifs(entries: &[(&str, &str)]) -> NodeXml {
    let body: String = entries
        .iter()
        .map(|(name, mtu)| format!("<interface><name>{name}</name><mtu>{mtu}</mtu></interface>"))
        .collect();
    xml(&format!(
        "<data xmlns=\"{NS_BASE}\"><interfaces xmlns=\"urn:exemple:test:ifs\">{body}</interfaces></data>"
    ))
}

fn system(name: &str, clock: &str) -> NodeXml {
    xml(&format!(
        "<data xmlns=\"{NS_BASE}\"><system xmlns=\"urn:exemple:test:sys\"><nom>{name}</nom><horloge>{clock}</horloge></system></data>"
    ))
}

fn diff(aspect: Aspect, path: &str, nature: Nature) -> Difference {
    Difference {
        aspect,
        device: DEVICE.to_string(),
        path: path.to_string(),
        nature,
    }
}

fn value(a: &str, b: &str) -> Nature {
    Nature::DifferentValue {
        a: a.to_string(),
        b: b.to_string(),
    }
}

fn sort_items(mut differences: Vec<Difference>) -> Vec<Difference> {
    differences.sort_by(|x, y| x.path.cmp(&y.path));
    differences
}

fn capture_config(node: NodeXml) -> Capture {
    Capture {
        config: BTreeMap::from([(DEVICE.to_string(), node)]),
        ..Capture::default()
    }
}

fn capture_exchanges(messages: Vec<LogMessage>) -> Capture {
    Capture {
        exchanges: BTreeMap::from([(DEVICE.to_string(), messages)]),
        ..Capture::default()
    }
}

fn message(direction: Direction, text: &str) -> LogMessage {
    LogMessage {
        session_id: 1,
        direction,
        instant_ms: 0,
        xml: text.to_string(),
        bytes: Vec::new(),
    }
}

fn received(text: &str) -> LogMessage {
    message(Direction::Received, text)
}

fn rpc(id: &str, body: &str) -> String {
    format!("<rpc xmlns=\"{NS_BASE}\" message-id=\"{id}\">{body}</rpc>")
}

fn hello(capability: &str) -> String {
    format!(
        "<hello xmlns=\"{NS_BASE}\"><capabilities><capability>{capability}</capability></capabilities></hello>"
    )
}

fn nos_compare(arguments: &[String]) -> (i32, String) {
    let output = match Command::new(env!("CARGO_BIN_EXE_nos-compare"))
        .args(arguments)
        .output()
    {
        Ok(output) => output,
        Err(e) => panic!("lancement de nos-compare impossible : {e}"),
    };
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).into_owned(),
    )
}

fn s(text: &str) -> String {
    text.to_string()
}

fn yaml(text: &str) -> Value {
    match yaml_serde::from_str::<Value>(text) {
        Ok(value) => value,
        Err(e) => panic!("YAML illisible ({e}) :\n{text}"),
    }
}

fn key<'a>(value: &'a Value, name: &str) -> &'a Value {
    match value.get(name) {
        Some(found) => found,
        None => panic!("clé « {name} » absente de {value:?}"),
    }
}

fn list<'a>(value: &'a Value, name: &str) -> &'a Vec<Value> {
    match key(value, name).as_sequence() {
        Some(elements) => elements,
        None => panic!("« {name} » n'est pas une liste dans {value:?}"),
    }
}

fn text_of(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Number(count) => count.to_string(),
        Value::Bool(boolean) => boolean.to_string(),
        other => panic!("valeur YAML inattendue : {other:?}"),
    }
}

async fn play(file: &str, captures: &Path) -> ScenarioReport {
    let scenario = match Scenario::do_load(&fixtures().join(file)) {
        Ok(scenario) => scenario,
        Err(e) => panic!("scénario {file} illisible : {e:?}"),
    };
    let problems = scenario.verify();
    assert!(problems.is_empty(), "problèmes : {problems:?}");
    if let Err(e) = std::fs::create_dir_all(captures) {
        panic!("dossier de captures impossible : {e}");
    }
    let options = OptionsExecution {
        folder_captures: captures.to_path_buf(),
        environment: BTreeMap::new(),
        folder_binaries: None,
    };
    match scenario.execute(&options).await {
        Ok(report) => report,
        Err(e) => panic!("exécution de {file} en erreur : {e:?}"),
    }
}

// ---------------------------------------------------------------- canonicalize

// exigence: BRIEF-BANC-3
#[test]
fn canonical_prefixes() {
    let with_prefix = xml(
        r#"<c:data xmlns:c="urn:exemple:test:ifs"><c:interface><c:name>e1</c:name></c:interface></c:data>"#,
    );
    let by_default =
        xml(r#"<data xmlns="urn:exemple:test:ifs"><interface><name>e1</name></interface></data>"#);
    let other_space = xml(
        r#"<data xmlns="urn:exemple:test:autre"><interface><name>e1</name></interface></data>"#,
    );
    let rules = default_rules();
    let canonical_form = canonicalize(&with_prefix, &rules);
    assert_eq!(canonical_form, canonicalize(&by_default, &rules));
    assert_eq!(
        canonical_form.namespace_names.as_deref(),
        Some("urn:exemple:test:ifs")
    );
    assert!(compare_xml(Aspect::Config, DEVICE, &with_prefix, &by_default, &rules).is_empty());
    // The same name in another namespace is indeed another document.
    assert_ne!(canonical_form, canonicalize(&other_space, &rules));
    assert!(!compare_xml(Aspect::Config, DEVICE, &with_prefix, &other_space, &rules).is_empty());
}

// exigence: BRIEF-BANC-3
#[test]
fn canonical_attributes_order() {
    let rules = default_rules();
    let a = xml(r#"<e id="1" k="2"/>"#);
    let b = xml(r#"<e k="2" id="1"/>"#);
    let other_value = xml(r#"<e id="1" k="3"/>"#);
    let canonical_form = canonicalize(&a, &rules);
    assert_eq!(canonical_form, canonicalize(&b, &rules));
    assert_eq!(canonical_form.attributes.len(), 2);
    assert_eq!(canonical_form.attributes[0].name, "id");
    assert_eq!(canonical_form.attributes[1].name, "k");
    assert!(compare_xml(Aspect::Config, DEVICE, &a, &b, &rules).is_empty());
    assert_ne!(canonical_form, canonicalize(&other_value, &rules));
    assert!(!compare_xml(Aspect::Config, DEVICE, &a, &other_value, &rules).is_empty());
}

// exigence: BRIEF-BANC-3
#[test]
fn canonical_spaces() {
    let rules = default_rules();
    let indented = xml("<r>\n  <t>\n    x\n  </t>\n</r>");
    let compact = xml("<r><t>x</t></r>");
    let canonical_form = canonicalize(&indented, &rules);
    assert_eq!(canonical_form, canonicalize(&compact, &rules));
    assert_eq!(canonical_form.text, None);
    assert_eq!(canonical_form.children.len(), 1);
    assert_eq!(canonical_form.children[0].text.as_deref(), Some("x"));
    assert!(compare_xml(Aspect::Config, DEVICE, &indented, &compact, &rules).is_empty());

    // A space in the middle of a text counts.
    let simple = xml("<r><t>a b</t></r>");
    let double = xml("<r><t>a  b</t></r>");
    assert_ne!(canonicalize(&simple, &rules), canonicalize(&double, &rules));
    assert_eq!(
        compare_xml(Aspect::Config, DEVICE, &simple, &double, &rules),
        vec![diff(Aspect::Config, "/t", value("a b", "a  b"))]
    );
}

// exigence: BRIEF-BANC-3
#[test]
fn canonical_siblings_unordered() {
    let rules = default_rules();
    let a = config_ifs(&[("e1", "1500"), ("e2", "9000")]);
    let b = config_ifs(&[("e2", "9000"), ("e1", "1500")]);
    assert_eq!(canonicalize(&a, &rules), canonicalize(&b, &rules));
    assert!(compare_xml(Aspect::Config, DEVICE, &a, &b, &rules).is_empty());
    assert!(compare_xml(Aspect::Config, DEVICE, &b, &a, &rules).is_empty());
}

const ACL_A: &str = r#"<data xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><acl xmlns="urn:exemple:test:acl"><regles><regle><nom>r1</nom><action>permit</action></regle><regle><nom>r2</nom><action>deny</action></regle></regles></acl></data>"#;
const ACL_B: &str = r#"<data xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><acl xmlns="urn:exemple:test:acl"><regles><regle><nom>r2</nom><action>deny</action></regle><regle><nom>r1</nom><action>permit</action></regle></regles></acl></data>"#;

// exigence: BRIEF-BANC-3
#[test]
fn canonical_lists_ordered() {
    let ordered_values = rules_from("ordonnees.yaml");
    assert_eq!(
        ordered_values.ordered_lists,
        vec!["/acl/regles".to_string()]
    );
    let a = xml(ACL_A);
    let b = xml(ACL_B);

    // With the default rules, order does not matter.
    let default_value = default_rules();
    assert_eq!(
        canonicalize(&a, &default_value),
        canonicalize(&b, &default_value)
    );
    assert!(compare_xml(Aspect::Config, DEVICE, &a, &b, &default_value).is_empty());

    // Under "/acl/regles", order matters: a single difference, in order.
    assert_ne!(
        canonicalize(&a, &ordered_values),
        canonicalize(&b, &ordered_values)
    );
    let differences = compare_xml(Aspect::Config, DEVICE, &a, &b, &ordered_values);
    assert_eq!(differences.len(), 1, "{differences:?}");
    assert_eq!(differences[0].aspect, Aspect::Config);
    assert_eq!(differences[0].device, DEVICE);
    assert_eq!(differences[0].nature, Nature::DifferentOrder);
    // §14.3: path of the ordered list itself, without predicate.
    assert_eq!(differences[0].path, "/acl/regles");

    // Same order on both sides: nothing to report.
    assert!(compare_xml(Aspect::Config, DEVICE, &a, &a, &ordered_values).is_empty());
}

// exigence: BRIEF-BANC-3
#[test]
fn canonical_message_id() {
    let rules = default_rules();
    let a = xml(&rpc("101", GET_CONFIG));
    let b = xml(&rpc("202", GET_CONFIG));
    let canonical_form = canonicalize(&a, &rules);
    assert_eq!(canonical_form, canonicalize(&b, &rules));
    assert!(canonical_form.attributes.is_empty());
    assert!(compare_xml(Aspect::Exchanges, DEVICE, &a, &b, &rules).is_empty());

    // Without the attribute rule, the difference reappears.
    let strict = ComparisonRules {
        ignored_attributes: Vec::new(),
        ..ComparisonRules::default()
    };
    assert_ne!(canonicalize(&a, &strict), canonicalize(&b, &strict));
    assert!(!compare_xml(Aspect::Exchanges, DEVICE, &a, &b, &strict).is_empty());
}

// ---------------------------------------------------------------- properties

fn names() -> impl Strategy<Value = String> {
    prop::sample::select(vec!["a", "b", "c"]).prop_map(|name| name.to_string())
}

fn spaces() -> impl Strategy<Value = Option<String>> {
    prop::option::of(prop::sample::select(vec!["urn:x", "urn:y"]).prop_map(|uri| uri.to_string()))
}

fn attributes() -> impl Strategy<Value = Vec<XmlAttribute>> {
    prop::collection::btree_map(
        prop::sample::select(vec!["id", "k"]),
        "[a-z0-9]{1,3}",
        0..=2,
    )
    .prop_map(|table| {
        table
            .into_iter()
            .map(|(name, value)| XmlAttribute {
                namespace_names: None,
                name: name.to_string(),
                value,
            })
            .collect()
    })
}

fn texts() -> impl Strategy<Value = Option<String>> {
    prop::option::of("[ a-z0-9]{1,5}")
}

fn tree() -> impl Strategy<Value = NodeXml> {
    let leaf = (names(), spaces(), attributes(), texts()).prop_map(
        |(name, namespace_names, attributes, text)| NodeXml {
            namespace_names,
            name,
            attributes,
            children: Vec::new(),
            text,
        },
    );
    leaf.prop_recursive(3, 24, 3, |internal| {
        (
            names(),
            spaces(),
            attributes(),
            prop::collection::vec(internal, 1..=3),
        )
            .prop_map(|(name, namespace_names, attributes, children)| NodeXml {
                namespace_names,
                name,
                attributes,
                children,
                text: None,
            })
    })
}

/// Two trees that share the same root (name and namespace).
fn pair() -> impl Strategy<Value = (NodeXml, NodeXml)> {
    (tree(), tree()).prop_map(|(a, mut b)| {
        b.name = a.name.clone();
        b.namespace_names = a.namespace_names.clone();
        (a, b)
    })
}

/// View of a difference: (path, kind, a, b), possibly seen from the other side.
fn view(d: &Difference, invert: bool) -> (String, String, String, String) {
    let (nature, a, b) = match (&d.nature, invert) {
        (Nature::AbsentInA, false) | (Nature::AbsentInB, true) => {
            ("absent_dans_a", String::new(), String::new())
        }
        (Nature::AbsentInB, false) | (Nature::AbsentInA, true) => {
            ("absent_dans_b", String::new(), String::new())
        }
        (Nature::DifferentValue { a, b }, false) => ("valeur", a.clone(), b.clone()),
        (Nature::DifferentValue { a, b }, true) => ("valeur", b.clone(), a.clone()),
        (Nature::DifferentOrder, _) => ("ordre", String::new(), String::new()),
        (Nature::MessageTooLarge { .. }, _) => ("trop", String::new(), String::new()),
    };
    (d.path.clone(), nature.to_string(), a, b)
}

proptest! {
    #![proptest_config(ProptestConfig { failure_persistence: None, cases: 64, ..ProptestConfig::default() })]

    // exigence: BRIEF-BANC-3
    #[test]
    fn prop_canon_idempotent(x in tree()) {
        let rules = default_rules();
        let once = canonicalize(&x, &rules);
        let deux_fois = canonicalize(&once, &rules);
        prop_assert_eq!(once, deux_fois);
    }

    // exigence: BRIEF-BANC-3
    #[test]
    fn prop_comparer_soi_meme(x in tree()) {
        let differences = compare_xml(Aspect::Config, DEVICE, &x, &x, &default_rules());
        prop_assert!(differences.is_empty(), "{:?}", differences);
    }

    // exigence: BRIEF-BANC-3
    #[test]
    fn prop_symetrie((a, b) in pair()) {
        let rules = default_rules();
        let mut aller: Vec<_> = compare_xml(Aspect::Config, DEVICE, &a, &b, &rules)
            .iter()
            .map(|d| view(d, false))
            .collect();
        let mut returned: Vec<_> = compare_xml(Aspect::Config, DEVICE, &b, &a, &rules)
            .iter()
            .map(|d| view(d, true))
            .collect();
        aller.sort();
        returned.sort();
        prop_assert_eq!(aller, returned);
    }
}

// ---------------------------------------------------------------- comparer_xml

// exigence: BRIEF-TEST-5
#[test]
fn diff_value() {
    let a = config_ifs(&[("e1", "1500"), ("e2", "1500")]);
    let b = config_ifs(&[("e1", "1500"), ("e2", "9000")]);
    let differences = compare_xml(Aspect::Config, DEVICE, &a, &b, &default_rules());
    assert_eq!(
        differences,
        vec![diff(
            Aspect::Config,
            "/interfaces/interface[name='e2']/mtu",
            value("1500", "9000")
        )]
    );
}

// exigence: BRIEF-TEST-5
#[test]
fn diff_absent() {
    let a = config_ifs(&[("e1", "1500"), ("e2", "1500")]);
    let b = xml(&format!(
        "<data xmlns=\"{NS_BASE}\"><interfaces xmlns=\"urn:exemple:test:ifs\">\
         <interface><name>e1</name><mtu>1500</mtu><description>lien</description></interface>\
         <interface><name>e2</name><mtu>1500</mtu></interface></interfaces></data>"
    ));
    let rules = default_rules();
    assert_eq!(
        compare_xml(Aspect::Config, DEVICE, &a, &b, &rules),
        vec![diff(
            Aspect::Config,
            "/interfaces/interface[name='e1']/description",
            Nature::AbsentInA
        )]
    );
    assert_eq!(
        compare_xml(Aspect::Config, DEVICE, &b, &a, &rules),
        vec![diff(
            Aspect::Config,
            "/interfaces/interface[name='e1']/description",
            Nature::AbsentInB
        )]
    );
}

// exigence: BRIEF-TEST-5
#[test]
fn diff_entry_extra() {
    let a = config_ifs(&[("e1", "1500"), ("e2", "1500")]);
    let b = config_ifs(&[("e0", "1500"), ("e1", "1500"), ("e2", "1500")]);
    let rules = default_rules();
    // A single difference: no offset on e1 and e2.
    assert_eq!(
        compare_xml(Aspect::Config, DEVICE, &a, &b, &rules),
        vec![diff(
            Aspect::Config,
            "/interfaces/interface[name='e0']",
            Nature::AbsentInA
        )]
    );
    assert_eq!(
        compare_xml(Aspect::Config, DEVICE, &b, &a, &rules),
        vec![diff(
            Aspect::Config,
            "/interfaces/interface[name='e0']",
            Nature::AbsentInB
        )]
    );
}

// exigence: BRIEF-TEST-5
#[test]
fn diff_rank_without_leaf() {
    let model = |x1: &str, x2: &str| {
        xml(&format!(
            "<data xmlns=\"{NS_BASE}\"><liste xmlns=\"urn:exemple:test:rang\">\
             <entree><sous><x>{x1}</x></sous></entree>\
             <entree><sous><x>{x2}</x></sous></entree></liste></data>"
        ))
    };
    // Entries without a leaf child: matched by their rank after canonical sorting.
    let differences = compare_xml(
        Aspect::Plan,
        DEVICE,
        &model("1", "2"),
        &model("1", "3"),
        &default_rules(),
    );
    assert_eq!(
        differences,
        vec![diff(
            Aspect::Plan,
            "/liste/entree[2]/sous/x",
            value("2", "3")
        )]
    );
}

// ---------------------------------------------------------------- rules

// exigence: BRIEF-TEST-5
#[test]
fn rule_ignore() {
    let rules = rules_from("ignorer_horloge.yaml");
    let a = capture_config(system("r1", "10:00"));
    let b = capture_config(system("r1", "10:05"));
    let report = compare_captures(&a, &b, &rules, &[Aspect::Config]);
    assert_eq!(report.differences, Vec::<Difference>::new());
    assert_eq!(
        report.ignored_entries.len(),
        1,
        "{:?}",
        report.ignored_entries
    );
    assert_eq!(
        report.ignored_entries[0].0,
        diff(Aspect::Config, "/system/horloge", value("10:00", "10:05"))
    );
    assert!(
        report.ignored_entries[0].1.contains(CLOCK_REASON),
        "raison : {}",
        report.ignored_entries[0].1
    );
    assert!(report.is_identical());

    // Without the rule, the same difference is reported.
    let without = compare_captures(&a, &b, &default_rules(), &[Aspect::Config]);
    assert_eq!(without.differences.len(), 1);
    assert!(without.ignored_entries.is_empty());
    assert!(!without.is_identical());
}

// exigence: BRIEF-TEST-5
#[test]
fn rule_subtree() {
    let model = |timezone: &str| {
        xml(&format!(
            "<data xmlns=\"{NS_BASE}\"><system xmlns=\"urn:exemple:test:sys\"><nom>r1</nom>\
             <horloge><heure>10:00</heure><fuseau>{timezone}</fuseau></horloge></system></data>"
        ))
    };
    let rules = rules_from("ignorer_horloge.yaml");
    let report = compare_captures(
        &capture_config(model("UTC")),
        &capture_config(model("CET")),
        &rules,
        &[Aspect::Config],
    );
    assert!(report.differences.is_empty(), "{:?}", report.differences);
    assert_eq!(report.ignored_entries.len(), 1);
    assert_eq!(
        report.ignored_entries[0].0,
        diff(
            Aspect::Config,
            "/system/horloge/fuseau",
            value("UTC", "CET")
        )
    );
    assert!(report.ignored_entries[0].1.contains(CLOCK_REASON));
}

// exigence: BRIEF-TEST-5
#[test]
fn rule_out_of_path() {
    let rules = rules_from("ignorer_horloge.yaml");
    let report = compare_captures(
        &capture_config(system("r1", "10:00")),
        &capture_config(system("r2", "10:05")),
        &rules,
        &[Aspect::Config],
    );
    assert_eq!(
        report.differences,
        vec![diff(Aspect::Config, "/system/nom", value("r1", "r2"))]
    );
    assert_eq!(report.ignored_entries.len(), 1);
    assert_eq!(report.ignored_entries[0].0.path, "/system/horloge");
    assert!(!report.is_identical());
}

// exigence: BRIEF-TEST-5
#[test]
fn rule_without_reason() {
    let text = read(&fixtures().join("regles").join("sans_raison.yaml"));
    let outcome = ComparisonRules::from_yaml(&text);
    assert!(
        matches!(outcome, Err(ComparisonError::Rules { .. })),
        "{outcome:?}"
    );
    // A rule without a reason or without a decision, or with an empty reason, is refused.
    for yaml_invalid in [
        "ignore:\n  - {path: /system/horloge, reason: varie}\n",
        "ignore:\n  - {path: /system/horloge, decision: validee}\n",
        "ignore:\n  - {path: /system/horloge, reason: \"\", decision: validee}\n",
    ] {
        let r = ComparisonRules::from_yaml(yaml_invalid);
        assert!(
            matches!(r, Err(ComparisonError::Rules { .. })),
            "{yaml_invalid} -> {r:?}"
        );
    }
    // Unreadable YAML is also a rules error.
    let unreadable = ComparisonRules::from_yaml("ignore: [");
    assert!(
        matches!(unreadable, Err(ComparisonError::Rules { .. })),
        "{unreadable:?}"
    );
}

// exigence: BRIEF-TEST-5
#[test]
fn yaml_rule_fields() {
    let complete = "ignore:\n  - {path: /system/horloge, reason: varie, decision: validee}\n\
                   ordered_lists: [\"/acl/regles\"]\n\
                   ignored_attributes: [message-id, xmlns-test]\n\
                   ignored_operations: [get-config]\n";
    let rules = match ComparisonRules::from_yaml(complete) {
        Ok(rules) => rules,
        Err(e) => panic!("règles refusées : {e:?}"),
    };
    assert_eq!(
        rules,
        ComparisonRules {
            ignore: vec![IgnoreRule {
                path: s("/system/horloge"),
                reason: s("varie"),
                decision: s("validee"),
            }],
            ordered_lists: vec![s("/acl/regles")],
            ignored_attributes: vec![s("message-id"), s("xmlns-test")],
            ignored_operations: vec![s("get-config")],
        }
    );

    let file = rules_from("ignorer_horloge.yaml");
    assert_eq!(file.ignore.len(), 1);
    assert_eq!(file.ignore[0].path, "/system/horloge");
    assert_eq!(file.ignore[0].reason, CLOCK_REASON);
    assert_eq!(
        file.ignore[0].decision,
        "accepte pour les essais, sans effet sur la configuration"
    );
    assert_eq!(file.ignored_attributes, vec![s("message-id")]);
}

// exigence: BRIEF-BANC-3
#[test]
fn neutral_default_rules() {
    let rules = default_rules();
    assert_eq!(rules.ignored_attributes, vec![s("message-id")]);
    assert!(rules.ignore.is_empty());
    assert!(rules.ordered_lists.is_empty());
    assert!(rules.ignored_operations.is_empty());
}

// ---------------------------------------------------------------- captures: reading and writing

// exigence: BRIEF-BANC-3
#[test]
fn capture_load() {
    let capture = do_load("identiques/a");
    let devices = vec![s("sim-00001"), s("sim-00002")];
    assert_eq!(capture.config.keys().cloned().collect::<Vec<_>>(), devices);
    assert_eq!(capture.plan.keys().cloned().collect::<Vec<_>>(), devices);
    assert_eq!(
        capture.exchanges.keys().cloned().collect::<Vec<_>>(),
        devices
    );

    let config = &capture.config["sim-00001"];
    assert_eq!(config.name, "data");
    assert_eq!(config.namespace_names.as_deref(), Some(NS_BASE));
    assert_eq!(config.children.len(), 1);
    assert_eq!(config.children[0].name, "interfaces");
    assert_eq!(config.children[0].children.len(), 2);
    assert_eq!(capture.config["sim-00002"].children[0].name, "system");

    let plan = &capture.plan["sim-00001"];
    assert_eq!(plan.name, "config");
    assert_eq!(plan.children[0].children.len(), 1);

    let exchanges = &capture.exchanges["sim-00001"];
    assert_eq!(exchanges.len(), 3);
    assert_eq!(exchanges[0].direction, Direction::Received);
    assert!(exchanges[0].xml.contains("<hello"));
    assert_eq!(exchanges[1].direction, Direction::Received);
    assert_eq!(exchanges[1].session_id, 1);
    assert_eq!(exchanges[1].instant_ms, 5);
    assert!(exchanges[1].xml.contains("edit-config"));
    assert_eq!(exchanges[2].direction, Direction::Sent);
    assert!(exchanges[2].xml.contains("rpc-reply"));
    assert_eq!(capture.exchanges["sim-00002"].len(), 2);
}

// exigence: BRIEF-BANC-3
#[test]
fn capture_invalid() {
    let outcome = Capture::do_load(&fixtures().join("invalide"));
    assert!(
        matches!(
            outcome,
            Err(ComparisonError::Xml { ref path, .. })
                if path.ends_with("config/sim-00001.xml")
        ),
        "{outcome:?}"
    );
}

// exigence: BRIEF-BANC-3
#[test]
fn capture_log_invalid() {
    let outcome = Capture::do_load(&fixtures().join("invalide_journal"));
    assert!(
        matches!(
            outcome,
            Err(ComparisonError::Log { ref path, .. })
                if path.ends_with("echanges/sim-00001.yaml")
        ),
        "{outcome:?}"
    );
}

// exigence: BRIEF-BANC-3
#[test]
fn capture_folder_nonexistent() {
    let outcome = Capture::do_load(&fixtures().join("n_existe_pas"));
    assert!(
        matches!(
            outcome,
            Err(ComparisonError::Read { ref path, .. })
                if path.ends_with("n_existe_pas")
        ),
        "{outcome:?}"
    );
}

// exigence: BRIEF-BANC-3
#[test]
fn capture_round_trip() {
    let origin = do_load("identiques/a");
    let root = tmp("round_trip");
    let destination = root.join("sous").join("dossier");
    assert_eq!(origin.write(&destination), Ok(()));
    assert!(destination.join("config").join("sim-00001.xml").is_file());
    assert!(destination.join("config").join("sim-00002.xml").is_file());
    assert!(destination.join("plan").join("sim-00001.xml").is_file());
    assert!(
        destination
            .join("echanges")
            .join("sim-00002.yaml")
            .is_file()
    );
    let reread_entry = match Capture::do_load(&destination) {
        Ok(capture) => capture,
        Err(e) => panic!("relecture impossible : {e:?}"),
    };
    assert_eq!(reread_entry, origin);
    clean(&root);
}

// ---------------------------------------------------------------- captures: comparison

// exigence: BRIEF-TEST-5
#[test]
fn captures_identical() {
    let a = do_load("identiques/a");
    let b = do_load("identiques/b");
    let rules = default_rules();
    let report = compare_captures(&a, &b, &rules, &ALL);
    assert_eq!(report.aspects, ALL.to_vec());
    assert_eq!(report.differences, Vec::<Difference>::new());
    assert!(report.ignored_entries.is_empty());
    assert!(report.is_identical());
    for aspect in ALL {
        let only = compare_captures(&a, &b, &rules, &[aspect]);
        assert!(only.is_identical(), "{aspect:?} : {:?}", only.differences);
        assert_eq!(only.aspects, vec![aspect]);
    }
}

// exigence: BRIEF-TEST-5
#[test]
fn captures_plan_different() {
    let a = do_load("differents/a");
    let b = do_load("differents/b");
    let report = compare_captures(&a, &b, &default_rules(), &ALL);
    assert_eq!(
        report.differences,
        vec![diff(
            Aspect::Plan,
            "/system/horloge",
            value("10:00", "10:05")
        )]
    );
    assert!(report.ignored_entries.is_empty());
    assert!(!report.is_identical());
}

// exigence: BRIEF-TEST-5
#[test]
fn captures_filtered_aspects() {
    let a = do_load("differents/a");
    let b = do_load("differents/b");
    let rules = default_rules();
    let config = compare_captures(&a, &b, &rules, &[Aspect::Config]);
    assert_eq!(config.aspects, vec![Aspect::Config]);
    assert!(config.differences.is_empty());
    assert!(config.is_identical());
    let exchanges = compare_captures(&a, &b, &rules, &[Aspect::Exchanges]);
    assert!(exchanges.is_identical());
    let plan = compare_captures(&a, &b, &rules, &[Aspect::Plan]);
    assert_eq!(plan.differences.len(), 1);
    assert!(!plan.is_identical());
}

// exigence: BRIEF-TEST-5
#[test]
fn captures_one_side() {
    let a = do_load("un_seul_cote/a");
    let b = do_load("un_seul_cote/b");
    let rules = default_rules();
    let report = compare_captures(&a, &b, &rules, &[Aspect::Config]);
    assert_eq!(
        report.differences,
        vec![Difference {
            aspect: Aspect::Config,
            device: s("sim-00002"),
            path: s("/"),
            nature: Nature::AbsentInB,
        }]
    );
    assert!(!report.is_identical());

    let inverse = compare_captures(&b, &a, &rules, &[Aspect::Config]);
    assert_eq!(
        inverse.differences,
        vec![Difference {
            aspect: Aspect::Config,
            device: s("sim-00002"),
            path: s("/"),
            nature: Nature::AbsentInA,
        }]
    );

    // §14.5: one difference per aspect where the device appears on one side only; here
    // sim-00002 exists only in `config/`, hence a single difference with the three aspects.
    let all = compare_captures(&a, &b, &rules, &ALL);
    assert_eq!(
        all.differences,
        vec![Difference {
            aspect: Aspect::Config,
            device: s("sim-00002"),
            path: s("/"),
            nature: Nature::AbsentInB,
        }]
    );
}

// ---------------------------------------------------------------- exchanges

// exigence: BRIEF-BANC-3
#[test]
fn exchanges_order() {
    let a = capture_exchanges(vec![
        received(&rpc("1", GET_CONFIG)),
        received(&rpc("2", LOCK)),
    ]);
    let b = capture_exchanges(vec![
        received(&rpc("1", LOCK)),
        received(&rpc("2", GET_CONFIG)),
    ]);
    let report = compare_captures(&a, &b, &default_rules(), &[Aspect::Exchanges]);
    assert_eq!(
        sort_items(report.differences),
        vec![
            diff(Aspect::Exchanges, "#1/get-config", Nature::AbsentInB),
            diff(Aspect::Exchanges, "#1/lock", Nature::AbsentInA),
            diff(Aspect::Exchanges, "#2/get-config", Nature::AbsentInA),
            diff(Aspect::Exchanges, "#2/lock", Nature::AbsentInB),
        ]
    );

    // In the same order, nothing more.
    let same = compare_captures(&a, &a, &default_rules(), &[Aspect::Exchanges]);
    assert!(same.is_identical());
}

// exigence: BRIEF-BANC-3
#[test]
fn exchanges_message_too_many() {
    let a = capture_exchanges(vec![received(&rpc("1", GET_CONFIG))]);
    let b = capture_exchanges(vec![
        received(&rpc("1", GET_CONFIG)),
        received(&rpc("2", LOCK)),
    ]);
    let rules = default_rules();

    let report = compare_captures(&a, &b, &rules, &[Aspect::Exchanges]);
    assert_eq!(report.differences.len(), 1, "{:?}", report.differences);
    let too_much = &report.differences[0];
    assert_eq!(too_much.aspect, Aspect::Exchanges);
    assert_eq!(too_much.device, DEVICE);
    // §14.4: path `#<index + 1>`, without suffix.
    assert_eq!(too_much.path, "#2");
    assert_eq!(
        too_much.nature,
        Nature::MessageTooLarge {
            side: Side::B,
            index: 1
        }
    );

    let inverse = compare_captures(&b, &a, &rules, &[Aspect::Exchanges]);
    assert_eq!(inverse.differences.len(), 1);
    assert_eq!(inverse.differences[0].path, "#2");
    assert_eq!(
        inverse.differences[0].nature,
        Nature::MessageTooLarge {
            side: Side::A,
            index: 1
        }
    );

    // Two extra messages: a single difference, at the first extra message.
    let c = capture_exchanges(vec![
        received(&rpc("1", GET_CONFIG)),
        received(&rpc("2", LOCK)),
        received(&rpc("3", LOCK)),
    ]);
    let two = compare_captures(&a, &c, &rules, &[Aspect::Exchanges]);
    assert_eq!(
        two.differences,
        vec![diff(
            Aspect::Exchanges,
            "#2",
            Nature::MessageTooLarge {
                side: Side::B,
                index: 1
            }
        )]
    );
}

// exigence: BRIEF-BANC-3
#[test]
fn exchanges_value_different() {
    let edition = |operation: &str| {
        rpc(
            "1",
            &format!(
                "<edit-config><target><running/></target><default-operation>{operation}</default-operation></edit-config>"
            ),
        )
    };
    let a = capture_exchanges(vec![received(&edition("merge"))]);
    let b = capture_exchanges(vec![received(&edition("replace"))]);
    let report = compare_captures(&a, &b, &default_rules(), &[Aspect::Exchanges]);
    assert_eq!(
        report.differences,
        vec![diff(
            Aspect::Exchanges,
            "#1/edit-config/default-operation",
            value("merge", "replace")
        )]
    );
}

// exigence: BRIEF-BANC-3
#[test]
fn exchanges_without_hello_nor_sent() {
    let a = capture_exchanges(vec![
        received(&hello("urn:ietf:params:netconf:base:1.1")),
        received(&rpc("1", GET_CONFIG)),
        message(
            Direction::Sent,
            &format!("<rpc-reply xmlns=\"{NS_BASE}\" message-id=\"1\"><data/></rpc-reply>"),
        ),
    ]);
    let b = capture_exchanges(vec![
        received(&hello("urn:ietf:params:netconf:base:1.0")),
        received(&rpc("9", GET_CONFIG)),
        message(
            Direction::Sent,
            &format!("<rpc-reply xmlns=\"{NS_BASE}\" message-id=\"9\"><ok/></rpc-reply>"),
        ),
        message(
            Direction::Sent,
            &format!("<notification xmlns=\"{NS_BASE}\"/>"),
        ),
    ]);
    let report = compare_captures(&a, &b, &default_rules(), &[Aspect::Exchanges]);
    assert_eq!(report.differences, Vec::<Difference>::new());
    assert!(report.is_identical());
}

// exigence: BRIEF-BANC-3
#[test]
fn exchanges_fields_outside_xml_ignored() {
    let text = rpc("1", GET_CONFIG);
    let a = capture_exchanges(vec![LogMessage {
        session_id: 1,
        direction: Direction::Received,
        instant_ms: 5,
        xml: text.clone(),
        bytes: b"\n#10\nabc\n##\n".to_vec(),
    }]);
    let b = capture_exchanges(vec![LogMessage {
        session_id: 42,
        direction: Direction::Received,
        instant_ms: 99_000,
        xml: text,
        bytes: b"abc]]>]]>".to_vec(),
    }]);
    let report = compare_captures(&a, &b, &default_rules(), &[Aspect::Exchanges]);
    assert!(report.is_identical(), "{:?}", report.differences);
}

// exigence: BRIEF-BANC-3
#[test]
fn exchanges_operations_ignored() {
    let a = capture_exchanges(vec![
        received(&rpc("1", GET_CONFIG)),
        received(&rpc("2", GET_SCHEMA)),
        received(&rpc("3", LOCK)),
    ]);
    let b = capture_exchanges(vec![
        received(&rpc("1", GET_CONFIG)),
        received(&rpc("2", LOCK)),
    ]);

    let rules = ComparisonRules {
        ignored_operations: vec![s("get-schema")],
        ..ComparisonRules::default()
    };
    let report = compare_captures(&a, &b, &rules, &[Aspect::Exchanges]);
    assert_eq!(report.differences, Vec::<Difference>::new());
    assert!(report.is_identical());

    // Without the rule, the extra message counts.
    let without = compare_captures(&a, &b, &default_rules(), &[Aspect::Exchanges]);
    assert!(!without.is_identical());
}

// ---------------------------------------------------------------- report

fn report_example() -> ComparisonReport {
    ComparisonReport {
        aspects: vec![Aspect::Config, Aspect::Plan],
        differences: vec![
            diff(
                Aspect::Config,
                "/interfaces/interface[name='e2']/mtu",
                value("1500", "9000"),
            ),
            Difference {
                aspect: Aspect::Plan,
                device: s("sim-00002"),
                path: s("/system/nom"),
                nature: Nature::AbsentInA,
            },
        ],
        ignored_entries: vec![(
            diff(Aspect::Config, "/system/horloge", value("10:00", "10:05")),
            s(CLOCK_REASON),
        )],
    }
}

// exigence: BRIEF-TEST-5
#[test]
fn report_text_yaml() {
    let report = report_example();
    assert!(!report.is_identical());

    let text = report.text();
    assert!(
        text.contains("/interfaces/interface[name='e2']/mtu"),
        "{text}"
    );
    assert!(text.contains("/system/nom"), "{text}");
    assert!(text.contains("/system/horloge"), "{text}");
    assert!(text.contains(CLOCK_REASON), "{text}");

    let root = yaml(&report.to_yaml());
    assert_eq!(key(&root, "identique").as_bool(), Some(false));
    let aspects: Vec<String> = list(&root, "aspects").iter().map(text_of).collect();
    assert_eq!(aspects, vec![s("config"), s("plan")]);

    let differences = list(&root, "differences");
    assert_eq!(differences.len(), 2);
    assert_eq!(text_of(key(&differences[0], "aspect")), "config");
    assert_eq!(text_of(key(&differences[0], "equipement")), "sim-00001");
    assert_eq!(
        text_of(key(&differences[0], "chemin")),
        "/interfaces/interface[name='e2']/mtu"
    );
    assert_eq!(text_of(key(&differences[0], "nature")), "valeur_differente");
    assert_eq!(text_of(key(&differences[0], "a")), "1500");
    assert_eq!(text_of(key(&differences[0], "b")), "9000");
    assert_eq!(text_of(key(&differences[1], "aspect")), "plan");
    assert_eq!(text_of(key(&differences[1], "equipement")), "sim-00002");
    assert_eq!(text_of(key(&differences[1], "chemin")), "/system/nom");
    assert_eq!(text_of(key(&differences[1], "nature")), "absent_dans_a");

    let ignored_entries = list(&root, "ignorees");
    assert_eq!(ignored_entries.len(), 1);
    assert_eq!(
        text_of(key(&ignored_entries[0], "chemin")),
        "/system/horloge"
    );
    assert_eq!(
        text_of(key(&ignored_entries[0], "nature")),
        "valeur_differente"
    );
    assert_eq!(text_of(key(&ignored_entries[0], "raison")), CLOCK_REASON);
}

// exigence: BRIEF-TEST-5
#[test]
fn report_yaml_kinds() {
    let report = ComparisonReport {
        aspects: vec![Aspect::Exchanges, Aspect::Config],
        differences: vec![
            diff(Aspect::Config, "/a", Nature::AbsentInB),
            diff(Aspect::Config, "/acl/regles", Nature::DifferentOrder),
            diff(
                Aspect::Exchanges,
                "#3",
                Nature::MessageTooLarge {
                    side: Side::B,
                    index: 2,
                },
            ),
            diff(
                Aspect::Exchanges,
                "#2",
                Nature::MessageTooLarge {
                    side: Side::A,
                    index: 1,
                },
            ),
        ],
        ignored_entries: Vec::new(),
    };
    let root = yaml(&report.to_yaml());
    assert_eq!(key(&root, "identique").as_bool(), Some(false));
    let aspects: Vec<String> = list(&root, "aspects").iter().map(text_of).collect();
    assert_eq!(aspects, vec![s("echanges"), s("config")]);
    let differences = list(&root, "differences");
    assert_eq!(differences.len(), 4);
    assert_eq!(text_of(key(&differences[0], "nature")), "absent_dans_b");
    assert_eq!(text_of(key(&differences[1], "nature")), "ordre_different");
    assert_eq!(text_of(key(&differences[2], "nature")), "message_en_trop");
    assert_eq!(text_of(key(&differences[2], "cote")), "b");
    assert_eq!(text_of(key(&differences[2], "index")), "2");
    assert_eq!(text_of(key(&differences[3], "cote")), "a");
    assert_eq!(text_of(key(&differences[3], "index")), "1");
    assert_eq!(list(&root, "ignorees").len(), 0);
}

// exigence: BRIEF-TEST-5
#[test]
fn report_identical_with_ignored() {
    let report = ComparisonReport {
        aspects: vec![Aspect::Config],
        differences: Vec::new(),
        ignored_entries: vec![(
            diff(Aspect::Config, "/system/horloge", value("10:00", "10:05")),
            s(CLOCK_REASON),
        )],
    };
    assert!(report.is_identical());
    let root = yaml(&report.to_yaml());
    assert_eq!(key(&root, "identique").as_bool(), Some(true));
    assert_eq!(list(&root, "differences").len(), 0);
    assert_eq!(list(&root, "ignorees").len(), 1);
    assert!(report.text().contains(CLOCK_REASON));
    // Determinism: same inputs, same bytes.
    assert_eq!(report.text(), report.text());
    assert_eq!(report.to_yaml(), report.to_yaml());
}

// ---------------------------------------------------------------- binary nos-compare

// exigence: BRIEF-TEST-5
#[test]
fn binary_codes() {
    let (code, _) = nos_compare(&[fixture_path("identiques/a"), fixture_path("identiques/b")]);
    assert_eq!(code, 0);

    let (code, output) = nos_compare(&[fixture_path("differents/a"), fixture_path("differents/b")]);
    assert_eq!(code, 1);
    assert!(output.contains("/system/horloge"), "sortie : {output}");

    let (code, _) = nos_compare(&[fixture_path("inexistant/a"), fixture_path("inexistant/b")]);
    assert_eq!(code, 2);
}

// exigence: BRIEF-TEST-5
#[test]
fn binary_errors() {
    // Control: a correct comparison succeeds.
    let (code, _) = nos_compare(&[fixture_path("identiques/a"), fixture_path("identiques/b")]);
    assert_eq!(code, 0);

    let invalid = fixture_path("invalide");
    let (code, _) = nos_compare(&[invalid.clone(), invalid]);
    assert_eq!(code, 2, "XML invalide");

    let (code, _) = nos_compare(&[
        fixture_path("identiques/a"),
        fixture_path("identiques/b"),
        s("--regles"),
        fixture_path("regles/sans_raison.yaml"),
    ]);
    assert_eq!(code, 2, "règles invalides");

    let (code, _) = nos_compare(&[]);
    assert_eq!(code, 2, "sans argument");

    let (code, _) = nos_compare(&[fixture_path("identiques/a")]);
    assert_eq!(code, 2, "un seul dossier");

    let (code, _) = nos_compare(&[
        fixture_path("identiques/a"),
        fixture_path("identiques/b"),
        s("--inconnue"),
    ]);
    assert_eq!(code, 2, "option inconnue");

    let (code, _) = nos_compare(&[
        fixture_path("identiques/a"),
        fixture_path("identiques/b"),
        s("--aspects"),
        s("nimporte"),
    ]);
    assert_eq!(code, 2, "aspect inconnu");
}

// exigence: BRIEF-TEST-5
#[test]
fn binary_options() {
    let a = fixture_path("differents/a");
    let b = fixture_path("differents/b");

    let (code, _) = nos_compare(&[a.clone(), b.clone(), s("--aspects"), s("config")]);
    assert_eq!(code, 0, "--aspects config");
    let (code, _) = nos_compare(&[a.clone(), b.clone(), s("--aspects"), s("config,plan")]);
    assert_eq!(code, 1, "--aspects config,plan");

    let (code, output) = nos_compare(&[
        a.clone(),
        b.clone(),
        s("--regles"),
        fixture_path("regles/ignorer_horloge.yaml"),
    ]);
    assert_eq!(code, 0, "--regles");
    assert!(output.contains(CLOCK_REASON), "sortie : {output}");

    let root = tmp("binary_options");
    if let Err(e) = std::fs::create_dir_all(&root) {
        panic!("dossier temporaire impossible : {e}");
    }
    let report_differing = root.join("differents.yaml");
    let (code, _) = nos_compare(&[
        a,
        b,
        s("--rapport"),
        report_differing.to_string_lossy().into_owned(),
    ]);
    assert_eq!(code, 1, "--rapport sur des différences");
    let root_yaml = yaml(&read(&report_differing));
    assert_eq!(key(&root_yaml, "identique").as_bool(), Some(false));
    let differences = list(&root_yaml, "differences");
    assert_eq!(differences.len(), 1);
    assert_eq!(text_of(key(&differences[0], "aspect")), "plan");
    assert_eq!(text_of(key(&differences[0], "chemin")), "/system/horloge");

    let report_identical = root.join("identiques.yaml");
    let (code, _) = nos_compare(&[
        fixture_path("identiques/a"),
        fixture_path("identiques/b"),
        s("--rapport"),
        report_identical.to_string_lossy().into_owned(),
    ]);
    assert_eq!(code, 0, "--rapport sur des captures identiques");
    let root_identical = yaml(&read(&report_identical));
    assert_eq!(key(&root_identical, "identique").as_bool(), Some(true));
    clean(&root);
}

// ---------------------------------------------------------------- 'compare' action of a scenario

// exigence: BRIEF-TEST-5, BRIEF-BANC-3
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scenario_compare() {
    let captures = tmp("scenario_compare");
    let report = play("scenario_comparer.yaml", &captures).await;
    assert!(report.succeeded, "{:?}", report.steps);
    assert_eq!(report.name, "comparer_deux_simulateurs");
    assert_eq!(report.steps.len(), 9);
    for step in &report.steps {
        assert_eq!(step.status, StepStatus::Successful, "étape {}", step.name);
    }
    assert_eq!(report.steps[8].name, "comparer_a_b");
    for file in [
        "a/config/sim-00001.xml",
        "b/config/sim-00001.xml",
        "a/echanges/sim-00001.yaml",
        "b/echanges/sim-00001.yaml",
    ] {
        assert!(captures.join(file).is_file(), "{file} absent");
    }
    clean(&captures);
}

// exigence: BRIEF-TEST-5, BRIEF-BANC-3
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scenario_compare_drift_expected() {
    let captures = tmp("scenario_comparer_ecart");
    let report = play("scenario_comparer_ecart.yaml", &captures).await;
    assert!(report.succeeded, "{:?}", report.steps);
    assert_eq!(report.steps.len(), 9);
    for step in &report.steps {
        assert_eq!(step.status, StepStatus::Successful, "étape {}", step.name);
    }
    // The two captured configurations do differ.
    let a = read(&captures.join("a").join("config").join("sim-00001.xml"));
    let b = read(&captures.join("b").join("config").join("sim-00001.xml"));
    assert!(a.contains("9000"), "{a}");
    assert!(b.contains("1400"), "{b}");
    clean(&captures);
}

// exigence: BRIEF-TEST-5, BRIEF-BANC-3
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scenario_compare_drift_rejected() {
    let captures = tmp("scenario_comparer_refuse");
    let report = play("scenario_comparer_ecart_refuse.yaml", &captures).await;
    assert!(!report.succeeded);
    assert_eq!(report.steps.len(), 9);
    for step in &report.steps[..8] {
        assert_eq!(step.status, StepStatus::Successful, "étape {}", step.name);
    }
    assert_eq!(report.steps[8].name, "comparer_a_b");
    // §14.2: an unmet wait = Echouee with a non-empty message.
    assert!(
        matches!(&report.steps[8].status, StepStatus::Unsuccessful(m) if !m.trim().is_empty()),
        "{:?}",
        report.steps[8].status
    );
    clean(&captures);
}
