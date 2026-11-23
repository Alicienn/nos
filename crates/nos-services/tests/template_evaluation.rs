//! Locked acceptance tests of template evaluation (WP314T):
//! what `Template::apply` returns (list of `DeviceEffect`) for each evaluation rule
//! retained in J3 (WP302 contract §3.4 to §3.6).
//!
//! All the YANG models, data and templates are
//! invented and written here (no `fixtures/` folder).
//!
//! - View of data (`example-ncs`, `example-svc`, `example-dev`): `example-ncs` carries `devices/device[name]` (this is not
//!   `tailf-ncs`); `example-svc` carries the service list `serv`; `example-dev` is also in the view, so that
//!   `copy-tree` has sources.
//! - Devices: `r1` and `r3` only have the module `example-dev`, `r2` has `example-dev` and `example-dev2`.
//! - Service instance: `/example-svc:serv[name='s1']`.
//!
//! Positions are written by hand: `on(..)` places the first element of the body at **line 6** (the five header
//! lines are: root, `devices`, `device`, `name`, `config`), documents written in full (`doc(&[..])`) count their lines from 1; the
//! column counts characters (`<description>` is 13 characters long, so the brace that follows is at column 14).
//!
//! Points the contract does not settle and that these tests leave open:
//! - a list key has no effect of its own (it identifies the entry); if WP314 emits one, the tests
//!   ignore it (`summary` removes the effects whose last step is a key of the entry);
//! - `Replacement` of an absent node: the operation of the effect may be `Replacement` or `Merge`;
//! - the `{$x > $y}` comparison of two string variables is not fixed (the J2 evaluator compares as numbers,
//!   NSO's documentation says "alphabetical order": to be checked by WP324T); only the form
//!   `number()` is fixed;
//! - the position of a `LimitExceeded` is not checked.

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

use nos_data::errors::XPathError;
use nos_data::path::{DataPath, Predicate, Step};
use nos_data::tree::DataTree;
use nos_data::value::DataValue;
use nos_services::errors::{PositionTemplate, TemplateError, TemplateLimit};
use nos_services::memory::DevicesState;
use nos_services::template::evaluation::{
    DeviceEffect, Effects, PositionInsertion, SchemasProvider, TemplateContext, TemplateLimits,
    nso_functions,
};
use nos_services::template::{OperationTemplate, Template};
use nos_yang::context::{ContextBuilder, FormatSource, YangContext};
use proptest::prelude::*;

// ---------------------------------------------------------------------------------------------
// Invented YANG models
// ---------------------------------------------------------------------------------------------

/// Device inventory of the view: `devices/device[name]`.
const NCS: &str = r#"
module ex-ncs {
  yang-version 1.1; namespace "http://tail-f.com/ns/ncs"; prefix n;
  container devices { list device { key name; leaf name { type string; } } }
}
"#;

/// Service model: the list `serv` (the instance), with parameters of every kind.
const SVC: &str = r#"
module ex-svc {
  yang-version 1.1; namespace "urn:ex314:svc"; prefix sv;
  list serv {
    key name;
    leaf name { type string; }
    leaf nom { type string; }
    leaf mtu { type uint16; }
    leaf niveau { type uint8; }
    leaf adresse { type string; }
    leaf vide { type string; }
    leaf facultatif { type string; }
    leaf as-number { type uint32; }
    leaf cible { type leafref { path "/sv:serv/sv:ep/sv:id"; } }
    leaf-list dns { type string; }
    leaf-list chiffre { type uint8; }
    leaf-list mot { type string; }
    list ep {
      key id;
      leaf id { type string; }
      leaf equipement { type string; }
      leaf ifnom { type string; }
      leaf adr { type string; }
      leaf mtu { type uint16; }
    }
    list ep2 { key id; leaf id { type string; } leaf ifnom { type string; } }
    list term {
      key id;
      leaf id { type uint32; }
      container to {
        leaf-list protocol { type string; }
        container detail { leaf-list community { type string; } }
      }
      container guard { presence "guard enabled"; leaf value { type string; } }
    }
  }
}
"#;

/// Device model known to all.
const DEV: &str = r#"
module ex-dev {
  yang-version 1.1; namespace "urn:ex314:dev"; prefix dv;
  container systeme { leaf hostname { type string; } leaf niveau { type uint8; } }
  container bfd {
    presence "bfd actif";
    leaf delai { type uint16; }
    leaf mode { type string; }
    container reglage { presence "reglage"; leaf pas { type uint8; } }
  }
  list interface {
    key name;
    leaf name { type string; }
    leaf mtu { type uint16; }
    leaf description { type string; }
    leaf actif { type boolean; }
    leaf boucle { type empty; }
    leaf-list etiquette { type string; }
  }
  leaf-list dns { type string; }
  leaf-list serveur { type string; ordered-by user; }
  list regle { key nom; ordered-by user; leaf nom { type string; } leaf action { type string; } }
  list acl {
    key "groupe seq";
    leaf groupe { type string; }
    leaf seq { type uint16; }
    leaf texte { type string; }
  }
}
"#;

/// Second device model: known to `r2` only.
const DEV2: &str = r#"
module ex-dev2 {
  yang-version 1.1; namespace "urn:ex314:dev2"; prefix d2;
  container extra { leaf valeur { type string; } }
}
"#;

/// Opening tag of the root: first line of the test documents.
const ROOT: &str = r#"<config-template xmlns="http://tail-f.com/ns/config/1.0" xmlns:n="http://tail-f.com/ns/ncs" xmlns:s="urn:ex314:svc" xmlns:d="urn:ex314:dev">"#;
/// Closing tag of the root.
const END: &str = "</config-template>";
/// Opening of `devices` (namespace of the inventory).
const DEVICES: &str = r#"<devices xmlns="http://tail-f.com/ns/ncs">"#;
/// Opening of an entry of the list `interface`.
const IF: &str = r#"<interface xmlns="urn:ex314:dev">"#;
/// Opening of an entry of the leaf-list `dns`.
const DNS: &str = r#"<dns xmlns="urn:ex314:dev">"#;
/// Path of the service instance.
const S1: &str = "/ex-svc:serv[name='s1']";
/// Iteration over the `ep` entries of the service.
const FOREACH_EP: &str = "<?foreach {/ep}?>";
/// Leaves that are keys in the models above.
const KEYS: [&str; 4] = ["name", "nom", "groupe", "seq"];
/// Same elements, classic body of a loop over `ep`.
const BODY_EP: [&str; 6] = [
    FOREACH_EP,
    IF,
    "<name>{ifnom}</name>",
    "<mtu>{mtu}</mtu>",
    "</interface>",
    "<?end?>",
];

// ---------------------------------------------------------------------------------------------
// Helpers (none contains an assertion)
// ---------------------------------------------------------------------------------------------

/// Expected successful result, otherwise the test stops with the detail.
fn succeeded_r<T, E: std::fmt::Debug>(r: Result<T, E>, what: &str) -> T {
    match r {
        Ok(v) => v,
        Err(e) => panic!("{what} : {e:?}"),
    }
}

/// Position in the file `t.xml`.
fn pos(line: u32, column: u32) -> PositionTemplate {
    PositionTemplate::new_value("t.xml", line, column)
}

/// Joins lines into a document (a newline after each line).
fn doc(lines: &[&str]) -> String {
    let mut text = lines.join("\n");
    text.push('\n');
    text
}

/// `&str` view of a list of lines.
fn refs(lines: &[String]) -> Vec<&str> {
    lines.iter().map(String::as_str).collect()
}

/// Document for a single device: the first element of `body` is at line 6 (after the five-line header).
fn on(device: &str, body: &[&str]) -> String {
    let name = format!("<name>{device}</name>");
    let mut lines = vec![ROOT, DEVICES, "<device>", name.as_str(), "<config>"];
    lines.extend_from_slice(body);
    lines.extend_from_slice(&["</config>", "</device>", "</devices>", END]);
    doc(&lines)
}

/// Reads a template (given file name).
fn read(name: &str, source: &str) -> Template {
    succeeded_r(
        Template::parse(name, source),
        "template analysis for the test",
    )
}

/// Reads a template on device `r1`; `body` starts at line 6.
fn read_on(body: &[&str]) -> Template {
    read("t.xml", &on("r1", body))
}

/// Reads a complete document under the name `t.xml`.
fn read_doc(lines: &[&str]) -> Template {
    read("t.xml", &doc(lines))
}

/// Builds a schema from module texts.
fn compile(modules: &[&str]) -> Arc<YangContext> {
    let mut b = ContextBuilder::new();
    for m in modules {
        b = succeeded_r(b.add_module_text(m, FormatSource::Yang), "test module");
    }
    Arc::new(succeeded_r(b.compile(), "compilation of the test schema"))
}

/// Schema of the data view.
fn schema_view() -> Arc<YangContext> {
    static C: OnceLock<Arc<YangContext>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| compile(&[NCS, SVC, DEV])))
}

/// Schema of `r1` and `r3`.
fn schema_dev() -> Arc<YangContext> {
    static C: OnceLock<Arc<YangContext>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| compile(&[DEV])))
}

/// Schema of `r2`.
fn schema_dev2() -> Arc<YangContext> {
    static C: OnceLock<Arc<YangContext>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| compile(&[DEV, DEV2])))
}

/// The three devices of the test.
struct DevicePool(BTreeMap<String, Arc<YangContext>>);

impl SchemasProvider for DevicePool {
    fn schema(&self, device: &str) -> Option<Arc<YangContext>> {
        self.0.get(device).cloned()
    }
    fn profile(&self, device: &str) -> Option<String> {
        self.0.get(device).map(|_| "profil-test".to_owned())
    }
    fn devices(&self) -> Vec<String> {
        self.0.keys().cloned().collect()
    }
}

/// Schema provider for the three devices.
fn fleet() -> Arc<dyn SchemasProvider> {
    let mut m = BTreeMap::new();
    m.insert("r1".to_owned(), schema_dev());
    m.insert("r2".to_owned(), schema_dev2());
    m.insert("r3".to_owned(), schema_dev());
    Arc::new(DevicePool(m))
}

/// Normalized path of a text path for a schema.
fn norm(schema: &YangContext, text: &str) -> DataPath {
    let raw = succeeded_r(DataPath::parse(text), text);
    succeeded_r(raw.resolve(schema), text).0
}

/// Sets a leaf (or a leaf-list entry); the parents are created.
fn set(a: &mut DataTree, text: &str, value: &str) {
    let c = norm(a.schema(), text);
    succeeded_r(a.define_text(&c, value), text);
}

/// Creates a list entry or a presence container.
fn create(a: &mut DataTree, text: &str) {
    let c = norm(a.schema(), text);
    succeeded_r(a.create(&c), text);
}

/// Data view: instance `s1`, the three devices in `/example-ncs:devices`, then the parameters.
/// A path that starts with `/example-` is absolute, the others are relative to the instance. The insertion
/// order is that of the list.
fn view(params: &[(&str, &str)]) -> DataTree {
    let mut a = DataTree::new(schema_view());
    create(&mut a, S1);
    for r in ["r1", "r2", "r3"] {
        create(&mut a, &format!("/ex-ncs:devices/device[name='{r}']"));
    }
    for (path, value) in params {
        let complete = if path.starts_with("/ex-") {
            (*path).to_owned()
        } else {
            format!("{S1}{path}")
        };
        set(&mut a, &complete, value);
    }
    a
}

/// Path of the instance, normalized for the given view.
fn instance(d: &DataTree) -> DataPath {
    norm(d.schema(), S1)
}

/// Existing configs of the three devices, empty at first then filled: `(device, path,
/// Some(value))` placed item leaf, `None` creates the entry or the presence container.
fn configs(lines: &[(&str, &str, Option<&str>)]) -> DevicesState {
    let mut e = DevicesState::new();
    for (name, schema) in [
        ("r1", schema_dev()),
        ("r2", schema_dev2()),
        ("r3", schema_dev()),
    ] {
        e.insert(name.to_owned(), DataTree::new(schema));
    }
    for (eq, path, value) in lines {
        let Some(tree) = e.get_mut(*eq) else {
            panic!("device {eq} unknown to the bench");
        };
        match value {
            Some(v) => set(tree, path, v),
            None => create(tree, path),
        }
    }
    e
}

/// Applies the template with the given configs and variables.
fn launch(
    t: &Template,
    d: &DataTree,
    cfg: Option<&DevicesState>,
    variables: &[(&str, &str)],
) -> Result<Effects, TemplateError> {
    let mut c = TemplateContext::new(d, instance(d), fleet());
    if let Some(cfg) = cfg {
        c = c.with_configs(cfg);
    }
    for (name, value) in variables {
        c = c.with_variable(name, value);
    }
    t.apply(&c)
}

/// Reads `body` on `r1` and applies it to the view built with `params`.
fn render(body: &[&str], params: &[(&str, &str)]) -> Result<Effects, TemplateError> {
    let d = view(params);
    launch(&read_on(body), &d, None, &[])
}

/// Same, with the given device configs.
fn render_with(
    body: &[&str],
    params: &[(&str, &str)],
    cfg: &DevicesState,
) -> Result<Effects, TemplateError> {
    let d = view(params);
    launch(&read_on(body), &d, Some(cfg), &[])
}

/// The effects of a successful evaluation, otherwise the test stops.
fn success(r: Result<Effects, TemplateError>) -> Effects {
    match r {
        Ok(e) => e,
        Err(e) => panic!("the evaluation should succeed : {e:?}"),
    }
}

/// The error of an evaluation that must fail, otherwise the test stops.
fn error(r: Result<Effects, TemplateError>) -> TemplateError {
    match r {
        Err(e) => e,
        Ok(e) => panic!(
            "an error was expected, {} effect(s) returned",
            e.effects().len()
        ),
    }
}

/// `true` if the path designates the key leaf of a list entry.
fn is_key(path: &DataPath) -> bool {
    let steps = path.steps();
    match steps {
        [.., prior, last] => {
            matches!(prior.predicate, Predicate::Keys(_)) && KEYS.contains(&last.name.as_str())
        }
        _ => false,
    }
}

/// Effects without those of list keys.
fn out_of_keys(e: &Effects) -> Vec<&DeviceEffect> {
    e.effects().iter().filter(|x| !is_key(&x.path)).collect()
}

/// Text of a step designating an entry (`rule[name='b']`, `server[.='s1']`).
fn step_text(e: &Step) -> String {
    match &e.predicate {
        Predicate::NoneValue => e.name.clone(),
        Predicate::Keys(keys) => {
            let predicates: String = keys.iter().map(|(k, v)| format!("[{k}='{v}']")).collect();
            format!("{}{predicates}", e.name)
        }
        Predicate::DataValue(v) => format!("{}[.='{v}']", e.name),
    }
}

/// Text of an insertion position.
fn insertion_text(p: &PositionInsertion) -> String {
    match p {
        PositionInsertion::First => "first".to_owned(),
        PositionInsertion::Last => "last".to_owned(),
        PositionInsertion::Before(e) => format!("before {}", step_text(e)),
        PositionInsertion::After(e) => format!("after {}", step_text(e)),
    }
}

/// One line per effect: `device Operation path[ = value][ @insertion]`.
fn line(x: &DeviceEffect) -> String {
    let value = x
        .value
        .as_ref()
        .map(|v| format!(" = {}", v.canonical_form()))
        .unwrap_or_default();
    let insertion = x
        .insertion
        .as_ref()
        .map(|p| format!(" @{}", insertion_text(p)))
        .unwrap_or_default();
    format!(
        "{} {:?} {}{value}{insertion}",
        x.device, x.operation, x.path
    )
}

/// The effects (without keys) as lines of text.
fn summary(e: &Effects) -> Vec<String> {
    out_of_keys(e).into_iter().map(line).collect()
}

/// The values (without keys), typed.
fn values(e: &Effects) -> Vec<Option<DataValue>> {
    out_of_keys(e)
        .into_iter()
        .map(|x| x.value.clone())
        .collect()
}

/// The values of all effects, in canonical text.
fn texts(e: &Effects) -> Vec<String> {
    e.effects()
        .iter()
        .filter_map(|x| x.value.as_ref().map(DataValue::canonical_form))
        .collect()
}

// ---------------------------------------------------------------------------------------------
// Values
// ---------------------------------------------------------------------------------------------

// exigence: NSO-TEMPLATE-VALEUR-01, BRIEF-PROD-7
#[test]
fn value_static_typed() {
    let e = success(render(
        &[
            IF,
            "<name>eth0</name>",
            "<mtu>1500</mtu>",
            "<actif>true</actif>",
            "<description/>",
            "<boucle/>",
            "</interface>",
        ],
        &[],
    ));
    assert_eq!(
        summary(&e),
        [
            "r1 Merge /ex-dev:interface[name='eth0']",
            "r1 Merge /ex-dev:interface[name='eth0']/mtu = 1500",
            "r1 Merge /ex-dev:interface[name='eth0']/actif = true",
            "r1 Merge /ex-dev:interface[name='eth0']/description = ",
            "r1 Merge /ex-dev:interface[name='eth0']/boucle = ",
        ]
    );
    assert_eq!(
        values(&e),
        [
            None,
            Some(DataValue::Uint16(1500)),
            Some(DataValue::Boolean(true)),
            Some(DataValue::Chain(String::new())),
            Some(DataValue::Empty),
        ]
    );
}

// exigence: NSO-TEMPLATE-VALEUR-01
#[test]
fn value_invalid_refused() {
    // Text that is not a number: the error is at the element, after a valid leaf that leaves no
    // partial effect.
    let body = [
        IF,
        "<name>eth0</name>",
        "<description>ok</description>",
        "<mtu>abc</mtu>",
        "</interface>",
    ];
    let e = error(render(&body, &[]));
    match &e {
        TemplateError::InvalidValue {
            position,
            path,
            reason,
        } => {
            assert_eq!(position, &pos(9, 1));
            assert_eq!(path.to_string(), "/ex-dev:interface[name='eth0']/mtu");
            assert!(
                !reason.contains("abc"),
                "the reason repeats the value: {reason}"
            );
        }
        other => panic!("InvalidValue expected : {other:?}"),
    }
    assert!(!e.to_string().contains("abc"));

    // Value out of the type's range: the rejected value is not copyd either.
    let body = [
        IF,
        "<name>eth0</name>",
        "<description>ok</description>",
        "<mtu>70000</mtu>",
        "</interface>",
    ];
    let e = error(render(&body, &[]));
    match &e {
        TemplateError::InvalidValue {
            position, reason, ..
        } => {
            assert_eq!(position, &pos(9, 1));
            assert!(!reason.contains("70000"));
        }
        other => panic!("InvalidValue expected : {other:?}"),
    }
    assert!(!e.to_string().contains("70000"));
}

// exigence: NSO-TEMPLATE-VALEUR-02, NSO-TEMPLATE-VALEUR-03
#[test]
fn variable_and_xpath_substitutions() {
    let d = view(&[("/as-number", "65000"), ("/mtu", "1400")]);
    let t = read_on(&[
        IF,
        "<name>{$NOM}</name>",
        "<description>{$NOM}-x-{/as-number}</description>",
        "<mtu>{/mtu}</mtu>",
        "</interface>",
        IF,
        "<name>eth1</name>",
        "<description>{/as-number}/{$NOM}!</description>",
        "</interface>",
    ]);
    let e = success(launch(&t, &d, None, &[("NOM", "nom")]));
    assert_eq!(
        summary(&e),
        [
            "r1 Merge /ex-dev:interface[name='nom']",
            "r1 Merge /ex-dev:interface[name='nom']/description = nom-x-65000",
            "r1 Merge /ex-dev:interface[name='nom']/mtu = 1400",
            "r1 Merge /ex-dev:interface[name='eth1']",
            "r1 Merge /ex-dev:interface[name='eth1']/description = 65000/nom!",
        ]
    );
    assert_eq!(
        values(&e)[2],
        Some(DataValue::Uint16(1400)),
        "a lone expression is converted to the type of the leaf"
    );
}

// exigence: NSO-TEMPLATE-VALEUR-04
#[test]
fn variable_empty_string_ignored() {
    let d = view(&[]);
    let empty = [("V", "")];

    // Empty variable: the instruction is ignored, the entry is still merged.
    let t = read_on(&[
        IF,
        "<name>eth0</name>",
        "<description>{$V}</description>",
        "</interface>",
    ]);
    let e = success(launch(&t, &d, None, &empty));
    assert_eq!(summary(&e), ["r1 Merge /ex-dev:interface[name='eth0']"]);

    // string('') really sets the empty string.
    let t = read_on(&[
        IF,
        "<name>eth0</name>",
        "<description>{string('')}</description>",
        "</interface>",
    ]);
    let e = success(launch(&t, &d, None, &empty));
    assert_eq!(
        summary(&e),
        [
            "r1 Merge /ex-dev:interface[name='eth0']",
            "r1 Merge /ex-dev:interface[name='eth0']/description = ",
        ]
    );
    assert_eq!(values(&e)[1], Some(DataValue::Chain(String::new())));

    // An empty part in the middle of a text does not ignore the instruction.
    let t = read_on(&[
        IF,
        "<name>eth0</name>",
        "<description>x{$V}</description>",
        "</interface>",
    ]);
    let e = success(launch(&t, &d, None, &empty));
    assert_eq!(
        summary(&e),
        [
            "r1 Merge /ex-dev:interface[name='eth0']",
            "r1 Merge /ex-dev:interface[name='eth0']/description = x",
        ]
    );

    // An empty key ignores the whole entry.
    let t = read_on(&[IF, "<name>{$V}</name>", "<mtu>1500</mtu>", "</interface>"]);
    let e = success(launch(&t, &d, None, &empty));
    assert!(e.is_empty());
}

// exigence: NSO-TEMPLATE-VALEUR-05
#[test]
fn predefined_variables() {
    // `a` (r1) is inserted after `b` (r2): the document order is a then b.
    let d = view(&[
        ("/ep[id='b']/equipement", "r2"),
        ("/ep[id='a']/equipement", "r1"),
    ]);
    let t = read(
        "vpn-pe",
        &doc(&[
            ROOT,
            DEVICES,
            FOREACH_EP,
            "<device>",
            "<name>{equipement}</name>",
            "<config>",
            IF,
            "<name>eth0</name>",
            "<description>{$DEVICE}/{$TEMPLATE_NAME}</description>",
            "</interface>",
            "</config>",
            "</device>",
            "<?end?>",
            "</devices>",
            END,
        ]),
    );
    // The value given to `TEMPLATE_NAME` by the context is ignored, `DEVICE` is the entry's.
    let e = success(launch(
        &t,
        &d,
        None,
        &[("TEMPLATE_NAME", "other"), ("DEVICE", "zz")],
    ));
    assert_eq!(
        summary(&e),
        [
            "r1 Merge /ex-dev:interface[name='eth0']",
            "r1 Merge /ex-dev:interface[name='eth0']/description = r1/vpn-pe",
            "r2 Merge /ex-dev:interface[name='eth0']",
            "r2 Merge /ex-dev:interface[name='eth0']/description = r2/vpn-pe",
        ]
    );

    // The two variables do not change.
    for name in ["DEVICE", "TEMPLATE_NAME"] {
        let assignment = format!("<?set {name} = zz?>");
        let e = error(render(&[assignment.as_str()], &[]));
        assert!(
            matches!(&e, TemplateError::ReservedVariable { position, name: n }
                if position == &pos(6, 1) && n == name),
            "ReservedVariable expected for {name} : {e:?}"
        );
    }
}

// exigence: NSO-TEMPLATE-VALEUR-08
#[test]
fn empty_set_sets_nothing() {
    // Leaf absent from the data.
    let e = success(render(
        &[
            IF,
            "<name>eth0</name>",
            "<description>{/facultatif}</description>",
            "</interface>",
        ],
        &[],
    ));
    assert_eq!(summary(&e), ["r1 Merge /ex-dev:interface[name='eth0']"]);

    // List entry absent.
    let e = success(render(
        &[
            IF,
            "<name>eth0</name>",
            "<mtu>{/ep[id='zzz']/mtu}</mtu>",
            "</interface>",
        ],
        &[],
    ));
    assert_eq!(summary(&e), ["r1 Merge /ex-dev:interface[name='eth0']"]);

    // List key that yields an empty set: the entry is ignored, without error.
    let e = success(render(
        &[
            IF,
            "<name>{/facultatif}</name>",
            "<mtu>1500</mtu>",
            "</interface>",
        ],
        &[],
    ));
    assert!(e.is_empty());
}

// exigence: NSO-TEMPLATE-VALEUR-07
#[test]
fn set_of_multiple_nodes_leaf_list() {
    // Inserted out of order: the document order is a, b, c.
    let params = [
        ("/dns[.='c']", "c"),
        ("/dns[.='a']", "a"),
        ("/dns[.='b']", "b"),
    ];
    let e = success(render(
        &[r#"<dns xmlns="urn:ex314:dev">{/dns}</dns>"#],
        &params,
    ));
    assert_eq!(
        summary(&e),
        [
            "r1 Merge /ex-dev:dns[.='a'] = a",
            "r1 Merge /ex-dev:dns[.='b'] = b",
            "r1 Merge /ex-dev:dns[.='c'] = c",
        ]
    );

    // Target that is not a leaf-list: the value of the first node (contract §3.5).
    let e = success(render(
        &[
            IF,
            "<name>eth0</name>",
            "<description>{/dns}</description>",
            "</interface>",
        ],
        &params,
    ));
    assert_eq!(
        summary(&e),
        [
            "r1 Merge /ex-dev:interface[name='eth0']",
            "r1 Merge /ex-dev:interface[name='eth0']/description = a",
        ]
    );
}

// exigence: NSO-TEMPLATE-VALEUR-09, NSO-TEMPLATE-CONTEXTE-01, NSO-TEMPLATE-CONTEXTE-02
#[test]
fn absolute_and_relative_paths() {
    let params = [
        ("/nom", "central"),
        ("/ep[id='1']/ifnom", "eth1"),
        ("/ep[id='1']/adr", "10.1.1.1"),
        ("/ep[id='2']/ifnom", "eth2"),
        ("/ep[id='2']/adr", "10.2.2.2"),
        ("/ex-svc:serv[name='s2']/nom", "other"),
    ];
    let e = success(render(
        &[
            FOREACH_EP,
            IF,
            "<name>{ifnom}</name>",
            "<description>{/nom}:{../nom}:{adr}</description>",
            "</interface>",
            "<?end?>",
        ],
        &params,
    ));
    assert_eq!(
        summary(&e),
        [
            "r1 Merge /ex-dev:interface[name='eth1']",
            "r1 Merge /ex-dev:interface[name='eth1']/description = central:central:10.1.1.1",
            "r1 Merge /ex-dev:interface[name='eth2']",
            "r1 Merge /ex-dev:interface[name='eth2']/description = central:central:10.2.2.2",
        ]
    );

    // A result outside the root's subtree (here another instance) is refused.
    let e = error(render(
        &[
            IF,
            "<name>eth0</name>",
            "<description>{../s:serv[name='s2']/nom}</description>",
            "</interface>",
        ],
        &params,
    ));
    match e {
        TemplateError::ExpressionXPath { position, error } => {
            assert_eq!(position, pos(8, 14));
            assert!(matches!(*error, XPathError::NodeUnknown { .. }));
        }
        other => panic!("ExpressionXPath expected : {other:?}"),
    }
}

// exigence: NSO-TEMPLATE-SI-01, NSO-TEMPLATE-SI-02, NSO-TEMPLATE-SI-03
#[test]
fn conditions_if_elif_else() {
    let params = [("/mtu", "1500"), ("/niveau", "0"), ("/vide", "")];
    let case: [(&str, bool); 10] = [
        ("/facultatif", false),
        ("string(/vide)", false),
        ("number(/niveau)", false),
        ("not(true())", false),
        ("number('abc')", false),
        ("/mtu", true),
        ("string(/mtu)", true),
        ("1", true),
        ("true()", true),
        ("/mtu > 1000", true),
    ];
    let mut lines: Vec<String> = Vec::new();
    let mut expected: Vec<String> = Vec::new();
    for (i, (condition, is_true)) in case.iter().enumerate() {
        lines.push(format!(
            "<?if {{{condition}}}?>{DNS}y{i}</dns><?else?>{DNS}n{i}</dns><?end?>"
        ));
        expected.push(format!("{}{i}", if *is_true { "y" } else { "n" }));
    }
    // String: the first true elif wins, the next one (invalid syntax) is not evaluated.
    for (l, text) in [
        ("<?if {/facultatif}?>", ""),
        (DNS, "A</dns>"),
        ("<?elif {/mtu}?>", ""),
        (DNS, "B</dns>"),
        ("<?elif {/a/}?>", ""),
        (DNS, "C</dns>"),
        ("<?else?>", ""),
        (DNS, "D</dns>"),
        ("<?end?>", ""),
        ("<?if {/facultatif}?>", ""),
        (DNS, "E</dns>"),
        ("<?elif {not(true())}?>", ""),
        (DNS, "F</dns>"),
        ("<?else?>", ""),
        (DNS, "G</dns>"),
        ("<?end?>", ""),
    ] {
        lines.push(format!("{l}{text}"));
    }
    expected.push("B".to_owned());
    expected.push("G".to_owned());
    let e = success(render(&refs(&lines), &params));
    assert_eq!(texts(&e), expected);

    // A reached elif is evaluated: its syntax error is returned.
    let e = error(render(
        &[
            "<?if {not(true())}?>",
            r#"<dns xmlns="urn:ex314:dev">A</dns>"#,
            "<?elif {/a/}?>",
            r#"<dns xmlns="urn:ex314:dev">C</dns>"#,
            "<?end?>",
        ],
        &params,
    ));
    match e {
        TemplateError::ExpressionXPath { position, error } => {
            assert_eq!(position, pos(8, 8));
            assert!(matches!(*error, XPathError::Syntax { .. }));
        }
        other => panic!("ExpressionXPath expected : {other:?}"),
    }
}

// exigence: NSO-TEMPLATE-BOUCLE-01, NSO-TEMPLATE-BOUCLE-02
#[test]
fn foreach_set_and_context() {
    // Inserted out of order: the document order is 1, 2, 3.
    let params = [
        ("/ep[id='3']/ifnom", "eth3"),
        ("/ep[id='1']/ifnom", "eth1"),
        ("/ep[id='2']/ifnom", "eth2"),
    ];
    let e = success(render(
        &[
            FOREACH_EP,
            IF,
            "<name>{ifnom}</name>",
            "<description>{current()/id}</description>",
            "</interface>",
            "<?end?>",
        ],
        &params,
    ));
    assert_eq!(
        summary(&e),
        [
            "r1 Merge /ex-dev:interface[name='eth1']",
            "r1 Merge /ex-dev:interface[name='eth1']/description = 1",
            "r1 Merge /ex-dev:interface[name='eth2']",
            "r1 Merge /ex-dev:interface[name='eth2']/description = 2",
            "r1 Merge /ex-dev:interface[name='eth3']",
            "r1 Merge /ex-dev:interface[name='eth3']/description = 3",
        ]
    );

    // Empty set: the body is ignored, even an erroneous expression is not evaluated.
    let e = success(render(
        &[
            "<?foreach {/ep[id='zz']}?>",
            IF,
            "<name>x</name>",
            "<mtu>{/a/}</mtu>",
            "</interface>",
            "<?end?>",
        ],
        &params,
    ));
    assert!(e.is_empty());
}

#[test]
fn element_foreach_handles_empty_single_and_multiple_lists() {
    let body =
        [r#"<interface xmlns="urn:ex314:dev" foreach="{/ep}"><name>{ifnom}</name></interface>"#];
    for (params, expected) in [
        (vec![], vec![]),
        (
            vec![("/ep[id='1']/ifnom", "eth1")],
            vec!["r1 Merge /ex-dev:interface[name='eth1']"],
        ),
        (
            vec![
                ("/ep[id='3']/ifnom", "eth3"),
                ("/ep[id='1']/ifnom", "eth1"),
                ("/ep[id='2']/ifnom", "eth2"),
            ],
            vec![
                "r1 Merge /ex-dev:interface[name='eth1']",
                "r1 Merge /ex-dev:interface[name='eth2']",
                "r1 Merge /ex-dev:interface[name='eth3']",
            ],
        ),
    ] {
        let effects = success(render(&body, &params));
        assert_eq!(summary(&effects), expected);
    }
}

#[test]
fn element_when_filters_the_element_and_foreach_runs_before_when() {
    let params = [
        ("/ep[id='1']/ifnom", "eth1"),
        ("/ep[id='2']/ifnom", "eth2"),
        ("/ep[id='3']/ifnom", "eth3"),
    ];
    let accepted = success(render(
        &[r#"<interface xmlns="urn:ex314:dev" when="{true()}"><name>all</name></interface>"#],
        &params,
    ));
    assert_eq!(
        summary(&accepted),
        ["r1 Merge /ex-dev:interface[name='all']"]
    );

    let refused = success(render(
        &[r#"<interface xmlns="urn:ex314:dev" when="{false()}"><name>none</name></interface>"#],
        &params,
    ));
    assert!(refused.is_empty());

    let conditional_if = success(render(
        &[
            r#"<interface xmlns="urn:ex314:dev" if="{true()}"><name>if-true</name></interface>"#,
            r#"<interface xmlns="urn:ex314:dev" if="{false()}"><name>if-false</name></interface>"#,
        ],
        &params,
    ));
    assert_eq!(
        summary(&conditional_if),
        ["r1 Merge /ex-dev:interface[name='if-true']"]
    );

    let filtered = success(render(
        &[
            r#"<interface xmlns="urn:ex314:dev" foreach="{/ep}" when="{ifnom = 'eth2'}"><name>{ifnom}</name></interface>"#,
        ],
        &params,
    ));
    assert_eq!(
        summary(&filtered),
        ["r1 Merge /ex-dev:interface[name='eth2']"]
    );
}

#[test]
fn element_control_attributes_share_instruction_scope_and_errors() {
    let params = [("/ep[id='1']/ifnom", "eth1"), ("/ep[id='2']/ifnom", "eth2")];
    let effects = success(render(
        &[
            "<?set enabled = yes?>",
            "<?save-context original?>",
            "<?foreach {/ep[id='1']}?>",
            r#"<interface xmlns="urn:ex314:dev" foreach="{/ep}" when="{$enabled}"><name>{ifnom}</name></interface>"#,
            "<?end?>",
            "<?switch-context original?>",
        ],
        &params,
    ));
    assert_eq!(
        summary(&effects),
        [
            "r1 Merge /ex-dev:interface[name='eth1']",
            "r1 Merge /ex-dev:interface[name='eth2']",
        ]
    );

    let error = error(render(
        &[r#"<interface xmlns="urn:ex314:dev" foreach="{/a/}"><name>x</name></interface>"#],
        &params,
    ));
    assert!(
        matches!(&error, TemplateError::ExpressionXPath { .. }),
        "{error:?}"
    );
    assert!(error.to_string().starts_with("t.xml:6:"), "{error}");

    let unknown = Template::parse(
        "t.xml",
        &on(
            "r1",
            &[r#"<interface xmlns="urn:ex314:dev" mystery="x"><name>x</name></interface>"#],
        ),
    )
    .expect_err("unknown template attributes remain invalid");
    assert!(matches!(
        unknown,
        TemplateError::InvalidAttribute { name, .. } if name == "mystery"
    ));
}

// exigence: NSO-TEMPLATE-BOUCLE-03
#[test]
fn foreach_union_and_refused_value() {
    let params = [
        ("/ep2[id='2']/ifnom", "eth2"),
        ("/ep[id='1']/ifnom", "eth1"),
    ];
    let e = success(render(
        &[
            "<?foreach {/ep | /ep2}?>",
            IF,
            "<name>{ifnom}</name>",
            "</interface>",
            "<?end?>",
        ],
        &params,
    ));
    assert_eq!(
        summary(&e),
        [
            "r1 Merge /ex-dev:interface[name='eth1']",
            "r1 Merge /ex-dev:interface[name='eth2']",
        ]
    );

    let e = error(render(
        &[
            "<?foreach {1+1}?>",
            IF,
            "<name>x</name>",
            "</interface>",
            "<?end?>",
        ],
        &params,
    ));
    match e {
        TemplateError::ExpressionXPath { position, error } => {
            assert_eq!(position, pos(6, 11));
            assert!(matches!(*error, XPathError::Type { .. }));
        }
        other => panic!("ExpressionXPath expected : {other:?}"),
    }
}

// exigence: NSO-TEMPLATE-BOUCLE-04, NSO-TEMPLATE-BOUCLE-05, NSO-TEMPLATE-BOUCLE-06, NSO-TEMPLATE-BOUCLE-07, NSO-TEMPLATE-BOUCLE-08
#[test]
fn loop_for_and_variables() {
    // Three rounds; the new variable lives within the round; the step {$i + 1} is written without ".0".
    let e = success(render(
        &[
            "<?for i=0; {$i < 3}; i={$i + 1}?>",
            "<?set tmp = t{$i}?>",
            r#"<dns xmlns="urn:ex314:dev">{$tmp}-{$i}</dns>"#,
            "<?end?>",
        ],
        &[],
    ));
    assert_eq!(texts(&e), ["t0-0", "t1-1", "t2-2"]);

    // The new variable is discarded at the end of each round.
    let e = error(render(
        &[
            IF,
            "<name>eth0</name>",
            "<?for i=0; {$i < 2}; i={$i + 1}?>",
            "<?if {$i > 0}?>",
            "<description>{$tmp}</description>",
            "<?end?>",
            "<?set tmp = t?>",
            "<?end?>",
            "</interface>",
        ],
        &[],
    ));
    assert!(
        matches!(&e, TemplateError::AbsentVariable { position, name }
            if position == &pos(10, 14) && name == "tmp"),
        "AbsentVariable expected : {e:?}"
    );

    // The for variable is discarded on exiting the loop.
    let e = error(render(
        &[
            IF,
            "<name>eth0</name>",
            "<?for i=0; {$i < 2}; i={$i + 1}?>",
            "<mtu>{$i}</mtu>",
            "<?end?>",
            "<description>{$i}</description>",
            "</interface>",
        ],
        &[],
    ));
    assert!(
        matches!(&e, TemplateError::AbsentVariable { position, name }
            if position == &pos(11, 14) && name == "i"),
        "AbsentVariable expected : {e:?}"
    );

    // Explicit conversion to compare string variables as numbers.
    let e = success(render(
        &[
            "<?set x = 11?>",
            "<?set y = 9?>",
            "<?if {number($x) > $y}?>",
            r#"<dns xmlns="urn:ex314:dev">greater</dns>"#,
            "<?else?>",
            r#"<dns xmlns="urn:ex314:dev">smaller</dns>"#,
            "<?end?>",
        ],
        &[],
    ));
    assert_eq!(texts(&e), ["greater"]);

    // Value of a set: concatenation of the nodes, number and boolean as strings.
    let params = [
        ("/dns[.='a']", "a"),
        ("/dns[.='b']", "b"),
        ("/dns[.='c']", "c"),
    ];
    let e = success(render(
        &[
            "<?set l = {/dns}?>",
            "<?set n = {1 + 2}?>",
            "<?set b = {true()}?>",
            r#"<dns xmlns="urn:ex314:dev">{$l}-{$n}-{$b}</dns>"#,
        ],
        &params,
    ));
    assert_eq!(texts(&e), ["abc-3-true"]);
}

// exigence: NSO-TEMPLATE-INSTRUCTION-01
#[test]
fn set_variable_scope() {
    // Visible in the element; `set` wins over the context variable.
    let d = view(&[]);
    let t = read_on(&[
        IF,
        "<name>eth0</name>",
        "<?set v = one?>",
        "<?set w = set?>",
        "<description>{$v}-{$w}</description>",
        "</interface>",
    ]);
    let e = success(launch(&t, &d, None, &[("w", "ctx")]));
    assert_eq!(
        summary(&e),
        [
            "r1 Merge /ex-dev:interface[name='eth0']",
            "r1 Merge /ex-dev:interface[name='eth0']/description = one-set",
        ]
    );

    // Outside the element: absent.
    let e = error(render(
        &[
            IF,
            "<name>eth0</name>",
            "<?set v = one?>",
            "<description>{$v}</description>",
            "</interface>",
            IF,
            "<name>eth1</name>",
            "<description>{$v}</description>",
            "</interface>",
        ],
        &[],
    ));
    assert!(
        matches!(&e, TemplateError::AbsentVariable { position, name }
            if position == &pos(13, 14) && name == "v"),
        "AbsentVariable expected : {e:?}"
    );

    // An already defined variable is modified where it lives.
    let e = success(render(
        &[
            "<?set v = one?>",
            IF,
            "<name>eth0</name>",
            "<?set v = two?>",
            "<description>{$v}</description>",
            "</interface>",
            IF,
            "<name>eth1</name>",
            "<description>{$v}</description>",
            "</interface>",
        ],
        &[],
    ));
    assert_eq!(
        summary(&e),
        [
            "r1 Merge /ex-dev:interface[name='eth0']",
            "r1 Merge /ex-dev:interface[name='eth0']/description = two",
            "r1 Merge /ex-dev:interface[name='eth1']",
            "r1 Merge /ex-dev:interface[name='eth1']/description = two",
        ]
    );
}

// exigence: NSO-TEMPLATE-INSTRUCTION-03, NSO-TEMPLATE-CONTEXTE-03
#[test]
fn change_root() {
    let params = [
        ("/mtu", "1500"),
        ("/nom", "central"),
        ("/ex-svc:serv[name='s2']/nom", "other"),
    ];
    // Before: the root is the instance, the datastore path yields nothing. After: the root is the
    // datastore. Once the parent tag is closed, the root returns to the instance.
    let e = success(render(
        &[
            IF,
            "<name>eth0</name>",
            "<description>{/s:serv[name='s1']/nom}</description>",
            "<?set-root-node {/}?>",
            "<mtu>{/s:serv[name='s1']/mtu}</mtu>",
            "</interface>",
            IF,
            "<name>eth1</name>",
            "<mtu>{/s:serv[name='s1']/mtu}</mtu>",
            "</interface>",
        ],
        &params,
    ));
    assert_eq!(
        summary(&e),
        [
            "r1 Merge /ex-dev:interface[name='eth0']",
            "r1 Merge /ex-dev:interface[name='eth0']/mtu = 1500",
            "r1 Merge /ex-dev:interface[name='eth1']",
        ]
    );

    // Two nodes, then zero: EnsembleNonUnique.
    for (expr, n) in [("/s:serv", 2usize), ("/s:serv[name='zz']", 0)] {
        let instruction = format!("<?set-root-node {{{expr}}}?>");
        let e = error(render(&[instruction.as_str()], &params));
        assert!(
            matches!(&e, TemplateError::NonUniqueSet { position, instruction, found_all }
                if position == &pos(6, 1) && instruction == "set-root-node" && *found_all == n),
            "NonUniqueSet expected : {e:?}"
        );
    }
}

// exigence: NSO-TEMPLATE-INSTRUCTION-04, NSO-TEMPLATE-CONTEXTE-04
#[test]
fn change_context() {
    let params = [
        ("/nom", "central"),
        ("/ep[id='1']/ifnom", "eth1"),
        ("/ep[id='2']/ifnom", "eth2"),
    ];
    let e = success(render(
        &[
            "<?foreach {/ep[id='1']}?>",
            "<?set-context-node {..}?>",
            IF,
            "<name>{nom}</name>",
            "</interface>",
            "<?end?>",
        ],
        &params,
    ));
    assert_eq!(summary(&e), ["r1 Merge /ex-dev:interface[name='central']"]);

    // Without the instruction, `name` is looked up in entry `ep`: nothing.
    let e = success(render(
        &[
            "<?foreach {/ep[id='1']}?>",
            IF,
            "<name>{nom}</name>",
            "</interface>",
            "<?end?>",
        ],
        &params,
    ));
    assert!(e.is_empty());

    for (expr, n) in [("/ep", 2usize), ("/ep[id='zz']", 0)] {
        let instruction = format!("<?set-context-node {{{expr}}}?>");
        let e = error(render(&[instruction.as_str()], &params));
        assert!(
            matches!(&e, TemplateError::NonUniqueSet { position, instruction, found_all }
                if position == &pos(6, 1) && instruction == "set-context-node" && *found_all == n),
            "NonUniqueSet expected : {e:?}"
        );
    }
}

// NSO-TEMPLATE-CONTEXTE-04: an absent non-presence container is still a context node.
#[test]
fn absent_non_presence_container_is_a_template_context() {
    let interface_when_to = r#"<interface xmlns="urn:ex314:dev" when="{to}">"#;
    let body = [
        "<?foreach {/term}?>",
        interface_when_to,
        "<name>{id}</name>",
        "<?set-context-node {to}?>",
        "<description>inside</description>",
        "<description>{protocol}</description>",
        "<?set-context-node {..}?>",
        "<mtu>{id}</mtu>",
        "</interface>",
        "<?end?>",
    ];

    let empty = success(render(&body, &[("/term[id='10']/id", "10")]));
    assert_eq!(
        summary(&empty),
        [
            "r1 Merge /ex-dev:interface[name='10']",
            "r1 Merge /ex-dev:interface[name='10']/description = inside",
            "r1 Merge /ex-dev:interface[name='10']/mtu = 10",
        ]
    );

    let filled = success(render(
        &body,
        &[
            ("/term[id='10']/id", "10"),
            ("/term[id='10']/to/protocol[.='bgp']", "bgp"),
        ],
    ));
    assert_eq!(
        summary(&filled),
        [
            "r1 Merge /ex-dev:interface[name='10']",
            "r1 Merge /ex-dev:interface[name='10']/description = inside",
            "r1 Merge /ex-dev:interface[name='10']/description = bgp",
            "r1 Merge /ex-dev:interface[name='10']/mtu = 10",
        ]
    );

    let missing_presence = error(render(
        &[
            "<?foreach {/term}?>",
            "<?set-context-node {guard}?>",
            "<?end?>",
        ],
        &[("/term[id='10']/id", "10")],
    ));
    assert!(matches!(
        missing_presence,
        TemplateError::NonUniqueSet { found_all: 0, .. }
    ));

    let nested = success(render(
        &[
            "<?foreach {/term}?>",
            "<?foreach {to}?>",
            "<?foreach {detail}?>",
            IF,
            "<name>nested</name>",
            "<description>{community}</description>",
            "<description>visited</description>",
            "</interface>",
            "<?end?>",
            "<?end?>",
            "<?end?>",
        ],
        &[("/term[id='10']/id", "10")],
    ));
    assert_eq!(
        summary(&nested),
        [
            "r1 Merge /ex-dev:interface[name='nested']",
            "r1 Merge /ex-dev:interface[name='nested']/description = visited",
        ]
    );

    let root_and_saved_context = success(render(
        &[
            "<?foreach {/term}?>",
            "<?save-context original?>",
            "<?set-root-node {/ex-svc:serv[name='s1']/term[id='10']/to}?>",
            "<?save-context to-root?>",
            "<?switch-context original?>",
            "<?switch-context to-root?>",
            IF,
            "<name>root</name>",
            "<description>{/protocol}</description>",
            "<description>root-restored</description>",
            "</interface>",
            "<?end?>",
        ],
        &[("/term[id='10']/id", "10")],
    ));
    assert_eq!(
        summary(&root_and_saved_context),
        [
            "r1 Merge /ex-dev:interface[name='root']",
            "r1 Merge /ex-dev:interface[name='root']/description = root-restored",
        ]
    );
}

// exigence: NSO-TEMPLATE-CONTEXTE-08
#[test]
fn save_and_switch_context() {
    let params = [("/nom", "central"), ("/ep[id='1']/ifnom", "eth1")];
    // Context: saved in a foreach, restored afterwards; the table lives for the whole template.
    let e = success(render(
        &[
            "<?save-context a?>",
            "<?foreach {/ep[id='1']}?>",
            "<?save-context b?>",
            "<?end?>",
            "<?switch-context b?>",
            IF,
            "<name>{ifnom}</name>",
            "</interface>",
            "<?switch-context a?>",
            IF,
            "<name>{nom}</name>",
            "</interface>",
        ],
        &params,
    ));
    assert_eq!(
        summary(&e),
        [
            "r1 Merge /ex-dev:interface[name='eth1']",
            "r1 Merge /ex-dev:interface[name='central']",
        ]
    );

    // Root: `a` keeps the instance, `r` keeps the datastore.
    let e = success(render(
        &[
            "<?save-context a?>",
            "<?set-root-node {/}?>",
            "<?save-context r?>",
            "<?switch-context a?>",
            IF,
            "<name>x1</name>",
            "<description>{/nom}</description>",
            "</interface>",
            "<?switch-context r?>",
            IF,
            "<name>x2</name>",
            "<description>{/s:serv[name='s1']/nom}</description>",
            "</interface>",
            "<?switch-context a?>",
            IF,
            "<name>x3</name>",
            "<description>{/s:serv[name='s1']/nom}</description>",
            "</interface>",
        ],
        &params,
    ));
    assert_eq!(
        summary(&e),
        [
            "r1 Merge /ex-dev:interface[name='x1']",
            "r1 Merge /ex-dev:interface[name='x1']/description = central",
            "r1 Merge /ex-dev:interface[name='x2']",
            "r1 Merge /ex-dev:interface[name='x2']/description = central",
            "r1 Merge /ex-dev:interface[name='x3']",
        ]
    );

    let e = error(render(&["<?switch-context zz?>"], &params));
    assert!(
        matches!(&e, TemplateError::UnknownContext { position, name }
            if position == &pos(6, 1) && name == "zz"),
        "UnknownContext expected : {e:?}"
    );
}

// exigence: NSO-TEMPLATE-CONTEXTE-05, NSO-TEMPLATE-CONTEXTE-06, NSO-TEMPLATE-CONTEXTE-07
#[test]
fn list_key_set_changes_context() {
    let params = [
        ("/mtu", "1450"),
        ("/ep[id='1']/ifnom", "eth1"),
        ("/ep[id='1']/mtu", "1400"),
        ("/ep[id='2']/ifnom", "eth2"),
        ("/ep[id='2']/mtu", "9000"),
        ("/ep[id='3']/ifnom", "eth3"),
        ("/ep[id='3']/mtu", "1500"),
    ];
    // One node: the context becomes its parent.
    let e = success(render(
        &[
            IF,
            "<name>{/ep[id='1']/ifnom}</name>",
            "<mtu>{mtu}</mtu>",
            "</interface>",
        ],
        &params,
    ));
    assert_eq!(
        summary(&e),
        [
            "r1 Merge /ex-dev:interface[name='eth1']",
            "r1 Merge /ex-dev:interface[name='eth1']/mtu = 1400",
        ]
    );
    // Three nodes: one entry per node, each with its own context (as in a loop).
    let e = success(render(
        &[
            IF,
            "<name>{/ep/ifnom}</name>",
            "<mtu>{mtu}</mtu>",
            "</interface>",
        ],
        &params,
    ));
    assert_eq!(
        summary(&e),
        [
            "r1 Merge /ex-dev:interface[name='eth1']",
            "r1 Merge /ex-dev:interface[name='eth1']/mtu = 1400",
            "r1 Merge /ex-dev:interface[name='eth2']",
            "r1 Merge /ex-dev:interface[name='eth2']/mtu = 9000",
            "r1 Merge /ex-dev:interface[name='eth3']",
            "r1 Merge /ex-dev:interface[name='eth3']/mtu = 1500",
        ]
    );
    // A value (string): the context does not change, `mtu` is the instance's.
    let e = success(render(
        &[
            IF,
            "<name>{string(/ep[id='1']/ifnom)}</name>",
            "<mtu>{mtu}</mtu>",
            "</interface>",
        ],
        &params,
    ));
    assert_eq!(
        summary(&e),
        [
            "r1 Merge /ex-dev:interface[name='eth1']",
            "r1 Merge /ex-dev:interface[name='eth1']/mtu = 1450",
        ]
    );
}

// exigence: NSO-TEMPLATE-CONTEXTE-05, NSO-TEMPLATE-CONTEXTE-06
#[test]
fn lists_with_multiple_keys() {
    let params = [
        ("/ep[id='a']/mtu", "10"),
        ("/ep[id='a']/adr", "x"),
        ("/ep[id='b']/mtu", "20"),
        ("/ep[id='b']/adr", "y"),
        ("/ep[id='c']/mtu", "30"),
        ("/ep[id='c']/adr", "z"),
    ];
    let acl = r#"<acl xmlns="urn:ex314:dev">"#;
    // All keys, in any order; the path follows the schema's order.
    let e = success(render(
        &[
            acl,
            "<seq>10</seq>",
            "<groupe>g1</groupe>",
            "<texte>permit</texte>",
            "</acl>",
        ],
        &params,
    ));
    assert_eq!(
        summary(&e),
        [
            "r1 Merge /ex-dev:acl[groupe='g1'][seq='10']",
            "r1 Merge /ex-dev:acl[groupe='g1'][seq='10']/texte = permit",
        ]
    );
    // Missing key.
    let e = error(render(&[acl, "<groupe>g1</groupe>", "</acl>"], &params));
    assert!(matches!(e, TemplateError::InvalidValue { .. }), "{e:?}");
    // A single key yields several nodes: one entry per node, with its context.
    let e = success(render(
        &[
            acl,
            "<groupe>{/ep/id}</groupe>",
            "<seq>5</seq>",
            "<texte>{adr}</texte>",
            "</acl>",
        ],
        &params,
    ));
    assert_eq!(
        summary(&e),
        [
            "r1 Merge /ex-dev:acl[groupe='a'][seq='5']",
            "r1 Merge /ex-dev:acl[groupe='a'][seq='5']/texte = x",
            "r1 Merge /ex-dev:acl[groupe='b'][seq='5']",
            "r1 Merge /ex-dev:acl[groupe='b'][seq='5']/texte = y",
            "r1 Merge /ex-dev:acl[groupe='c'][seq='5']",
            "r1 Merge /ex-dev:acl[groupe='c'][seq='5']/texte = z",
        ]
    );
    // Two keys with several nodes: refused (no cartesian product).
    let e = error(render(
        &[
            acl,
            "<groupe>{/ep/id}</groupe>",
            "<seq>{/ep/mtu}</seq>",
            "</acl>",
        ],
        &params,
    ));
    assert!(matches!(e, TemplateError::InvalidValue { .. }), "{e:?}");
}

// exigence: NSO-TEMPLATE-INSTRUCTION-02
#[test]
fn copy_tree() {
    let params = [
        ("/ex-dev:interface[name='modele']/mtu", "1400"),
        ("/ex-dev:interface[name='modele']/description", "copy"),
        ("/ex-dev:interface[name='modele']/etiquette[.='b']", "b"),
        ("/ex-dev:interface[name='modele']/etiquette[.='a']", "a"),
        ("/ex-dev:interface[name='autre']/mtu", "9"),
        ("/ex-dev:bfd/delai", "300"),
        ("/ex-dev:regle[nom='x']/action", "permit"),
        ("/ex-dev:systeme/hostname", "srv"),
        ("/ex-dev:systeme/niveau", "3"),
    ];
    let do_copy = |source: &str| {
        let instruction = format!("<?copy-tree {{{source}}}?>");
        render(&["<?set-root-node {/}?>", instruction.as_str()], &params)
    };

    let e = success(do_copy("/d:interface[name='modele']"));
    assert_eq!(
        summary(&e),
        [
            "r1 Merge /ex-dev:interface[name='modele']",
            "r1 Merge /ex-dev:interface[name='modele']/mtu = 1400",
            "r1 Merge /ex-dev:interface[name='modele']/description = copy",
            "r1 Merge /ex-dev:interface[name='modele']/etiquette[.='a'] = a",
            "r1 Merge /ex-dev:interface[name='modele']/etiquette[.='b'] = b",
        ]
    );
    assert_eq!(values(&e)[1], Some(DataValue::Uint16(1400)));

    // Presence container: one effect; container without presence: none.
    let e = success(do_copy("/d:bfd"));
    assert_eq!(
        summary(&e),
        ["r1 Merge /ex-dev:bfd", "r1 Merge /ex-dev:bfd/delai = 300"]
    );
    let e = success(do_copy("/d:systeme"));
    assert_eq!(
        summary(&e),
        [
            "r1 Merge /ex-dev:systeme/hostname = srv",
            "r1 Merge /ex-dev:systeme/niveau = 3",
        ]
    );
    // List `ordered-by user`: inserted last.
    let e = success(do_copy("/d:regle[nom='x']"));
    assert_eq!(
        summary(&e),
        [
            "r1 Merge /ex-dev:regle[nom='x'] @last",
            "r1 Merge /ex-dev:regle[nom='x']/action = permit",
        ]
    );
    // Two nodes, then zero.
    for (source, n) in [("/d:interface", 2usize), ("/d:interface[name='zz']", 0)] {
        let e = error(do_copy(source));
        assert!(
            matches!(&e, TemplateError::NonUniqueSet { position, instruction, found_all }
                if position == &pos(7, 1) && instruction == "copy-tree" && *found_all == n),
            "NonUniqueSet expected : {e:?}"
        );
    }
}

/// Existing config of `r1`: `eth0` with a `mtu` and a `description`.
fn config_eth0() -> DevicesState {
    configs(&[
        ("r1", "/ex-dev:interface[name='eth0']/mtu", Some("1500")),
        (
            "r1",
            "/ex-dev:interface[name='eth0']/description",
            Some("old"),
        ),
    ])
}

// exigence: NSO-TEMPLATE-OPERATION-02, NSO-TEMPLATE-OPERATION-03, NSO-TEMPLATE-OPERATION-05, NSO-TEMPLATE-OPERATION-06
#[test]
fn operations_merge_replacement_creation_deletion() {
    let existing_entry = config_eth0();
    let entry = |op: &str, name: &str| {
        vec![
            format!(r#"<interface xmlns="urn:ex314:dev" tags="{op}">"#),
            format!("<name>{name}</name>"),
            "<mtu>9000</mtu>".to_owned(),
            "<actif>true</actif>".to_owned(),
            "</interface>".to_owned(),
        ]
    };

    // merge: adds to the present node.
    let l = entry("merge", "eth0");
    let e = success(render_with(&refs(&l), &[], &existing_entry));
    assert_eq!(
        summary(&e),
        [
            "r1 Merge /ex-dev:interface[name='eth0']",
            "r1 Merge /ex-dev:interface[name='eth0']/mtu = 9000",
            "r1 Merge /ex-dev:interface[name='eth0']/actif = true",
        ]
    );
    // merge on an empty config: creates.
    let e = success(render(&refs(&l), &[]));
    assert_eq!(summary(&e).len(), 3);
    assert_eq!(summary(&e)[0], "r1 Merge /ex-dev:interface[name='eth0']");

    // replace: the entry is replaced, its children behave as with merge.
    let l = entry("replace", "eth0");
    let e = success(render_with(&refs(&l), &[], &existing_entry));
    assert_eq!(
        summary(&e),
        [
            "r1 Replacement /ex-dev:interface[name='eth0']",
            "r1 Merge /ex-dev:interface[name='eth0']/mtu = 9000",
            "r1 Merge /ex-dev:interface[name='eth0']/actif = true",
        ]
    );
    // replace of an absent node: created (the operation of the effect is free).
    let e = success(render(&refs(&l), &[]));
    let lines = summary(&e);
    assert_eq!(lines.len(), 3);
    assert!(
        lines[0] == "r1 Replacement /ex-dev:interface[name='eth0']"
            || lines[0] == "r1 Merge /ex-dev:interface[name='eth0']",
        "{lines:?}"
    );

    // create: creates.
    let l = entry("create", "eth9");
    let e = success(render_with(&refs(&l), &[], &existing_entry));
    assert_eq!(
        summary(&e),
        [
            "r1 Creation /ex-dev:interface[name='eth9']",
            "r1 Merge /ex-dev:interface[name='eth9']/mtu = 9000",
            "r1 Merge /ex-dev:interface[name='eth9']/actif = true",
        ]
    );

    // nocreate: only present nodes get an effect (`active` is absent from the config).
    let l = entry("nocreate", "eth0");
    let e = success(render_with(&refs(&l), &[], &existing_entry));
    assert_eq!(
        summary(&e),
        [
            "r1 WithoutCreation /ex-dev:interface[name='eth0']",
            "r1 WithoutCreation /ex-dev:interface[name='eth0']/mtu = 9000",
        ]
    );
    // nocreate of an absent node: no effect.
    let l = entry("nocreate", "eth9");
    let e = success(render_with(&refs(&l), &[], &existing_entry));
    assert!(e.is_empty());
    let e = success(render(&refs(&l), &[]));
    assert!(e.is_empty());

    // delete: a single effect, the children's expressions are not evaluated.
    let e = success(render_with(
        &[
            r#"<interface xmlns="urn:ex314:dev" tags="delete">"#,
            "<name>eth0</name>",
            "<mtu>{/a/}</mtu>",
            "</interface>",
        ],
        &[],
        &existing_entry,
    ));
    assert_eq!(summary(&e), ["r1 Deletion /ex-dev:interface[name='eth0']"]);
    // delete of a leaf.
    let e = success(render_with(
        &[
            IF,
            "<name>eth0</name>",
            r#"<description tags="delete"/>"#,
            "</interface>",
        ],
        &[],
        &existing_entry,
    ));
    assert_eq!(
        summary(&e),
        [
            "r1 Merge /ex-dev:interface[name='eth0']",
            "r1 Deletion /ex-dev:interface[name='eth0']/description",
        ]
    );
    assert_eq!(values(&e)[1], None);
}

// exigence: NSO-TEMPLATE-OPERATION-04
#[test]
fn creation_on_existing_entry_refused() {
    let existing_entry = config_eth0();
    // The entry exists: error at the element, no partial effect.
    let e = error(render_with(
        &[
            IF,
            "<name>eth1</name>",
            "</interface>",
            r#"<interface xmlns="urn:ex314:dev" tags="create">"#,
            "<name>eth0</name>",
            "</interface>",
        ],
        &[],
        &existing_entry,
    ));
    match e {
        TemplateError::ExistingCreation { position, path } => {
            assert_eq!(position, pos(9, 1));
            assert_eq!(path.to_string(), "/ex-dev:interface[name='eth0']");
        }
        other => panic!("ExistingCreation expected : {other:?}"),
    }
    // An existing leaf too.
    let e = error(render_with(
        &[
            IF,
            "<name>eth0</name>",
            r#"<mtu tags="create">1400</mtu>"#,
            "</interface>",
        ],
        &[],
        &existing_entry,
    ));
    match e {
        TemplateError::ExistingCreation { position, path } => {
            assert_eq!(position, pos(8, 1));
            assert_eq!(path.to_string(), "/ex-dev:interface[name='eth0']/mtu");
        }
        other => panic!("ExistingCreation expected : {other:?}"),
    }
}

// exigence: NSO-TEMPLATE-OPERATION-04, NSO-TEMPLATE-OPERATION-05, NSO-TEMPLATE-OPERATION-06
#[test]
fn overlay_view_create_and_nocreate() {
    const CREATE: &str = r#"<interface xmlns="urn:ex314:dev" tags="create">"#;
    const NOCREATE: &str = r#"<interface xmlns="urn:ex314:dev" tags="nocreate">"#;
    const DELETE: &str = r#"<interface xmlns="urn:ex314:dev" tags="delete">"#;

    // Two create of the same node in the same template.
    let e = error(render(
        &[
            CREATE,
            "<name>eth7</name>",
            "</interface>",
            CREATE,
            "<name>eth7</name>",
            "</interface>",
        ],
        &[],
    ));
    assert!(
        matches!(&e, TemplateError::ExistingCreation { position, .. } if position == &pos(9, 1)),
        "ExistingCreation expected : {e:?}"
    );

    // nocreate sees the node created above.
    let e = success(render(
        &[
            CREATE,
            "<name>eth7</name>",
            "<mtu>1400</mtu>",
            "</interface>",
            NOCREATE,
            "<name>eth7</name>",
            "<mtu>1500</mtu>",
            "</interface>",
        ],
        &[],
    ));
    assert_eq!(
        summary(&e),
        [
            "r1 Creation /ex-dev:interface[name='eth7']",
            "r1 Merge /ex-dev:interface[name='eth7']/mtu = 1400",
            "r1 WithoutCreation /ex-dev:interface[name='eth7']",
            "r1 WithoutCreation /ex-dev:interface[name='eth7']/mtu = 1500",
        ]
    );

    // nocreate no longer sees a node deleted above; create can recreate it.
    let existing_entry = config_eth0();
    let e = success(render_with(
        &[
            DELETE,
            "<name>eth0</name>",
            "</interface>",
            NOCREATE,
            "<name>eth0</name>",
            "<mtu>1</mtu>",
            "</interface>",
        ],
        &[],
        &existing_entry,
    ));
    assert_eq!(summary(&e), ["r1 Deletion /ex-dev:interface[name='eth0']"]);
    let e = success(render_with(
        &[
            DELETE,
            "<name>eth0</name>",
            "</interface>",
            CREATE,
            "<name>eth0</name>",
            "</interface>",
        ],
        &[],
        &existing_entry,
    ));
    assert_eq!(
        summary(&e),
        [
            "r1 Deletion /ex-dev:interface[name='eth0']",
            "r1 Creation /ex-dev:interface[name='eth0']",
        ]
    );
}

/// The five nodes of the model `bfd`, for the inheritance rules: (path, value).
const BFD: [(&str, Option<&str>); 5] = [
    ("/ex-dev:bfd", None),
    ("/ex-dev:bfd/delai", Some("200")),
    ("/ex-dev:bfd/mode", Some("m")),
    ("/ex-dev:bfd/reglage", None),
    ("/ex-dev:bfd/reglage/pas", Some("6")),
];

/// The expected lines for model `bfd`: one operation per node (`None`: no effect).
fn bfd_expected(ops: [Option<&str>; 5]) -> Vec<String> {
    let mut v = Vec::new();
    for ((path, value), op) in BFD.iter().zip(ops) {
        if let Some(op) = op {
            let value = value.map(|x| format!(" = {x}")).unwrap_or_default();
            v.push(format!("r1 {op} {path}{value}"));
        }
    }
    v
}

/// Template `bfd` with the given attributes on the first element.
fn bfd_lines(attributes: &str) -> Vec<String> {
    vec![
        format!(r#"<bfd xmlns="urn:ex314:dev" {attributes}>"#),
        "<delai>200</delai>".to_owned(),
        "<mode>m</mode>".to_owned(),
        "<reglage>".to_owned(),
        "<pas>6</pas>".to_owned(),
        "</reglage>".to_owned(),
        "</bfd>".to_owned(),
    ]
}

// exigence: NSO-TEMPLATE-OPERATION-07, NSO-TEMPLATE-OPERATION-08, NSO-TEMPLATE-OPERATION-09, NSO-TEMPLATE-OPERATION-10, NSO-TEMPLATE-OPERATION-11, NSO-TEMPLATE-OPERATION-12
#[test]
fn inheritance_of_operations() {
    // `bfd/timeout` and `bfd/setting/step` exist, `bfd/mode` is absent.
    let existing_entry = configs(&[
        ("r1", "/ex-dev:bfd/delai", Some("100")),
        ("r1", "/ex-dev:bfd/reglage/pas", Some("5")),
    ]);
    let (f, r, s) = (Some("Merge"), Some("Replacement"), Some("WithoutCreation"));
    let case: [(&str, [Option<&str>; 5]); 8] = [
        // nocreate is inherited at all levels and does not create `mode`.
        (r#"tags="nocreate""#, [s, s, None, s, s]),
        // merge is inherited.
        (r#"tags="merge""#, [f, f, f, f, f]),
        // replace is not passed on.
        (r#"tags="replace""#, [r, f, f, f, f]),
        // replace with inherit="true" is passed on at all levels.
        (r#"tags="replace" inherit="true""#, [r, r, r, r, r]),
        // child-tags sets the operation of the children.
        (r#"tags="nocreate" child-tags="merge""#, [s, f, f, f, f]),
        // inherit="false": children receive merge.
        (r#"tags="nocreate" inherit="false""#, [s, f, f, f, f]),
        // child-tags overrides inherit.
        (
            r#"tags="replace" inherit="true" child-tags="nocreate""#,
            [r, s, None, s, s],
        ),
        // child-tags without tags: the parent keeps merge, the children nocreate.
        (r#"child-tags="nocreate""#, [f, s, None, s, s]),
    ];
    for (attributes, ops) in case {
        let l = bfd_lines(attributes);
        let e = success(render_with(&refs(&l), &[], &existing_entry));
        assert_eq!(summary(&e), bfd_expected(ops), "attributes {attributes}");
    }

    // create is not passed on to the children (empty config, bfd absent).
    let l = bfd_lines(r#"tags="create""#);
    let e = success(render(&refs(&l), &[]));
    assert_eq!(
        summary(&e),
        bfd_expected([Some("Creation"), f, f, f, f]),
        "create"
    );

    // create with child-tags="nocreate": absent children are not created, until tags="merge".
    let e = success(render(
        &[
            r#"<bfd xmlns="urn:ex314:dev" tags="create" child-tags="nocreate">"#,
            "<delai>200</delai>",
            r#"<reglage tags="merge">"#,
            "<pas>6</pas>",
            "</reglage>",
            "</bfd>",
        ],
        &[],
    ));
    assert_eq!(
        summary(&e),
        [
            "r1 Creation /ex-dev:bfd",
            "r1 Merge /ex-dev:bfd/reglage",
            "r1 Merge /ex-dev:bfd/reglage/pas = 6",
        ]
    );

    // inherit="false" on an element without tags: it keeps the inherited operation, its children merge.
    let e = success(render_with(
        &[
            r#"<bfd xmlns="urn:ex314:dev" tags="nocreate">"#,
            r#"<reglage inherit="false">"#,
            "<pas>6</pas>",
            "</reglage>",
            "</bfd>",
        ],
        &[],
        &existing_entry,
    ));
    assert_eq!(
        summary(&e),
        [
            "r1 WithoutCreation /ex-dev:bfd",
            "r1 WithoutCreation /ex-dev:bfd/reglage",
            "r1 Merge /ex-dev:bfd/reglage/pas = 6",
        ]
    );
}

// exigence: NSO-TEMPLATE-ORDRE-01, NSO-TEMPLATE-ORDRE-03, NSO-TEMPLATE-ORDRE-05, NSO-TEMPLATE-ORDRE-06
#[test]
fn order_insert_and_guard() {
    let existing_entry = configs(&[
        ("r1", "/ex-dev:regle[nom='a']", None),
        ("r1", "/ex-dev:regle[nom='b']", None),
        ("r1", "/ex-dev:regle[nom='c']", None),
        ("r1", "/ex-dev:serveur[.='s1']", Some("s1")),
        ("r1", "/ex-dev:serveur[.='s2']", Some("s2")),
    ]);
    // The guard `{/dns}` designates two nodes: a then c (document order).
    let params = [("/dns[.='c']", "c"), ("/dns[.='a']", "a")];
    let rule = |attributes: &str, name: &str| -> Vec<String> {
        let l = [
            format!(r#"<regle xmlns="urn:ex314:dev" {attributes}>"#),
            format!("<nom>{name}</nom>"),
            "</regle>".to_owned(),
        ];
        let d = view(&params);
        let t = read_on(&refs(&l));
        summary(&success(launch(
            &t,
            &d,
            Some(&existing_entry),
            &[("G", "b")],
        )))
    };

    assert_eq!(
        rule(r#"insert="first""#, "z"),
        ["r1 Merge /ex-dev:regle[nom='z'] @first"]
    );
    assert_eq!(
        rule(r#"insert="last""#, "z"),
        ["r1 Merge /ex-dev:regle[nom='z'] @last"]
    );
    assert_eq!(
        rule(r#"insert="before" value="b""#, "z"),
        ["r1 Merge /ex-dev:regle[nom='z'] @before regle[nom='b']"]
    );
    assert_eq!(
        rule(r#"insert="after" value="b""#, "z"),
        ["r1 Merge /ex-dev:regle[nom='z'] @after regle[nom='b']"]
    );
    // Without a guard, an already well-placed entry is still replaced.
    assert_eq!(
        rule(r#"insert="first""#, "a"),
        ["r1 Merge /ex-dev:regle[nom='a'] @first"]
    );
    // Literal guard: `a` is before `b` (satisfied, no move); `c` is not.
    assert_eq!(
        rule(r#"insert="first" guard="b""#, "a"),
        ["r1 Merge /ex-dev:regle[nom='a']"]
    );
    assert_eq!(
        rule(r#"insert="first" guard="b""#, "c"),
        ["r1 Merge /ex-dev:regle[nom='c'] @first"]
    );
    // Guard absent from the config: constraint not satisfied.
    assert_eq!(
        rule(r#"insert="first" guard="zz""#, "a"),
        ["r1 Merge /ex-dev:regle[nom='a'] @first"]
    );
    // last: after the guard.
    assert_eq!(
        rule(r#"insert="last" guard="a""#, "c"),
        ["r1 Merge /ex-dev:regle[nom='c']"]
    );
    assert_eq!(
        rule(r#"insert="last" guard="b""#, "a"),
        ["r1 Merge /ex-dev:regle[nom='a'] @last"]
    );
    // after: after `value` and before the guard; before: after the guard and before `value`.
    assert_eq!(
        rule(r#"insert="after" value="a" guard="c""#, "b"),
        ["r1 Merge /ex-dev:regle[nom='b']"]
    );
    assert_eq!(
        rule(r#"insert="before" value="c" guard="a""#, "b"),
        ["r1 Merge /ex-dev:regle[nom='b']"]
    );
    assert_eq!(
        rule(r#"insert="after" value="c" guard="c""#, "b"),
        ["r1 Merge /ex-dev:regle[nom='b'] @after regle[nom='c']"]
    );
    // Guard given by an expression (variable `G` = b).
    assert_eq!(
        rule(r#"insert="first" guard="{$G}""#, "a"),
        ["r1 Merge /ex-dev:regle[nom='a']"]
    );
    // Guard designating two nodes (a, c): only the first counts; `b` is not before `a`.
    assert_eq!(
        rule(r#"insert="first" guard="{/dns}""#, "b"),
        ["r1 Merge /ex-dev:regle[nom='b'] @first"]
    );

    // Leaf-list `ordered-by user`.
    let server = |attributes: &str| -> Vec<String> {
        let l = [format!(
            r#"<serveur xmlns="urn:ex314:dev" {attributes}>s9</serveur>"#
        )];
        let d = view(&[]);
        let t = read_on(&refs(&l));
        summary(&success(launch(&t, &d, Some(&existing_entry), &[])))
    };
    assert_eq!(
        server(r#"insert="first""#),
        ["r1 Merge /ex-dev:serveur[.='s9'] = s9 @first"]
    );
    assert_eq!(
        server(r#"insert="after" value="s2""#),
        ["r1 Merge /ex-dev:serveur[.='s9'] = s9 @after serveur[.='s2']"]
    );

    // `insert` on a list that is not `ordered-by user`: refused.
    let e = error(render(
        &[
            r#"<interface xmlns="urn:ex314:dev" insert="first">"#,
            "<name>eth0</name>",
            "</interface>",
        ],
        &[],
    ));
    assert!(
        matches!(&e, TemplateError::InvalidAttribute { name, .. } if name == "insert"),
        "InvalidAttribute expected : {e:?}"
    );
}

// exigence: NSO-TEMPLATE-FONCTION-03, NSO-TEMPLATE-FONCTION-04
#[test]
fn nso_functions_sort_by_compare_max_min() {
    let mut names: Vec<&str> = nso_functions().iter().map(|(n, _)| *n).collect();
    names.sort_unstable();
    assert_eq!(names, ["compare", "max", "min", "sort-by"]);

    let params = [
        ("/chiffre[.='30']", "30"),
        ("/chiffre[.='5']", "5"),
        ("/chiffre[.='100']", "100"),
        ("/mot[.='pomme']", "pomme"),
        ("/mot[.='abricot']", "abricot"),
        ("/ep[id='a']/ifnom", "zeta"),
        ("/ep[id='b']/ifnom", "alpha"),
        ("/ep[id='c']/ifnom", "mid"),
        ("/ep[id='d']/ifnom", "alpha"),
    ];
    let case: [(&str, &str, &str); 13] = [
        ("a", "max(/chiffre)", "100"),
        ("b", "min(/chiffre)", "5"),
        ("c", "max(/facultatif)", "NaN"),
        ("d", "max(/mot)", "NaN"),
        ("e", "compare(2, 2)", "0"),
        ("f", "compare(3, 2)", "1"),
        // NSO: two constants are compared with string-compare ('9' > '11' as strings).
        ("g", "compare('9', '11')", "1"),
        ("h", "compare('b', 'a')", "1"),
        ("i", "compare('abc', 'abd')", "-1"),
        // ascending and stable: among the two `alpha`, `b` precedes `d` in the document.
        ("j", "string(sort-by(/ep/id, '../ifnom'))", "b"),
        ("k", "string(sort-by(/ep/ifnom, '.'))", "alpha"),
        ("l", "count(sort-by(/ep, 'ifnom'))", "4"),
        ("m", "count(sort-by(/facultatif, '.'))", "0"),
    ];
    let mut lines: Vec<String> = Vec::new();
    let mut expected: Vec<String> = Vec::new();
    for (label, expression, outcome) in case {
        lines.push(format!("{DNS}{{concat('{label}=', {expression})}}</dns>"));
        expected.push(format!("{label}={outcome}"));
    }
    let e = success(render(&refs(&lines), &params));
    assert_eq!(texts(&e), expected);

    // Wrong arity.
    let e = error(render(
        &[
            IF,
            "<name>eth0</name>",
            "<description>{max()}</description>",
            "</interface>",
        ],
        &params,
    ));
    match e {
        TemplateError::ExpressionXPath { position, error } => {
            assert_eq!(position, pos(8, 14));
            assert!(matches!(*error, XPathError::Type { .. }));
        }
        other => panic!("ExpressionXPath expected : {other:?}"),
    }
}

// exigence: NSO-TEMPLATE-FONCTION-01, NSO-TEMPLATE-FONCTION-02, NSO-TEMPLATE-FONCTION-03, NSO-TEMPLATE-FONCTION-05
#[test]
fn standard_functions_in_template() {
    let params = [
        ("/nom", "central"),
        ("/mtu", "1450"),
        ("/adresse", "10.0.0.1/24"),
        ("/cible", "b"),
        ("/chiffre[.='30']", "30"),
        ("/chiffre[.='5']", "5"),
        ("/chiffre[.='100']", "100"),
        ("/ep[id='a']/ifnom", "zeta"),
        ("/ep[id='b']/ifnom", "alpha"),
        ("/ep[id='c']/ifnom", "mid"),
    ];
    let case: [(&str, &str, &str); 13] = [
        ("a", "count(/chiffre)", "3"),
        ("b", "sum(/chiffre)", "135"),
        ("c", "current()/nom", "central"),
        ("d", "deref(/cible)/../ifnom", "alpha"),
        ("e", "/ep[position() = last()]/id", "c"),
        ("f", "not(/facultatif)", "true"),
        ("g", "string(1.5)", "1.5"),
        ("h", "number('12')", "12"),
        ("i", "boolean(/mtu)", "true"),
        ("j", "boolean('')", "false"),
        ("k", "concat('a', /nom, 'z')", "acentralz"),
        ("l", "contains(/nom, 'ent')", "true"),
        ("m", "substring-before(/adresse, '/')", "10.0.0.1"),
    ];
    let mut lines: Vec<String> = Vec::new();
    let mut expected: Vec<String> = Vec::new();
    for (label, expression, outcome) in case {
        lines.push(format!("{DNS}{{concat('{label}=', {expression})}}</dns>"));
        expected.push(format!("{label}={outcome}"));
    }
    let e = success(render(&refs(&lines), &params));
    assert_eq!(texts(&e), expected);
}

// exigence: NSO-TEMPLATE-NAMESPACE-01, NSO-TEMPLATE-NAMESPACE-02, NSO-SERVICE-MULTI-03
#[test]
fn namespace_ignored_or_unknown() {
    // `example-dev2` is known only to r2: ignored for r1, applied to r2.
    let d = view(&[]);
    let t = read_doc(&[
        ROOT,
        DEVICES,
        "<device>",
        "<name>r1</name>",
        "<config>",
        r#"<extra xmlns="urn:ex314:dev2"><valeur>v</valeur></extra>"#,
        r#"<interface xmlns="urn:ex314:dev"><name>eth0</name></interface>"#,
        "</config>",
        "</device>",
        "<device>",
        "<name>r2</name>",
        "<config>",
        r#"<extra xmlns="urn:ex314:dev2"><valeur>v</valeur></extra>"#,
        "</config>",
        "</device>",
        "</devices>",
        END,
    ]);
    let e = success(launch(&t, &d, None, &[]));
    assert_eq!(
        summary(&e),
        [
            "r1 Merge /ex-dev:interface[name='eth0']",
            "r2 Merge /ex-dev2:extra/valeur = v",
        ]
    );

    // Namespace known to no device: refused before any effect, even in an untaken branch.
    let e = error(render(
        &[
            r#"<interface xmlns="urn:ex314:dev"><name>eth0</name></interface>"#,
            "<?if {not(true())}?>",
            r#"<inconnu xmlns="urn:ex314:rien"><x>1</x></inconnu>"#,
            "<?end?>",
        ],
        &[],
    ));
    match e {
        TemplateError::UnknownNamespace { position, space } => {
            assert_eq!(position, pos(8, 1));
            assert_eq!(space, "urn:ex314:rien");
        }
        other => panic!("UnknownNamespace expected : {other:?}"),
    }
}

// exigence: NSO-TEMPLATE-OPERATION-05, NSO-SERVICE-MULTI-03
#[test]
fn unknown_device_and_no_create() {
    let body = |opening: &'static str| {
        doc(&[
            ROOT,
            DEVICES,
            opening,
            "<name>zz9</name>",
            "<config>",
            r#"<interface xmlns="urn:ex314:dev"><name>eth0</name></interface>"#,
            "</config>",
            "</device>",
            "</devices>",
            END,
        ])
    };
    let d = view(&[]);
    let e = error(launch(&read("t.xml", &body("<device>")), &d, None, &[]));
    assert!(
        matches!(&e, TemplateError::UnknownDevice { position, device }
            if position == &pos(3, 1) && device == "zz9"),
        "UnknownDevice expected : {e:?}"
    );
    let e = success(launch(
        &read("t.xml", &body(r#"<device tags="nocreate">"#)),
        &d,
        None,
        &[],
    ));
    assert!(e.is_empty());
}

// exigence: NSO-TEMPLATE-NAMESPACE-02, BRIEF-TEST-1
#[test]
fn nodes_out_of_config_or_schema() {
    let d = view(&[]);
    let case: [(&[&str], u32); 3] = [
        // A top-level element other than `devices`.
        (&[ROOT, r#"<autre xmlns="urn:ex314:dev"/>"#, END], 2),
        // A child of `devices` other than `device`.
        (&[ROOT, DEVICES, "<autre/>", "</devices>", END], 3),
        // A child of `device` other than `name` and `config`, in a branch that would not be taken.
        (
            &[
                ROOT,
                DEVICES,
                "<device>",
                "<name>r1</name>",
                "<?if {not(true())}?>",
                "<extra/>",
                "<?end?>",
                "<config/>",
                "</device>",
                "</devices>",
                END,
            ],
            6,
        ),
    ];
    for (lines, ligne_attendue) in case {
        let e = error(launch(&read_doc(lines), &d, None, &[]));
        assert!(
            matches!(&e, TemplateError::NodeUnknown { position, .. }
                if position == &pos(ligne_attendue, 1)),
            "UnknownNode expected at line {ligne_attendue} : {e:?}"
        );
    }
    // A node absent from the device schema.
    let e = error(render(
        &[
            IF,
            "<name>eth0</name>",
            "<inexistant>1</inexistant>",
            "</interface>",
        ],
        &[],
    ));
    match e {
        TemplateError::NodeUnknown { position, path } => {
            assert_eq!(position, pos(8, 1));
            assert!(path.contains("inexistant"), "{path}");
        }
        other => panic!("UnknownNode expected : {other:?}"),
    }
}

// exigence: NSO-TEMPLATE-SI-05
#[test]
fn if_ned_id_unsupported() {
    let e = error(render(
        &[
            r#"<interface xmlns="urn:ex314:dev"><name>eth0</name></interface>"#,
            "<?if-ned-id ex-dev:alpha?>",
            r#"<interface xmlns="urn:ex314:dev"><name>eth1</name></interface>"#,
            "<?end?>",
        ],
        &[],
    ));
    assert!(
        matches!(&e, TemplateError::InstructionNotSupported { position, name }
            if position == &pos(7, 1) && name == "if-ned-id"),
        "UnsupportedInstruction expected : {e:?}"
    );
    let e = error(render(
        &[
            "<?if-ned-id-match ^ex.*?>",
            r#"<interface xmlns="urn:ex314:dev"><name>eth1</name></interface>"#,
            "<?end?>",
        ],
        &[],
    ));
    assert!(
        matches!(&e, TemplateError::InstructionNotSupported { name, .. } if name == "if-ned-id-match"),
        "UnsupportedInstruction expected : {e:?}"
    );
}

// exigence: NSO-TEMPLATE-SI-05, BRIEF-TEST-1
#[test]
fn cbtype_unsupported() {
    let d = view(&[]);
    let t = read_doc(&[
        r#"<config-template xmlns="http://tail-f.com/ns/config/1.0" cbtype="pre-modification">"#,
        END,
    ]);
    let e = error(launch(&t, &d, None, &[]));
    assert!(
        matches!(&e, TemplateError::InstructionNotSupported { name, .. } if name == "cbtype"),
        "UnsupportedInstruction expected : {e:?}"
    );
}

// exigence: RFC7950-6.4-MUST-2, RFC7950-6.4-MUST-3
#[test]
fn xpath_template_errors() {
    let evaluate = |expression: &str| {
        let value = format!("<description>{{{expression}}}</description>");
        error(render(
            &[IF, "<name>eth0</name>", value.as_str(), "</interface>"],
            &[],
        ))
    };
    // Syntax.
    match evaluate("/a/") {
        TemplateError::ExpressionXPath { position, error } => {
            assert_eq!(position, pos(8, 14));
            assert!(matches!(*error, XPathError::Syntax { .. }));
        }
        other => panic!("ExpressionXPath expected : {other:?}"),
    }
    // Unknown prefix.
    match evaluate("x:a") {
        TemplateError::ExpressionXPath { position, error } => {
            assert_eq!(position, pos(8, 14));
            assert!(
                matches!(&*error, XPathError::UnknownPrefix { path_prefix } if path_prefix == "x"),
                "{error:?}"
            );
        }
        other => panic!("ExpressionXPath expected : {other:?}"),
    }
    // Absent variable: the proper error of `TemplateError`.
    let e = evaluate("$absente");
    assert!(
        matches!(&e, TemplateError::AbsentVariable { position, name }
            if position == &pos(8, 14) && name == "absente"),
        "AbsentVariable expected : {e:?}"
    );
    // Type incompatible.
    match evaluate("count(1)") {
        TemplateError::ExpressionXPath { position, error } => {
            assert_eq!(position, pos(8, 14));
            assert!(matches!(*error, XPathError::Type { .. }));
        }
        other => panic!("ExpressionXPath expected : {other:?}"),
    }
}

// exigence: NSO-TEMPLATE-DEBUG-01, BRIEF-TRACE-1
#[test]
fn trace_debug_template() {
    let d = view(&[("/nom", "central"), ("/mtu", "1500")]);
    let t = read_on(&[
        IF,
        "<name>eth0</name>",
        "<description>{string(/nom)}</description>",
        "<mtu>{/mtu}</mtu>",
        "</interface>",
    ]);
    let context = TemplateContext::new(&d, instance(&d), fleet()).with_trace(true);
    let with = success(t.apply(&context));
    let trace = with.trace();
    assert_eq!(trace.len(), 2);
    assert_eq!(trace[0].position, pos(8, 14));
    assert_eq!(trace[0].expression, "string(/nom)");
    assert_eq!(trace[0].outcome, "central");
    assert_eq!(trace[0].context_node, instance(&d));
    assert_eq!(trace[0].operation, Some(OperationTemplate::Merge));
    assert_eq!(trace[1].position, pos(9, 6));
    assert_eq!(trace[1].expression, "/mtu");
    assert_eq!(trace[1].outcome, "/ex-svc:serv[name='s1']/mtu");
    assert_eq!(trace[1].context_node, instance(&d));
    assert_eq!(trace[1].operation, Some(OperationTemplate::Merge));

    // Without trace: empty, and the same effects.
    let without = success(launch(&t, &d, None, &[]));
    assert!(without.trace().is_empty());
    assert_eq!(without.effects(), with.effects());
}

// exigence: NSO-TEMPLATE-BOUCLE-01, BRIEF-TEST-1
#[test]
fn limits_depth_and_iterations() {
    let limits = |depth, iterations, effects| TemplateLimits {
        depth,
        iterations,
        effects,
    };
    let apply = |t: &Template, d: &DataTree, l: TemplateLimits| {
        let c = TemplateContext::new(d, instance(d), fleet()).with_limits(l);
        t.apply(&c)
    };

    // foreach over 10 elements.
    let mut params: Vec<(String, String)> = Vec::new();
    for i in 0..10 {
        params.push((format!("/ep[id='e{i}']/ifnom"), format!("n{i}")));
    }
    let p: Vec<(&str, &str)> = params
        .iter()
        .map(|(a, b)| (a.as_str(), b.as_str()))
        .collect();
    let d = view(&p);
    let t = read_on(&[
        FOREACH_EP,
        r#"<dns xmlns="urn:ex314:dev">{id}</dns>"#,
        "<?end?>",
    ]);
    let e = error(apply(&t, &d, limits(64, 5, 1_000)));
    assert!(
        matches!(&e, TemplateError::LimitExceeded { limit, .. } if *limit == TemplateLimit::Iterations),
        "{e:?}"
    );
    let e = success(apply(&t, &d, limits(64, 10, 1_000)));
    assert_eq!(e.effects().len(), 10);

    // foreach (3 rounds) containing a for (3 rounds): 12 rounds in total.
    let d = view(&[
        ("/ep[id='a']/ifnom", "x"),
        ("/ep[id='b']/ifnom", "y"),
        ("/ep[id='c']/ifnom", "z"),
    ]);
    let t = read_on(&[
        FOREACH_EP,
        "<?for i=0; {$i < 3}; i={$i + 1}?>",
        r#"<dns xmlns="urn:ex314:dev">{id}-{$i}</dns>"#,
        "<?end?>",
        "<?end?>",
    ]);
    let e = success(apply(&t, &d, limits(64, 12, 1_000)));
    assert_eq!(e.effects().len(), 9);
    let e = error(apply(&t, &d, limits(64, 11, 1_000)));
    assert!(
        matches!(&e, TemplateError::LimitExceeded { limit, .. } if *limit == TemplateLimit::Iterations),
        "{e:?}"
    );

    // Depth and number of effects.
    let d = view(&[]);
    let t = read_on(&bfd_refs());
    let e = error(apply(&t, &d, limits(1, 100, 1_000)));
    assert!(
        matches!(&e, TemplateError::LimitExceeded { limit, .. } if *limit == TemplateLimit::Depth),
        "{e:?}"
    );
    let e = error(apply(&t, &d, limits(64, 100, 3)));
    assert!(
        matches!(&e, TemplateError::LimitExceeded { limit, .. } if *limit == TemplateLimit::Effects),
        "{e:?}"
    );
    let e = success(apply(&t, &d, limits(64, 100, 5)));
    assert_eq!(e.effects().len(), 5);
}

/// Template `bfd` without attribute (5 effects), as `&str`.
fn bfd_refs() -> Vec<&'static str> {
    vec![
        r#"<bfd xmlns="urn:ex314:dev">"#,
        "<delai>200</delai>",
        "<mode>m</mode>",
        "<reglage>",
        "<pas>6</pas>",
        "</reglage>",
        "</bfd>",
    ]
}

// ---------------------------------------------------------------------------------------------
// Properties
// ---------------------------------------------------------------------------------------------

/// Entries `ep` generated: id -> (interface name, mtu).
fn eps_strategy() -> impl Strategy<Value = BTreeMap<String, (String, u16)>> {
    prop::collection::btree_map("[a-z]{1,3}", ("[a-z]{1,5}", 1u16..60000), 0..=12)
}

/// The entries as a list (order of ids).
fn as_vec(m: &BTreeMap<String, (String, u16)>) -> Vec<(String, String, u16)> {
    m.iter()
        .map(|(id, (name, mtu))| (id.clone(), name.clone(), *mtu))
        .collect()
}

/// Data view with the entries `ep` inserted in the given order.
fn data_eps(eps: &[(String, String, u16)]) -> DataTree {
    let mut d = view(&[]);
    for (id, name, mtu) in eps {
        set(&mut d, &format!("{S1}/ep[id='{id}']/ifnom"), name);
        set(&mut d, &format!("{S1}/ep[id='{id}']/mtu"), &mtu.to_string());
    }
    d
}

/// Applies a body; the error is returned as text for `proptest`.
fn effects_of(
    body: &[&str],
    d: &DataTree,
    variables: &[(&str, &str)],
) -> Result<Vec<DeviceEffect>, TestCaseError> {
    match launch(&read_on(body), d, None, variables) {
        Ok(e) => Ok(e.effects().to_vec()),
        Err(e) => Err(TestCaseError::fail(format!("{e:?}"))),
    }
}

/// Four templates of different shape for determinism.
const MODELS: [&[&str]; 4] = [
    &BODY_EP,
    &[
        FOREACH_EP,
        IF,
        "<name>{ifnom}</name>",
        "<?if {mtu > 1500}?>",
        "<description>large</description>",
        "<?else?>",
        "<description>small</description>",
        "<?end?>",
        "</interface>",
        "<?end?>",
    ],
    &[
        "<?for i=0; {$i < count(/ep)}; i={$i + 1}?>",
        r#"<dns xmlns="urn:ex314:dev">n{$i}</dns>"#,
        "<?end?>",
    ],
    &[
        FOREACH_EP,
        "<?set v = {id}-{mtu}?>",
        r#"<dns xmlns="urn:ex314:dev">{$v}</dns>"#,
        "<?end?>",
    ],
];

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, failure_persistence: None, ..ProptestConfig::default() })]

    // exigence: BRIEF-TEST-2, NSO-TEMPLATE-VALEUR-02
    #[test]
    fn prop_determinisme_evaluation(eps in eps_strategy(), model in 0usize..4) {
        let d = data_eps(&as_vec(&eps));
        let t = read_on(MODELS[model]);
        let first_one = launch(&t, &d, None, &[]);
        let second = launch(&t, &d, None, &[]);
        prop_assert!(first_one.is_ok(), "{first_one:?}");
        prop_assert_eq!(first_one, second);
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, failure_persistence: None, ..ProptestConfig::default() })]

    // exigence: BRIEF-TEST-2, NSO-TEMPLATE-BOUCLE-01
    #[test]
    fn prop_foreach_equivalence_iteration(eps in eps_strategy()) {
        let order = as_vec(&eps);
        let d = data_eps(&order);
        let global = effects_of(&BODY_EP, &d, &[])?;
        let mut units: Vec<DeviceEffect> = Vec::new();
        for (id, _, _) in &order {
            let foreach = format!("<?foreach {{/ep[id='{id}']}}?>");
            let body = [foreach.as_str(), IF, "<name>{ifnom}</name>", "<mtu>{mtu}</mtu>", "</interface>", "<?end?>"];
            units.extend(effects_of(&body, &d, &[])?);
        }
        prop_assert_eq!(global, units);
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, failure_persistence: None, ..ProptestConfig::default() })]

    // exigence: BRIEF-TEST-2, NSO-TEMPLATE-VALEUR-08
    #[test]
    fn prop_ensemble_vide_neutre(eps in eps_strategy(), variant in 0usize..4) {
        let d = data_eps(&as_vec(&eps));
        let empty = [("V", "")];
        let base = effects_of(&BODY_EP, &d, &empty)?;
        let modified: Vec<&str> = match variant {
            0 => vec![FOREACH_EP, IF, "<name>{ifnom}</name>", "<mtu>{mtu}</mtu>", "<description>{/facultatif}</description>", "</interface>", "<?end?>"],
            1 => vec![FOREACH_EP, IF, "<name>{ifnom}</name>", "<mtu>{mtu}</mtu>", "</interface>", "<?end?>", "<?if {/facultatif}?>", r#"<dns xmlns="urn:ex314:dev">zz</dns>"#, "<?end?>"],
            2 => vec![FOREACH_EP, IF, "<name>{ifnom}</name>", "<mtu>{mtu}</mtu>", "</interface>", "<?end?>", "<?foreach {/ep[id='0']}?>", r#"<dns xmlns="urn:ex314:dev">yy</dns>"#, "<?end?>"],
            _ => vec![FOREACH_EP, IF, "<name>{ifnom}</name>", "<mtu>{mtu}</mtu>", "<description>{$V}</description>", "</interface>", "<?end?>"],
        };
        let with = effects_of(&modified, &d, &empty)?;
        prop_assert_eq!(base, with);
    }
}

/// List of entries `ep`: (id, interface name, mtu).
type EpsList = Vec<(String, String, u16)>;

/// Entries `ep` and the same list in another insertion order.
fn eps_and_mix() -> impl Strategy<Value = (EpsList, EpsList)> {
    eps_strategy().prop_flat_map(|m| {
        let v = as_vec(&m);
        (Just(v.clone()), Just(v).prop_shuffle())
    })
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, failure_persistence: None, ..ProptestConfig::default() })]

    // exigence: BRIEF-TEST-2, NSO-TEMPLATE-BOUCLE-01
    #[test]
    fn prop_ordre_des_effets_stable((sorted_list, mixed) in eps_and_mix()) {
        let a = effects_of(&BODY_EP, &data_eps(&sorted_list), &[])?;
        let b = effects_of(&BODY_EP, &data_eps(&mixed), &[])?;
        prop_assert_eq!(&a, &b);
        // The order is that of the document: the ids increase, whatever the insertion order.
        let mut expected: Vec<String> = Vec::new();
        for (_, name, mtu) in &sorted_list {
            expected.push(format!("r1 Merge /ex-dev:interface[name='{name}']"));
            expected.push(format!("r1 Merge /ex-dev:interface[name='{name}']/mtu = {mtu}"));
        }
        let obtained: Vec<String> = a.iter().filter(|x| !is_key(&x.path)).map(line).collect();
        prop_assert_eq!(obtained, expected);
    }
}

// exigence: NSO-TEMPLATE-CONTEXTE-06, NSO-TEMPLATE-OPERATION-06
#[test]
fn list_key_without_own_effect() {
    // No filtering: a key leaf never has an effect of its own (contract §3.6), neither static nor given
    // by a set of several elements.
    let params = [
        ("/ep[id='a']/ifnom", "ifa"),
        ("/ep[id='a']/mtu", "1400"),
        ("/ep[id='b']/ifnom", "ifb"),
        ("/ep[id='b']/mtu", "9000"),
    ];
    let e = success(render(
        &[
            IF,
            "<name>{/ep/ifnom}</name>",
            "<mtu>{mtu}</mtu>",
            "</interface>",
        ],
        &params,
    ));
    let lines: Vec<String> = e.effects().iter().map(line).collect();
    assert_eq!(
        lines,
        [
            "r1 Merge /ex-dev:interface[name='ifa']",
            "r1 Merge /ex-dev:interface[name='ifa']/mtu = 1400",
            "r1 Merge /ex-dev:interface[name='ifb']",
            "r1 Merge /ex-dev:interface[name='ifb']/mtu = 9000",
        ]
    );
    let e = success(render(
        &[IF, "<name>eth0</name>", "<mtu>1500</mtu>", "</interface>"],
        &[],
    ));
    let lines: Vec<String> = e.effects().iter().map(line).collect();
    assert_eq!(
        lines,
        [
            "r1 Merge /ex-dev:interface[name='eth0']",
            "r1 Merge /ex-dev:interface[name='eth0']/mtu = 1500",
        ]
    );
    // Multi-key lists: no effect for `group` nor `seq`.
    let e = success(render(
        &[
            r#"<acl xmlns="urn:ex314:dev">"#,
            "<groupe>g1</groupe>",
            "<seq>10</seq>",
            "<texte>t</texte>",
            "</acl>",
        ],
        &[],
    ));
    let lines: Vec<String> = e.effects().iter().map(line).collect();
    assert_eq!(
        lines,
        [
            "r1 Merge /ex-dev:acl[groupe='g1'][seq='10']",
            "r1 Merge /ex-dev:acl[groupe='g1'][seq='10']/texte = t",
        ]
    );
}

/// Wide bound of the cost test (test build): a linear code passes, a quadratic one does not.
const COST_BOUND: std::time::Duration = std::time::Duration::from_secs(10);

// exigence: BRIEF-PERF-4, BRIEF-TEST-1
#[test]
fn cost_foreach_20000_turns_with_create() {
    let mut d = view(&[]);
    for i in 0..20_000 {
        set(&mut d, &format!("{S1}/ep[id='e{i:05}']/ifnom"), "x");
    }
    let t = read_on(&[
        FOREACH_EP,
        r#"<interface xmlns="urn:ex314:dev" tags="create">"#,
        "<name>{id}</name>",
        "</interface>",
        "<?end?>",
    ]);
    let start = std::time::Instant::now();
    let e = success(launch(&t, &d, None, &[]));
    let duration = start.elapsed();
    assert_eq!(e.effects().len(), 20_000);
    assert!(duration < COST_BOUND, "too slow: {duration:?}");
}

// exigence: BRIEF-PERF-4, BRIEF-TEST-1
#[test]
fn template_cost_20000_elements() {
    let mut lines: Vec<String> = Vec::new();
    for i in 0..20_000 {
        lines.push(format!(r#"<dns xmlns="urn:ex314:dev">v{i}</dns>"#));
    }
    let source = on("r1", &refs(&lines));
    let d = view(&[]);
    let start = std::time::Instant::now();
    let t = read("t.xml", &source);
    let e = success(launch(&t, &d, None, &[]));
    let duration = start.elapsed();
    assert_eq!(e.effects().len(), 20_000);
    assert!(duration < COST_BOUND, "too slow: {duration:?}");
}
