//! Acceptance tests (WP210T): XPath 1.0 evaluation on the data tree (`nos_data::xpath`).
//!
//! The properties are in `prop_xpath.rs`. The YANG modules are invented and written here: `example-xp`
//! (prefix `xp`, the interfaces module) and `example-yp` (prefix `yp`, which also has a container
//! `interfaces`: it serves the prefix and unprefixed-name cases).
//!
//! Deviations from the WP210T spec, resolved in favor of the WP201 contract (`WP201-contrat-j2-data.md`):
//! - an unprefixed name belongs to the module of the **current node** (`current()`), not to the module of the
//!   table `Prefixes`;
//! - `deref()`, `enum-value()`, `bit-is-set()` on another type: empty set, `NaN`, `false`;
//! - `name()` is `module:name`, `local-name()` the name, `namespace-uri()` the namespace;
//! - the axes `following` and `preceding` are meaningful in the data tree; only `attribute` and
//!   `namespace` return the empty set;
//! - the `xpath_set_limit` tree has 3,000 entries (9,000 nodes), not 20,000: the limit of
//!   100 is exceeded in the same way and the test stays fast under the `dev` profile.
//!
//! Standard tree data (`tree_standard`), entries inserted out of order:
//! `eth0` (mtu 1500, enabled true, kind ethernet, tags a and b, mode up, flags `a`, ref `eth1`,
//! target `eth1`), `eth1` (mtu 9000, enabled false, kind gigabit, tag c, mode down, flags `a b`, ref
//! `zz`, target `nope`) and `lo` (mtu 500). Document order: `eth0`, `eth1`, `lo` (keys).

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use nos_data::tree::DataTree;
use nos_data::path::DataPath;
use nos_data::errors::{XPathError, XPathLimit};
use nos_data::xpath::{
    XPathContext, Expression, XPathFunction, XPathLimits, Prefixes, XPathValue,
};
use nos_yang::context::{ContextBuilder, YangContext, FormatSource};

const EXAMPLE_XP: &str = r#"
module ex-xp {
  yang-version 1.1; namespace "urn:example:xp"; prefix xp;
  identity lien;
  identity ethernet { base lien; }
  identity gigabit { base ethernet; }
  container interfaces {
    list interface {
      key name;
      leaf name { type string; }
      leaf mtu { type uint16; }
      leaf enabled { type boolean; }
      leaf kind { type identityref { base lien; } }
      leaf address { type string; }
      leaf desc { type string; }
      leaf ref { type leafref { path "/xp:interfaces/xp:interface/xp:name"; } }
      leaf-list tag { type string; }
      leaf mode { type enumeration { enum up { value 1; } enum down { value 2; } } }
      leaf flags { type bits { bit a { position 0; } bit b { position 1; } } }
      leaf cible { type instance-identifier { require-instance false; } }
      leaf vitesse { type union { type uint8; type enumeration { enum auto; } } }
      leaf bouclee { type empty; }
    }
  }
  container vide { leaf v { type string; } }
}
"#;

const EXAMPLE_YP: &str = r#"
module ex-yp {
  yang-version 1.1; namespace "urn:example:yp"; prefix yp;
  import ex-xp { prefix xp; }
  identity rapide { base xp:gigabit; }
  container interfaces {
    leaf z { type string; }
    list interface { key name; leaf name { type string; } }
  }
}
"#;

fn succeeded<T, E: std::fmt::Debug>(r: Result<T, E>, what: &str) -> T {
    match r {
        Ok(v) => v,
        Err(e) => panic!("{what} : {e:?}"),
    }
}

fn schema() -> Arc<YangContext> {
    static C: OnceLock<Arc<YangContext>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| {
        let mut b = ContextBuilder::new();
        for m in [EXAMPLE_XP, EXAMPLE_YP] {
            b = succeeded(
                b.add_module_text(m, FormatSource::Yang),
                "module de test",
            );
        }
        Arc::new(succeeded(b.compile(), "compilation du schéma de test"))
    }))
}

/// Normalized path from a text path (`""` and `"/"`: the root).
fn norm(a: &DataTree, text: &str) -> DataPath {
    if text.is_empty() || text == "/" {
        return DataPath::root();
    }
    let raw = succeeded(DataPath::parse(text), text);
    succeeded(raw.resolve(a.schema()), text).0
}

fn txt(a: &mut DataTree, path: &str, text: &str) {
    succeeded(a.define_text(&norm(a, path), text), path);
}

fn created(a: &mut DataTree, path: &str) {
    succeeded(a.create(&norm(a, path)), path);
}

/// Normalized text path of entry `name` of `interface`.
fn e(name: &str) -> String {
    format!("/ex-xp:interfaces/interface[name='{name}']")
}

fn fill_entry(a: &mut DataTree, name: &str) {
    let base = e(name);
    match name {
        "eth0" => {
            txt(a, &format!("{base}/mtu"), "1500");
            txt(a, &format!("{base}/enabled"), "true");
            txt(a, &format!("{base}/kind"), "ex-xp:ethernet");
            txt(a, &format!("{base}/address"), "10.0.0.1/24");
            txt(a, &format!("{base}/desc"), "café €uro");
            txt(a, &format!("{base}/ref"), "eth1");
            txt(a, &format!("{base}/tag[.='a']"), "a");
            txt(a, &format!("{base}/tag[.='b']"), "b");
            txt(a, &format!("{base}/mode"), "up");
            txt(a, &format!("{base}/flags"), "a");
            txt(a, &format!("{base}/cible"), &e("eth1"));
            txt(a, &format!("{base}/vitesse"), "auto");
            created(a, &format!("{base}/bouclee"));
        }
        "eth1" => {
            txt(a, &format!("{base}/mtu"), "9000");
            txt(a, &format!("{base}/enabled"), "false");
            txt(a, &format!("{base}/kind"), "ex-xp:gigabit");
            txt(a, &format!("{base}/address"), "192.168.1.1/16");
            txt(a, &format!("{base}/ref"), "zz");
            txt(a, &format!("{base}/tag[.='c']"), "c");
            txt(a, &format!("{base}/mode"), "down");
            txt(a, &format!("{base}/flags"), "a b");
            txt(a, &format!("{base}/cible"), &e("nope"));
            txt(a, &format!("{base}/vitesse"), "100");
        }
        _ => {
            txt(a, &format!("{base}/mtu"), "500");
            txt(a, &format!("{base}/desc"), "boucle");
        }
    }
}

/// Standard tree; `order` is the insertion order of the three entries.
fn tree_order(order: &[&str]) -> DataTree {
    let mut a = DataTree::new(schema());
    for name in order {
        fill_entry(&mut a, name);
    }
    txt(&mut a, "/ex-yp:interfaces/z", "zed");
    created(&mut a, "/ex-yp:interfaces/interface[name='y1']");
    a
}

fn tree_standard() -> DataTree {
    tree_order(&["lo", "eth1", "eth0"])
}

fn prefixes() -> Prefixes {
    Prefixes::new()
        .with("xp", "ex-xp")
        .with("yp", "ex-yp")
        .with_current_module("ex-xp")
}

fn parse(text: &str) -> Result<Expression, XPathError> {
    Expression::parse(text, &prefixes())
}

/// Context whose current node is `at` (text path; `""`: the root).
fn ctx<'a>(a: &'a DataTree, at: &str) -> XPathContext<'a> {
    XPathContext::new(a, &norm(a, at))
}

fn evaluate(c: &XPathContext<'_>, text: &str) -> Result<XPathValue, XPathError> {
    parse(text)?.evaluate(c)
}

fn value(c: &XPathContext<'_>, text: &str) -> XPathValue {
    succeeded(evaluate(c, text), text)
}

/// Paths (text form) of the node set returned by `text`.
fn nodes(c: &XPathContext<'_>, text: &str) -> Vec<String> {
    match value(c, text) {
        XPathValue::Nodes(n) => n.iter().map(ToString::to_string).collect(),
        other => panic!("{text} : ensemble de nœuds attendu, reçu {other:?}"),
    }
}

fn chain(c: &XPathContext<'_>, text: &str) -> String {
    match value(c, text) {
        XPathValue::Chain(s) => s,
        other => panic!("{text} : chaîne attendue, reçu {other:?}"),
    }
}

fn count(c: &XPathContext<'_>, text: &str) -> f64 {
    match value(c, text) {
        XPathValue::Count(n) => n,
        other => panic!("{text} : nombre attendu, reçu {other:?}"),
    }
}

fn boolean(c: &XPathContext<'_>, text: &str) -> bool {
    match value(c, text) {
        XPathValue::Boolean(b) => b,
        other => panic!("{text} : booléen attendu, reçu {other:?}"),
    }
}

/// The error from parsing or, failing that, from evaluating `text`.
fn error(c: &XPathContext<'_>, text: &str) -> XPathError {
    match parse(text) {
        Err(e) => e,
        Ok(x) => match x.evaluate(c) {
            Err(e) => e,
            Ok(v) => panic!("{text} : erreur attendue, reçu {v:?}"),
        },
    }
}

fn names(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| (*s).to_owned()).collect()
}

// exigence: RFC7950-6.4-MUST-1
#[test]
fn xpath_absolute_path_leaf() {
    let a = tree_standard();
    let c = ctx(&a, "");
    let t = "/xp:interfaces/xp:interface[xp:name='eth0']/xp:mtu";
    assert_eq!(
        nodes(&c, t),
        names(&["/ex-xp:interfaces/interface[name='eth0']/mtu"])
    );
    assert_eq!(chain(&c, &format!("string({t})")), "1500");
    assert_eq!(count(&c, &format!("number({t})")), 1500.0);
    // The root is the empty path.
    assert_eq!(nodes(&c, "/"), names(&["/"]));
}

// exigence: RFC7950-6.4-MUST-1
#[test]
fn xpath_relative_path_parent() {
    let a = tree_standard();
    let c = ctx(&a, &format!("{}/mtu", e("eth0")));
    assert_eq!(
        nodes(&c, "../xp:name"),
        names(&["/ex-xp:interfaces/interface[name='eth0']/name"])
    );
    assert_eq!(
        nodes(&c, "../../xp:interface"),
        names(&[
            "/ex-xp:interfaces/interface[name='eth0']",
            "/ex-xp:interfaces/interface[name='eth1']",
            "/ex-xp:interfaces/interface[name='lo']"
        ])
    );
    assert_eq!(
        nodes(&c, "../../xp:interface[xp:name='lo']/xp:mtu"),
        names(&["/ex-xp:interfaces/interface[name='lo']/mtu"])
    );
    assert_eq!(
        nodes(&c, "."),
        names(&["/ex-xp:interfaces/interface[name='eth0']/mtu"])
    );
}

// exigence: RFC7950-6.4-MUST-1
#[test]
fn xpath_list_key_predicate() {
    let a = tree_standard();
    let c = ctx(&a, "/ex-xp:interfaces");
    assert_eq!(
        nodes(&c, "interface[name='eth0']/mtu"),
        names(&["/ex-xp:interfaces/interface[name='eth0']/mtu"])
    );
    assert_eq!(
        nodes(&c, "interface[mtu>1000]"),
        names(&[
            "/ex-xp:interfaces/interface[name='eth0']",
            "/ex-xp:interfaces/interface[name='eth1']"
        ])
    );
    assert_eq!(
        nodes(&c, "interface[position()=2]"),
        names(&["/ex-xp:interfaces/interface[name='eth1']"])
    );
    assert_eq!(
        nodes(&c, "interface[last()]"),
        names(&["/ex-xp:interfaces/interface[name='lo']"])
    );
    assert_eq!(
        nodes(&c, "interface[3]"),
        names(&["/ex-xp:interfaces/interface[name='lo']"])
    );
}

// exigence: RFC7950-6.4-MUST-1
#[test]
fn xpath_predicate_without_match() {
    let a = tree_standard();
    let c = ctx(&a, "/ex-xp:interfaces");
    assert_eq!(
        value(&c, "interface[name='absente']/mtu"),
        XPathValue::Nodes(Vec::new())
    );
    assert_eq!(
        value(&c, "interface[mtu>99999]"),
        XPathValue::Nodes(Vec::new())
    );
    // A name absent from the schema finds nothing: this is not an error.
    assert_eq!(value(&c, "inexistant"), XPathValue::Nodes(Vec::new()));
}

// exigence: RFC7950-6.4-SHOULD-1
#[test]
fn xpath_document_order_deterministic() {
    let expected = names(&[
        "/ex-xp:interfaces/interface[name='eth0']/name",
        "/ex-xp:interfaces/interface[name='eth1']/name",
        "/ex-xp:interfaces/interface[name='lo']/name",
    ]);
    for order in [
        ["lo", "eth1", "eth0"],
        ["eth1", "lo", "eth0"],
        ["eth0", "eth1", "lo"],
    ] {
        let a = tree_order(&order);
        let c = ctx(&a, "");
        for _ in 0..10 {
            assert_eq!(
                nodes(&c, "//xp:interface/xp:name"),
                expected,
                "ordre {order:?}"
            );
        }
    }
}

// exigence: RFC7950-6.4-MUST-2
#[test]
fn xpath_prefix_resolved_by_origin_module() {
    let a = tree_standard();
    let c = ctx(&a, "");
    // Two modules each declare the prefix `p` for different modules.
    let p1 = Prefixes::new()
        .with("p", "ex-xp")
        .with_current_module("ex-xp");
    let p2 = Prefixes::new()
        .with("p", "ex-yp")
        .with_current_module("ex-yp");
    let count = "count(/p:interfaces/p:interface)";
    let z = "string(/p:interfaces/p:z)";
    let e1 = succeeded(Expression::parse(count, &p1), count);
    let e2 = succeeded(Expression::parse(count, &p2), count);
    assert_eq!(succeeded(e1.evaluate(&c), count), XPathValue::Count(3.0));
    assert_eq!(succeeded(e2.evaluate(&c), count), XPathValue::Count(1.0));
    let z1 = succeeded(Expression::parse(z, &p1), z);
    let z2 = succeeded(Expression::parse(z, &p2), z);
    assert_eq!(
        succeeded(z1.evaluate(&c), z),
        XPathValue::Chain(String::new())
    );
    assert_eq!(
        succeeded(z2.evaluate(&c), z),
        XPathValue::Chain("zed".to_owned())
    );
    // The expression keeps its table.
    assert_eq!(e2.prefixes().module("p"), Some("ex-yp"));
    assert_eq!(e2.text(), count);
}

// exigence: RFC7950-6.4-MUST-2
#[test]
fn xpath_unknown_prefix_error() {
    let a = tree_standard();
    let c = ctx(&a, "");
    // Prefix absent from the table: parse error, naming the prefix.
    assert_eq!(
        parse("/zz:interfaces").err(),
        Some(XPathError::UnknownPrefix {
            path_prefix: "zz".to_owned()
        })
    );
    assert_eq!(
        parse("count(/xp:interfaces/zz:interface)").err(),
        Some(XPathError::UnknownPrefix {
            path_prefix: "zz".to_owned()
        })
    );
    // Table prefix whose module is not in the schema: evaluation error.
    let p = Prefixes::new().with("zz", "ex-absent");
    let x = succeeded(
        Expression::parse("/zz:interfaces", &p),
        "préfixe de la table",
    );
    assert!(matches!(
        x.evaluate(&c),
        Err(XPathError::UnknownPrefix { .. })
    ));
}

// exigence: NSO-TEMPLATE-FONCTION-01, NSO-TEMPLATE-SI-03
#[test]
fn xpath_conversions_xpath_1_0() {
    let a = tree_standard();
    let c = ctx(&a, "");
    assert_eq!(chain(&c, "string(/absent)"), "");
    assert!(count(&c, "number('abc')").is_nan());
    assert!(boolean(&c, "boolean(/xp:interfaces/xp:interface)"));
    assert_eq!(chain(&c, "string(true())"), "true");
    assert_eq!(chain(&c, "string(false())"), "false");
    assert_eq!(count(&c, "number(true())"), 1.0);
    assert_eq!(count(&c, "number(false())"), 0.0);
    assert!(!boolean(&c, "boolean('')"));
    assert!(!boolean(&c, "boolean(0)"));
    assert!(!boolean(&c, "boolean(0 div 0)"));
    assert!(!boolean(&c, "boolean(/xp:absente)"));
    assert!(boolean(&c, "boolean('false')"));
    assert!(boolean(&c, "boolean(-1)"));
    assert_eq!(count(&c, "number('  12 ')"), 12.0);
    assert_eq!(
        count(&c, "number(/xp:interfaces/xp:interface[1]/xp:mtu)"),
        1500.0
    );
    assert!(count(&c, "number(/xp:interfaces/xp:interface[1]/xp:enabled)").is_nan());
    assert_eq!(chain(&c, "string(2)"), "2");
    assert_eq!(chain(&c, "string(1.5)"), "1.5");
    assert_eq!(chain(&c, "string(0 div 0)"), "NaN");
    assert_eq!(chain(&c, "string(1 div 0)"), "Infinity");
    assert_eq!(chain(&c, "string(-1 div 0)"), "-Infinity");
    // The conversions of `XPathValue` are those of functions.
    assert_eq!(
        succeeded(XPathValue::Count(2.0).as_chain(&c), "en_chaine"),
        "2"
    );
    assert_eq!(
        succeeded(XPathValue::Boolean(true).as_chain(&c), "en_chaine"),
        "true"
    );
    assert_eq!(
        succeeded(
            XPathValue::Chain(" 12 ".to_owned()).in_count(&c),
            "en_nombre"
        ),
        12.0
    );
    assert!(
        succeeded(
            XPathValue::Chain("abc".to_owned()).in_count(&c),
            "en_nombre"
        )
        .is_nan()
    );
    assert_eq!(
        succeeded(XPathValue::Boolean(true).in_count(&c), "en_nombre"),
        1.0
    );
    assert!(XPathValue::Chain("a".to_owned()).as_boolean());
    assert!(!XPathValue::Chain(String::new()).as_boolean());
    assert!(!XPathValue::Nodes(Vec::new()).as_boolean());
    assert!(!XPathValue::Count(f64::NAN).as_boolean());
    assert!(!XPathValue::Count(0.0).as_boolean());
    assert!(XPathValue::Count(-2.0).as_boolean());
    assert!(!XPathValue::Boolean(false).as_boolean());
}

// exigence: NSO-TEMPLATE-SI-03
#[test]
fn xpath_set_comparisons() {
    let a = tree_standard();
    let c = ctx(&a, "");
    // Existential semantics: true if ONE node matches.
    assert!(boolean(&c, "xp:interfaces/xp:interface/xp:mtu = 1500"));
    assert!(boolean(&c, "xp:interfaces/xp:interface/xp:mtu != 1500"));
    assert!(!boolean(&c, "xp:interfaces/xp:interface/xp:mtu = 123"));
    assert!(boolean(&c, "//xp:mtu > 8000"));
    assert!(boolean(&c, "//xp:mtu < 600"));
    assert!(!boolean(&c, "//xp:mtu > 9000"));
    // Two sets: one pair is enough (`name` eth1 equals `ref` eth1).
    assert!(boolean(
        &c,
        "//xp:interface/xp:name = //xp:interface/xp:ref"
    ));
    assert!(boolean(&c, "//xp:interface/xp:ref = 'zz'"));
    assert!(boolean(&c, "//xp:interface/xp:ref != 'zz'"));
    assert!(!boolean(
        &c,
        "//xp:interface/xp:kind = //xp:interface/xp:name"
    ));
    // Empty set: any comparison with a string or a number is false, `!=` too.
    assert!(!boolean(&c, "//xp:absente = ''"));
    assert!(!boolean(&c, "//xp:absente != ''"));
    assert!(!boolean(&c, "//xp:absente = 0"));
    // Set against boolean: `boolean(set)` is compared.
    assert!(boolean(&c, "//xp:absente = false()"));
    assert!(boolean(&c, "//xp:mtu = true()"));
    // String and number: the leaf's value is converted.
    assert!(boolean(
        &c,
        "//xp:interface[xp:mtu = '1500']/xp:name = 'eth0'"
    ));
    assert!(boolean(&c, "1 = 1.0"));
    assert!(!boolean(&c, "'a' = 'b'"));
}

// YANG XPath function (RFC 7950 section 10): no MUST extracted, unit test of the function.
// exigence: BRIEF-TEST-1
#[test]
fn xpath_current_in_predicate() {
    let a = tree_standard();
    // `current()` is the starting context node (the `ref` leaf of eth0, value eth1), not the
    // predicate node (otherwise all entries would match).
    let c = ctx(&a, &format!("{}/ref", e("eth0")));
    assert_eq!(
        nodes(&c, "/xp:interfaces/xp:interface[xp:name=current()]"),
        names(&["/ex-xp:interfaces/interface[name='eth1']"])
    );
    assert_eq!(chain(&c, "string(current())"), "eth1");
    assert_eq!(
        nodes(&c, "current()"),
        names(&["/ex-xp:interfaces/interface[name='eth0']/ref"])
    );
    assert_eq!(chain(&c, "string(current()/../xp:mtu)"), "1500");
    // Even in a nested predicate.
    assert_eq!(
        nodes(
            &c,
            "//xp:interface[xp:mtu > 100][xp:name = current()]/xp:mtu"
        ),
        names(&["/ex-xp:interfaces/interface[name='eth1']/mtu"])
    );
}

// exigence: NSO-TEMPLATE-FONCTION-03
// YANG XPath function (RFC 7950 section 10): no MUST extracted, unit test of the function.
// exigence: BRIEF-TEST-1
#[test]
fn xpath_deref_leafref() {
    let a = tree_standard();
    let c = ctx(&a, &format!("{}/mtu", e("eth0")));
    assert_eq!(
        nodes(&c, "deref(../xp:ref)"),
        names(&["/ex-xp:interfaces/interface[name='eth1']/name"])
    );
    assert_eq!(
        nodes(&c, "deref(../xp:ref)/../xp:mtu"),
        names(&["/ex-xp:interfaces/interface[name='eth1']/mtu"])
    );
    assert_eq!(chain(&c, "string(deref(../xp:ref)/../xp:mtu)"), "9000");
    // `instance-identifier`: the designated node.
    assert_eq!(
        nodes(&c, "deref(../xp:cible)"),
        names(&["/ex-xp:interfaces/interface[name='eth1']"])
    );
    // Any other type: empty set, not an error (RFC 7950 §10.3.1).
    assert_eq!(
        value(&c, "deref(../xp:mtu)"),
        XPathValue::Nodes(Vec::new())
    );
    assert_eq!(
        value(&c, "deref(../xp:name)"),
        XPathValue::Nodes(Vec::new())
    );
    assert_eq!(
        value(&c, "deref(../xp:absente)"),
        XPathValue::Nodes(Vec::new())
    );
}

// exigence: NSO-TEMPLATE-FONCTION-03
#[test]
fn xpath_deref_without_target() {
    let a = tree_standard();
    let c = ctx(&a, &format!("{}/mtu", e("eth1")));
    // `ref` equals `zz`: no entry with this name.
    assert_eq!(
        value(&c, "deref(../xp:ref)"),
        XPathValue::Nodes(Vec::new())
    );
    assert_eq!(
        value(&c, "deref(../xp:ref)/../xp:mtu"),
        XPathValue::Nodes(Vec::new())
    );
    // `target` designates `nope`, which is absent.
    assert_eq!(
        value(&c, "deref(../xp:cible)"),
        XPathValue::Nodes(Vec::new())
    );
    assert!(!boolean(&c, "boolean(deref(../xp:ref))"));
}

// exigence: NSO-TEMPLATE-FONCTION-02
#[test]
fn xpath_re_match() {
    let a = tree_standard();
    let c = ctx(&a, &e("eth0"));
    assert!(boolean(&c, "re-match('eth0', 'eth[0-9]')"));
    assert!(!boolean(&c, "re-match('xeth0', 'eth[0-9]')"));
    // Anchored at the end too.
    assert!(!boolean(&c, "re-match('eth0x', 'eth[0-9]')"));
    assert!(boolean(&c, "re-match('abc', '.*')"));
    assert!(boolean(&c, "re-match('', '.*')"));
    assert!(boolean(&c, "re-match(xp:address, '[0-9.]+/[0-9]+')"));
    assert!(!boolean(&c, "re-match(xp:address, '[0-9]+')"));
    // Invalid pattern.
    assert!(matches!(
        error(&c, "re-match('eth0', '[')"),
        XPathError::Type { .. }
    ));
}

// YANG XPath function (RFC 7950 section 10): no MUST extracted, unit test of the function.
// exigence: BRIEF-TEST-1
#[test]
fn xpath_derived_from() {
    let a = tree_standard();
    let eth0 = ctx(&a, &e("eth0")); // kind = ethernet
    let eth1 = ctx(&a, &e("eth1")); // kind = gigabit
    assert!(boolean(&eth0, "derived-from(xp:kind, 'xp:lien')"));
    // The identity itself is not "derived" from itself.
    assert!(!boolean(&eth0, "derived-from(xp:kind, 'xp:ethernet')"));
    assert!(boolean(
        &eth0,
        "derived-from-or-self(xp:kind, 'xp:ethernet')"
    ));
    assert!(!boolean(&eth0, "derived-from(xp:kind, 'xp:gigabit')"));
    // Derivation over two levels.
    assert!(boolean(&eth1, "derived-from(xp:kind, 'xp:lien')"));
    assert!(boolean(&eth1, "derived-from(xp:kind, 'xp:ethernet')"));
    assert!(!boolean(&eth1, "derived-from(xp:kind, 'xp:gigabit')"));
    assert!(boolean(
        &eth1,
        "derived-from-or-self(xp:kind, 'xp:gigabit')"
    ));
    // `derived-from(ethernet, gigabit)`: false (the converse is not true).
    assert!(!boolean(
        &eth0,
        "derived-from-or-self(xp:kind, 'xp:gigabit')"
    ));
    // Any node in the set matches (RFC 7950 §10.4.1): eth1 is the second.
    assert!(boolean(
        &eth0,
        "derived-from(../xp:interface/xp:kind, 'xp:ethernet')"
    ));
    // Empty set, node of another type.
    assert!(!boolean(&eth0, "derived-from(xp:absente, 'xp:lien')"));
    assert!(!boolean(&eth0, "derived-from(xp:mtu, 'xp:lien')"));
    // Unprefixed identity: the table's current module.
    assert!(boolean(&eth1, "derived-from(xp:kind, 'lien')"));
    // Identity unknown to the schema.
    assert!(matches!(
        error(&eth0, "derived-from(xp:kind, 'xp:inconnue')"),
        XPathError::Type { .. }
    ));
}

// exigence: NSO-TEMPLATE-FONCTION-01
#[test]
fn xpath_enum_value_bit_is_set() {
    let a = tree_standard();
    let eth0 = ctx(&a, &e("eth0"));
    let eth1 = ctx(&a, &e("eth1"));
    let lo = ctx(&a, &e("lo"));
    assert_eq!(count(&eth0, "enum-value(xp:mode)"), 1.0);
    assert_eq!(count(&eth1, "enum-value(xp:mode)"), 2.0);
    assert!(boolean(&eth0, "bit-is-set(xp:flags, 'a')"));
    assert!(!boolean(&eth0, "bit-is-set(xp:flags, 'b')"));
    assert!(boolean(&eth1, "bit-is-set(xp:flags, 'a')"));
    assert!(boolean(&eth1, "bit-is-set(xp:flags, 'b')"));
    // Other type, empty set: `NaN`, `false` (RFC 7950 §10.5.1, §10.6.1).
    assert!(count(&eth0, "enum-value(xp:mtu)").is_nan());
    assert!(count(&lo, "enum-value(xp:mode)").is_nan());
    assert!(count(&eth0, "enum-value(xp:absente)").is_nan());
    assert!(!boolean(&eth0, "bit-is-set(xp:mtu, 'a')"));
    assert!(!boolean(&lo, "bit-is-set(xp:flags, 'a')"));
    // A nonexistent bit is not set.
    assert!(!boolean(&eth1, "bit-is-set(xp:flags, 'zz')"));
}

// exigence: NSO-TEMPLATE-VALEUR-02
#[test]
fn xpath_provided_variable() {
    let a = tree_standard();
    let c = ctx(&a, "").with_variable("NOM", XPathValue::Chain("eth0".to_owned()));
    assert_eq!(
        nodes(&c, "/xp:interfaces/xp:interface[xp:name=$NOM]"),
        names(&["/ex-xp:interfaces/interface[name='eth0']"])
    );
    let c = c.with_variable("SEUIL", XPathValue::Count(1000.0));
    assert_eq!(count(&c, "count(//xp:interface[xp:mtu > $SEUIL])"), 2.0);
    assert_eq!(count(&c, "$SEUIL + 1"), 1001.0);
    // An already defined variable is replaced.
    let c = c.with_variable("NOM", XPathValue::Chain("lo".to_owned()));
    assert_eq!(
        nodes(&c, "/xp:interfaces/xp:interface[xp:name=$NOM]"),
        names(&["/ex-xp:interfaces/interface[name='lo']"])
    );
    assert_eq!(
        c.variable("NOM"),
        Some(&XPathValue::Chain("lo".to_owned()))
    );
}

// exigence: NSO-TEMPLATE-VALEUR-02
#[test]
fn xpath_absent_variable() {
    let a = tree_standard();
    let c = ctx(&a, "");
    assert_eq!(
        error(&c, "$INCONNUE"),
        XPathError::AbsentVariable {
            name: "INCONNUE".to_owned()
        }
    );
    assert_eq!(
        error(&c, "/xp:interfaces/xp:interface[xp:name=$NOM]"),
        XPathError::AbsentVariable {
            name: "NOM".to_owned()
        }
    );
}

// exigence: RFC7950-6.4-MUST-3
#[test]
fn xpath_unknown_function_names_function() {
    let a = tree_standard();
    let c = ctx(&a, "");
    // Parsing does not check function names (WP201 contract § 2.2, rule 6).
    assert!(parse("sort-by(//xp:name, 'x')").is_ok());
    assert_eq!(
        error(&c, "sort-by(//xp:name, 'x')"),
        XPathError::UnknownFunction {
            name: "sort-by".to_owned()
        }
    );
    assert_eq!(
        error(&c, "1 + inexistante()"),
        XPathError::UnknownFunction {
            name: "inexistante".to_owned()
        }
    );
}

// exigence: NSO-TEMPLATE-FONCTION-02
#[test]
fn xpath_string_functions() {
    let a = tree_standard();
    let c = ctx(&a, &e("eth0"));
    assert_eq!(chain(&c, "concat('a', 'b', 'c')"), "abc");
    assert_eq!(chain(&c, "concat('é', '€')"), "é€");
    assert!(boolean(&c, "contains('abcdef', 'cd')"));
    assert!(!boolean(&c, "contains('abcdef', 'dc')"));
    assert!(boolean(&c, "contains('abc', '')"));
    assert!(boolean(&c, "starts-with('abc', 'ab')"));
    assert!(!boolean(&c, "starts-with('abc', 'bc')"));
    assert_eq!(chain(&c, "substring('12345', 2, 3)"), "234");
    assert_eq!(chain(&c, "substring('12345', 2)"), "2345");
    assert_eq!(chain(&c, "substring('12345', 1.5, 2.6)"), "234");
    assert_eq!(chain(&c, "substring('12345', 0, 3)"), "12");
    assert_eq!(chain(&c, "substring('12345', 10)"), "");
    assert_eq!(chain(&c, "substring-before(xp:address, '/')"), "10.0.0.1");
    assert_eq!(chain(&c, "substring-after(xp:address, '/')"), "24");
    assert_eq!(chain(&c, "substring-before('abc', 'x')"), "");
    assert_eq!(chain(&c, "substring-after('abc', 'x')"), "");
    assert_eq!(chain(&c, "normalize-space('  a   b ')"), "a b");
    assert_eq!(chain(&c, "translate('bar', 'abc', 'ABC')"), "BAr");
    assert_eq!(chain(&c, "translate('--aaa--', 'abc-', 'ABC')"), "AAA");
    assert_eq!(count(&c, "string-length('abc')"), 3.0);
    // Unicode: positions are counted in characters, not bytes.
    assert_eq!(count(&c, "string-length('é€')"), 2.0);
    assert_eq!(count(&c, "string-length(xp:desc)"), 9.0);
    assert_eq!(chain(&c, "substring('é€xyz', 2, 2)"), "€x");
    assert_eq!(chain(&c, "substring('é€xyz', 1, 1)"), "é");
    assert_eq!(chain(&c, "substring-before('é€/z', '/')"), "é€");
    assert_eq!(chain(&c, "substring-after('é€/z', '€')"), "/z");
    assert_eq!(chain(&c, "translate('é€', 'é€', 'eE')"), "eE");
    assert_eq!(chain(&c, "normalize-space(xp:desc)"), "café €uro");
    // No argument: the context node.
    assert_eq!(
        count(&ctx(&a, &format!("{}/name", e("eth0"))), "string-length()"),
        4.0
    );
    // Wrong number of arguments.
    assert!(matches!(
        error(&c, "concat('a')"),
        XPathError::Type { .. }
    ));
    assert!(matches!(
        error(&c, "contains('a')"),
        XPathError::Type { .. }
    ));
}

// exigence: NSO-TEMPLATE-FONCTION-03
// YANG XPath function (RFC 7950 section 10): no MUST extracted, unit test of the function.
// exigence: BRIEF-TEST-1
#[test]
fn xpath_set_functions() {
    let a = tree_standard();
    let root = ctx(&a, "");
    let c = ctx(&a, &format!("{}/mtu", e("eth0")));
    assert_eq!(count(&root, "count(//xp:interface)"), 3.0);
    assert_eq!(count(&root, "count(//xp:absente)"), 0.0);
    assert_eq!(count(&root, "sum(//xp:mtu)"), 11000.0);
    assert_eq!(count(&root, "sum(//xp:absente)"), 0.0);
    assert!(count(&root, "sum(//xp:name)").is_nan());
    assert_eq!(
        nodes(&root, "/xp:interfaces/xp:interface[position()=last()]"),
        names(&["/ex-xp:interfaces/interface[name='lo']"])
    );
    assert_eq!(
        count(&root, "count(//xp:interface[position() < 3])"),
        2.0
    );
    assert!(boolean(&root, "not(//xp:absente)"));
    assert!(!boolean(&root, "not(//xp:mtu)"));
    assert!(!boolean(&root, "not(true())"));
    // Names.
    assert_eq!(chain(&c, "name()"), "ex-xp:mtu");
    assert_eq!(chain(&c, "local-name()"), "mtu");
    assert_eq!(chain(&c, "namespace-uri()"), "urn:example:xp");
    assert_eq!(chain(&c, "name(..)"), "ex-xp:interface");
    assert_eq!(chain(&c, "local-name(..)"), "interface");
    assert_eq!(chain(&c, "local-name(/yp:interfaces)"), "interfaces");
    assert_eq!(chain(&c, "name(/yp:interfaces)"), "ex-yp:interfaces");
    assert_eq!(
        chain(&c, "namespace-uri(/yp:interfaces)"),
        "urn:example:yp"
    );
    // First node in document order; empty set and root: empty string.
    assert_eq!(chain(&c, "name(//xp:interface)"), "ex-xp:interface");
    assert_eq!(chain(&c, "name(//xp:absente)"), "");
    assert_eq!(chain(&c, "local-name(//xp:absente)"), "");
    assert_eq!(chain(&c, "namespace-uri(//xp:absente)"), "");
    assert_eq!(chain(&root, "name()"), "");
    assert_eq!(chain(&root, "local-name()"), "");
    assert_eq!(chain(&root, "namespace-uri()"), "");
    // Numbers.
    assert_eq!(count(&root, "floor(1.5)"), 1.0);
    assert_eq!(count(&root, "ceiling(1.2)"), 2.0);
    assert_eq!(count(&root, "round(2.5)"), 3.0);
    assert_eq!(count(&root, "7 mod 3"), 1.0);
    assert_eq!(count(&root, "-7 mod 3"), -1.0);
    assert_eq!(count(&root, "7 div 2"), 3.5);
    assert_eq!(count(&root, "2 * 3 + 4 - 1"), 9.0);
    // `id()` always returns the empty set, `lang()` always false (WP201 contract § 2.2, rule 4).
    assert_eq!(value(&root, "id('x')"), XPathValue::Nodes(Vec::new()));
    assert!(!boolean(&root, "lang('en')"));
    // Wrong argument type.
    assert!(matches!(
        error(&root, "count(1)"),
        XPathError::Type { .. }
    ));
    assert!(matches!(
        error(&root, "sum('a')"),
        XPathError::Type { .. }
    ));
}

// exigence: RFC7950-6.4-MUST-1
#[test]
fn xpath_axes() {
    let a = tree_standard();
    let mtu1 = ctx(&a, &format!("{}/mtu", e("eth1")));
    let entree1 = ctx(&a, &e("eth1"));
    let interfaces = ctx(&a, "/ex-xp:interfaces");

    assert_eq!(
        nodes(&mtu1, "ancestor::*"),
        names(&[
            "/ex-xp:interfaces",
            "/ex-xp:interfaces/interface[name='eth1']"
        ])
    );
    assert_eq!(count(&mtu1, "count(ancestor-or-self::*)"), 3.0);
    assert_eq!(
        nodes(&mtu1, "ancestor::xp:interfaces"),
        names(&["/ex-xp:interfaces"])
    );
    assert_eq!(count(&interfaces, "count(descendant::xp:name)"), 3.0);
    assert_eq!(count(&interfaces, "count(descendant::xp:tag)"), 3.0);
    assert_eq!(
        count(
            &interfaces,
            "count(descendant-or-self::*) - count(descendant::*)"
        ),
        1.0
    );
    assert_eq!(
        nodes(&interfaces, "descendant-or-self::xp:interfaces"),
        names(&["/ex-xp:interfaces"])
    );
    assert_eq!(count(&mtu1, "count(descendant-or-self::*)"), 1.0);
    assert_eq!(count(&mtu1, "count(descendant::*)"), 0.0);
    assert_eq!(
        nodes(&entree1, "following-sibling::xp:interface"),
        names(&["/ex-xp:interfaces/interface[name='lo']"])
    );
    assert_eq!(
        nodes(&entree1, "preceding-sibling::xp:interface"),
        names(&["/ex-xp:interfaces/interface[name='eth0']"])
    );
    let kind1 = ctx(&a, &format!("{}/kind", e("eth1")));
    assert_eq!(
        nodes(&kind1, "preceding-sibling::*"),
        names(&[
            "/ex-xp:interfaces/interface[name='eth1']/name",
            "/ex-xp:interfaces/interface[name='eth1']/mtu",
            "/ex-xp:interfaces/interface[name='eth1']/enabled"
        ])
    );
    // Reverse axis: proximity counts, the result stays in document order.
    assert_eq!(
        nodes(&kind1, "preceding-sibling::*[1]"),
        names(&["/ex-xp:interfaces/interface[name='eth1']/enabled"])
    );
    assert_eq!(
        nodes(&mtu1, "following-sibling::*[1]"),
        names(&["/ex-xp:interfaces/interface[name='eth1']/enabled"])
    );
    assert_eq!(nodes(&mtu1, "self::xp:mtu").len(), 1);
    assert_eq!(nodes(&mtu1, "self::xp:name").len(), 0);
    assert_eq!(count(&root_of(&a), "count(//xp:mtu)"), 3.0);
    assert_eq!(count(&root_of(&a), "count(/descendant::xp:mtu)"), 3.0);
    assert_eq!(
        nodes(&mtu1, "."),
        names(&["/ex-xp:interfaces/interface[name='eth1']/mtu"])
    );
    assert_eq!(
        nodes(&mtu1, ".."),
        names(&["/ex-xp:interfaces/interface[name='eth1']"])
    );
    assert_eq!(nodes(&mtu1, "child::xp:absente"), Vec::<String>::new());
    // `following` and `preceding`: outside descendants and ancestors.
    assert_eq!(
        nodes(&entree1, "following::xp:mtu"),
        names(&["/ex-xp:interfaces/interface[name='lo']/mtu"])
    );
    assert_eq!(
        nodes(&entree1, "preceding::xp:mtu"),
        names(&["/ex-xp:interfaces/interface[name='eth0']/mtu"])
    );
    // `attribute` and `namespace`: always empty in a data tree.
    assert_eq!(count(&entree1, "count(attribute::*)"), 0.0);
    assert_eq!(count(&entree1, "count(@*)"), 0.0);
    assert_eq!(count(&entree1, "count(namespace::*)"), 0.0);
}

fn root_of(a: &DataTree) -> XPathContext<'_> {
    ctx(a, "")
}

// exigence: RFC7950-6.4-SHOULD-1
#[test]
fn xpath_union() {
    let a = tree_standard();
    let c = ctx(&a, "");
    let expected = names(&[
        "/ex-xp:interfaces/interface[name='eth0']/mtu",
        "/ex-xp:interfaces/interface[name='eth0']/enabled",
        "/ex-xp:interfaces/interface[name='eth1']/mtu",
        "/ex-xp:interfaces/interface[name='eth1']/enabled",
        "/ex-xp:interfaces/interface[name='lo']/mtu",
    ]);
    assert_eq!(nodes(&c, "//xp:mtu | //xp:enabled"), expected);
    // The order of operands has no effect.
    assert_eq!(nodes(&c, "//xp:enabled | //xp:mtu"), expected);
    // No duplicate.
    assert_eq!(nodes(&c, "//xp:mtu | //xp:mtu").len(), 3);
    assert_eq!(nodes(&c, "//xp:mtu | //xp:interface/xp:mtu").len(), 3);
    // A union of values that are not node sets.
    assert!(matches!(error(&c, "1 | 2"), XPathError::Type { .. }));
}

// exigence: RFC7950-6.4-MUST-1
#[test]
fn xpath_leaf_list_value_point() {
    let a = tree_standard();
    let c = ctx(&a, &e("eth0"));
    assert_eq!(
        nodes(&c, "xp:tag[.='a']"),
        names(&["/ex-xp:interfaces/interface[name='eth0']/tag[.='a']"])
    );
    assert_eq!(
        value(&c, "xp:tag[.='zz']"),
        XPathValue::Nodes(Vec::new())
    );
    assert_eq!(count(&c, "count(xp:tag)"), 2.0);
    assert_eq!(chain(&c, "string(xp:tag[2])"), "b");
    assert_eq!(chain(&c, "string(xp:tag[.='a'])"), "a");
    assert_eq!(count(&c, "count(//xp:tag[. = 'c'])"), 1.0);
}

// exigence: RFC7950-6.4-MUST-1
#[test]
fn xpath_string_container() {
    let a = tree_standard();
    let c = ctx(&a, "");
    // Concatenation, in document order, of the canonical forms of the descendant leaves.
    assert_eq!(
        chain(&c, "string(/xp:interfaces/xp:interface[3])"),
        "lo500boucle"
    );
    assert_eq!(
        chain(&c, "string(/xp:interfaces/xp:interface[xp:name='lo'])"),
        "lo500boucle"
    );
    // Several nodes: the value of the first.
    assert_eq!(chain(&c, "string(//xp:mtu)"), "1500");
    // Container with no descendant leaf.
    assert_eq!(chain(&c, "string(/yp:interfaces/yp:interface)"), "y1");
}

// exigence: RFC7950-6.4-MUST-1, NSO-TEMPLATE-FONCTION-01
#[test]
fn xpath_string_value_types() {
    // String values of types (WP201 contract § 2.2, rule 7).
    let a = tree_standard();
    let eth0 = ctx(&a, &e("eth0"));
    let eth1 = ctx(&a, &e("eth1"));
    assert_eq!(chain(&eth0, "string(xp:kind)"), "xp:ethernet");
    assert_eq!(chain(&eth1, "string(xp:kind)"), "xp:gigabit");
    assert_eq!(chain(&eth0, "string(xp:flags)"), "a");
    assert_eq!(chain(&eth1, "string(xp:flags)"), "a b");
    assert_eq!(chain(&eth0, "string(xp:mode)"), "up");
    assert_eq!(chain(&eth0, "string(xp:enabled)"), "true");
    assert_eq!(chain(&eth1, "string(xp:enabled)"), "false");
    assert_eq!(
        chain(&eth1, "string(xp:cible)"),
        "/ex-xp:interfaces/interface[name='nope']"
    );
    assert_eq!(chain(&eth0, "string(xp:vitesse)"), "auto");
    assert_eq!(chain(&eth1, "string(xp:vitesse)"), "100");
    assert_eq!(chain(&eth0, "string(xp:bouclee)"), "");
    assert_eq!(count(&eth0, "count(xp:bouclee)"), 1.0);
    // Identityref: the prefix is that of the module that DEFINES the identity (`example-yp`), not that of the
    // leaf's module (`example-xp`).
    let mut b = DataTree::new(schema());
    txt(&mut b, &format!("{}/kind", e("eth9")), "ex-yp:rapide");
    let eth9 = ctx(&b, &e("eth9"));
    assert_eq!(chain(&eth9, "string(xp:kind)"), "yp:rapide");
    assert!(boolean(&eth9, "derived-from(xp:kind, 'xp:gigabit')"));
}

// exigence: RFC7950-6.4-MUST-1
#[test]
fn xpath_container_without_empty_presence() {
    // A container without `presence` whose parent exists exists, even if empty (RFC 7950 §6.4.1).
    let a = DataTree::new(schema());
    let c = ctx(&a, "");
    assert_eq!(count(&c, "count(/xp:vide)"), 1.0);
    assert_eq!(chain(&c, "string(/xp:vide)"), "");
    assert_eq!(count(&c, "count(/xp:vide/xp:v)"), 0.0);
    assert_eq!(count(&c, "count(/xp:interfaces/xp:interface)"), 0.0);
    // The root always exists, even for an empty tree.
    assert_eq!(nodes(&c, "/"), names(&["/"]));
    assert_eq!(nodes(&c, "."), names(&["/"]));
}

// exigence: RFC7950-6.4-MUST-1
#[test]
fn xpath_names_without_prefix_current_node_module() {
    let a = tree_standard();
    // Current node in `example-xp`: `interface` is `xp:interface`.
    let xp = ctx(&a, "/ex-xp:interfaces");
    assert_eq!(count(&xp, "count(interface)"), 3.0);
    assert_eq!(count(&xp, "count(/interfaces/interface)"), 3.0);
    // Current node in `example-yp`: the same name designates the node of `example-yp`.
    let yp = ctx(&a, "/ex-yp:interfaces");
    assert_eq!(count(&yp, "count(interface)"), 1.0);
    assert_eq!(count(&yp, "count(/interfaces/interface)"), 1.0);
    assert_eq!(count(&yp, "count(/xp:interfaces/interface)"), 0.0);
    assert_eq!(count(&yp, "count(/yp:interfaces/interface)"), 1.0);
    assert_eq!(count(&yp, "count(/xp:interfaces/xp:interface)"), 3.0);
    // Current node: the root: an unprefixed name is searched in all modules.
    let root = ctx(&a, "");
    assert_eq!(count(&root, "count(/interfaces)"), 2.0);
}

// exigence: RFC7950-6.4-MUST-1
#[test]
fn xpath_masked_and_dummy_nodes() {
    let a = tree_standard();
    let eth1 = norm(&a, &e("eth1"));
    let eth0 = norm(&a, &e("eth0"));
    let eth0_mtu = norm(&a, &format!("{}/mtu", e("eth0")));
    let absent = norm(&a, &e("nope"));

    // Mask: the node and its descendants disappear from every set and from the axes.
    let m = ctx(&a, "").with_masked_nodes(vec![eth1.clone()]);
    assert_eq!(count(&m, "count(//xp:interface)"), 2.0);
    assert_eq!(count(&m, "count(//xp:mtu)"), 2.0);
    assert_eq!(count(&m, "count(//xp:tag)"), 2.0);
    assert_eq!(
        value(&m, "/xp:interfaces/xp:interface[xp:name='eth1']"),
        XPathValue::Nodes(Vec::new())
    );
    let m0 = ctx(&a, &e("eth0")).with_masked_nodes(vec![eth1.clone()]);
    assert_eq!(
        nodes(&m0, "following-sibling::xp:interface"),
        names(&["/ex-xp:interfaces/interface[name='lo']"])
    );
    assert_eq!(m.masked_nodes().len(), 1);
    // Masks add up; an absent path is ignored.
    let m2 = m.with_masked_nodes(vec![eth0.clone(), absent.clone()]);
    assert_eq!(count(&m2, "count(//xp:interface)"), 1.0);
    let ignore = ctx(&a, "").with_masked_nodes(vec![absent.clone()]);
    assert_eq!(count(&ignore, "count(//xp:interface)"), 3.0);

    // Dummy node: present, with no value or child.
    let f = ctx(&a, "").with_dummy_nodes(vec![eth0.clone()]);
    assert_eq!(count(&f, "count(/xp:interfaces/xp:interface)"), 3.0);
    assert_eq!(chain(&f, "string(/xp:interfaces/xp:interface[1])"), "");
    assert_eq!(count(&f, "count(/xp:interfaces/xp:interface[1]/*)"), 0.0);
    assert_eq!(count(&f, "count(//xp:tag)"), 1.0);
    assert_eq!(f.dummy_nodes().len(), 1);
    let fm = ctx(&a, "").with_dummy_nodes(vec![eth0_mtu]);
    assert_eq!(count(&fm, "count(//xp:mtu)"), 3.0);
    assert_eq!(chain(&fm, "string(//xp:interface[1]/xp:mtu)"), "");

    // A mask takes precedence over a dummy node.
    let mf = ctx(&a, "")
        .with_dummy_nodes(vec![eth1.clone()])
        .with_masked_nodes(vec![eth1]);
    assert_eq!(count(&mf, "count(//xp:interface)"), 2.0);
}

// exigence: RFC7950-6.4-MUST-1
#[test]
fn xpath_absent_context() {
    let a = tree_standard();
    let absent = norm(&a, &e("zz"));
    let c = XPathContext::new(&a, &absent);
    assert!(matches!(error(&c, "."), XPathError::NodeUnknown { .. }));
    assert!(matches!(
        error(&c, "../xp:mtu"),
        XPathError::NodeUnknown { .. }
    ));
    let x = succeeded(parse("/xp:interfaces"), "analyse");
    assert!(matches!(
        x.evaluate_nodes(&c),
        Err(XPathError::NodeUnknown { .. })
    ));
    assert!(matches!(
        x.evaluate_boolean(&c),
        Err(XPathError::NodeUnknown { .. })
    ));
    // An absent leaf too.
    let leaf = norm(&a, &format!("{}/mtu", e("zz")));
    let c2 = XPathContext::new(&a, &leaf);
    assert!(matches!(error(&c2, "."), XPathError::NodeUnknown { .. }));
}

// exigence: RFC7950-6.4-MUST-1
#[test]
fn xpath_accessible_tree_limited() {
    let complete = tree_standard();
    let eth0_mtu = norm(&complete, &format!("{}/mtu", e("eth0")));
    let small = complete.extract(&[eth0_mtu]);
    let t = "/xp:interfaces/xp:interface[xp:name='eth1']";
    // Outside the provided tree: nothing, even if the entry exists in the full tree.
    assert_eq!(value(&ctx(&small, ""), t), XPathValue::Nodes(Vec::new()));
    assert_eq!(
        nodes(&ctx(&complete, ""), t),
        names(&["/ex-xp:interfaces/interface[name='eth1']"])
    );
    assert_eq!(count(&ctx(&small, ""), "count(//xp:interface)"), 1.0);
    assert_eq!(count(&ctx(&complete, ""), "count(//xp:interface)"), 3.0);
    assert_eq!(count(&ctx(&small, ""), "count(//xp:tag)"), 0.0);
    assert_eq!(
        count(&ctx(&small, ""), "count(/yp:interfaces/yp:interface)"),
        0.0
    );
    // A context node that is not in the provided tree.
    let eth1 = norm(&complete, &e("eth1"));
    let out = XPathContext::new(&small, &eth1);
    assert!(matches!(
        error(&out, "."),
        XPathError::NodeUnknown { .. }
    ));
}

fn parentheses(n: usize) -> String {
    format!("{}1{}", "(".repeat(n), ")".repeat(n))
}

// exigence: BRIEF-TEST-7
#[test]
fn xpath_depth_limit() {
    let a = tree_standard();
    let c = ctx(&a, "");
    let start = Instant::now();
    assert_eq!(
        parse(&parentheses(10_000)).err(),
        Some(XPathError::LimitExceeded {
            limit: XPathLimit::Depth
        })
    );
    assert!(start.elapsed().as_secs_f64() < 1.0, "analyse trop lente");
    // Default: 64.
    assert_eq!(
        parse(&parentheses(100)).err(),
        Some(XPathError::LimitExceeded {
            limit: XPathLimit::Depth
        })
    );
    assert!(parse(&parentheses(10)).is_ok());
    // Chosen limit: 8.
    let l = XPathLimits {
        depth: 8,
        ..XPathLimits::default()
    };
    assert!(Expression::parse_with_limits(&parentheses(4), &prefixes(), &l).is_ok());
    assert_eq!(
        Expression::parse_with_limits(&parentheses(20), &prefixes(), &l).err(),
        Some(XPathError::LimitExceeded {
            limit: XPathLimit::Depth
        })
    );
    // Nested predicates and function calls count too.
    let predicates = format!("{}1{}", "a[".repeat(30), "]".repeat(30));
    assert_eq!(
        Expression::parse_with_limits(&predicates, &prefixes(), &l).err(),
        Some(XPathError::LimitExceeded {
            limit: XPathLimit::Depth
        })
    );
    let calls = format!("{}1{}", "not(".repeat(30), ")".repeat(30));
    assert_eq!(
        Expression::parse_with_limits(&calls, &prefixes(), &l).err(),
        Some(XPathError::LimitExceeded {
            limit: XPathLimit::Depth
        })
    );
    // Depth is also checked at evaluation (nested calls,
    // which parsing cannot drop like parentheses).
    let appels6 = "not(".repeat(6) + "true()" + &")".repeat(6);
    let low = ctx(&a, "").with_limits(XPathLimits {
        depth: 2,
        ..XPathLimits::default()
    });
    assert_eq!(
        error(&low, &appels6),
        XPathError::LimitExceeded {
            limit: XPathLimit::Depth
        }
    );
    assert!(boolean(&c, &appels6));
}

fn big_tree(n: usize) -> DataTree {
    let mut a = DataTree::new(schema());
    for i in 0..n {
        txt(&mut a, &format!("{}/mtu", e(&format!("n{i:05}"))), "1");
    }
    a
}

// exigence: BRIEF-TEST-7
#[test]
fn xpath_set_limit() {
    let a = big_tree(3000);
    // With the default limit: the full result (the `name` and `mtu` of each entry).
    let c = ctx(&a, "");
    assert_eq!(count(&c, "count(//*/*/*)"), 6000.0);
    // With `set_size = 100`: `LimitExceeded`.
    let low = ctx(&a, "").with_limits(XPathLimits {
        set_size: 100,
        ..XPathLimits::default()
    });
    assert_eq!(
        error(&low, "//*/*/*"),
        XPathError::LimitExceeded {
            limit: XPathLimit::SetSize
        }
    );
    // Intermediate result included, and union of two large sets.
    assert_eq!(
        error(&low, "count(//xp:mtu)"),
        XPathError::LimitExceeded {
            limit: XPathLimit::SetSize
        }
    );
    assert_eq!(
        error(&low, "//xp:mtu | //xp:name"),
        XPathError::LimitExceeded {
            limit: XPathLimit::SetSize
        }
    );
    // Under the limit: accepted (3 nodes for 100).
    let small = tree_standard();
    let ok = ctx(&small, "").with_limits(XPathLimits {
        set_size: 100,
        ..XPathLimits::default()
    });
    assert_eq!(count(&ok, "count(//xp:mtu)"), 3.0);
}

// exigence: BRIEF-TEST-7
#[test]
fn xpath_step_limit() {
    let a = tree_standard();
    let low = ctx(&a, "").with_limits(XPathLimits {
        steps: 1,
        ..XPathLimits::default()
    });
    assert_eq!(
        error(&low, "count(//*)"),
        XPathError::LimitExceeded {
            limit: XPathLimit::Steps
        }
    );
    // Limits apply per expression: the counter restarts from zero on each call.
    let tight = ctx(&a, "").with_limits(XPathLimits {
        steps: 1000,
        ..XPathLimits::default()
    });
    let x = succeeded(parse("count(/xp:interfaces/xp:interface)"), "analyse");
    for _ in 0..10_000 {
        assert_eq!(
            succeeded(x.evaluate(&tight), "évaluation"),
            XPathValue::Count(3.0)
        );
    }
}

// exigence: BRIEF-TEST-7
#[test]
fn xpath_length_limit() {
    let huge = format!("'{}'", "a".repeat(1 << 20));
    assert_eq!(
        parse(&huge).err(),
        Some(XPathError::LimitExceeded {
            limit: XPathLimit::TextLength
        })
    );
    let checksum = "1+".repeat(500_000) + "1";
    assert_eq!(
        parse(&checksum).err(),
        Some(XPathError::LimitExceeded {
            limit: XPathLimit::TextLength
        })
    );
    // A length equal to the limit is accepted; one more byte is not.
    let text = "1+1+1+1";
    assert_eq!(text.len(), 7);
    let l7 = XPathLimits {
        text_length: 7,
        ..XPathLimits::default()
    };
    let l6 = XPathLimits {
        text_length: 6,
        ..XPathLimits::default()
    };
    assert!(Expression::parse_with_limits(text, &prefixes(), &l7).is_ok());
    assert_eq!(
        Expression::parse_with_limits(text, &prefixes(), &l6).err(),
        Some(XPathError::LimitExceeded {
            limit: XPathLimit::TextLength
        })
    );
    // The limit counts bytes, not characters: `é` takes two.
    let l3 = XPathLimits {
        text_length: 3,
        ..XPathLimits::default()
    };
    assert!(Expression::parse_with_limits("'é'", &prefixes(), &l3).is_err());
    // A computed string is bounded too.
    let a = tree_standard();
    let c = ctx(&a, "").with_limits(XPathLimits {
        text_length: 20,
        ..XPathLimits::default()
    });
    assert_eq!(
        error(&c, "concat('aaaaaaaaaaaa','bbbbbbbbbbbb')"),
        XPathError::LimitExceeded {
            limit: XPathLimit::TextLength
        }
    );
    assert_eq!(
        chain(&c, "concat('aaaaaaaaa','bbbbbbbbb')"),
        "aaaaaaaaabbbbbbbbb"
    );
}

// exigence: RFC7950-6.4-MUST-3
#[test]
fn xpath_syntax_invalid_position() {
    // (text, expected position in bytes of the first offending character).
    let case: [(&str, usize); 11] = [
        ("a[", 2),
        ("//", 2),
        ("1 +", 3),
        ("foo(", 4),
        ("1 2", 2),
        ("@", 1),
        ("", 0),
        ("a]", 1),
        ("(1", 2),
        ("a[1", 3),
        // `é` takes two bytes: the position is in bytes, not characters.
        ("é)", 2),
    ];
    for (text, position) in case {
        match parse(text) {
            Err(XPathError::Syntax {
                position: p,
                reason,
            }) => {
                assert_eq!(p, position, "position de l'erreur de {text:?}");
                assert!(!reason.is_empty(), "raison vide pour {text:?}");
            }
            other => panic!("{text:?} : Syntaxe attendue, reçu {other:?}"),
        }
    }
    // Unclosed string: a syntax error whose position is within the text.
    match parse("'non fermée") {
        Err(XPathError::Syntax { position, .. }) => {
            assert!(position <= "'non fermée".len(), "position hors du texte");
        }
        other => panic!("Syntaxe attendue, reçu {other:?}"),
    }
    // The syntax error comes before any tree read: it does not depend on the tree.
    let a = tree_standard();
    assert!(matches!(
        error(&ctx(&a, ""), "1 +"),
        XPathError::Syntax { position: 3, .. }
    ));
    // A valid text stays valid.
    assert!(parse("a[1]").is_ok());
}

/// Test function: returns its first argument.
#[derive(Debug)]
struct First;

impl XPathFunction for First {
    fn call(
        &self,
        _context: &XPathContext<'_>,
        arguments: &[XPathValue],
    ) -> Result<XPathValue, XPathError> {
        match arguments.first() {
            Some(v) => Ok(v.clone()),
            None => Err(XPathError::Type {
                reason: "aucun argument".to_owned(),
            }),
        }
    }
}

/// Test function: describes the type of its arguments and the context node.
#[derive(Debug)]
struct Described;

impl XPathFunction for Described {
    fn call(
        &self,
        context: &XPathContext<'_>,
        arguments: &[XPathValue],
    ) -> Result<XPathValue, XPathError> {
        let mut types = Vec::new();
        for v in arguments {
            types.push(match v {
                XPathValue::Nodes(n) => format!("noeuds:{}", n.len()),
                XPathValue::Chain(s) => format!("chaine:{s}"),
                XPathValue::Count(n) => format!("nombre:{n}"),
                XPathValue::Boolean(b) => format!("booleen:{b}"),
            });
        }
        Ok(XPathValue::Chain(format!(
            "{} | {}",
            types.join(","),
            context.context_node()
        )))
    }
}

/// Test function: always fails.
#[derive(Debug)]
struct Failed;

impl XPathFunction for Failed {
    fn call(
        &self,
        _context: &XPathContext<'_>,
        _arguments: &[XPathValue],
    ) -> Result<XPathValue, XPathError> {
        Err(XPathError::Type {
            reason: "échec voulu".to_owned(),
        })
    }
}

// exigence: NSO-TEMPLATE-FONCTION-04
#[test]
fn xpath_external_function_recorded() {
    let a = tree_standard();
    let c = ctx(&a, &e("eth0")).with_function("sort-by", Arc::new(First));
    assert!(c.function("sort-by").is_some());
    // The function receives its evaluated arguments and returns its value.
    assert_eq!(
        nodes(&c, "sort-by(//xp:name, 'x')"),
        names(&[
            "/ex-xp:interfaces/interface[name='eth0']/name",
            "/ex-xp:interfaces/interface[name='eth1']/name",
            "/ex-xp:interfaces/interface[name='lo']/name"
        ])
    );
    assert_eq!(chain(&c, "sort-by('premier', 2)"), "premier");
    // Arguments of different types, evaluated before the call; the context is that of the call.
    let d = ctx(&a, &e("eth0")).with_function("decrit", Arc::new(Described));
    assert_eq!(
        chain(&d, "decrit(1 + 1, 'a', //xp:mtu, 1 = 1)"),
        "nombre:2,chaine:a,noeuds:3,booleen:true | /ex-xp:interfaces/interface[name='eth0']"
    );
    assert_eq!(
        chain(&d, "decrit()"),
        " | /ex-xp:interfaces/interface[name='eth0']"
    );
    // A function error propagates unchanged.
    let f = ctx(&a, "").with_function("echoue", Arc::new(Failed));
    assert_eq!(
        error(&f, "echoue()"),
        XPathError::Type {
            reason: "échec voulu".to_owned()
        }
    );
    assert_eq!(
        error(&f, "count(//xp:mtu) + echoue()"),
        XPathError::Type {
            reason: "échec voulu".to_owned()
        }
    );
    // Without the function: `UnknownFunction`.
    let without = ctx(&a, "");
    assert!(without.function("echoue").is_none());
    assert_eq!(
        error(&without, "echoue()"),
        XPathError::UnknownFunction {
            name: "echoue".to_owned()
        }
    );
}

// exigence: NSO-TEMPLATE-FONCTION-04
#[test]
fn xpath_base_function_wins() {
    let a = tree_standard();
    // An added function never replaces a base function or one from RFC 7950 §10.
    let c = ctx(&a, "")
        .with_function("count", Arc::new(Failed))
        .with_function("re-match", Arc::new(Failed))
        .with_function("current", Arc::new(Failed));
    assert_eq!(count(&c, "count(//xp:mtu)"), 3.0);
    assert!(boolean(&c, "re-match('a', 'a')"));
    assert_eq!(nodes(&c, "current()"), names(&["/"]));
}

// exigence: RFC7950-6.4-MUST-1
#[test]
fn xpath_evaluate_boolean_and_nodes() {
    let a = tree_standard();
    let c = ctx(&a, "");
    // `evaluate_boolean(e, c)` equals `evaluate(e, c)?.as_boolean()` (X6).
    for text in [
        "//xp:interface",
        "//xp:absente",
        "0",
        "1",
        "''",
        "'a'",
        "//xp:mtu > 1000",
        "not(//xp:mtu)",
        "0 div 0",
    ] {
        let x = succeeded(parse(text), text);
        let expected = succeeded(x.evaluate(&c), text).as_boolean();
        assert_eq!(succeeded(x.evaluate_boolean(&c), text), expected, "{text}");
    }
    assert!(
        succeeded(parse("//xp:interface"), "a")
            .evaluate_boolean(&c)
            .unwrap_or(false)
    );
    // `evaluate_nodes`: a node set, otherwise `Type`.
    let x = succeeded(parse("//xp:interface"), "analyse");
    assert_eq!(succeeded(x.evaluate_nodes(&c), "évaluer_noeuds").len(), 3);
    let n = succeeded(parse("1 + 1"), "analyse");
    assert!(matches!(
        n.evaluate_nodes(&c),
        Err(XPathError::Type { .. })
    ));
    let s = succeeded(parse("'a'"), "analyse");
    assert!(matches!(
        s.evaluate_nodes(&c),
        Err(XPathError::Type { .. })
    ));
}

// exigence: RFC7950-6.4-MUST-3
#[test]
fn xpath_analysis_pure_and_deterministic() {
    // `parse` reads no tree (X5) and yields the same expression twice (X1).
    let p = prefixes();
    let t = "count(/xp:interfaces/xp:interface[xp:mtu > $seuil]) > 0";
    let x1 = succeeded(Expression::parse(t, &p), t);
    let x2 = succeeded(Expression::parse(t, &p), t);
    assert_eq!(x1, x2);
    assert_eq!(x1.text(), t);
    assert_eq!(x1.prefixes(), &p);
    // Errors depend only on the text, the table and the limits.
    assert_eq!(parse("1 +"), parse("1 +"));
    assert_eq!(parse("/zz:a").err(), parse("/zz:a").err());
}

// exigence: BRIEF-TEST-7
#[test]
fn xpath_no_panic_hostile_entries() {
    let a = tree_standard();
    let hostile: Vec<String> = vec![
        "\0".to_owned(),
        "a\0b".to_owned(),
        "'\0'".to_owned(),
        "[".repeat(5000),
        "]".repeat(5000),
        "a/".repeat(5000) + "a",
        "//*//*//*".to_owned(),
        "//*//*//*//*//*".to_owned(),
        "9".repeat(400),
        format!("0.{}", "0".repeat(400)),
        "1 div 0".to_owned(),
        "0 div 0".to_owned(),
        "-1 div 0".to_owned(),
        "1 mod 0".to_owned(),
        "e\u{301}\u{301}\u{301}".to_owned(),
        "caf\u{e9} | cafe\u{301}".to_owned(),
        "-".repeat(10_000) + "1",
        "(".repeat(200_000),
        "not(".repeat(1000),
        "$".to_owned(),
        "'".to_owned(),
        "\"".to_owned(),
        "*".to_owned(),
        "**".to_owned(),
        "* * *".to_owned(),
        "ancestor::".to_owned(),
        "::".to_owned(),
        "a::b".to_owned(),
        "()".to_owned(),
        "f(,)".to_owned(),
        "f(1,)".to_owned(),
        "..//..//..".to_owned(),
        "//xp:interface/ancestor::*/descendant::*/ancestor::*/descendant::*".to_owned(),
        "substring('abc', 1 div 0, 1 div 0)".to_owned(),
        "substring('abc', 0 div 0)".to_owned(),
        "substring('é€', -1 div 0, 1 div 0)".to_owned(),
        "translate('abc', '', 'x')".to_owned(),
        "concat('a'".to_owned(),
        "//xp:name[//xp:name[//xp:name]]".to_owned(),
        "\u{feff}1".to_owned(),
        "1\u{0}+1".to_owned(),
        "\u{202e}a".to_owned(),
    ];
    for text in &hostile {
        let abbreviated: String = text.chars().take(40).collect();
        let output = catch_unwind(AssertUnwindSafe(|| {
            let c = ctx(&a, "");
            match Expression::parse(text, &prefixes()) {
                Ok(x) => x.evaluate(&c).map(|_| ()),
                Err(e) => Err(e),
            }
        }));
        assert!(output.is_ok(), "panique pour {abbreviated:?}");
    }
    // `a/a/a…` over 5,000 levels: a name absent from the schema finds nothing.
    let c = ctx(&a, "");
    let long = evaluate(&c, &("a/".repeat(5000) + "a"));
    assert!(
        matches!(&long, Ok(XPathValue::Nodes(n)) if n.is_empty())
            || matches!(
                &long,
                Err(XPathError::LimitExceeded {
                    limit: XPathLimit::Depth
                })
            ),
        "a/a/… : {long:?}"
    );
    // NUL bytes: syntax error, no panic.
    assert!(matches!(
        parse("\0").err(),
        Some(XPathError::Syntax { position: 0, .. })
    ));
    // Division by zero: infinity and `NaN`, never an error.
    assert_eq!(count(&c, "1 div 0"), f64::INFINITY);
    assert_eq!(count(&c, "-1 div 0"), f64::NEG_INFINITY);
    assert!(count(&c, "0 div 0").is_nan());
    assert!(count(&c, "1 mod 0").is_nan());
}

// Non-regression cases: common XPath 1.0 forms in the `must` and the `when`. Each result
// is that of XPath 1.0 (precedence §3.4, positions §2.4, `number()` §4.4, comparisons §3.4),
// of RFC 7950 §6.4 and of the WP201 contract; standard tree.

fn name_of(name: &str) -> String {
    format!("/ex-xp:interfaces/interface[name='{name}']/name")
}

// exigence: RFC7950-6.4-MUST-1
#[test]
fn xpath_regression_boolean_predicates() {
    let a = tree_standard();
    let c = ctx(&a, "");
    assert_eq!(
        nodes(
            &c,
            "/xp:interfaces/interface[mtu > 1000 and enabled = 'true']/name"
        ),
        vec![name_of("eth0")]
    );
    assert_eq!(
        nodes(&c, "/xp:interfaces/interface[mtu > 1000 or name='lo']/name"),
        vec![name_of("eth0"), name_of("eth1"), name_of("lo")]
    );
    assert_eq!(
        nodes(&c, "/xp:interfaces/interface[mtu < 600 or mtu > 2000]/name"),
        vec![name_of("eth1"), name_of("lo")]
    );
    let eth0 = ctx(&a, &e("eth0"));
    assert_eq!(count(&eth0, "count(tag[. = 'a'])"), 1.0);
    assert_eq!(count(&eth0, "count(tag[. != 'a'])"), 1.0);
    assert_eq!(chain(&eth0, "string(tag[. != 'a'])"), "b");
    assert_eq!(count(&eth0, "count(tag[ 2 ])"), 1.0);
    assert_eq!(chain(&eth0, "string(tag[2 + 0])"), "b");
}

// exigence: RFC7950-6.4-MUST-1
#[test]
fn xpath_regression_nested_predicates() {
    let a = tree_standard();
    let c = ctx(&a, "");
    assert_eq!(
        count(
            &c,
            "count(/xp:interfaces/interface[mtu = /xp:interfaces/interface[2]/mtu])"
        ),
        1.0
    );
    assert_eq!(
        count(
            &c,
            "count(/xp:interfaces/interface[mtu < ../interface[2]/mtu])"
        ),
        2.0
    );
    // A `]` inside a literal does not close the predicate.
    assert_eq!(
        value(&c, "/xp:interfaces/interface[name='e]th0']/name"),
        XPathValue::Nodes(Vec::new())
    );
    assert_eq!(
        nodes(
            &c,
            "/xp:interfaces/interface[name=\"e]th0\" or name='lo']/name"
        ),
        vec![name_of("lo")]
    );
}

// exigence: RFC7950-6.4-MUST-1
#[test]
fn xpath_regression_parent_in_middle() {
    let a = tree_standard();
    let c = ctx(&a, "");
    assert_eq!(
        nodes(&c, "/xp:interfaces/interface/../interface/name"),
        vec![name_of("eth0"), name_of("eth1"), name_of("lo")]
    );
    assert_eq!(
        nodes(&c, "/xp:interfaces/interface[1]/../interface[2]/name"),
        vec![name_of("eth1")]
    );
    let eth0 = ctx(&a, &e("eth0"));
    assert_eq!(
        nodes(&eth0, "tag/../mtu"),
        vec![format!("{}/mtu", e("eth0"))]
    );
    assert_eq!(chain(&eth0, "string(tag[2]/../mtu)"), "1500");
}

// exigence: RFC7950-6.4-MUST-1
#[test]
fn xpath_regression_double_slash_in_middle() {
    let a = tree_standard();
    let c = ctx(&a, "");
    assert_eq!(count(&c, "count(/xp:interfaces//name)"), 3.0);
    assert_eq!(count(&ctx(&a, &e("eth0")), "count(.//tag)"), 2.0);
    assert_eq!(
        nodes(&c, "/xp:interfaces//interface[name='lo']/mtu"),
        vec![format!("{}/mtu", e("lo"))]
    );
}

// exigence: RFC7950-6.4-MUST-1
#[test]
fn xpath_regression_star_positions() {
    let a = tree_standard();
    let c = ctx(&a, "");
    let eth0 = "/xp:interfaces/interface[name='eth0']";
    assert_eq!(nodes(&c, &format!("{eth0}/*[1]")), vec![name_of("eth0")]);
    assert_eq!(count(&c, &format!("count({eth0}/*[1])")), 1.0);
    assert_eq!(count(&c, "count(/xp:interfaces/interface/*[1])"), 3.0);
    assert_eq!(
        nodes(&c, &format!("{eth0}/*[2]")),
        vec![format!("{}/mtu", e("eth0"))]
    );
    // Last child of `eth0`: the empty leaf `bouclee`.
    assert_eq!(
        nodes(&c, &format!("{eth0}/*[last()]")),
        vec![format!("{}/bouclee", e("eth0"))]
    );
}

// exigence: RFC7950-6.4-MUST-1
#[test]
fn xpath_regression_string_predicates() {
    let a = tree_standard();
    let c = ctx(&a, "");
    assert_eq!(
        nodes(&c, "/xp:interfaces/interface[mtu > 1000][1]/name"),
        vec![name_of("eth0")]
    );
    assert_eq!(
        nodes(&c, "/xp:interfaces/interface[mtu > 1000][2]/name"),
        vec![name_of("eth1")]
    );
    let eth0 = ctx(&a, &e("eth0"));
    assert_eq!(chain(&eth0, "string(tag[last() - 1])"), "a");
    assert_eq!(count(&eth0, "count(tag[1.5])"), 0.0);
    assert_eq!(count(&eth0, "count(tag[-1])"), 0.0);
}

// exigence: RFC7950-6.4-MUST-3
#[test]
fn xpath_regression_operators_without_spaces() {
    let a = tree_standard();
    let eth0 = ctx(&a, &e("eth0"));
    assert_eq!(count(&eth0, "mtu*2"), 3000.0);
    assert_eq!(count(&eth0, "2*mtu"), 3000.0);
    assert_eq!(count(&ctx(&a, ""), "1-1"), 0.0);
    assert_eq!(count(&eth0, "mtu -1"), 1499.0);
    assert!(boolean(&eth0, "mtu='1500'and enabled"));
    assert!(boolean(&eth0, "(mtu=1500)and(enabled)"));
    assert!(boolean(&eth0, "mtu = 1500 and(enabled)"));
}

// exigence: RFC7950-6.4-MUST-3
#[test]
fn xpath_regression_blanks() {
    let a = tree_standard();
    let eth0 = ctx(&a, &e("eth0"));
    // XPath 1.0 whitespace is space, tab, carriage return and line feed.
    assert!(boolean(&eth0, "mtu = 1500\nand enabled"));
    assert!(boolean(&eth0, "mtu = 1500\tand enabled"));
    assert!(boolean(&eth0, "mtu = 1500\r\nand\n\tenabled"));
    assert!(boolean(&eth0, "\n  mtu\n=\n1500\n"));
}

// exigence: RFC7950-6.4-MUST-3
#[test]
fn xpath_regression_operator_names() {
    // A node name may end with `or`, `and`, `div` or `mod`, or be written like an operator.
    for text in [
        "../vendor",
        "color",
        "band",
        "mod",
        "/xp:interfaces/mod",
        "div",
        "and",
        "or",
    ] {
        assert!(parse(text).is_ok(), "{text} doit s'analyser");
    }
    let a = tree_standard();
    let c = ctx(&a, "");
    assert_eq!(count(&c, "count(//vendor)"), 0.0);
    // `inf` and `nan` are node names, not numbers.
    assert_eq!(count(&c, "count(inf)"), 0.0);
    assert_eq!(count(&c, "count(nan)"), 0.0);
    assert!(matches!(error(&c, "count(1)"), XPathError::Type { .. }));
}

// exigence: NSO-TEMPLATE-FONCTION-01
#[test]
fn xpath_regression_number_string() {
    let a = tree_standard();
    let c = ctx(&a, "");
    assert!(count(&c, "number('1e3')").is_nan());
    assert!(count(&c, "number('+5')").is_nan());
    assert!(count(&c, "number('inf')").is_nan());
    assert!(count(&c, "number('Infinity')").is_nan());
    assert!(count(&c, "number('NaN')").is_nan());
    assert_eq!(count(&c, "number('  -5  ')"), -5.0);
    assert_eq!(count(&c, "number('.5')"), 0.5);
    assert_eq!(count(&c, "number('5.')"), 5.0);
    assert!(count(&c, "number('0x10')").is_nan());
    assert!(!boolean(&c, "'1e3' = 1000"));
}

// exigence: RFC7950-6.4-MUST-1
#[test]
fn xpath_regression_union_priority() {
    let a = tree_standard();
    let c = ctx(&a, "");
    // `|` binds tighter than `=`: compared to the union.
    assert!(boolean(
        &c,
        "/xp:interfaces/interface/name | /xp:interfaces/interface/mtu = 500"
    ));
    assert!(!boolean(
        &c,
        "/xp:interfaces/interface/name | /xp:interfaces/interface/mtu = 501"
    ));
    let e0 = "/xp:interfaces/interface[name='eth0']";
    assert!(boolean(&c, &format!("count({e0}/mtu | {e0}/name) = 2")));
}

// exigence: RFC7950-6.4-MUST-1
#[test]
fn xpath_regression_axes_in_middle() {
    let a = tree_standard();
    let c = ctx(&a, "");
    let e0 = "/xp:interfaces/interface[name='eth0']";
    assert_eq!(
        count(&c, "count(/xp:interfaces/child::interface/name)"),
        3.0
    );
    // `interfaces` (1), three entries, 14 children of eth0, 11 of eth1 and 3 of lo.
    assert_eq!(
        count(&c, "count(/xp:interfaces/descendant-or-self::node())"),
        32.0
    );
    assert_eq!(count(&c, &format!("count({e0}/child::node())")), 14.0);
    assert_eq!(count(&c, &format!("count({e0}/*)")), 14.0);
    assert_eq!(
        nodes(
            &c,
            &format!("{e0}/following-sibling::interface[mtu > 1000]")
        ),
        vec![e("eth1")]
    );
    assert_eq!(
        nodes(&c, &format!("{e0}/following-sibling::interface[2]")),
        vec![e("lo")]
    );
    assert_eq!(
        nodes(
            &c,
            "/xp:interfaces/interface[name='lo']/preceding-sibling::interface[1]"
        ),
        vec![e("eth1")]
    );
    // No text node in a data tree.
    assert_eq!(count(&c, "count(//text())"), 0.0);
}

// exigence: NSO-TEMPLATE-FONCTION-03
#[test]
fn xpath_regression_deref_and_filters() {
    let a = tree_standard();
    let eth0 = ctx(&a, &e("eth0"));
    assert_eq!(
        nodes(&eth0, "deref(current()/ref)/../mtu"),
        vec![format!("{}/mtu", e("eth1"))]
    );
    assert!(boolean(&eth0, "deref(ref)/../mtu > 1000"));
    assert!(!boolean(&eth0, "deref(ref)/../mtu > 9000"));
    let c = ctx(&a, "");
    assert_eq!(
        nodes(&c, "(/xp:interfaces/interface)[2]/name"),
        vec![name_of("eth1")]
    );
    assert_eq!(
        nodes(&c, "(/xp:interfaces/interface)[last()]/name"),
        vec![name_of("lo")]
    );
}

// exigence: RFC7950-6.4-MUST-1
#[test]
fn xpath_regression_relational_strings() {
    let a = tree_standard();
    let c = ctx(&a, "");
    // `(1 < 2)` equals `true`, converted to 1: 1 < 3.
    assert!(boolean(&c, "1 < 2 < 3"));
    // `(3 > 2)` equals 1; 1 > 1 is false.
    assert!(!boolean(&c, "3 > 2 > 1"));
    // `>` binds tighter than `=`.
    assert!(boolean(&c, "2 > 1 = true()"));
}

// exigence: RFC7950-6.4-MUST-3
#[test]
fn xpath_regression_arity() {
    let a = tree_standard();
    let c = ctx(&a, "");
    let eth0 = ctx(&a, &e("eth0"));
    assert!(matches!(error(&c, "not()"), XPathError::Type { .. }));
    assert!(matches!(error(&c, "not(1, 2)"), XPathError::Type { .. }));
    assert!(matches!(
        error(&eth0, "string(1, 2)"),
        XPathError::Type { .. }
    ));
    assert!(matches!(
        error(&eth0, "count(tag, tag)"),
        XPathError::Type { .. }
    ));
    assert!(matches!(error(&c, "true(1)"), XPathError::Type { .. }));
    assert!(matches!(
        error(&c, "substring('a')"),
        XPathError::Type { .. }
    ));
    assert!(matches!(
        error(&c, "position(1)"),
        XPathError::Type { .. }
    ));
}

// exigence: BRIEF-TEST-7
#[test]
fn xpath_regression_flat_depth() {
    let a = tree_standard();
    let c = ctx(&a, "");
    // A flat chain of operators opens no level: only parentheses, predicates and
    // argument lists open one.
    let checksum = vec!["1"; 70].join("+");
    assert_eq!(count(&c, &checksum), 70.0);
    let or = vec!["true()"; 70].join(" or ");
    assert!(boolean(&c, &or));
    let and = vec!["1"; 70].join(" and ");
    assert!(boolean(&c, &and));
    let path = vec!["interface"; 70].join("/");
    assert_eq!(value(&c, &path), XPathValue::Nodes(Vec::new()));
    // 70 nested predicates: parsed to a great depth, rejected at evaluation by the default limit
    // (64), without stack overflow.
    let nested_items = format!("{}1{}", "a[".repeat(70), "]".repeat(70));
    let large = XPathLimits {
        depth: 100_000,
        ..XPathLimits::default()
    };
    let x = succeeded(
        Expression::parse_with_limits(&nested_items, &prefixes(), &large),
        "analyse profonde",
    );
    assert_eq!(
        x.evaluate(&c),
        Err(XPathError::LimitExceeded {
            limit: XPathLimit::Depth
        })
    );
    // Call, call, parenthesis, predicate: four levels for a limit of 3.
    let three = XPathLimits {
        depth: 3,
        ..XPathLimits::default()
    };
    assert_eq!(
        Expression::parse_with_limits("f(g((a[b])))", &prefixes(), &three).err(),
        Some(XPathError::LimitExceeded {
            limit: XPathLimit::Depth
        })
    );
}

// exigence: RFC7950-6.4-MUST-1
#[test]
fn xpath_ancestor_axis_order() {
    // Reverse axes: position counts from the context node (XPath 1.0 §2.4), the result
    // stays in document order.
    let a = tree_standard();
    let mtu = ctx(&a, &format!("{}/mtu", e("eth1")));
    assert_eq!(nodes(&mtu, "ancestor::*[1]"), vec![e("eth1")]);
    assert_eq!(
        nodes(&mtu, "ancestor::*[2]"),
        vec!["/ex-xp:interfaces".to_owned()]
    );
    assert_eq!(
        nodes(&mtu, "ancestor::*[last()]"),
        vec!["/ex-xp:interfaces".to_owned()]
    );
    assert_eq!(count(&mtu, "count(ancestor::*)"), 2.0);
    assert_eq!(
        nodes(&mtu, "ancestor-or-self::*[1]"),
        vec![format!("{}/mtu", e("eth1"))]
    );
    assert_eq!(nodes(&mtu, "ancestor-or-self::*[2]"), vec![e("eth1")]);
    assert_eq!(
        nodes(&mtu, "ancestor-or-self::*[last()]"),
        vec!["/ex-xp:interfaces".to_owned()]
    );
    assert_eq!(count(&mtu, "count(ancestor-or-self::*)"), 3.0);
    // Preceding siblings from the kind leaf: enabled (1), mtu (2), name (3).
    let kind = ctx(&a, &format!("{}/kind", e("eth1")));
    assert_eq!(
        nodes(&kind, "preceding-sibling::*[1]"),
        vec![format!("{}/enabled", e("eth1"))]
    );
    assert_eq!(
        nodes(&kind, "preceding-sibling::*[2]"),
        vec![format!("{}/mtu", e("eth1"))]
    );
    assert_eq!(
        nodes(&kind, "preceding-sibling::*[last()]"),
        vec![format!("{}/name", e("eth1"))]
    );
    // From a list entry: the previous entry.
    let lo = ctx(&a, &e("lo"));
    assert_eq!(
        nodes(&lo, "preceding-sibling::interface[1]"),
        vec![e("eth1")]
    );
    assert_eq!(
        nodes(&lo, "preceding-sibling::interface[2]"),
        vec![e("eth0")]
    );
}

// Cases from the 2nd review of WP210 (D1 to D13). Each result is checked against XPath 1.0, RFC 7950
// §6.4 and the WP201 contract; standard tree unless stated.

/// Tree of `n` entries `n00000`… having `mtu` = 1 and `enabled` = true.
fn big_tree_enabled(n: usize) -> DataTree {
    let mut a = DataTree::new(schema());
    for i in 0..n {
        let base = e(&format!("n{i:05}"));
        txt(&mut a, &format!("{base}/mtu"), "1");
        txt(&mut a, &format!("{base}/enabled"), "true");
    }
    a
}

/// Runs `f` in a 2 MB thread (a stack overflow would abort the process).
fn small_thread<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    // The schema is compiled here, outside the small thread.
    let _ = schema();
    let h = succeeded(
        std::thread::Builder::new()
            .stack_size(2 * 1024 * 1024)
            .spawn(f),
        "création du thread",
    );
    match h.join() {
        Ok(v) => v,
        Err(_) => panic!("panique dans le thread de 2 Mo"),
    }
}

/// Parses and evaluates `text` on the standard tree, at the root, in a 2 MB thread.
fn evaluate_in_small_thread(text: String) -> Result<XPathValue, XPathError> {
    small_thread(move || {
        let a = tree_standard();
        let c = ctx(&a, "");
        evaluate(&c, &text)
    })
}

fn sequence(start: &str, pattern: &str, times: usize) -> String {
    format!("{start}{}", pattern.repeat(times))
}

// exigence: BRIEF-TEST-7
#[test]
fn xpath_review2_flat_sequences_without_stack_overflow() {
    // A flat sequence is at level 0: no `LimitExceeded(Depth)`, no stack overflow.
    assert_eq!(
        evaluate_in_small_thread(sequence("1", "+1", 30_000)),
        Ok(XPathValue::Count(30_001.0))
    );
    assert_eq!(
        evaluate_in_small_thread(sequence("true()", " or true()", 6_000)),
        Ok(XPathValue::Boolean(true))
    );
    assert_eq!(
        evaluate_in_small_thread(sequence("false()", " and true()", 5_000)),
        Ok(XPathValue::Boolean(false))
    );
    assert_eq!(
        evaluate_in_small_thread(sequence("1", " - 1", 15_000)),
        Ok(XPathValue::Count(-14_999.0))
    );
    assert_eq!(
        evaluate_in_small_thread(sequence("1", " * 1", 15_000)),
        Ok(XPathValue::Count(1.0))
    );
    // `(1 = 1) = 1`: the boolean is compared to the number's boolean; the whole sequence stays true.
    assert_eq!(
        evaluate_in_small_thread(sequence("1", " = 1", 15_000)),
        Ok(XPathValue::Boolean(true))
    );
    let union = evaluate_in_small_thread(sequence("/xp:interfaces", " | /xp:interfaces", 3_000));
    let paths = union.map(|v| match v {
        XPathValue::Nodes(n) => n.iter().map(ToString::to_string).collect::<Vec<_>>(),
        other => vec![format!("{other:?}")],
    });
    assert_eq!(paths, Ok(vec!["/ex-xp:interfaces".to_owned()]));
}

// exigence: BRIEF-TEST-7
#[test]
fn xpath_review2_exact_maximum_length() {
    // 65,535 bytes, then exactly 65,536 (default limit): accepted; 65,537: refused.
    let base = sequence("1", "+1", 32_767);
    assert_eq!(base.len(), 65_535);
    let one_more = format!("{base} ");
    let exact = one_more.clone();
    assert_eq!(exact.len(), 65_536);
    let too_much = format!("{base}  ");
    assert_eq!(too_much.len(), 65_537);
    assert_eq!(small_thread(move || parse(&base).map(|_| ())), Ok(()));
    assert_eq!(small_thread(move || parse(&exact).map(|_| ())), Ok(()));
    assert_eq!(
        small_thread(move || parse(&too_much).err()),
        Some(XPathError::LimitExceeded {
            limit: XPathLimit::TextLength
        })
    );
    assert_eq!(
        evaluate_in_small_thread(one_more),
        Ok(XPathValue::Count(32_768.0))
    );
}

// exigence: BRIEF-TEST-7
#[test]
fn xpath_review2_steps_count_work() {
    let a = big_tree_enabled(1000);
    let low = ctx(&a, "").with_limits(XPathLimits {
        steps: 100,
        ..XPathLimits::default()
    });
    let steps = XPathError::LimitExceeded {
        limit: XPathLimit::Steps,
    };
    // Traversing the 11,000 descendants of `interfaces` is examining 11,000 nodes.
    assert_eq!(error(&low, "string(/xp:interfaces)"), steps);
    assert_eq!(error(&low, "string-length(/xp:interfaces)"), steps);
    assert_eq!(
        error(
            &low,
            "/xp:interfaces/interface/mtu = /xp:interfaces/interface/enabled"
        ),
        steps
    );
    assert_eq!(error(&low, "sum(/xp:interfaces/interface/mtu)"), steps);
    // With the default limit: `1` never equals `true`.
    let c = ctx(&a, "");
    assert!(!boolean(
        &c,
        "/xp:interfaces/interface/mtu = /xp:interfaces/interface/enabled"
    ));
    assert_eq!(
        chain(&c, "string(/xp:interfaces/interface[1])"),
        "n000001true"
    );
}

// exigence: BRIEF-TEST-7
#[test]
fn xpath_review2_list_entry_string_value() {
    let a = big_tree_enabled(1000);
    let c = ctx(&a, "");
    let start = Instant::now();
    assert_eq!(count(&c, "count(/xp:interfaces/interface[. = 'zz'])"), 0.0);
    assert_eq!(
        count(&c, "count(/xp:interfaces/interface[. = 'n000001true'])"),
        1.0
    );
    assert!(
        start.elapsed().as_secs_f64() < 2.0,
        "valeur-chaîne d'une entrée trop lente : {:?}",
        start.elapsed()
    );
    // Standard tree: `lo` + `500` + `iteration`.
    let s = tree_standard();
    let cs = ctx(&s, "");
    assert_eq!(
        chain(&cs, "string(/xp:interfaces/interface[3])"),
        "lo500boucle"
    );
    assert_eq!(
        count(&cs, "string-length(/xp:interfaces/interface[3])"),
        11.0
    );
}

// exigence: RFC7950-6.4-MUST-1
#[test]
fn xpath_review2_sibling_axes() {
    let a = tree_standard();
    let c = ctx(&a, "");
    assert_eq!(
        count(
            &c,
            "count(/xp:interfaces/interface/following-sibling::interface)"
        ),
        2.0
    );
    assert_eq!(
        count(
            &c,
            "count(/xp:interfaces/interface/preceding-sibling::interface)"
        ),
        2.0
    );
    assert_eq!(
        nodes(
            &c,
            "/xp:interfaces/interface[3]/preceding-sibling::interface[1]/name"
        ),
        vec![name_of("eth1")]
    );
    assert_eq!(
        nodes(
            &c,
            "/xp:interfaces/interface/following-sibling::interface[1]"
        ),
        vec![e("eth1"), e("lo")]
    );
}

// exigence: BRIEF-TEST-7
#[test]
fn xpath_review2_sibling_axes_big_tree() {
    let a = big_tree_enabled(4000);
    let c = ctx(&a, "");
    let start = Instant::now();
    assert_eq!(
        count(
            &c,
            "count(/xp:interfaces/interface/following-sibling::interface)"
        ),
        3999.0
    );
    assert_eq!(
        count(&c, "count(//interface[preceding-sibling::interface])"),
        3999.0
    );
    assert!(
        start.elapsed().as_secs_f64() < 5.0,
        "axes de fratrie trop lents : {:?}",
        start.elapsed()
    );
}

// exigence: RFC7950-6.4-MUST-1
#[test]
fn xpath_review2_node_tests_first_step() {
    let a = tree_standard();
    let eth0 = ctx(&a, &e("eth0"));
    assert_eq!(count(&eth0, "count(node())"), 14.0);
    assert_eq!(count(&eth0, "count(*)"), 14.0);
    assert_eq!(count(&eth0, "count(text())"), 0.0);
    assert_eq!(count(&eth0, "count(comment())"), 0.0);
    assert_eq!(count(&eth0, "count(processing-instruction())"), 0.0);
    assert_eq!(count(&eth0, "count(child::comment())"), 0.0);
    assert_eq!(count(&eth0, "count(child::text())"), 0.0);
    assert_eq!(count(&eth0, "count(tag/text())"), 0.0);
    assert_eq!(count(&eth0, "count(self::node())"), 1.0);
}

// exigence: RFC7950-6.4-MUST-1
#[test]
fn xpath_review2_union_priority() {
    let a = tree_standard();
    let c = ctx(&a, "");
    let m1 = "/xp:interfaces/interface[1]/mtu";
    let m2 = "/xp:interfaces/interface[2]/mtu";
    let m3 = "/xp:interfaces/interface[3]/mtu";
    // `|` binds more tightly than `+`, `*` and the unary `-` (XPath 1.0 §3.3 and §3.4).
    assert_eq!(count(&c, &format!("{m1} | {m2} + 1")), 1501.0);
    assert_eq!(count(&c, &format!("{m1} | {m2} * 2")), 3000.0);
    assert_eq!(count(&c, &format!("-{m1} | {m3}")), -1500.0);
    // A low step limit also bounds `eth0/mtu`.
    assert_eq!(count(&c, &format!("1 + {m2} | {m1}")), 1501.0);
    assert!(boolean(
        &c,
        "/xp:interfaces/interface/mtu | /xp:interfaces/interface/name = 1500"
    ));
    assert_eq!(count(&c, &format!("count({m1} | {m2}) * 2")), 4.0);
}

// exigence: RFC7950-6.4-MUST-1
#[test]
fn xpath_review2_deref_respects_masks() {
    let a = tree_standard();
    let free = ctx(&a, &e("eth0"));
    assert_eq!(count(&free, "count(deref(ref))"), 1.0);
    let masked = ctx(&a, &e("eth0")).with_masked_nodes(vec![norm(&a, &e("eth1"))]);
    assert_eq!(count(&masked, "count(deref(ref))"), 0.0);
    assert_eq!(count(&masked, "count(../interface[name='eth1'])"), 0.0);
    // A low step limit also bounds `deref`.
    let low = ctx(&a, &e("eth0")).with_limits(XPathLimits {
        steps: 3,
        ..XPathLimits::default()
    });
    assert_eq!(
        error(&low, "deref(ref)"),
        XPathError::LimitExceeded {
            limit: XPathLimit::Steps
        }
    );
}

// exigence: RFC7950-6.4-MUST-1
#[test]
fn xpath_review2_filters_on_primary() {
    let a = tree_standard();
    let eth0 = ctx(&a, &e("eth0"));
    assert_eq!(count(&eth0, "count(deref(ref)[1])"), 1.0);
    assert_eq!(count(&eth0, "count(deref(ref)[2])"), 0.0);
    assert_eq!(count(&eth0, "count(current()[1])"), 1.0);
    assert_eq!(chain(&eth0, "string(current()[name='eth0']/name)"), "eth0");
    let with_variable = ctx(&a, "").with_variable(
        "x",
        XPathValue::Nodes(vec![norm(&a, &e("eth0")), norm(&a, &e("eth1"))]),
    );
    assert_eq!(count(&with_variable, "count($x[2])"), 1.0);
    assert_eq!(chain(&with_variable, "string($x[2]/name)"), "eth1");
    // 14 + 11 + 3 children of the three entries.
    assert!(matches!(
        error(&ctx(&a, ""), "'a'[1]"),
        XPathError::Type { .. }
    ));
}

// exigence: RFC7950-6.4-MUST-1
#[test]
fn xpath_review2_star_prefix() {
    let a = tree_standard();
    let c = ctx(&a, "");
    assert_eq!(count(&c, "count(/xp:interfaces/xp:*)"), 3.0);
    assert_eq!(count(&c, "count(/yp:*)"), 1.0);
    // 14 + 11 + 3 children of the three inputs.
    assert_eq!(count(&c, "count(/xp:interfaces/interface/xp:*)"), 28.0);
    assert_eq!(count(&ctx(&a, &e("eth0")), "count(xp:*)"), 14.0);
    assert_eq!(
        error(&c, "count(/zz:*)"),
        XPathError::UnknownPrefix {
            path_prefix: "zz".to_owned()
        }
    );
    // `xp:` without a local name is malformed.
    assert!(matches!(
        parse("xp:").err(),
        Some(XPathError::Syntax { .. })
    ));
}

// exigence: RFC7950-6.4-MUST-3
#[test]
fn xpath_review2_slash_followed_by_operator() {
    let a = tree_standard();
    let c = ctx(&a, "");
    assert!(boolean(&c, "/ = /"));
    assert_eq!(count(&c, "count(/ | /)"), 1.0);
    assert_eq!(
        nodes(&c, "/ | /xp:interfaces"),
        vec!["/".to_owned(), "/ex-xp:interfaces".to_owned()]
    );
    assert!(boolean(&c, "count(/) = 1"));
    assert!(boolean(&c, "/ and true()"));
    // Three nested calls exceed a limit of 2, at evaluation too.
    assert!(!boolean(&c, "/ < 1"));
}

// exigence: BRIEF-TEST-7
#[test]
fn xpath_review2_evaluation_call_depth() {
    let a = tree_standard();
    let nested_items = "not(not(not(true())))";
    let large = ctx(&a, "").with_limits(XPathLimits {
        depth: 10,
        ..XPathLimits::default()
    });
    assert!(!boolean(&large, nested_items));
    // Under the limit: the error is that of the unknown function, never a limit error.
    let tight = ctx(&a, "").with_limits(XPathLimits {
        depth: 2,
        ..XPathLimits::default()
    });
    assert_eq!(
        error(&tight, nested_items),
        XPathError::LimitExceeded {
            limit: XPathLimit::Depth
        }
    );
    // Under the limit: the error is that of the unknown function, never a limit.
    match error(&large, "f(g((a[b])))") {
        XPathError::UnknownFunction { name } => assert!(name == "f" || name == "g", "{name}"),
        other => panic!("FonctionInconnue attendue, reçu {other:?}"),
    }
}

// exigence: RFC7950-6.4-MUST-1
#[test]
fn xpath_review2_module_of_names_without_prefix() {
    let a = tree_standard();
    // Current node in `example-xp`: `name` is `example-xp:name`, absent from one entry of `example-yp`.
    let eth0 = ctx(&a, &e("eth0"));
    assert_eq!(
        count(&eth0, "count(/yp:interfaces/yp:interface[name='y1'])"),
        0.0
    );
    assert_eq!(
        count(&eth0, "count(/yp:interfaces/yp:interface[yp:name='y1'])"),
        1.0
    );
    assert_eq!(count(&eth0, "count(/yp:interfaces/z)"), 0.0);
    assert_eq!(count(&eth0, "count(/yp:interfaces/yp:z)"), 1.0);
    assert_eq!(
        count(&eth0, "count(/xp:interfaces/interface[name='eth0'])"),
        1.0
    );
    // Current node: the root: any module.
    let root = ctx(&a, "");
    assert_eq!(
        count(&root, "count(/yp:interfaces/interface[name='y1'])"),
        1.0
    );
    assert_eq!(count(&root, "count(/interfaces/interface)"), 4.0);
}
