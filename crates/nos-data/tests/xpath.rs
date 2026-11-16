//! Tests d'acceptation (WP210T) : évaluation XPath 1.0 sur l'arbre de données (`nos_data::xpath`).
//!
//! Les propriétés sont dans `prop_xpath.rs`. Les modules YANG sont inventés et écrits ici : `example-xp`
//! (préfixe `xp`, le module des interfaces) et `example-yp` (préfixe `yp`, qui a lui aussi un conteneur
//! `interfaces` : il sert aux cas de préfixes et de noms sans préfixe).
//!
//! Écarts à la spec WP210T, tranchés en faveur du contrat WP201 (`WP201-contrat-j2-data.md`) :
//! - un nom sans préfixe appartient au module du **nœud courant** (`current()`), pas au module de la
//!   table `Prefixes` ;
//! - `deref()`, `enum-value()`, `bit-is-set()` sur un autre type : ensemble vide, `NaN`, `false` ;
//! - `name()` est `module:name`, `local-name()` le nom, `namespace-uri()` l'espace de noms ;
//! - les axes `following` et `preceding` ont un sens dans l'arbre de données ; seuls `attribute` et
//!   `namespace` rendent l'ensemble vide ;
//! - l'arbre de `xpath_set_limit` a 3 000 entrées (9 000 nœuds) et non 20 000 : la limite de
//!   100 est dépassée de la même façon et le test reste rapide en profil `dev`.
//!
//! Données de l'arbre standard (`tree_standard`), entrées insérées dans le désordre :
//! `eth0` (mtu 1500, enabled true, kind ethernet, tags a et b, mode up, flags `a`, ref `eth1`,
//! cible `eth1`), `eth1` (mtu 9000, enabled false, kind gigabit, tag c, mode down, flags `a b`, ref
//! `zz`, cible `nope`) et `lo` (mtu 500). Ordre du document : `eth0`, `eth1`, `lo` (clés).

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

/// Chemin normalisé d'un chemin texte (`""` et `"/"` : la racine).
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

/// Chemin texte normalisé de l'entrée `name` de `interface`.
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

/// Arbre standard ; `order` est l'ordre d'insertion des trois entrées.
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

/// Contexte dont le nœud courant est `at` (chemin texte ; `""` : la racine).
fn ctx<'a>(a: &'a DataTree, at: &str) -> XPathContext<'a> {
    XPathContext::new(a, &norm(a, at))
}

fn evaluate(c: &XPathContext<'_>, text: &str) -> Result<XPathValue, XPathError> {
    parse(text)?.evaluate(c)
}

fn value(c: &XPathContext<'_>, text: &str) -> XPathValue {
    succeeded(evaluate(c, text), text)
}

/// Chemins (forme texte) de l'ensemble de nœuds rendu par `text`.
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

/// L'erreur de l'analyse ou, à défaut, de l'évaluation de `text`.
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
    // La racine est le chemin vide.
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
    // Un nom absent du schéma ne trouve rien : ce n'est pas une erreur.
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
    // Deux modules déclarent chacun le préfixe `p` pour des modules différents.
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
    // L'expression garde sa table.
    assert_eq!(e2.prefixes().module("p"), Some("ex-yp"));
    assert_eq!(e2.text(), count);
}

// exigence: RFC7950-6.4-MUST-2
#[test]
fn xpath_unknown_prefix_error() {
    let a = tree_standard();
    let c = ctx(&a, "");
    // Préfixe absent de la table : erreur à l'analyse, qui nomme le préfixe.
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
    // Préfixe de la table dont le module n'est pas dans le schéma : erreur à l'évaluation.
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
    // Les conversions de `XPathValue` sont celles des fonctions.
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
    // Sémantique existentielle : vrai si UN nœud convient.
    assert!(boolean(&c, "xp:interfaces/xp:interface/xp:mtu = 1500"));
    assert!(boolean(&c, "xp:interfaces/xp:interface/xp:mtu != 1500"));
    assert!(!boolean(&c, "xp:interfaces/xp:interface/xp:mtu = 123"));
    assert!(boolean(&c, "//xp:mtu > 8000"));
    assert!(boolean(&c, "//xp:mtu < 600"));
    assert!(!boolean(&c, "//xp:mtu > 9000"));
    // Deux ensembles : une paire suffit (`name` eth1 égale `ref` eth1).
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
    // Ensemble vide : toute comparaison avec une chaîne ou un nombre est fausse, `!=` aussi.
    assert!(!boolean(&c, "//xp:absente = ''"));
    assert!(!boolean(&c, "//xp:absente != ''"));
    assert!(!boolean(&c, "//xp:absente = 0"));
    // Ensemble contre booléen : `boolean(set)` est comparé.
    assert!(boolean(&c, "//xp:absente = false()"));
    assert!(boolean(&c, "//xp:mtu = true()"));
    // Chaîne et nombre : la valeur de la feuille est convertie.
    assert!(boolean(
        &c,
        "//xp:interface[xp:mtu = '1500']/xp:name = 'eth0'"
    ));
    assert!(boolean(&c, "1 = 1.0"));
    assert!(!boolean(&c, "'a' = 'b'"));
}

// Fonction XPath de YANG (RFC 7950 section 10) : aucun MUST extrait, test unitaire de la fonction.
// exigence: BRIEF-TEST-1
#[test]
fn xpath_current_in_predicate() {
    let a = tree_standard();
    // `current()` est le nœud de contexte de départ (la feuille `ref` d'eth0, valeur eth1), pas le
    // nœud du prédicat (sinon toutes les entrées conviendraient).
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
    // Même dans un prédicat imbriqué.
    assert_eq!(
        nodes(
            &c,
            "//xp:interface[xp:mtu > 100][xp:name = current()]/xp:mtu"
        ),
        names(&["/ex-xp:interfaces/interface[name='eth1']/mtu"])
    );
}

// exigence: NSO-TEMPLATE-FONCTION-03
// Fonction XPath de YANG (RFC 7950 section 10) : aucun MUST extrait, test unitaire de la fonction.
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
    // `instance-identifier` : le nœud désigné.
    assert_eq!(
        nodes(&c, "deref(../xp:cible)"),
        names(&["/ex-xp:interfaces/interface[name='eth1']"])
    );
    // Tout autre type : ensemble vide, pas une erreur (RFC 7950 §10.3.1).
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
    // `ref` vaut `zz` : aucune entrée de ce nom.
    assert_eq!(
        value(&c, "deref(../xp:ref)"),
        XPathValue::Nodes(Vec::new())
    );
    assert_eq!(
        value(&c, "deref(../xp:ref)/../xp:mtu"),
        XPathValue::Nodes(Vec::new())
    );
    // `target` désigne `nope`, absente.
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
    // Ancrée aussi à la fin.
    assert!(!boolean(&c, "re-match('eth0x', 'eth[0-9]')"));
    assert!(boolean(&c, "re-match('abc', '.*')"));
    assert!(boolean(&c, "re-match('', '.*')"));
    assert!(boolean(&c, "re-match(xp:address, '[0-9.]+/[0-9]+')"));
    assert!(!boolean(&c, "re-match(xp:address, '[0-9]+')"));
    // Motif invalide.
    assert!(matches!(
        error(&c, "re-match('eth0', '[')"),
        XPathError::Type { .. }
    ));
}

// Fonction XPath de YANG (RFC 7950 section 10) : aucun MUST extrait, test unitaire de la fonction.
// exigence: BRIEF-TEST-1
#[test]
fn xpath_derived_from() {
    let a = tree_standard();
    let eth0 = ctx(&a, &e("eth0")); // kind = ethernet
    let eth1 = ctx(&a, &e("eth1")); // kind = gigabit
    assert!(boolean(&eth0, "derived-from(xp:kind, 'xp:lien')"));
    // L'identité elle-même n'est pas « dérivée » d'elle-même.
    assert!(!boolean(&eth0, "derived-from(xp:kind, 'xp:ethernet')"));
    assert!(boolean(
        &eth0,
        "derived-from-or-self(xp:kind, 'xp:ethernet')"
    ));
    assert!(!boolean(&eth0, "derived-from(xp:kind, 'xp:gigabit')"));
    // Dérivation sur deux niveaux.
    assert!(boolean(&eth1, "derived-from(xp:kind, 'xp:lien')"));
    assert!(boolean(&eth1, "derived-from(xp:kind, 'xp:ethernet')"));
    assert!(!boolean(&eth1, "derived-from(xp:kind, 'xp:gigabit')"));
    assert!(boolean(
        &eth1,
        "derived-from-or-self(xp:kind, 'xp:gigabit')"
    ));
    // `derived-from(ethernet, gigabit)` : faux (l'inverse n'est pas vrai).
    assert!(!boolean(
        &eth0,
        "derived-from-or-self(xp:kind, 'xp:gigabit')"
    ));
    // N'importe quel nœud de l'ensemble convient (RFC 7950 §10.4.1) : eth1 est le second.
    assert!(boolean(
        &eth0,
        "derived-from(../xp:interface/xp:kind, 'xp:ethernet')"
    ));
    // Ensemble vide, nœud d'un autre type.
    assert!(!boolean(&eth0, "derived-from(xp:absente, 'xp:lien')"));
    assert!(!boolean(&eth0, "derived-from(xp:mtu, 'xp:lien')"));
    // Identité sans préfixe : le module courant de la table.
    assert!(boolean(&eth1, "derived-from(xp:kind, 'lien')"));
    // Identité inconnue du schéma.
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
    // Autre type, ensemble vide : `NaN`, `false` (RFC 7950 §10.5.1, §10.6.1).
    assert!(count(&eth0, "enum-value(xp:mtu)").is_nan());
    assert!(count(&lo, "enum-value(xp:mode)").is_nan());
    assert!(count(&eth0, "enum-value(xp:absente)").is_nan());
    assert!(!boolean(&eth0, "bit-is-set(xp:mtu, 'a')"));
    assert!(!boolean(&lo, "bit-is-set(xp:flags, 'a')"));
    // Un bit inexistant n'est pas positionné.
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
    // Une variable déjà définie est remplacée.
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
    // L'analyse ne contrôle pas les noms de fonctions (contrat WP201 § 2.2, règle 6).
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
    // Unicode : les positions sont comptées en caractères, pas en octets.
    assert_eq!(count(&c, "string-length('é€')"), 2.0);
    assert_eq!(count(&c, "string-length(xp:desc)"), 9.0);
    assert_eq!(chain(&c, "substring('é€xyz', 2, 2)"), "€x");
    assert_eq!(chain(&c, "substring('é€xyz', 1, 1)"), "é");
    assert_eq!(chain(&c, "substring-before('é€/z', '/')"), "é€");
    assert_eq!(chain(&c, "substring-after('é€/z', '€')"), "/z");
    assert_eq!(chain(&c, "translate('é€', 'é€', 'eE')"), "eE");
    assert_eq!(chain(&c, "normalize-space(xp:desc)"), "café €uro");
    // Sans argument : le nœud de contexte.
    assert_eq!(
        count(&ctx(&a, &format!("{}/name", e("eth0"))), "string-length()"),
        4.0
    );
    // Mauvais nombre d'arguments.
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
// Fonction XPath de YANG (RFC 7950 section 10) : aucun MUST extrait, test unitaire de la fonction.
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
    // Noms.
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
    // Premier nœud en ordre du document ; ensemble vide et racine : chaîne vide.
    assert_eq!(chain(&c, "name(//xp:interface)"), "ex-xp:interface");
    assert_eq!(chain(&c, "name(//xp:absente)"), "");
    assert_eq!(chain(&c, "local-name(//xp:absente)"), "");
    assert_eq!(chain(&c, "namespace-uri(//xp:absente)"), "");
    assert_eq!(chain(&root, "name()"), "");
    assert_eq!(chain(&root, "local-name()"), "");
    assert_eq!(chain(&root, "namespace-uri()"), "");
    // Nombres.
    assert_eq!(count(&root, "floor(1.5)"), 1.0);
    assert_eq!(count(&root, "ceiling(1.2)"), 2.0);
    assert_eq!(count(&root, "round(2.5)"), 3.0);
    assert_eq!(count(&root, "7 mod 3"), 1.0);
    assert_eq!(count(&root, "-7 mod 3"), -1.0);
    assert_eq!(count(&root, "7 div 2"), 3.5);
    assert_eq!(count(&root, "2 * 3 + 4 - 1"), 9.0);
    // `id()` rend toujours l'ensemble vide, `lang()` toujours faux (contrat WP201 § 2.2, règle 4).
    assert_eq!(value(&root, "id('x')"), XPathValue::Nodes(Vec::new()));
    assert!(!boolean(&root, "lang('en')"));
    // Mauvais type d'argument.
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
    // Axe inverse : la proximité compte, le résultat reste en ordre du document.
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
    // `following` et `preceding` : hors des descendants et des ancêtres.
    assert_eq!(
        nodes(&entree1, "following::xp:mtu"),
        names(&["/ex-xp:interfaces/interface[name='lo']/mtu"])
    );
    assert_eq!(
        nodes(&entree1, "preceding::xp:mtu"),
        names(&["/ex-xp:interfaces/interface[name='eth0']/mtu"])
    );
    // `attribute` et `namespace` : toujours vides dans un arbre de données.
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
    // L'ordre des opérandes est sans effet.
    assert_eq!(nodes(&c, "//xp:enabled | //xp:mtu"), expected);
    // Pas de doublon.
    assert_eq!(nodes(&c, "//xp:mtu | //xp:mtu").len(), 3);
    assert_eq!(nodes(&c, "//xp:mtu | //xp:interface/xp:mtu").len(), 3);
    // Une union de valeurs qui ne sont pas des ensembles de nœuds.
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
    // Concaténation, en ordre du document, des formes canoniques des feuilles descendantes.
    assert_eq!(
        chain(&c, "string(/xp:interfaces/xp:interface[3])"),
        "lo500boucle"
    );
    assert_eq!(
        chain(&c, "string(/xp:interfaces/xp:interface[xp:name='lo'])"),
        "lo500boucle"
    );
    // Plusieurs nœuds : la valeur du premier.
    assert_eq!(chain(&c, "string(//xp:mtu)"), "1500");
    // Conteneur sans feuille descendante.
    assert_eq!(chain(&c, "string(/yp:interfaces/yp:interface)"), "y1");
}

// exigence: RFC7950-6.4-MUST-1, NSO-TEMPLATE-FONCTION-01
#[test]
fn xpath_string_value_types() {
    // Valeurs-chaînes des types (contrat WP201 § 2.2, règle 7).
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
    // Identityref : le préfixe est celui du module qui DÉFINIT l'identité (`example-yp`), pas celui du
    // module de la feuille (`example-xp`).
    let mut b = DataTree::new(schema());
    txt(&mut b, &format!("{}/kind", e("eth9")), "ex-yp:rapide");
    let eth9 = ctx(&b, &e("eth9"));
    assert_eq!(chain(&eth9, "string(xp:kind)"), "yp:rapide");
    assert!(boolean(&eth9, "derived-from(xp:kind, 'xp:gigabit')"));
}

// exigence: RFC7950-6.4-MUST-1
#[test]
fn xpath_container_without_empty_presence() {
    // Un conteneur sans `presence` dont le parent existe existe, même vide (RFC 7950 §6.4.1).
    let a = DataTree::new(schema());
    let c = ctx(&a, "");
    assert_eq!(count(&c, "count(/xp:vide)"), 1.0);
    assert_eq!(chain(&c, "string(/xp:vide)"), "");
    assert_eq!(count(&c, "count(/xp:vide/xp:v)"), 0.0);
    assert_eq!(count(&c, "count(/xp:interfaces/xp:interface)"), 0.0);
    // La racine existe toujours, même pour un arbre vide.
    assert_eq!(nodes(&c, "/"), names(&["/"]));
    assert_eq!(nodes(&c, "."), names(&["/"]));
}

// exigence: RFC7950-6.4-MUST-1
#[test]
fn xpath_names_without_prefix_current_node_module() {
    let a = tree_standard();
    // Nœud courant dans `example-xp` : `interface` est `xp:interface`.
    let xp = ctx(&a, "/ex-xp:interfaces");
    assert_eq!(count(&xp, "count(interface)"), 3.0);
    assert_eq!(count(&xp, "count(/interfaces/interface)"), 3.0);
    // Nœud courant dans `example-yp` : le même nom désigne le nœud de `example-yp`.
    let yp = ctx(&a, "/ex-yp:interfaces");
    assert_eq!(count(&yp, "count(interface)"), 1.0);
    assert_eq!(count(&yp, "count(/interfaces/interface)"), 1.0);
    assert_eq!(count(&yp, "count(/xp:interfaces/interface)"), 0.0);
    assert_eq!(count(&yp, "count(/yp:interfaces/interface)"), 1.0);
    assert_eq!(count(&yp, "count(/xp:interfaces/xp:interface)"), 3.0);
    // Nœud courant : la racine : un nom sans préfixe est cherché dans tous les modules.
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

    // Masque : le nœud et ses descendants disparaissent de tout ensemble et des axes.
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
    // Les masques s'additionnent ; un chemin absent est ignoré.
    let m2 = m.with_masked_nodes(vec![eth0.clone(), absent.clone()]);
    assert_eq!(count(&m2, "count(//xp:interface)"), 1.0);
    let ignore = ctx(&a, "").with_masked_nodes(vec![absent.clone()]);
    assert_eq!(count(&ignore, "count(//xp:interface)"), 3.0);

    // Nœud factice : présent, sans valeur ni enfant.
    let f = ctx(&a, "").with_dummy_nodes(vec![eth0.clone()]);
    assert_eq!(count(&f, "count(/xp:interfaces/xp:interface)"), 3.0);
    assert_eq!(chain(&f, "string(/xp:interfaces/xp:interface[1])"), "");
    assert_eq!(count(&f, "count(/xp:interfaces/xp:interface[1]/*)"), 0.0);
    assert_eq!(count(&f, "count(//xp:tag)"), 1.0);
    assert_eq!(f.dummy_nodes().len(), 1);
    let fm = ctx(&a, "").with_dummy_nodes(vec![eth0_mtu]);
    assert_eq!(count(&fm, "count(//xp:mtu)"), 3.0);
    assert_eq!(chain(&fm, "string(//xp:interface[1]/xp:mtu)"), "");

    // Un masque l'emporte sur un nœud factice.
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
    // Une feuille absente aussi.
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
    // Hors de l'arbre fourni : rien, même si l'entrée existe dans l'arbre complet.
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
    // Un nœud de contexte qui n'est pas dans l'arbre fourni.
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
    // Défaut : 64.
    assert_eq!(
        parse(&parentheses(100)).err(),
        Some(XPathError::LimitExceeded {
            limit: XPathLimit::Depth
        })
    );
    assert!(parse(&parentheses(10)).is_ok());
    // Limite choisie : 8.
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
    // Prédicats et appels de fonction imbriqués comptent aussi.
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
    // La profondeur est aussi contrôlée à l'évaluation (imbrication d'appels, que l'analyse ne
    // peut pas supprimer comme des parenthèses).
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
    // Avec la limite par défaut : le résultat complet (les `name` et `mtu` de chaque entrée).
    let c = ctx(&a, "");
    assert_eq!(count(&c, "count(//*/*/*)"), 6000.0);
    // Avec `set_size = 100` : `LimitExceeded`.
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
    // Résultat intermédiaire compris, et union de deux grands ensembles.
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
    // Sous la limite : accepté (3 nœuds pour 100).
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
    // Les limites s'appliquent par expression : le compteur repart de zéro à chaque appel.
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
    // Une longueur égale à la limite est acceptée ; un octet de plus ne l'est plus.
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
    // La limite compte des octets, pas des caractères : `é` en prend deux.
    let l3 = XPathLimits {
        text_length: 3,
        ..XPathLimits::default()
    };
    assert!(Expression::parse_with_limits("'é'", &prefixes(), &l3).is_err());
    // Une chaîne calculée est bornée aussi.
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
    // (texte, position attendue en octets du premier caractère fautif).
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
        // `é` prend deux octets : la position est en octets, pas en caractères.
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
    // Chaîne non fermée : une erreur de syntaxe dont la position est dans le texte.
    match parse("'non fermée") {
        Err(XPathError::Syntax { position, .. }) => {
            assert!(position <= "'non fermée".len(), "position hors du texte");
        }
        other => panic!("Syntaxe attendue, reçu {other:?}"),
    }
    // L'erreur de syntaxe passe avant toute lecture d'arbre : elle ne dépend pas de l'arbre.
    let a = tree_standard();
    assert!(matches!(
        error(&ctx(&a, ""), "1 +"),
        XPathError::Syntax { position: 3, .. }
    ));
    // Un texte valide reste valide.
    assert!(parse("a[1]").is_ok());
}

/// Fonction de test : rend son premier argument.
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

/// Fonction de test : décrit le type de ses arguments et le nœud de contexte.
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

/// Fonction de test : échoue toujours.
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
    // La fonction reçoit ses arguments évalués et rend sa valeur.
    assert_eq!(
        nodes(&c, "sort-by(//xp:name, 'x')"),
        names(&[
            "/ex-xp:interfaces/interface[name='eth0']/name",
            "/ex-xp:interfaces/interface[name='eth1']/name",
            "/ex-xp:interfaces/interface[name='lo']/name"
        ])
    );
    assert_eq!(chain(&c, "sort-by('premier', 2)"), "premier");
    // Arguments de types différents, évalués avant l'appel ; le contexte est celui de l'appel.
    let d = ctx(&a, &e("eth0")).with_function("decrit", Arc::new(Described));
    assert_eq!(
        chain(&d, "decrit(1 + 1, 'a', //xp:mtu, 1 = 1)"),
        "nombre:2,chaine:a,noeuds:3,booleen:true | /ex-xp:interfaces/interface[name='eth0']"
    );
    assert_eq!(
        chain(&d, "decrit()"),
        " | /ex-xp:interfaces/interface[name='eth0']"
    );
    // Une erreur de la fonction remonte telle quelle.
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
    // Sans la fonction : `UnknownFunction`.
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
    // Une fonction ajoutée ne remplace jamais une fonction de base ni de RFC 7950 §10.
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
    // `evaluate_boolean(e, c)` vaut `evaluate(e, c)?.as_boolean()` (X6).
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
    // `evaluate_nodes` : un ensemble de nœuds, sinon `Type`.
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
    // `parse` ne lit aucun arbre (X5) et rend deux fois la même expression (X1).
    let p = prefixes();
    let t = "count(/xp:interfaces/xp:interface[xp:mtu > $seuil]) > 0";
    let x1 = succeeded(Expression::parse(t, &p), t);
    let x2 = succeeded(Expression::parse(t, &p), t);
    assert_eq!(x1, x2);
    assert_eq!(x1.text(), t);
    assert_eq!(x1.prefixes(), &p);
    // Les erreurs ne dépendent que du texte, de la table et des limites.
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
    // `a/a/a…` sur 5 000 niveaux : un nom absent du schéma ne trouve rien.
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
    // Octets NUL : erreur de syntaxe, pas de panique.
    assert!(matches!(
        parse("\0").err(),
        Some(XPathError::Syntax { position: 0, .. })
    ));
    // Division par zéro : l'infini et `NaN`, jamais une erreur.
    assert_eq!(count(&c, "1 div 0"), f64::INFINITY);
    assert_eq!(count(&c, "-1 div 0"), f64::NEG_INFINITY);
    assert!(count(&c, "0 div 0").is_nan());
    assert!(count(&c, "1 mod 0").is_nan());
}

// Cas de non-régression : formes XPath 1.0 courantes dans les `must` et les `when`. Chaque résultat
// est celui de XPath 1.0 (priorités §3.4, positions §2.4, `number()` §4.4, comparaisons §3.4),
// de RFC 7950 §6.4 et du contrat WP201 ; arbre standard.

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
    // Un `]` dans un littéral ne ferme pas le prédicat.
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
    // Dernier enfant d'`eth0` : la feuille vide `bouclee`.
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
    // Les blancs de XPath 1.0 sont l'espace, la tabulation, le retour chariot et le saut de ligne.
    assert!(boolean(&eth0, "mtu = 1500\nand enabled"));
    assert!(boolean(&eth0, "mtu = 1500\tand enabled"));
    assert!(boolean(&eth0, "mtu = 1500\r\nand\n\tenabled"));
    assert!(boolean(&eth0, "\n  mtu\n=\n1500\n"));
}

// exigence: RFC7950-6.4-MUST-3
#[test]
fn xpath_regression_operator_names() {
    // Un nom de nœud peut finir par `or`, `and`, `div` ou `mod`, ou s'écrire comme un opérateur.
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
    // `inf` et `nan` sont des noms de nœuds, pas des nombres.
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
    // `|` lie plus fort que `=` : on compare à l'union.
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
    // `interfaces` (1), trois entrées, 14 enfants d'eth0, 11 d'eth1 et 3 de lo.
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
    // Aucun nœud de texte dans un arbre de données.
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
    // `(1 < 2)` vaut `true`, converti en 1 : 1 < 3.
    assert!(boolean(&c, "1 < 2 < 3"));
    // `(3 > 2)` vaut 1 ; 1 > 1 est faux.
    assert!(!boolean(&c, "3 > 2 > 1"));
    // `>` lie plus fort que `=`.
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
    // Une chaîne d'opérateurs à plat n'ouvre aucun niveau : seuls parenthèses, prédicats et
    // listes d'arguments en ouvrent.
    let checksum = vec!["1"; 70].join("+");
    assert_eq!(count(&c, &checksum), 70.0);
    let or = vec!["true()"; 70].join(" or ");
    assert!(boolean(&c, &or));
    let and = vec!["1"; 70].join(" and ");
    assert!(boolean(&c, &and));
    let path = vec!["interface"; 70].join("/");
    assert_eq!(value(&c, &path), XPathValue::Nodes(Vec::new()));
    // 70 prédicats imbriqués : analysés avec une grande profondeur, refusés à l'évaluation par la
    // limite par défaut (64), sans dépassement de pile.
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
    // Appel, appel, parenthèse, prédicat : quatre niveaux pour une limite de 3.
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
    // Axes inverses : la position compte depuis le nœud de contexte (XPath 1.0 §2.4), le résultat
    // reste en ordre du document.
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
    // Frères précédents depuis la feuille kind : enabled (1), mtu (2), name (3).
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
    // Depuis une entrée de liste : l'entrée précédente.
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

// Cas de la 2e relecture de WP210 (D1 à D13). Chaque résultat est vérifié contre XPath 1.0, RFC 7950
// §6.4 et le contrat WP201 ; arbre standard sauf mention.

/// Arbre de `n` entrées `n00000`… ayant `mtu` = 1 et `enabled` = true.
fn big_tree_enabled(n: usize) -> DataTree {
    let mut a = DataTree::new(schema());
    for i in 0..n {
        let base = e(&format!("n{i:05}"));
        txt(&mut a, &format!("{base}/mtu"), "1");
        txt(&mut a, &format!("{base}/enabled"), "true");
    }
    a
}

/// Exécute `f` dans un thread de 2 Mo (un dépassement de pile ferait avorter le processus).
fn small_thread<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    // Le schéma est compilé ici, hors du petit thread.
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

/// Analyse et évalue `text` sur l'arbre standard, à la racine, dans un thread de 2 Mo.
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
    // Une suite à plat est au niveau 0 : ni `LimitExceeded(Depth)`, ni dépassement de pile.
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
    // `(1 = 1) = 1` : le booléen est comparé au booléen du nombre ; toute la suite reste vraie.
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
    // 65 535 octets, puis exactement 65 536 (limite par défaut) : acceptés ; 65 537 : refusé.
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
    // Parcourir les 11 000 descendants d'`interfaces` est examiner 11 000 nœuds.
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
    // Avec la limite par défaut : `1` n'égale jamais `true`.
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
    // Arbre standard : `lo` + `500` + `iteration`.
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
    // `|` lie plus fort que `+`, `*` et le `-` unaire (XPath 1.0 §3.3 et §3.4).
    assert_eq!(count(&c, &format!("{m1} | {m2} + 1")), 1501.0);
    assert_eq!(count(&c, &format!("{m1} | {m2} * 2")), 3000.0);
    assert_eq!(count(&c, &format!("-{m1} | {m3}")), -1500.0);
    // La première valeur de l'union en ordre du document est `eth0/mtu`.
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
    // Une limite d'étapes basse borne aussi `deref`.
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
    // Un filtre exige un ensemble de nœuds : erreur de type, pas de syntaxe.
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
    // 14 + 11 + 3 enfants des trois entrées.
    assert_eq!(count(&c, "count(/xp:interfaces/interface/xp:*)"), 28.0);
    assert_eq!(count(&ctx(&a, &e("eth0")), "count(xp:*)"), 14.0);
    assert_eq!(
        error(&c, "count(/zz:*)"),
        XPathError::UnknownPrefix {
            path_prefix: "zz".to_owned()
        }
    );
    // `xp:` sans nom local est mal formé.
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
    // La valeur-chaîne de la racine n'est pas un nombre.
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
    // Trois appels imbriqués dépassent une limite de 2, à l'évaluation aussi.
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
    // Sous la limite : l'erreur est celle de la fonction inconnue, jamais une limite.
    match error(&large, "f(g((a[b])))") {
        XPathError::UnknownFunction { name } => assert!(name == "f" || name == "g", "{name}"),
        other => panic!("FonctionInconnue attendue, reçu {other:?}"),
    }
}

// exigence: RFC7950-6.4-MUST-1
#[test]
fn xpath_review2_module_of_names_without_prefix() {
    let a = tree_standard();
    // Nœud courant dans `example-xp` : `name` est `example-xp:name`, absent d'une entrée de `example-yp`.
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
    // Nœud courant : la racine : n'importe quel module.
    let root = ctx(&a, "");
    assert_eq!(
        count(&root, "count(/yp:interfaces/interface[name='y1'])"),
        1.0
    );
    assert_eq!(count(&root, "count(/interfaces/interface)"), 4.0);
}
