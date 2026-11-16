//! Tests d'acceptation de `apply_edition` (WP114T, contrat WP102).
//!
//! Le module de test `t-data` / `t-aug` est inventé (même texte que WP112T). Notation :
//! `i(n)` = `/t-data:root/interface[name='n']`, `r(k)` = `/t-data:root/rule[seq='k']`,
//! `g(n, v)` = `i(n)/groups[.='v']`. « Inchangé » = l'arbre est égal (`==`) et `size()` est égale.

use std::sync::{Arc, OnceLock};

use nos_data::tree::{DataTree, Position};
use nos_data::path::{DataPath, Predicate};
use nos_data::errors::DataError;
use nos_data::merge::{
    Edition, OperationKind, Insertion, NodeEdition, DefaultOperation, apply_edition,
};
use nos_data::value::DataValue;
use nos_yang::context::{ContextBuilder, YangContext, FormatSource};

const T_DATA: &str = r#"
module t-donnees {
  yang-version 1.1; namespace "urn:nos:test:donnees"; prefix td;
  identity type-if; identity ethernet { base type-if; } identity boucle { base type-if; }
  typedef etat { type enumeration { enum active; enum inactive; } default active; }
  container racine {
    leaf nom-hote { type string { length "1..32"; } }
    leaf actif { type boolean; default true; }
    list interface {
      key nom;
      leaf nom { type string; }
      leaf description { type string { length "0..80"; } }
      leaf mtu { type uint16 { range "68..9216"; } default 1500; }
      leaf etat { type etat; }
      leaf genre { type identityref { base type-if; } }
      leaf vitesse { type union { type uint32; type enumeration { enum auto; } } }
      leaf poids { type decimal64 { fraction-digits 2; } }
      leaf drapeaux { type bits { bit a { position 0; } bit b { position 1; } bit c { position 5; } } }
      leaf boucle-locale { type empty; }
      leaf cle-publique { type binary; }
      leaf-list groupes { type string; ordered-by user; }
      leaf-list etiquettes { type string; }
      container surveillance { presence "surveillance active";
        leaf seuil { type uint8; mandatory true; } leaf periode { type uint16; default 30; } }
      container compteurs { config false; leaf entrees { type uint64; } }
      choice mode { default acces;
        case acces { leaf vlan { type uint16; default 1; } }
        case tronc { leaf-list vlans { type uint16; } } }
    }
    list voisin { key "adresse vrf"; leaf vrf { type string; } leaf adresse { type string; } leaf poids { type uint8; } }
    list regle { key seq; ordered-by user;
      leaf seq { type uint32; }
      leaf action { type enumeration { enum accepter; enum refuser; } mandatory true; }
      leaf commentaire { type string; } }
    list port { key id; leaf id { type uint32; }
      leaf principal { type leafref { path "../../interface/nom"; } }
      leaf cible { type instance-identifier; } }
    leaf-list serveurs { type string; ordered-by user; default "ntp1"; default "ntp2"; }
    leaf-list ports-libres { type uint16; }
  }
}
"#;

const T_AUG: &str = r#"
module t-aug {
  yang-version 1.1; namespace "urn:nos:test:aug"; prefix ta;
  import t-donnees { prefix td; }
  identity rapide { base td:type-if; }
  augment "/td:racine/td:interface" { leaf cout { type uint32; } }
}
"#;

const ROOT: &str = "/t-donnees:racine";

/// Extraction qui fait échouer le test avec un message clair (les aides hors `#[test]` n'ont pas
/// droit à `unwrap`).
trait Expected<T> {
    fn expected(self) -> T;
}

impl<T, E: std::fmt::Debug> Expected<T> for Result<T, E> {
    fn expected(self) -> T {
        match self {
            Ok(v) => v,
            Err(e) => panic!("résultat attendu, obtenu l'erreur {e:?}"),
        }
    }
}

impl<T> Expected<T> for Option<T> {
    fn expected(self) -> T {
        match self {
            Some(v) => v,
            None => panic!("valeur attendue, obtenu None"),
        }
    }
}

fn ctx() -> Arc<YangContext> {
    static CTX: OnceLock<Arc<YangContext>> = OnceLock::new();
    CTX.get_or_init(|| {
        let c = ContextBuilder::new()
            .add_module_text(T_DATA, FormatSource::Yang)
            .expected()
            .add_module_text(T_AUG, FormatSource::Yang)
            .expected()
            .compile()
            .expected();
        Arc::new(c)
    })
    .clone()
}

fn ctx_without_augmented() -> Arc<YangContext> {
    static CTX: OnceLock<Arc<YangContext>> = OnceLock::new();
    CTX.get_or_init(|| {
        let c = ContextBuilder::new()
            .add_module_text(T_DATA, FormatSource::Yang)
            .expected()
            .compile()
            .expected();
        Arc::new(c)
    })
    .clone()
}

fn p(text: &str) -> DataPath {
    DataPath::parse(text).expected()
}

fn i(n: &str) -> String {
    format!("/t-donnees:racine/interface[nom='{n}']")
}

fn r(k: u32) -> String {
    format!("/t-donnees:racine/regle[seq='{k}']")
}

fn g(n: &str, v: &str) -> String {
    format!("{}/groupes[.='{v}']", i(n))
}

fn mtu_of(n: &str) -> String {
    format!("{}/mtu", i(n))
}

fn empty() -> DataTree {
    DataTree::new(ctx())
}

fn text(a: &mut DataTree, path: &str, t: &str) {
    a.define_text(&p(path), t).expected();
}

fn create(a: &mut DataTree, path: &str) {
    a.create(&p(path)).expected();
}

fn rules(ks: &[u32]) -> DataTree {
    let mut a = empty();
    for k in ks {
        create(&mut a, &r(*k));
    }
    a
}

fn groups(n: &str, vs: &[&str]) -> DataTree {
    let mut a = empty();
    create(&mut a, &i(n));
    for v in vs {
        text(&mut a, &g(n, v), v);
    }
    a
}

/// Valeurs de clé (ou de feuille) des enfants `name` de `parent`, dans l'ordre de l'arbre.
fn order(a: &DataTree, parent: &str, name: &str) -> Vec<String> {
    let Some(v) = a.obtain(&p(parent)) else {
        return Vec::new();
    };
    v.children()
        .iter()
        .filter(|e| e.name() == name)
        .map(|e| match e.step().predicate {
            Predicate::Keys(c) => c.into_iter().map(|(_, x)| x).collect::<Vec<_>>().join("/"),
            Predicate::DataValue(s) => s,
            Predicate::NoneValue => String::new(),
        })
        .collect()
}

fn list(xs: &[&str]) -> Vec<String> {
    xs.iter().map(|x| (*x).to_owned()).collect()
}

fn keys(k: u32) -> Predicate {
    Predicate::Keys(vec![("seq".to_owned(), k.to_string())])
}

fn ins(position: Position) -> Option<Insertion> {
    Some(Insertion { position })
}

fn value_of(a: &DataTree, path: &str) -> Option<DataValue> {
    a.obtain(&p(path)).and_then(|v| v.value().cloned())
}

/// Construit une édition canonique par `Edition::add`.
struct Ed {
    e: Edition,
}

impl Ed {
    fn new() -> Ed {
        Ed {
            e: Edition::new_value(ctx()),
        }
    }

    fn n(
        mut self,
        path: &str,
        op: Option<OperationKind>,
        v: Option<DataValue>,
        insertion: Option<Insertion>,
    ) -> Ed {
        self.e.add(&p(path), op, v, insertion).expected();
        self
    }
}

fn nd(
    path: &str,
    value: Option<DataValue>,
    operation: Option<OperationKind>,
    insertion: Option<Insertion>,
    children: Vec<NodeEdition>,
) -> NodeEdition {
    NodeEdition {
        path: p(path),
        value,
        operation,
        insertion,
        children,
    }
}

fn ok(a: &mut DataTree, e: &Edition, d: DefaultOperation) {
    apply_edition(a, e, d).expected();
}

/// L'arbre égale l'attendu et compte le même nombre de nœuds.
fn equal(a: &DataTree, expected: &DataTree) {
    assert_eq!(a, expected);
    assert_eq!(a.size(), expected.size());
}

/// L'édition échoue et l'arbre est strictement inchangé ; rend l'erreur.
fn rejection(a: &mut DataTree, e: &Edition, d: DefaultOperation) -> DataError {
    let prior = a.clone();
    let t = a.size();
    let err = match apply_edition(a, e, d) {
        Ok(()) => panic!("une erreur était attendue"),
        Err(x) => x,
    };
    assert_eq!(*a, prior);
    assert_eq!(a.size(), t);
    err
}

fn merge() -> DefaultOperation {
    DefaultOperation::Merge
}

fn u16v(x: u16) -> Option<DataValue> {
    Some(DataValue::Uint16(x))
}

fn chain(x: &str) -> Option<DataValue> {
    Some(DataValue::Chain(x.to_owned()))
}

// exigence: BRIEF-TEST-3
#[test]
fn f01_merge_creates_if_absent() {
    let mut a = empty();
    let e = Ed::new().n(&mtu_of("a"), None, u16v(1400), None).e;
    ok(&mut a, &e, merge());
    let mut expected = empty();
    text(&mut expected, &mtu_of("a"), "1400");
    equal(&a, &expected);
    assert_eq!(a.size(), 4);
    assert!(a.obtain(&p(ROOT)).is_some());
    assert!(a.obtain(&p(&i("a"))).is_some());
    assert_eq!(value_of(&a, &mtu_of("a")), u16v(1400));
}

// exigence: BRIEF-TEST-3
#[test]
fn f02_merge_modifies_value() {
    let mut a = empty();
    text(&mut a, &mtu_of("a"), "1400");
    let e = Ed::new().n(&mtu_of("a"), None, u16v(9000), None).e;
    ok(&mut a, &e, merge());
    let mut expected = empty();
    text(&mut expected, &mtu_of("a"), "9000");
    equal(&a, &expected);
    assert_eq!(value_of(&a, &mtu_of("a")), u16v(9000));
    assert_eq!(a.size(), 4);
}

// exigence: BRIEF-TEST-3
#[test]
fn f03_merge_keeps_siblings() {
    let mut a = empty();
    text(&mut a, &mtu_of("a"), "1400");
    text(&mut a, &format!("{}/description", i("a")), "d");
    text(&mut a, &mtu_of("b"), "1500");
    let mut expected = a.clone();
    text(&mut expected, &mtu_of("a"), "9000");
    let e = Ed::new().n(&mtu_of("a"), None, u16v(9000), None).e;
    ok(&mut a, &e, merge());
    equal(&a, &expected);
    assert_eq!(
        value_of(&a, &format!("{}/description", i("a"))),
        chain("d")
    );
    assert_eq!(value_of(&a, &mtu_of("b")), u16v(1500));
}

// exigence: BRIEF-TEST-3
#[test]
fn f04_replacement_entry() {
    let mut a = empty();
    text(&mut a, &mtu_of("a"), "1400");
    text(&mut a, &format!("{}/description", i("a")), "d");
    text(&mut a, &format!("{}/description", i("b")), "y");
    let e = Ed::new()
        .n(&i("a"), Some(OperationKind::Replacement), None, None)
        .n(&mtu_of("a"), None, u16v(9000), None)
        .e;
    ok(&mut a, &e, merge());
    let mut expected = empty();
    text(&mut expected, &mtu_of("a"), "9000");
    text(&mut expected, &format!("{}/description", i("b")), "y");
    equal(&a, &expected);
    assert!(a.obtain(&p(&format!("{}/description", i("a")))).is_none());
    assert!(a.obtain(&p(&format!("{}/description", i("b")))).is_some());
}

// exigence: BRIEF-TEST-3
#[test]
fn f05_replacement_created() {
    let mut a = empty();
    text(&mut a, &mtu_of("a"), "1400");
    let e = Ed::new()
        .n(&i("c"), Some(OperationKind::Replacement), None, None)
        .n(&mtu_of("c"), None, u16v(2000), None)
        .e;
    ok(&mut a, &e, merge());
    let mut expected = empty();
    text(&mut expected, &mtu_of("a"), "1400");
    text(&mut expected, &mtu_of("c"), "2000");
    equal(&a, &expected);
    assert_eq!(a, expected);
    assert_eq!(value_of(&a, &mtu_of("c")), u16v(2000));
}

// exigence: RFC7950-8.3.2-MUST-1
#[test]
fn f06_creation_exists() {
    let mut a = empty();
    text(&mut a, &mtu_of("a"), "1400");
    let e = Ed::new()
        .n(
            &mtu_of("a"),
            Some(OperationKind::Creation),
            u16v(9000),
            None,
        )
        .e;
    let err = rejection(&mut a, &e, merge());
    assert_eq!(err.netconf_label(), "data-exists");
    match err {
        DataError::ExistingData { path } => assert_eq!(path, p(&mtu_of("a"))),
        other => panic!("DonneesExistantes attendue, obtenu {other:?}"),
    }
    assert_eq!(value_of(&a, &mtu_of("a")), u16v(1400));
}

// exigence: BRIEF-TEST-3
#[test]
fn f07_creation_ok() {
    let mut a = empty();
    text(&mut a, &mtu_of("a"), "1400");
    let e = Ed::new()
        .n(&i("c"), Some(OperationKind::Creation), None, None)
        .n(&mtu_of("c"), None, u16v(2000), None)
        .e;
    ok(&mut a, &e, merge());
    let mut expected = empty();
    text(&mut expected, &mtu_of("a"), "1400");
    text(&mut expected, &mtu_of("c"), "2000");
    equal(&a, &expected);
    assert_eq!(a, expected);
    assert_eq!(value_of(&a, &mtu_of("c")), u16v(2000));
}

// exigence: BRIEF-TEST-3
#[test]
fn f08_deletion_exists() {
    let mut a = empty();
    text(&mut a, &mtu_of("a"), "1400");
    text(&mut a, &mtu_of("b"), "1500");
    let e = Ed::new()
        .n(&i("a"), Some(OperationKind::Erasure), None, None)
        .e;
    ok(&mut a, &e, merge());
    let mut expected = empty();
    text(&mut expected, &mtu_of("b"), "1500");
    equal(&a, &expected);
    assert!(a.obtain(&p(&i("a"))).is_none());
}

// exigence: RFC7950-8.3.2-MUST-1
#[test]
fn f09_deletion_absent() {
    let mut a = empty();
    text(&mut a, &mtu_of("a"), "1400");
    let e = Ed::new()
        .n(&i("c"), Some(OperationKind::Erasure), None, None)
        .e;
    let err = rejection(&mut a, &e, merge());
    assert_eq!(err.netconf_label(), "data-missing");
    match err {
        DataError::MissingData { path } => assert_eq!(path, p(&i("c"))),
        other => panic!("DonneesManquantes attendue, obtenu {other:?}"),
    }
}

// exigence: BRIEF-TEST-3
#[test]
fn f10_silent_removal() {
    let mut a = empty();
    text(&mut a, &mtu_of("a"), "1400");
    let prior = a.clone();
    let e = Ed::new()
        .n(&i("c"), Some(OperationKind::Removal), None, None)
        .e;
    ok(&mut a, &e, merge());
    equal(&a, &prior);
    let e = Ed::new()
        .n(&i("a"), Some(OperationKind::Removal), None, None)
        .e;
    ok(&mut a, &e, merge());
    assert!(a.obtain(&p(&i("a"))).is_none());
    assert!(a.is_empty());
    assert_eq!(a.size(), 0);
}

// exigence: BRIEF-TEST-3
#[test]
fn f11_inherited_operation() {
    let mut a = empty();
    text(&mut a, &format!("{ROOT}/nom-hote"), "h");
    text(&mut a, &format!("{ROOT}/actif"), "false");
    text(&mut a, &mtu_of("a"), "1400");
    text(&mut a, &mtu_of("b"), "1500");
    create(&mut a, &r(1));
    let e = Ed::new()
        .n(ROOT, Some(OperationKind::Replacement), None, None)
        .n(&mtu_of("a"), None, u16v(1500), None)
        .e;
    ok(&mut a, &e, merge());
    let mut expected = empty();
    text(&mut expected, &mtu_of("a"), "1500");
    equal(&a, &expected);
    assert!(a.obtain(&p(&i("b"))).is_none());
    assert!(a.obtain(&p(&format!("{ROOT}/nom-hote"))).is_none());
    assert!(a.obtain(&p(&r(1))).is_none());
}

// exigence: BRIEF-TEST-3
#[test]
fn f12_child_operation_priority() {
    let mut base = empty();
    text(&mut base, &format!("{ROOT}/nom-hote"), "h");
    // Entrée I(a) avec `merge` : créée, malgré le défaut `none`.
    let mut a = base.clone();
    let e = Ed::new()
        .n(&i("a"), Some(OperationKind::Merge), None, None)
        .n(&mtu_of("a"), None, u16v(1400), None)
        .e;
    ok(&mut a, &e, DefaultOperation::NoneEntry);
    let mut expected = base.clone();
    text(&mut expected, &mtu_of("a"), "1400");
    equal(&a, &expected);
    // Entrée I(b) sans opération et absente : `data-missing`, rien n'est créé (I(a) non plus).
    let mut a = base.clone();
    let e = Ed::new()
        .n(&i("a"), Some(OperationKind::Merge), None, None)
        .n(&i("b"), None, None, None)
        .e;
    let err = rejection(&mut a, &e, DefaultOperation::NoneEntry);
    assert_eq!(err.netconf_label(), "data-missing");
    match err {
        DataError::MissingData { path } => assert_eq!(path, p(&i("b"))),
        other => panic!("DonneesManquantes attendue, obtenu {other:?}"),
    }
    equal(&a, &base);
}

// exigence: BRIEF-TEST-3
#[test]
fn f13_none_does_not_create_parents() {
    let mut a = empty();
    text(&mut a, &mtu_of("a"), "1400");
    let e = Ed::new()
        .n(&mtu_of("a"), Some(OperationKind::Erasure), None, None)
        .e;
    ok(&mut a, &e, DefaultOperation::NoneEntry);
    let mut expected = empty();
    create(&mut expected, &i("a"));
    equal(&a, &expected);
    assert!(a.obtain(&p(&mtu_of("a"))).is_none());
    // Même édition sur un arbre vide : le niveau absent le plus haut manque.
    let mut empty_a = empty();
    let err = rejection(&mut empty_a, &e, DefaultOperation::NoneEntry);
    assert_eq!(err.netconf_label(), "data-missing");
    match err {
        DataError::MissingData { path } => assert_eq!(path, p(ROOT)),
        other => panic!("DonneesManquantes attendue, obtenu {other:?}"),
    }
    assert!(empty_a.is_empty());
}

// exigence: BRIEF-TEST-3
#[test]
fn f14_default_replacement() {
    let mut a = empty();
    text(&mut a, &format!("{ROOT}/nom-hote"), "ancien");
    text(&mut a, &mtu_of("a"), "1400");
    text(&mut a, &format!("{}/t-aug:cout", i("a")), "7");
    create(&mut a, &r(1));
    let e = Ed::new()
        .n(&format!("{ROOT}/nom-hote"), None, chain("nouveau"), None)
        .e;
    ok(&mut a, &e, DefaultOperation::Replacement);
    let mut expected = empty();
    text(&mut expected, &format!("{ROOT}/nom-hote"), "nouveau");
    equal(&a, &expected);
    assert_eq!(a.size(), 2);
}

// exigence: RFC7950-7.8.6-MUST-1
#[test]
fn f15_insert_list() {
    let mut a = rules(&[10, 20, 30]);
    text(&mut a, &format!("{}/action", r(10)), "refuser");
    // R(5) first.
    let e = Ed::new().n(&r(5), None, None, ins(Position::First)).e;
    ok(&mut a, &e, merge());
    assert_eq!(order(&a, ROOT, "regle"), list(&["5", "10", "20", "30"]));
    // R(15) before R(20).
    let e = Ed::new()
        .n(&r(15), None, None, ins(Position::Before(keys(20))))
        .e;
    ok(&mut a, &e, merge());
    assert_eq!(
        order(&a, ROOT, "regle"),
        list(&["5", "10", "15", "20", "30"])
    );
    // R(25) after R(20).
    let e = Ed::new()
        .n(&r(25), None, None, ins(Position::After(keys(20))))
        .e;
    ok(&mut a, &e, merge());
    assert_eq!(
        order(&a, ROOT, "regle"),
        list(&["5", "10", "15", "20", "25", "30"])
    );
    // R(10) existante, last : déplacée, sans doublon, contenu gardé.
    let e = Ed::new()
        .n(&r(10), None, None, ins(Position::Last))
        .e;
    ok(&mut a, &e, merge());
    assert_eq!(
        order(&a, ROOT, "regle"),
        list(&["5", "15", "20", "25", "30", "10"])
    );
    assert_eq!(
        value_of(&a, &format!("{}/action", r(10))),
        Some(DataValue::Enumeration("refuser".to_owned()))
    );
    // racine + 6 entrées de 2 nœuds + `action`.
    assert_eq!(a.size(), 14);
}

// exigence: RFC7950-7.7.9-MUST-1
#[test]
fn f16_insert_list_leaves() {
    let mut a = groups("a", &["g10", "g20", "g30"]);
    let parent = i("a");
    let e = Ed::new()
        .n(&g("a", "g5"), None, chain("g5"), ins(Position::First))
        .e;
    ok(&mut a, &e, merge());
    assert_eq!(
        order(&a, &parent, "groupes"),
        list(&["g5", "g10", "g20", "g30"])
    );
    let e = Ed::new()
        .n(
            &g("a", "g15"),
            None,
            chain("g15"),
            ins(Position::Before(Predicate::DataValue("g20".to_owned()))),
        )
        .e;
    ok(&mut a, &e, merge());
    assert_eq!(
        order(&a, &parent, "groupes"),
        list(&["g5", "g10", "g15", "g20", "g30"])
    );
    let e = Ed::new()
        .n(
            &g("a", "g25"),
            None,
            chain("g25"),
            ins(Position::After(Predicate::DataValue("g20".to_owned()))),
        )
        .e;
    ok(&mut a, &e, merge());
    assert_eq!(
        order(&a, &parent, "groupes"),
        list(&["g5", "g10", "g15", "g20", "g25", "g30"])
    );
    let e = Ed::new()
        .n(&g("a", "g10"), None, chain("g10"), ins(Position::Last))
        .e;
    ok(&mut a, &e, merge());
    assert_eq!(
        order(&a, &parent, "groupes"),
        list(&["g5", "g15", "g20", "g25", "g30", "g10"])
    );
    // racine + entrée (+ clé) + 6 entrées de liste de feuilles.
    assert_eq!(a.size(), 9);
}

// exigence: RFC7950-7.8.6-MUST-1
#[test]
fn f17_create_without_insert_last() {
    let mut a = rules(&[10, 20]);
    let e = Ed::new()
        .n(&r(1), Some(OperationKind::Creation), None, None)
        .e;
    ok(&mut a, &e, merge());
    assert_eq!(order(&a, ROOT, "regle"), list(&["10", "20", "1"]));
}

// exigence: RFC7950-7.8.6-MUST-1
#[test]
fn f18_merge_existing_without_insert_does_not_move() {
    let mut a = rules(&[10, 20, 30]);
    text(&mut a, &format!("{}/action", r(10)), "accepter");
    let e = Ed::new()
        .n(&r(10), None, None, None)
        .n(
            &format!("{}/action", r(10)),
            None,
            Some(DataValue::Enumeration("refuser".to_owned())),
            None,
        )
        .e;
    ok(&mut a, &e, merge());
    assert_eq!(order(&a, ROOT, "regle"), list(&["10", "20", "30"]));
    assert_eq!(
        value_of(&a, &format!("{}/action", r(10))),
        Some(DataValue::Enumeration("refuser".to_owned()))
    );
    assert_eq!(a.size(), 8);
}

// exigence: RFC7950-15.7-MUST-1
#[test]
fn f19_insert_reference_absent() {
    let mut a = rules(&[10, 20]);
    let e = Ed::new()
        .n(&r(15), None, None, ins(Position::Before(keys(99))))
        .e;
    let err = rejection(&mut a, &e, merge());
    assert_eq!(err.netconf_label(), "bad-attribute");
    assert_eq!(err.application_label(), Some("missing-instance"));
    match err {
        DataError::InstanceMissing { path, reference } => {
            assert_eq!(path, p(&r(15)));
            assert!(reference.contains("99"));
        }
        other => panic!("InstanceManquante attendue, obtenu {other:?}"),
    }
    assert!(a.obtain(&p(&r(15))).is_none());
}

// exigence: RFC7950-7.8.6-MUST-1
#[test]
fn f20_insert_list_system() {
    // Édition construite à la main : `Edition::add` refuse déjà cet attribut.
    let mut a = empty();
    text(&mut a, &mtu_of("a"), "1400");
    let entry = nd(
        &i("a"),
        None,
        None,
        ins(Position::First),
        vec![nd(
            &format!("{}/nom", i("a")),
            chain("a"),
            None,
            None,
            Vec::new(),
        )],
    );
    let e = Edition {
        schema: ctx(),
        roots: vec![nd(ROOT, None, None, None, vec![entry])],
    };
    let err = rejection(&mut a, &e, merge());
    assert_eq!(err.netconf_label(), "unknown-attribute");
    match err {
        DataError::UnknownAttribute { path, attribute } => {
            assert_eq!(path, p(&i("a")));
            assert_eq!(attribute, "insert");
        }
        other => panic!("AttributInconnu attendue, obtenu {other:?}"),
    }
    // Liste de feuilles `ordered-by system` (`labels`).
    let label = format!("{}/etiquettes[.='x']", i("a"));
    let entry = nd(
        &i("a"),
        None,
        None,
        None,
        vec![
            nd(
                &format!("{}/nom", i("a")),
                chain("a"),
                None,
                None,
                Vec::new(),
            ),
            nd(
                &label,
                chain("x"),
                None,
                ins(Position::Last),
                Vec::new(),
            ),
        ],
    );
    let e = Edition {
        schema: ctx(),
        roots: vec![nd(ROOT, None, None, None, vec![entry])],
    };
    let err = rejection(&mut a, &e, merge());
    assert_eq!(err.netconf_label(), "unknown-attribute");
    match err {
        DataError::UnknownAttribute { path, attribute } => {
            assert_eq!(path, p(&label));
            assert_eq!(attribute, "insert");
        }
        other => panic!("AttributInconnu attendue, obtenu {other:?}"),
    }
}

// exigence: RFC7950-7.8.6-MUST-1
#[test]
fn f21_element_order() {
    let mut a = rules(&[1]);
    let e = Ed::new()
        .n(&r(3), None, None, ins(Position::Before(keys(1))))
        .n(&r(2), None, None, ins(Position::After(keys(3))))
        .e;
    ok(&mut a, &e, merge());
    assert_eq!(order(&a, ROOT, "regle"), list(&["3", "2", "1"]));
    // Ordre inverse : au moment de traiter R(2), R(3) n'existe pas encore.
    let mut a = rules(&[1]);
    let e = Ed::new()
        .n(&r(2), None, None, ins(Position::After(keys(3))))
        .n(&r(3), None, None, ins(Position::Before(keys(1))))
        .e;
    let err = rejection(&mut a, &e, merge());
    assert_eq!(err.netconf_label(), "bad-attribute");
    match err {
        DataError::InstanceMissing { path, .. } => assert_eq!(path, p(&r(2))),
        other => panic!("InstanceManquante attendue, obtenu {other:?}"),
    }
    assert_eq!(order(&a, ROOT, "regle"), list(&["1"]));
}

// exigence: RFC7950-7.8.6-MUST-1
#[test]
fn f22_replace_whole_list() {
    let mut a = rules(&[1, 2]);
    text(&mut a, &format!("{ROOT}/nom-hote"), "h");
    let e = Ed::new()
        .n(ROOT, Some(OperationKind::Replacement), None, None)
        .n(&r(30), None, None, None)
        .n(&r(10), None, None, None)
        .n(&r(20), None, None, None)
        .e;
    ok(&mut a, &e, merge());
    assert_eq!(order(&a, ROOT, "regle"), list(&["30", "10", "20"]));
    equal(&a, &rules(&[30, 10, 20]));
    assert!(a.obtain(&p(&format!("{ROOT}/nom-hote"))).is_none());
}

// exigence: BRIEF-TEST-3
#[test]
fn f23_atomicity() {
    let mut a = empty();
    text(&mut a, &mtu_of("a"), "1400");
    let e = Ed::new()
        .n(&format!("{ROOT}/nom-hote"), None, chain("x"), None)
        .n(&mtu_of("c"), None, u16v(1600), None)
        .n(
            &mtu_of("a"),
            Some(OperationKind::Creation),
            u16v(9000),
            None,
        )
        .e;
    let err = rejection(&mut a, &e, merge());
    assert_eq!(err.netconf_label(), "data-exists");
    assert!(a.obtain(&p(&format!("{ROOT}/nom-hote"))).is_none());
    assert!(a.obtain(&p(&i("c"))).is_none());
    assert_eq!(value_of(&a, &mtu_of("a")), u16v(1400));
}

// exigence: RFC7950-8.1-MUST-8
#[test]
fn f24_choice_toggle() {
    let mut a = empty();
    text(&mut a, &format!("{}/vlan", i("a")), "10");
    let e = Ed::new()
        .n(&format!("{}/vlans[.='20']", i("a")), None, u16v(20), None)
        .e;
    ok(&mut a, &e, merge());
    let mut expected = empty();
    text(&mut expected, &format!("{}/vlans[.='20']", i("a")), "20");
    equal(&a, &expected);
    assert!(a.obtain(&p(&format!("{}/vlan", i("a")))).is_none());
    // Dans l'autre sens : écrire `vlan` supprime les `vlans`.
    let mut b = empty();
    text(&mut b, &format!("{}/vlans[.='20']", i("a")), "20");
    text(&mut b, &format!("{}/vlans[.='30']", i("a")), "30");
    let e = Ed::new()
        .n(&format!("{}/vlan", i("a")), None, u16v(5), None)
        .e;
    ok(&mut b, &e, merge());
    let mut expected = empty();
    text(&mut expected, &format!("{}/vlan", i("a")), "5");
    equal(&b, &expected);
}

// exigence: BRIEF-TEST-3
#[test]
fn f25_empty_container_disappears() {
    let mut a = empty();
    text(&mut a, &format!("{ROOT}/nom-hote"), "h");
    let e = Ed::new()
        .n(
            &format!("{ROOT}/nom-hote"),
            Some(OperationKind::Erasure),
            None,
            None,
        )
        .e;
    ok(&mut a, &e, merge());
    assert!(a.is_empty());
    assert!(a.obtain(&p(ROOT)).is_none());
    // Conteneur avec présence : il reste vide.
    let threshold = format!("{}/surveillance/seuil", i("a"));
    let mut a = empty();
    text(&mut a, &threshold, "5");
    let e = Ed::new()
        .n(&threshold, Some(OperationKind::Erasure), None, None)
        .e;
    ok(&mut a, &e, merge());
    let mut expected = empty();
    create(&mut expected, &format!("{}/surveillance", i("a")));
    equal(&a, &expected);
    assert!(a.obtain(&p(&format!("{}/surveillance", i("a")))).is_some());
    assert!(a.obtain(&p(&threshold)).is_none());
}

// exigence: RFC6243-2.3.3-MUST-2, RFC6243-2.3.3-MUST-4
#[test]
fn f26_default_explicit_mode() {
    let path = mtu_of("a");
    let mut a = empty();
    a.define_default(&p(&path), DataValue::Uint16(1500))
        .expected();
    assert!(a.obtain(&p(&path)).is_some_and(|v| v.is_default()));
    let e = Ed::new()
        .n(&path, Some(OperationKind::Creation), u16v(1500), None)
        .e;
    ok(&mut a, &e, merge());
    assert!(a.obtain(&p(&path)).is_some_and(|v| !v.is_default()));
    assert_eq!(value_of(&a, &path), u16v(1500));
    // Sur un arbre identique, `delete` d'un nœud marqué : il est absent.
    let mut b = empty();
    b.define_default(&p(&path), DataValue::Uint16(1500))
        .expected();
    let e = Ed::new()
        .n(&path, Some(OperationKind::Erasure), None, None)
        .e;
    let err = rejection(&mut b, &e, merge());
    assert_eq!(err.netconf_label(), "data-missing");
    match err {
        DataError::MissingData { path: c } => assert_eq!(c, p(&path)),
        other => panic!("DonneesManquantes attendue, obtenu {other:?}"),
    }
    assert!(b.obtain(&p(&path)).is_some_and(|v| v.is_default()));
}

// exigence: BRIEF-TEST-3
#[test]
fn f27_schema_different() {
    let mut a = empty();
    text(&mut a, &mtu_of("a"), "1400");
    let mut e = Edition::new_value(ctx_without_augmented());
    e.add(&p(&mtu_of("b")), None, u16v(1500), None)
        .expected();
    let err = rejection(&mut a, &e, merge());
    assert_eq!(err.netconf_label(), "operation-failed");
    match err {
        DataError::SchemaDifferent { expected, found } => {
            assert_eq!(expected, a.fingerprint_schema());
            assert_eq!(found, e.fingerprint_schema());
            assert_ne!(expected, found);
        }
        other => panic!("SchemaDifferent attendue, obtenu {other:?}"),
    }
    // Édition vide du même schéma : rien ne change.
    let prior = a.clone();
    ok(&mut a, &Edition::new_value(ctx()), merge());
    equal(&a, &prior);
}

// exigence: BRIEF-TEST-3
#[test]
fn f28_deletion_leaf_with_value() {
    let mut a = empty();
    text(&mut a, &mtu_of("a"), "1400");
    // `delete` avec une autre valeur : la donnée visée n'existe pas.
    let e = Ed::new()
        .n(
            &mtu_of("a"),
            Some(OperationKind::Erasure),
            u16v(9000),
            None,
        )
        .e;
    let err = rejection(&mut a, &e, merge());
    assert_eq!(err.netconf_label(), "data-missing");
    // `remove` avec une autre valeur : rien, sans erreur.
    let prior = a.clone();
    let e = Ed::new()
        .n(
            &mtu_of("a"),
            Some(OperationKind::Removal),
            u16v(9000),
            None,
        )
        .e;
    ok(&mut a, &e, merge());
    equal(&a, &prior);
    // Même valeur : suppression normale.
    let e = Ed::new()
        .n(
            &mtu_of("a"),
            Some(OperationKind::Erasure),
            u16v(1400),
            None,
        )
        .e;
    ok(&mut a, &e, merge());
    let mut expected = empty();
    create(&mut expected, &i("a"));
    equal(&a, &expected);
}

// exigence: RFC7950-7.8.6-MUST-1
#[test]
fn f29_replace_user_entry_keeps_place() {
    let mut a = rules(&[1, 2, 3]);
    text(&mut a, &format!("{}/action", r(2)), "refuser");
    let e = Ed::new()
        .n(&r(2), Some(OperationKind::Replacement), None, None)
        .n(&format!("{}/commentaire", r(2)), None, chain("c"), None)
        .n(&r(9), Some(OperationKind::Replacement), None, None)
        .e;
    ok(&mut a, &e, merge());
    assert_eq!(order(&a, ROOT, "regle"), list(&["1", "2", "3", "9"]));
    assert!(a.obtain(&p(&format!("{}/action", r(2)))).is_none());
    assert_eq!(value_of(&a, &format!("{}/commentaire", r(2))), chain("c"));
}

// exigence: RFC7950-7.7.9-MUST-1
#[test]
fn f30_deletion_leaf_list_entry() {
    let mut a = groups("a", &["x", "y"]);
    let e = Ed::new()
        .n(
            &g("a", "x"),
            Some(OperationKind::Erasure),
            chain("x"),
            None,
        )
        .e;
    ok(&mut a, &e, merge());
    assert_eq!(order(&a, &i("a"), "groupes"), list(&["y"]));
    // Une entrée absente donne `data-missing`.
    let e = Ed::new()
        .n(
            &g("a", "x"),
            Some(OperationKind::Erasure),
            chain("x"),
            None,
        )
        .e;
    let err = rejection(&mut a, &e, merge());
    assert_eq!(err.netconf_label(), "data-missing");
}
