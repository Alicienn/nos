//! Tests d'acceptation de `diff`, `apply`, `Difference::inverse`, `summary`, `touched_paths` et
//! `in_revision` (WP114T, contrat WP102).
//!
//! Le module de test `t-data` / `t-aug` est inventé (même texte que WP112T). Notation :
//! `i(n)` = `/t-data:root/interface[name='n']`, `r(k)` = `/t-data:root/rule[seq='k']`,
//! `g(n, v)` = `i(n)/groups[.='v']`. Les tests qui attendent des changements comparent la liste
//! complète de `changes()` (chemins, genres, valeurs, positions, ordre).

use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use nos_data::tree::{DataTree, Position};
use nos_data::path::{DataPath, Predicate};
use nos_data::diff::{Change, Difference, ChangeKind, DiffSummary, apply, diff};
use nos_data::errors::DataError;
use nos_data::merge::{
    Edition, OperationKind, Insertion, NodeEdition, DefaultOperation, Deletion,
    apply_edition,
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

fn desc_of(n: &str) -> String {
    format!("{}/description", i(n))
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

/// Arbre dont les feuilles sont données par (chemin, texte), dans l'ordre.
fn tree_abbrev(items: &[(String, &str)]) -> DataTree {
    let mut a = empty();
    for (path, t) in items {
        text(&mut a, path, t);
    }
    a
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

fn labels(n: &str, vs: &[&str]) -> DataTree {
    let mut a = empty();
    create(&mut a, &i(n));
    for v in vs {
        text(&mut a, &format!("{}/etiquettes[.='{v}']", i(n)), v);
    }
    a
}

fn keys(k: u32) -> Predicate {
    Predicate::Keys(vec![("seq".to_owned(), k.to_string())])
}

fn pos_r(k: u32) -> Position {
    Position::Before(keys(k))
}

fn pos_g(v: &str) -> Position {
    Position::Before(Predicate::DataValue(v.to_owned()))
}

fn ins(position: Position) -> Option<Insertion> {
    Some(Insertion { position })
}

fn u16v(x: u16) -> Option<DataValue> {
    Some(DataValue::Uint16(x))
}

fn chain(x: &str) -> Option<DataValue> {
    Some(DataValue::Chain(x.to_owned()))
}

fn enumeration(x: &str) -> DataValue {
    DataValue::Enumeration(x.to_owned())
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

fn key_i(n: &str) -> NodeEdition {
    nd(&format!("{}/nom", i(n)), chain(n), None, None, Vec::new())
}

fn key_r(k: u32) -> NodeEdition {
    nd(
        &format!("{}/seq", r(k)),
        Some(DataValue::Uint32(k)),
        None,
        None,
        Vec::new(),
    )
}

fn root_edition(children: Vec<NodeEdition>) -> Vec<NodeEdition> {
    vec![nd(ROOT, None, None, None, children)]
}

// --- Construction des changements attendus ---

fn created(b: &DataTree, path: &str, position: Option<Position>) -> Change {
    Change {
        path: p(path),
        kind: ChangeKind::Created {
            content: b.sub_tree(&p(path)).expected(),
            position,
        },
    }
}

fn deleted(a: &DataTree, path: &str, former_position: Option<Position>) -> Change {
    Change {
        path: p(path),
        kind: ChangeKind::Deleted {
            old: a.sub_tree(&p(path)).expected(),
            former_position,
        },
    }
}

fn modified(path: &str, prior: DataValue, after: DataValue) -> Change {
    Change {
        path: p(path),
        kind: ChangeKind::ModifiedValue { prior, after },
    }
}

fn moved(path: &str, prior: Position, after: Position) -> Change {
    Change {
        path: p(path),
        kind: ChangeKind::Moved { prior, after },
    }
}

fn changes(a: &DataTree, b: &DataTree) -> Vec<Change> {
    diff(a, b).expected().changes().to_vec()
}

fn paths(d: &Difference) -> Vec<DataPath> {
    d.changes().iter().map(|c| c.path.clone()).collect()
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

fn equal(a: &DataTree, expected: &DataTree) {
    assert_eq!(a, expected);
    assert_eq!(a.size(), expected.size());
}

// --- Situations (A, B) ---

fn s02() -> (DataTree, DataTree) {
    let a = tree_abbrev(&[(desc_of("a"), "x")]);
    let mut b = a.clone();
    text(&mut b, &mtu_of("a"), "1400");
    (a, b)
}

fn s04() -> (DataTree, DataTree) {
    (tree_abbrev(&[(mtu_of("a"), "1400")]), tree_abbrev(&[(mtu_of("a"), "9000")]))
}

fn s05() -> (DataTree, DataTree) {
    let a = tree_abbrev(&[(mtu_of("a"), "1400")]);
    let mut b = a.clone();
    text(&mut b, &mtu_of("c"), "1500");
    text(&mut b, &desc_of("c"), "d");
    (a, b)
}

fn s09() -> (DataTree, DataTree) {
    (rules(&[1, 2, 3, 4, 5]), rules(&[1, 3, 4, 2, 5]))
}

fn s10a() -> (DataTree, DataTree) {
    (rules(&[1, 2, 3, 4]), rules(&[4, 3, 2, 1]))
}

fn s10b() -> (DataTree, DataTree) {
    (rules(&[1, 2, 3]), rules(&[3, 1, 2]))
}

fn s11() -> (DataTree, DataTree) {
    (rules(&[1, 2, 3]), rules(&[2, 3, 1]))
}

fn s12a() -> (DataTree, DataTree) {
    (
        groups("a", &["x", "y", "z"]),
        groups("a", &["z", "x", "y"]),
    )
}

fn s12b() -> (DataTree, DataTree) {
    (groups("a", &["x", "y"]), groups("a", &["x", "w", "y"]))
}

fn s13a() -> (DataTree, DataTree) {
    (rules(&[1, 3]), rules(&[1, 2, 3]))
}

fn s13b() -> (DataTree, DataTree) {
    (rules(&[1]), rules(&[1, 2]))
}

fn s14() -> (DataTree, DataTree) {
    (labels("a", &["a", "b"]), labels("a", &["b", "c"]))
}

fn s15a() -> (DataTree, DataTree) {
    let mut a = empty();
    create(&mut a, &i("a"));
    let mut b = a.clone();
    create(&mut b, &format!("{}/surveillance", i("a")));
    (a, b)
}

fn s15b() -> (DataTree, DataTree) {
    let mut a = empty();
    create(&mut a, &i("a"));
    let mut b = a.clone();
    text(&mut b, &format!("{}/surveillance/seuil", i("a")), "5");
    (a, b)
}

fn s16() -> (DataTree, DataTree) {
    (
        tree_abbrev(&[(format!("{}/vlan", i("a")), "10")]),
        tree_abbrev(&[
            (format!("{}/vlans[.='20']", i("a")), "20"),
            (format!("{}/vlans[.='30']", i("a")), "30"),
        ]),
    )
}

fn s17() -> (DataTree, DataTree) {
    let mut a = rules(&[1, 2, 3]);
    text(&mut a, &format!("{ROOT}/nom-hote"), "alpha");
    text(&mut a, &desc_of("a"), "d");
    text(&mut a, &mtu_of("a"), "1400");
    text(&mut a, &mtu_of("b"), "1500");
    let mut b = rules(&[2, 3, 1]);
    text(&mut b, &format!("{ROOT}/nom-hote"), "beta");
    text(&mut b, &desc_of("a"), "d");
    text(&mut b, &mtu_of("a"), "9000");
    text(&mut b, &format!("{}/t-aug:cout", i("a")), "7");
    text(&mut b, &mtu_of("c"), "1600");
    (a, b)
}

/// Les situations de D02 à D17, dans les deux sens.
fn pairs() -> Vec<(DataTree, DataTree)> {
    let mut v = vec![
        s02(),
        s04(),
        s05(),
        s09(),
        s10a(),
        s10b(),
        s11(),
        s12a(),
        s12b(),
        s13a(),
        s13b(),
        s14(),
        s15a(),
        s15b(),
        s16(),
        s17(),
    ];
    let inverse_items: Vec<(DataTree, DataTree)> =
        v.iter().map(|(a, b)| (b.clone(), a.clone())).collect();
    v.extend(inverse_items);
    v
}

/// Arbre avec trois interfaces, des listes de feuilles et des règles ; `inverse` change l'ordre
/// d'insertion des listes `ordered-by system`.
fn bulk(inverse: bool) -> DataTree {
    let mut a = empty();
    let mut names = ["a", "b", "c"];
    let mut tag = ["x", "y"];
    if inverse {
        names.reverse();
        tag.reverse();
    }
    for n in names {
        text(&mut a, &mtu_of(n), "1400");
    }
    for e in tag {
        text(&mut a, &format!("{}/etiquettes[.='{e}']", i("b")), e);
    }
    for k in [3, 1, 2] {
        create(&mut a, &r(k));
    }
    a
}

// exigence: BRIEF-TEST-3
#[test]
fn d01_identical() {
    let a = bulk(false);
    let d = diff(&a, &a).expected();
    assert!(d.is_empty());
    assert!(d.changes().is_empty());
    let a2 = bulk(true);
    assert_eq!(a, a2);
    let d = diff(&a, &a2).expected();
    assert!(d.is_empty());
    assert!(d.changes().is_empty());
    assert!(diff(&empty(), &empty()).expected().is_empty());
}

// exigence: BRIEF-TEST-3
#[test]
fn d02_leaf_created() {
    let (a, b) = s02();
    assert_eq!(changes(&a, &b), vec![created(&b, &mtu_of("a"), None)]);
}

// exigence: BRIEF-TEST-3
#[test]
fn d03_leaf_deleted() {
    let (b, a) = s02();
    assert_eq!(changes(&a, &b), vec![deleted(&a, &mtu_of("a"), None)]);
    let c = changes(&a, &b);
    match &c[0].kind {
        ChangeKind::Deleted { old, .. } => {
            assert_eq!(old.view().value(), Some(&DataValue::Uint16(1400)));
        }
        other => panic!("Supprime attendu, obtenu {other:?}"),
    }
}

// exigence: BRIEF-TEST-3
#[test]
fn d04_value_modified() {
    let (a, b) = s04();
    assert_eq!(
        changes(&a, &b),
        vec![modified(
            &mtu_of("a"),
            DataValue::Uint16(1400),
            DataValue::Uint16(9000)
        )]
    );
}

// exigence: BRIEF-TEST-3
#[test]
fn d05_sub_tree_created_change() {
    let (a, b) = s05();
    let c = changes(&a, &b);
    assert_eq!(c, vec![created(&b, &i("c"), None)]);
    match &c[0].kind {
        ChangeKind::Created { content, position } => {
            // entrée, clé, mtu, description
            assert_eq!(content.size(), 4);
            assert_eq!(*position, None);
        }
        other => panic!("Cree attendu, obtenu {other:?}"),
    }
}

// exigence: BRIEF-TEST-3
#[test]
fn d06_sub_tree_deleted_change() {
    let (b, a) = s05();
    let c = changes(&a, &b);
    assert_eq!(c, vec![deleted(&a, &i("c"), None)]);
    match &c[0].kind {
        ChangeKind::Deleted {
            old,
            former_position,
        } => {
            assert_eq!(old.size(), 4);
            assert_eq!(*former_position, None);
        }
        other => panic!("Supprime attendu, obtenu {other:?}"),
    }
}

// exigence: RFC7950-9.1-MUST-2
#[test]
fn d07_canonical_equal() {
    let a = tree_abbrev(&[(mtu_of("a"), "+1400")]);
    let b = tree_abbrev(&[(mtu_of("a"), "1400")]);
    assert_eq!(a, b);
    assert!(diff(&a, &b).expected().is_empty());
    assert!(diff(&b, &a).expected().is_empty());
}

// exigence: BRIEF-TEST-3
#[test]
fn d08_system_order_ignored() {
    let a = tree_abbrev(&[
        (mtu_of("b"), "1500"),
        (mtu_of("a"), "1400"),
        (mtu_of("c"), "1600"),
    ]);
    let b = tree_abbrev(&[
        (mtu_of("a"), "1400"),
        (mtu_of("b"), "1500"),
        (mtu_of("c"), "1600"),
    ]);
    assert_eq!(a, b);
    assert!(diff(&a, &b).expected().changes().is_empty());
    assert!(diff(&b, &a).expected().changes().is_empty());
}

// exigence: RFC7950-7.8.6-MUST-1
#[test]
fn d09_move_unique() {
    let (a, b) = s09();
    assert_eq!(
        changes(&a, &b),
        vec![moved(&r(2), pos_r(3), pos_r(5))]
    );
}

// exigence: RFC7950-7.8.6-MUST-1
#[test]
fn d10_moves_minimal() {
    // Départage : la sous-suite commune {1} est la plus petite pour l'ordre de `DataValue`.
    let (a, b) = s10a();
    assert_eq!(
        changes(&a, &b),
        vec![
            moved(&r(4), Position::Last, pos_r(3)),
            moved(&r(3), pos_r(4), pos_r(2)),
            moved(&r(2), pos_r(3), pos_r(1)),
        ]
    );
    let (a, b) = s10b();
    assert_eq!(
        changes(&a, &b),
        vec![moved(&r(3), Position::Last, pos_r(1))]
    );
}

// exigence: RFC7950-7.8.6-MUST-1
#[test]
fn d11_move_last() {
    let (a, b) = s11();
    assert_eq!(
        changes(&a, &b),
        vec![moved(&r(1), pos_r(2), Position::Last)]
    );
}

// exigence: RFC7950-7.7.9-MUST-1
#[test]
fn d12_user_list_leaves() {
    let (a, b) = s12a();
    assert_eq!(
        changes(&a, &b),
        vec![moved(&g("a", "z"), Position::Last, pos_g("x"))]
    );
    let (a, b) = s12b();
    assert_eq!(
        changes(&a, &b),
        vec![created(&b, &g("a", "w"), Some(pos_g("y")))]
    );
}

// exigence: RFC7950-7.8.6-MUST-1
#[test]
fn d13_creation_in_user_list() {
    let (a, b) = s13a();
    assert_eq!(changes(&a, &b), vec![created(&b, &r(2), Some(pos_r(3)))]);
    let (a, b) = s13b();
    assert_eq!(
        changes(&a, &b),
        vec![created(&b, &r(2), Some(Position::Last))]
    );
}

// exigence: BRIEF-TEST-3
#[test]
fn d14_system_list_leaves() {
    let (a, b) = s14();
    let label = |v: &str| format!("{}/etiquettes[.='{v}']", i("a"));
    assert_eq!(
        changes(&a, &b),
        vec![
            deleted(&a, &label("a"), None),
            created(&b, &label("c"), None),
        ]
    );
}

// exigence: BRIEF-TEST-3
#[test]
fn d15_presence() {
    let watch = format!("{}/surveillance", i("a"));
    let (a, b) = s15a();
    let c = changes(&a, &b);
    assert_eq!(c, vec![created(&b, &watch, None)]);
    match &c[0].kind {
        ChangeKind::Created { content, .. } => assert_eq!(content.size(), 1),
        other => panic!("Cree attendu, obtenu {other:?}"),
    }
    let (a, b) = s15b();
    let c = changes(&a, &b);
    assert_eq!(c, vec![created(&b, &watch, None)]);
    match &c[0].kind {
        ChangeKind::Created { content, .. } => {
            assert_eq!(content.size(), 2);
            let names: Vec<&str> = content.view().children().iter().map(|e| e.name()).collect();
            assert_eq!(names, vec!["seuil"]);
        }
        other => panic!("Cree attendu, obtenu {other:?}"),
    }
}

// exigence: RFC7950-8.1-MUST-8
#[test]
fn d16_choice_toggle() {
    let (a, b) = s16();
    let vlans = |v: &str| format!("{}/vlans[.='{v}']", i("a"));
    // Ordre du schéma (`vlan` avant `vlans`), entrées de la liste système triées.
    assert_eq!(
        changes(&a, &b),
        vec![
            deleted(&a, &format!("{}/vlan", i("a")), None),
            created(&b, &vlans("20"), None),
            created(&b, &vlans("30"), None),
        ]
    );
    // Dans l'autre sens : mêmes changements, quel que soit leur ordre.
    let inverse = changes(&b, &a);
    assert_eq!(inverse.len(), 3);
    for expected in [
        deleted(&b, &vlans("20"), None),
        deleted(&b, &vlans("30"), None),
        created(&a, &format!("{}/vlan", i("a")), None),
    ] {
        assert!(inverse.contains(&expected), "manque {expected:?}");
    }
}

fn changes_d17(a: &DataTree, b: &DataTree) -> Vec<Change> {
    vec![
        modified(
            &format!("{ROOT}/nom-hote"),
            DataValue::Chain("alpha".to_owned()),
            DataValue::Chain("beta".to_owned()),
        ),
        modified(&mtu_of("a"), DataValue::Uint16(1400), DataValue::Uint16(9000)),
        created(b, &format!("{}/t-aug:cout", i("a")), None),
        deleted(a, &i("b"), None),
        created(b, &i("c"), None),
        moved(&r(1), pos_r(2), Position::Last),
    ]
}

// exigence: BRIEF-TEST-3
#[test]
fn d17_order_changes() {
    let (a, b) = s17();
    // Préfixe de l'union : `name-host`, puis les interfaces triées (a : ses feuilles dans l'ordre du
    // schéma, l'augment ensuite ; b supprimée ; c créée), puis les règles.
    assert_eq!(changes(&a, &b), changes_d17(&a, &b));
}

// exigence: BRIEF-SIG-1
#[test]
fn d18_inverse() {
    for (a, b) in pairs() {
        let d = diff(&a, &b).expected();
        let di = diff(&b, &a).expected();
        assert_eq!(d.inverse(), di);
        assert_eq!(di.inverse(), d);
        assert_eq!(d.inverse().inverse(), d);
        let (rd, ri) = (d.summary(), di.summary());
        assert_eq!(rd.created_items, ri.deleted_items);
        assert_eq!(rd.deleted_items, ri.created_items);
        assert_eq!(rd.modifies, ri.modifies);
        assert_eq!(rd.moved, ri.moved);
    }
    // Les positions sont échangées, pas oubliées.
    let (a, b) = s09();
    let inverse = diff(&a, &b).expected().inverse();
    assert_eq!(
        inverse.changes().to_vec(),
        vec![moved(&r(2), pos_r(5), pos_r(3))]
    );
    let (a, b) = s13a();
    let inverse = diff(&a, &b).expected().inverse();
    assert_eq!(
        inverse.changes().to_vec(),
        vec![deleted(&b, &r(2), Some(pos_r(3)))]
    );
}

// exigence: BRIEF-SIG-1
#[test]
fn d19_apply() {
    for (a, b) in pairs() {
        let d = diff(&a, &b).expected();
        let mut c = a.clone();
        apply(&mut c, &d).expected();
        equal(&c, &b);
        assert_eq!(c, b);
    }
}

fn conflict(c: &mut DataTree, d: &Difference, path: &str) {
    let prior = c.clone();
    let err = match apply(c, d) {
        Ok(()) => panic!("un conflit était attendu"),
        Err(e) => e,
    };
    assert_eq!(err.netconf_label(), "operation-failed");
    match err {
        DataError::Conflict { path: cur_path, reason } => {
            assert_eq!(cur_path, p(path));
            assert!(!reason.is_empty());
        }
        other => panic!("Conflit attendu, obtenu {other:?}"),
    }
    equal(c, &prior);
}

// exigence: BRIEF-TEST-3
#[test]
fn d20_apply_conflict() {
    // La valeur `prior` diffère.
    let (a, b) = s04();
    let d = diff(&a, &b).expected();
    let mut c = tree_abbrev(&[(mtu_of("a"), "1500")]);
    conflict(&mut c, &d, &mtu_of("a"));
    // Le nœud à créer existe déjà.
    let a = tree_abbrev(&[(mtu_of("a"), "1400")]);
    let mut b = a.clone();
    text(&mut b, &mtu_of("c"), "1600");
    let d = diff(&a, &b).expected();
    let mut c = a.clone();
    text(&mut c, &mtu_of("c"), "1700");
    conflict(&mut c, &d, &i("c"));
    // Le nœud à supprimer manque.
    let a = tree_abbrev(&[(mtu_of("a"), "1400"), (mtu_of("b"), "1500")]);
    let b = tree_abbrev(&[(mtu_of("a"), "1400")]);
    let d = diff(&a, &b).expected();
    let mut c = b.clone();
    conflict(&mut c, &d, &i("b"));
    // Le nœud à supprimer existe mais son contenu diffère.
    let mut c = tree_abbrev(&[(mtu_of("a"), "1400"), (mtu_of("b"), "1450")]);
    conflict(&mut c, &d, &i("b"));
    assert_eq!(c.size(), 7);
    assert!(c.obtain(&p(&i("b"))).is_some());
}

fn edition_d17(deletion: Deletion) -> Vec<NodeEdition> {
    let entry_a = nd(
        &i("a"),
        None,
        None,
        None,
        vec![
            key_i("a"),
            nd(&mtu_of("a"), u16v(9000), None, None, Vec::new()),
            nd(
                &format!("{}/t-aug:cout", i("a")),
                Some(DataValue::Uint32(7)),
                None,
                None,
                Vec::new(),
            ),
        ],
    );
    let entry_b = nd(
        &i("b"),
        None,
        Some(OperationKind::from(deletion)),
        None,
        vec![key_i("b")],
    );
    let entry_c = nd(
        &i("c"),
        None,
        None,
        None,
        vec![
            key_i("c"),
            nd(&mtu_of("c"), u16v(1600), None, None, Vec::new()),
        ],
    );
    let rule_1 = nd(&r(1), None, None, ins(Position::Last), vec![key_r(1)]);
    root_edition(vec![
        nd(
            &format!("{ROOT}/nom-hote"),
            chain("beta"),
            None,
            None,
            Vec::new(),
        ),
        entry_a,
        entry_b,
        entry_c,
        rule_1,
    ])
}

// exigence: BRIEF-SIG-1
#[test]
fn d21_edition_form() {
    let (a, b) = s17();
    let d = diff(&a, &b).expected();
    let e = d.in_revision(Deletion::Delete);
    assert_eq!(e.roots, edition_d17(Deletion::Delete));
    let e = d.in_revision(Deletion::Remove);
    assert_eq!(e.roots, edition_d17(Deletion::Remove));
    // L'édition envoyée produit exactement B.
    for s in [Deletion::Delete, Deletion::Remove] {
        let mut c = a.clone();
        apply_edition(&mut c, &d.in_revision(s), DefaultOperation::Merge).expected();
        equal(&c, &b);
    }
}

// exigence: RFC7950-7.8.6-MUST-1
#[test]
fn d22_edition_reverse_order() {
    let (a, b) = s10a();
    let d = diff(&a, &b).expected();
    let e = d.in_revision(Deletion::Delete);
    let entry = |k: u32, next: u32| nd(&r(k), None, None, ins(pos_r(next)), vec![key_r(k)]);
    // Ordre inverse de B (4, 3, 2, 1) : 2, 3, 4 ; chacune avant l'entrée qui la suit dans B.
    assert_eq!(
        e.roots,
        root_edition(vec![entry(2, 1), entry(3, 2), entry(4, 3)])
    );
    let mut c = a.clone();
    apply_edition(&mut c, &e, DefaultOperation::Merge).expected();
    equal(&c, &b);
    assert_eq!(order(&c, ROOT, "regle"), list(&["4", "3", "2", "1"]));
    // Une entrée déplacée en dernier porte `last`.
    let (a, b) = s11();
    let e = diff(&a, &b).expected().in_revision(Deletion::Delete);
    assert_eq!(
        e.roots,
        root_edition(vec![nd(
            &r(1),
            None,
            None,
            ins(Position::Last),
            vec![key_r(1)]
        )])
    );
}

// exigence: BRIEF-TEST-3
#[test]
fn d23_summary_and_paths() {
    let (a, b) = s17();
    let d = diff(&a, &b).expected();
    assert_eq!(
        d.summary(),
        DiffSummary {
            created_items: 2,
            deleted_items: 1,
            modifies: 2,
            moved: 1,
        }
    );
    let order_changes = paths(&d);
    let mut sort = order_changes.clone();
    sort.sort();
    sort.dedup();
    // Le test est discriminant : l'ordre des changements n'est pas l'ordre trié.
    assert_ne!(order_changes, sort);
    assert_eq!(d.touched_paths(), sort);
    assert_eq!(d.touched_paths().len(), 6);
    assert!(diff(&a, &a).expected().touched_paths().is_empty());
    assert_eq!(diff(&a, &a).expected().summary(), DiffSummary::default());
}

// exigence: BRIEF-TEST-3
#[test]
fn d24_defaults_marked_ignored() {
    let mut a = empty();
    a.define_default(&p(&mtu_of("a")), DataValue::Uint16(1500))
        .expected();
    let b = tree_abbrev(&[(mtu_of("a"), "1500")]);
    assert_eq!(a, b);
    assert!(diff(&a, &b).expected().changes().is_empty());
    assert!(diff(&b, &a).expected().changes().is_empty());
    // Le nœud marqué existe pour `diff` : sa valeur change.
    let c = tree_abbrev(&[(mtu_of("a"), "9000")]);
    assert_eq!(
        changes(&a, &c),
        vec![modified(
            &mtu_of("a"),
            DataValue::Uint16(1500),
            DataValue::Uint16(9000)
        )]
    );
}

// exigence: BRIEF-TEST-3
#[test]
fn d25_schemas_different() {
    let a = tree_abbrev(&[(mtu_of("a"), "1400")]);
    let mut b = DataTree::new(ctx_without_augmented());
    text(&mut b, &mtu_of("a"), "1400");
    let err = match diff(&a, &b) {
        Ok(_) => panic!("SchemaDifferent attendu"),
        Err(e) => e,
    };
    assert_eq!(err.netconf_label(), "operation-failed");
    match err {
        DataError::SchemaDifferent { expected, found } => {
            assert_eq!(expected, a.fingerprint_schema());
            assert_eq!(found, b.fingerprint_schema());
            assert_ne!(expected, found);
        }
        other => panic!("SchemaDifferent attendu, obtenu {other:?}"),
    }
    // `apply` compare l'empreinte de l'arbre et celle de la différence.
    let d = diff(&b, &b).expected();
    let prior = a.clone();
    let mut c = a.clone();
    match apply(&mut c, &d) {
        Ok(()) => panic!("SchemaDifferent attendu"),
        Err(DataError::SchemaDifferent { expected, found }) => {
            assert_eq!(expected, a.fingerprint_schema());
            assert_eq!(found, d.fingerprint_schema());
        }
        Err(other) => panic!("SchemaDifferent attendu, obtenu {other:?}"),
    }
    equal(&c, &prior);
}

// exigence: BRIEF-TEST-3
#[test]
fn d26_complexity() {
    // (a) 20 000 interfaces, une seule valeur change.
    let mut a = empty();
    for n in 0..20_000 {
        text(&mut a, &mtu_of(&format!("i{n:05}")), "1400");
    }
    let mut b = a.clone();
    text(&mut b, &mtu_of("i12345"), "9000");
    let start = Instant::now();
    let d = diff(&a, &b).expected();
    let duration = start.elapsed();
    assert_eq!(
        d.changes().to_vec(),
        vec![modified(
            &mtu_of("i12345"),
            DataValue::Uint16(1400),
            DataValue::Uint16(9000)
        )]
    );
    assert!(duration < Duration::from_secs(5), "diff trop lent : {duration:?}");
    // (b) liste `rule` de 10 000 entrées, la 5000e passe en dernier.
    let all: Vec<u32> = (1..=10_000).collect();
    let mut moved_b: Vec<u32> = all.iter().copied().filter(|k| *k != 5000).collect();
    moved_b.push(5000);
    let a = rules(&all);
    let b = rules(&moved_b);
    let start = Instant::now();
    let d = diff(&a, &b).expected();
    let duration = start.elapsed();
    assert_eq!(
        d.changes().to_vec(),
        vec![moved(&r(5000), pos_r(5001), Position::Last)]
    );
    assert!(duration < Duration::from_secs(5), "diff trop lent : {duration:?}");
}

// exigence: RFC7950-8.1-MUST-8
#[test]
fn d27_edition_choice_deletions_first() {
    let vlans = |v: u16| format!("{}/vlans[.='{v}']", i("a"));
    let vlan = format!("{}/vlan", i("a"));
    let entry = |children: Vec<NodeEdition>| {
        let mut all = vec![key_i("a")];
        all.extend(children);
        root_edition(vec![nd(&i("a"), None, None, None, all)])
    };
    // vlan 10 -> vlans 20, 30 : `delete` de `vlan`, puis les créations.
    let (a, b) = s16();
    let e = diff(&a, &b).expected().in_revision(Deletion::Delete);
    assert_eq!(
        e.roots,
        entry(vec![
            nd(
                &vlan,
                None,
                Some(OperationKind::Erasure),
                None,
                Vec::new()
            ),
            nd(&vlans(20), u16v(20), None, None, Vec::new()),
            nd(&vlans(30), u16v(30), None, None, Vec::new()),
        ])
    );
    let mut c = a.clone();
    apply_edition(&mut c, &e, DefaultOperation::Merge).expected();
    equal(&c, &b);
    // vlans 20, 30 -> vlan 10 : les `delete` passent avant la création, malgré l'ordre du schéma.
    let e = diff(&b, &a).expected().in_revision(Deletion::Delete);
    assert_eq!(
        e.roots,
        entry(vec![
            nd(
                &vlans(20),
                u16v(20),
                Some(OperationKind::Erasure),
                None,
                Vec::new()
            ),
            nd(
                &vlans(30),
                u16v(30),
                Some(OperationKind::Erasure),
                None,
                Vec::new()
            ),
            nd(&vlan, u16v(10), None, None, Vec::new()),
        ])
    );
    let mut c = b.clone();
    apply_edition(&mut c, &e, DefaultOperation::Merge).expected();
    equal(&c, &a);
}

// exigence: BRIEF-SIG-1
#[test]
fn d28_edition_empty_for_empty_difference() {
    let a = bulk(false);
    let e = diff(&a, &a).expected().in_revision(Deletion::Delete);
    assert!(e.is_empty());
    assert!(e.roots.is_empty());
}

fn contract_a_b() -> (DataTree, DataTree) {
    let mut a = rules(&[1, 2, 3, 4]);
    let mut b = rules(&[3, 1, 5, 2]);
    for k in [1, 2, 3, 4] {
        text(&mut a, &format!("{}/action", r(k)), "accepter");
    }
    for k in [2, 3, 5] {
        text(&mut b, &format!("{}/action", r(k)), "accepter");
    }
    text(&mut b, &format!("{}/action", r(1)), "refuser");
    (a, b)
}

// exigence: RFC7950-7.8.6-MUST-1
#[test]
fn d29_contract_example() {
    let (a, b) = contract_a_b();
    assert_eq!(
        changes(&a, &b),
        vec![
            moved(&r(3), pos_r(4), pos_r(1)),
            deleted(&a, &r(4), Some(Position::Last)),
            modified(
                &format!("{}/action", r(1)),
                enumeration("accepter"),
                enumeration("refuser")
            ),
            created(&b, &r(5), Some(pos_r(2))),
        ]
    );
    let d = diff(&a, &b).expected();
    assert_eq!(
        d.summary(),
        DiffSummary {
            created_items: 1,
            deleted_items: 1,
            modifies: 1,
            moved: 1,
        }
    );
    let action = |k: u32, v: &str| {
        nd(
            &format!("{}/action", r(k)),
            Some(enumeration(v)),
            None,
            None,
            Vec::new(),
        )
    };
    let expected = |deletion: Deletion| {
        root_edition(vec![
            nd(
                &r(4),
                None,
                Some(OperationKind::from(deletion)),
                None,
                vec![key_r(4)],
            ),
            nd(
                &r(1),
                None,
                None,
                None,
                vec![key_r(1), action(1, "refuser")],
            ),
            nd(
                &r(5),
                None,
                None,
                ins(pos_r(2)),
                vec![key_r(5), action(5, "accepter")],
            ),
            nd(&r(3), None, None, ins(pos_r(1)), vec![key_r(3)]),
        ])
    };
    for s in [Deletion::Delete, Deletion::Remove] {
        let e = d.in_revision(s);
        assert_eq!(e.roots, expected(s));
        let mut c = a.clone();
        apply_edition(&mut c, &e, DefaultOperation::Merge).expected();
        equal(&c, &b);
        assert_eq!(order(&c, ROOT, "regle"), list(&["3", "1", "5", "2"]));
    }
    let mut c = a.clone();
    apply(&mut c, &d).expected();
    equal(&c, &b);
}

// exigence: BRIEF-TEST-3
#[test]
fn d30_edition_is_edition_of_same_schema() {
    let (a, b) = s17();
    let e: Edition = diff(&a, &b).expected().in_revision(Deletion::Delete);
    assert_eq!(e.fingerprint_schema(), a.fingerprint_schema());
}

// exigence: RFC7950-7.8.6-MUST-1
#[test]
fn d31_tiebreak_sets_of_multiple_entries() {
    // Plus longues sous-suites communes : (1, 2) et (3, 4). L'ensemble {1, 2} est le plus petit :
    // 1 et 2 restent en place, 3 et 4 sont déplacées (dans l'ordre de B).
    let (a, b) = (rules(&[1, 2, 3, 4]), rules(&[3, 4, 1, 2]));
    assert_eq!(
        changes(&a, &b),
        vec![
            moved(&r(3), pos_r(4), pos_r(4)),
            moved(&r(4), Position::Last, pos_r(1)),
        ]
    );
    // Sens inverse : la règle est symétrique, {1, 2} reste en place, 3 et 4 sont déplacées.
    assert_eq!(
        changes(&b, &a),
        vec![
            moved(&r(3), pos_r(4), pos_r(4)),
            moved(&r(4), pos_r(1), Position::Last),
        ]
    );
}

// exigence: BRIEF-TEST-3
#[test]
fn d32_touched_paths_textual_sort() {
    let mut a = rules(&[9, 10]);
    let mut b = rules(&[9, 10]);
    for k in [9, 10] {
        text(&mut a, &format!("{}/action", r(k)), "accepter");
        text(&mut b, &format!("{}/action", r(k)), "refuser");
    }
    let d = diff(&a, &b).expected();
    // Ordre des changements : celui de B (9 puis 10).
    assert_eq!(
        paths(&d),
        vec![
            p(&format!("{}/action", r(9))),
            p(&format!("{}/action", r(10)))
        ]
    );
    // Tri textuel : `[seq='10']` avant `[seq='9']`.
    assert_eq!(
        d.touched_paths(),
        vec![
            p("/t-donnees:racine/regle[seq='10']/action"),
            p("/t-donnees:racine/regle[seq='9']/action"),
        ]
    );
}
