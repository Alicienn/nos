//! Tests d'acceptation (WP112T) : arbre de données typé de `nos_data::tree`.
//!
//! Les propriétés (A27, A28, A29) sont dans `prop_arbre.rs`. Le module YANG est inventé pour ces tests.
//! Notation : `i(n)` est le chemin `/t-data:root/interface[name='n']`.

use std::sync::{Arc, OnceLock};

use nos_data::tree::{DataTree, IdDatastore, Position, NodeView};
use nos_data::path::{DataPath, Step, Predicate};
use nos_data::errors::DataError;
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

const R: &str = "/t-donnees:racine";

fn succeeded<T, E: std::fmt::Debug>(r: Result<T, E>, what: &str) -> T {
    match r {
        Ok(v) => v,
        Err(e) => panic!("{what} : {e:?}"),
    }
}

fn context(with_aug: bool) -> Arc<YangContext> {
    let b = succeeded(
        ContextBuilder::new().add_module_text(T_DATA, FormatSource::Yang),
        "module t-donnees",
    );
    let b = if with_aug {
        succeeded(
            b.add_module_text(T_AUG, FormatSource::Yang),
            "module t-aug",
        )
    } else {
        b
    };
    Arc::new(succeeded(b.compile(), "compilation du schéma de test"))
}

fn ctx() -> Arc<YangContext> {
    static C: OnceLock<Arc<YangContext>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| context(true)))
}

fn ctx_without_augmented() -> Arc<YangContext> {
    static C: OnceLock<Arc<YangContext>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| context(false)))
}

fn tree() -> DataTree {
    DataTree::new(ctx())
}

fn cur_path(text: &str) -> DataPath {
    succeeded(DataPath::parse(text), text)
}

fn i(name: &str) -> String {
    format!("/t-donnees:racine/interface[nom='{name}']")
}

fn rule(seq: u32) -> String {
    format!("/t-donnees:racine/regle[seq='{seq}']")
}

fn txt(a: &mut DataTree, path: &str, text: &str) {
    succeeded(a.define_text(&cur_path(path), text), path);
}

fn created(a: &mut DataTree, path: &str) -> bool {
    succeeded(a.create(&cur_path(path)), path)
}

fn view<'a>(a: &'a DataTree, path: &str) -> NodeView<'a> {
    match a.obtain(&cur_path(path)) {
        Some(v) => v,
        None => panic!("nœud absent : {path}"),
    }
}

fn value_of(a: &DataTree, path: &str) -> Option<DataValue> {
    a.obtain(&cur_path(path)).and_then(|v| v.value().cloned())
}

fn exists(a: &DataTree, path: &str) -> bool {
    a.obtain(&cur_path(path)).is_some()
}

/// Chemins (texte) des enfants du nœud `parent`, dans l'ordre de l'arbre.
fn son(a: &DataTree, parent: &str) -> Vec<String> {
    view(a, parent)
        .children()
        .iter()
        .map(|e| e.path().to_string())
        .collect()
}

/// Valeurs de prédicat des enfants de `parent` qui s'appellent `name` (clé unique ou valeur).
fn entries(a: &DataTree, parent: &str, name: &str) -> Vec<String> {
    view(a, parent)
        .children()
        .iter()
        .filter(|e| e.name() == name)
        .map(|e| match e.step().predicate {
            Predicate::Keys(c) => c
                .iter()
                .map(|(_, v)| v.clone())
                .collect::<Vec<_>>()
                .join("|"),
            Predicate::DataValue(v) => v,
            Predicate::NoneValue => String::new(),
        })
        .collect()
}

fn paths(a: &DataTree) -> Vec<String> {
    a.browse().map(|(c, _)| c.to_string()).collect()
}

fn key_seq(n: u32) -> Predicate {
    Predicate::Keys(vec![("seq".to_owned(), n.to_string())])
}

fn vec_text(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_owned()).collect()
}

// exigence: RFC7950-7.8.2-MUST-4
#[test]
fn a01_tree_empty() {
    let a = tree();
    assert!(a.is_empty());
    assert_eq!(a.size(), 0);
    assert!(a.obtain(&cur_path(&i("a"))).is_none());
    assert!(a.obtain(&cur_path(R)).is_none());
    assert!(a.obtain(&DataPath::root()).is_none());
    assert_eq!(a.browse().count(), 0);
    assert!(a.roots().is_empty());
}

// exigence: RFC7950-7.8.2-MUST-4
#[test]
fn a02_define_created_ancestors() {
    let mut a = tree();
    succeeded(
        a.define_leaf(&cur_path(&format!("{}/mtu", i("a"))), DataValue::Uint16(1400)),
        "mtu",
    );
    assert_eq!(a.size(), 4);
    assert!(!a.is_empty());
    assert!(exists(&a, R));
    assert!(exists(&a, &i("a")));
    assert_eq!(
        value_of(&a, &format!("{}/nom", i("a"))),
        Some(DataValue::Chain("a".to_owned()))
    );
    assert_eq!(
        value_of(&a, &format!("{}/mtu", i("a"))),
        Some(DataValue::Uint16(1400))
    );
    assert_eq!(value_of(&a, R), None);
    assert_eq!(value_of(&a, &i("a")), None);
}

// exigence: RFC7950-8.1-MUST-6
#[test]
fn a03_define_text() {
    let mut a = tree();
    txt(&mut a, &format!("{}/mtu", i("a")), "+1400");
    assert_eq!(
        value_of(&a, &format!("{}/mtu", i("a"))),
        Some(DataValue::Uint16(1400))
    );
    match a.define_text(&cur_path(&format!("{}/mtu", i("a"))), "9217") {
        Err(DataError::InvalidValue { path, value, .. }) => {
            assert_eq!(path, cur_path(&format!("{}/mtu", i("a"))));
            assert_eq!(value, "9217");
        }
        other => panic!("ValeurInvalide attendue, obtenu {other:?}"),
    }
    assert_eq!(
        value_of(&a, &format!("{}/mtu", i("a"))),
        Some(DataValue::Uint16(1400))
    );
}

// exigence: RFC7950-8.1-MUST-6
#[test]
fn a04_type_incompatible() {
    let mtu = format!("{}/mtu", i("a"));
    // Sur un arbre vide : rien n'est créé, même pas les parents.
    let mut a = tree();
    for bad_value in [DataValue::Chain("x".to_owned()), DataValue::Uint16(9217)] {
        match a.define_leaf(&cur_path(&mtu), bad_value.clone()) {
            Err(DataError::InvalidValue { .. }) => {}
            other => panic!("ValeurInvalide attendue pour {bad_value:?}, obtenu {other:?}"),
        }
        assert!(a.is_empty());
        assert_eq!(a.size(), 0);
    }
    // Sur un arbre non vide : arbre strictement inchangé.
    txt(&mut a, &mtu, "1400");
    let prior = a.clone();
    for bad_value in [DataValue::Chain("x".to_owned()), DataValue::Uint16(9217)] {
        assert!(matches!(
            a.define_leaf(&cur_path(&mtu), bad_value),
            Err(DataError::InvalidValue { .. })
        ));
        assert_eq!(a, prior);
        assert_eq!(a.size(), 4);
        assert_eq!(value_of(&a, &mtu), Some(DataValue::Uint16(1400)));
    }
}

// exigence: RFC7950-8.1-MUST-6
#[test]
fn a05_kind_incompatible() {
    let mut a = tree();
    match a.define_leaf(&cur_path(R), DataValue::Uint16(1)) {
        Err(DataError::IncompatibleKind { path, .. }) => assert_eq!(path, cur_path(R)),
        other => panic!("GenreIncompatible attendue, obtenu {other:?}"),
    }
    // Liste de feuilles sans prédicat [.='…'] : refusée par la résolution du chemin.
    let groups = format!("{}/groupes", i("a"));
    match a.define_leaf(&cur_path(&groups), DataValue::Chain("g".to_owned())) {
        Err(DataError::MissingKeys { path, keys }) => {
            assert_eq!(path, cur_path(&groups));
            assert_eq!(keys, vec_text(&["."]));
        }
        other => panic!("ClesManquantes attendue, obtenu {other:?}"),
    }
    // Prédicat différent de la valeur.
    let g_x = format!("{}/groupes[.='x']", i("a"));
    match a.define_leaf(&cur_path(&g_x), DataValue::Chain("y".to_owned())) {
        Err(DataError::InvalidPredicate { path, .. }) => assert_eq!(path, cur_path(&g_x)),
        other => panic!("PredicatInvalide attendue, obtenu {other:?}"),
    }
    // Un conteneur ne prend pas de texte.
    assert!(matches!(
        a.define_text(&cur_path(R), "x"),
        Err(DataError::IncompatibleKind { .. })
    ));
    assert!(a.is_empty());
}

// exigence: RFC7950-8.1-MUST-7
#[test]
fn a06_key_immutable() {
    let mut a = tree();
    assert!(created(&mut a, &i("a")));
    let name = format!("{}/nom", i("a"));
    let prior = a.clone();
    match a.define_leaf(&cur_path(&name), DataValue::Chain("b".to_owned())) {
        Err(DataError::ImmutableKey { path }) => assert_eq!(path, cur_path(&name)),
        other => panic!("CleImmuable attendue, obtenu {other:?}"),
    }
    assert_eq!(a, prior);
    // Même valeur : sans effet.
    succeeded(
        a.define_leaf(&cur_path(&name), DataValue::Chain("a".to_owned())),
        "clé identique",
    );
    assert_eq!(a, prior);
    assert_eq!(a.size(), prior.size());
    match a.delete(&cur_path(&name)) {
        Err(DataError::ImmutableKey { path }) => assert_eq!(path, cur_path(&name)),
        other => panic!("CleImmuable attendue, obtenu {other:?}"),
    }
    assert_eq!(a, prior);
    assert!(exists(&a, &name));
}

// exigence: RFC7950-8.1-MUST-6
#[test]
fn a07_replace_value() {
    let mtu = format!("{}/mtu", i("a"));
    let mut a = tree();
    succeeded(a.define_leaf(&cur_path(&mtu), DataValue::Uint16(1400)), "1");
    let size = a.size();
    succeeded(a.define_leaf(&cur_path(&mtu), DataValue::Uint16(1600)), "2");
    assert_eq!(value_of(&a, &mtu), Some(DataValue::Uint16(1600)));
    assert_eq!(a.size(), size);
}

// exigence: BRIEF-TEST-3
#[test]
fn a08_create() {
    let mut a = tree();
    let monitoring = format!("{}/surveillance", i("a"));
    assert_eq!(a.create(&cur_path(&monitoring)), Ok(true));
    assert_eq!(a.create(&cur_path(&monitoring)), Ok(false));
    let g = format!("{}/groupes[.='g']", i("a"));
    assert_eq!(a.create(&cur_path(&g)), Ok(true));
    assert_eq!(a.create(&cur_path(&g)), Ok(false));
    assert_eq!(value_of(&a, &g), Some(DataValue::Chain("g".to_owned())));
    let iteration = format!("{}/boucle-locale", i("a"));
    assert_eq!(a.create(&cur_path(&iteration)), Ok(true));
    assert_eq!(value_of(&a, &iteration), Some(DataValue::Empty));
    // Entrée de liste : création avec ses clés.
    assert_eq!(a.create(&cur_path(&i("b"))), Ok(true));
    assert_eq!(
        value_of(&a, &format!("{}/nom", i("b"))),
        Some(DataValue::Chain("b".to_owned()))
    );
    // Une feuille d'un autre type que empty ne se crée pas sans valeur.
    let mtu = format!("{}/mtu", i("a"));
    match a.create(&cur_path(&mtu)) {
        Err(DataError::IncompatibleKind { path, .. }) => assert_eq!(path, cur_path(&mtu)),
        other => panic!("GenreIncompatible attendue, obtenu {other:?}"),
    }
    assert!(!exists(&a, &mtu));
}

// exigence: RFC7950-8.1-MUST-7
#[test]
fn a09_delete() {
    let mut a = tree();
    txt(&mut a, &format!("{}/mtu", i("b")), "1500");
    let prior = a.size();
    assert_eq!(prior, 4);
    txt(&mut a, &format!("{}/mtu", i("a")), "1400");
    txt(&mut a, &format!("{}/description", i("a")), "x");
    created(&mut a, &format!("{}/groupes[.='g']", i("a")));
    assert_eq!(a.size(), prior + 5);
    assert_eq!(a.delete(&cur_path(&i("a"))), Ok(true));
    assert_eq!(a.size(), prior);
    assert!(!exists(&a, &i("a")));
    assert!(!exists(&a, &format!("{}/mtu", i("a"))));
    assert_eq!(a.delete(&cur_path(&i("a"))), Ok(false));
    assert_eq!(a.size(), prior);
    assert!(exists(&a, &i("b")));
}

// exigence: RFC7950-8.1-MUST-7
#[test]
fn a10_no_empty_container() {
    let mut a = tree();
    let host = format!("{R}/nom-hote");
    txt(&mut a, &host, "h");
    assert_eq!(a.size(), 2);
    assert_eq!(a.delete(&cur_path(&host)), Ok(true));
    assert!(a.is_empty());
    assert!(!exists(&a, R));
    assert_eq!(a.size(), 0);
    // Un conteneur sans présence ne se crée pas vide.
    match a.create(&cur_path(R)) {
        Err(DataError::IncompatibleKind { path, .. }) => assert_eq!(path, cur_path(R)),
        other => panic!("GenreIncompatible attendue, obtenu {other:?}"),
    }
    assert!(a.is_empty());
    // Les entrées de liste restent, les conteneurs sans présence disparaissent avec leur dernier enfant.
    txt(&mut a, &format!("{}/mtu", i("a")), "1400");
    assert_eq!(a.delete(&cur_path(&format!("{}/mtu", i("a")))), Ok(true));
    assert_eq!(a.size(), 3);
    assert!(exists(&a, &i("a")));
    assert_eq!(a.delete(&cur_path(&i("a"))), Ok(true));
    assert!(a.is_empty());
    // Un conteneur d'état sans présence disparaît avec sa dernière feuille.
    let entries = format!("{}/compteurs/entrees", i("a"));
    succeeded(
        a.define_leaf(&cur_path(&entries), DataValue::Uint64(3)),
        "entrees",
    );
    assert_eq!(a.size(), 5);
    assert_eq!(a.delete(&cur_path(&entries)), Ok(true));
    assert!(!exists(&a, &format!("{}/compteurs", i("a"))));
    assert_eq!(a.size(), 3);
}

// exigence: BRIEF-TEST-3
#[test]
fn a11_empty_existence_retained() {
    let mut a = tree();
    let monitoring = format!("{}/surveillance", i("a"));
    assert_eq!(a.create(&cur_path(&monitoring)), Ok(true));
    assert!(exists(&a, &monitoring));
    assert!(view(&a, &monitoring).children().is_empty());
    assert_eq!(a.size(), 4);
    // Elle reste quand on supprime son dernier enfant.
    txt(&mut a, &format!("{monitoring}/seuil"), "5");
    assert_eq!(a.size(), 5);
    assert_eq!(a.delete(&cur_path(&format!("{monitoring}/seuil"))), Ok(true));
    assert!(exists(&a, &monitoring));
    assert_eq!(a.size(), 4);
}

// exigence: RFC7950-8.1-MUST-8
#[test]
fn a12_choice_single_case() {
    let mut a = tree();
    let vlan = format!("{}/vlan", i("a"));
    let vlans = format!("{}/vlans[.='20']", i("a"));
    txt(&mut a, &vlan, "10");
    assert_eq!(value_of(&a, &vlan), Some(DataValue::Uint16(10)));
    assert_eq!(a.create(&cur_path(&vlans)), Ok(true));
    assert!(!exists(&a, &vlan));
    assert!(exists(&a, &vlans));
    assert_eq!(a.size(), 4);
    // L'inverse aussi : écrire `vlan` supprime toutes les entrées de `vlans`.
    created(&mut a, &format!("{}/vlans[.='30']", i("a")));
    assert_eq!(a.size(), 5);
    txt(&mut a, &vlan, "11");
    assert_eq!(value_of(&a, &vlan), Some(DataValue::Uint16(11)));
    assert!(!exists(&a, &vlans));
    assert!(!exists(&a, &format!("{}/vlans[.='30']", i("a"))));
    assert_eq!(a.size(), 4);
    assert!(exists(&a, &i("a")));
}

// exigence: RFC7950-7.8.5-MUST-1
#[test]
fn a13_order_system() {
    let mut a = tree();
    for n in ["b", "a", "c"] {
        created(&mut a, &i(n));
    }
    assert_eq!(son(&a, R), vec_text(&[&i("a"), &i("b"), &i("c")]));
    // Ordre des valeurs (numérique), pas des chaînes.
    for n in [10, 9, 100] {
        created(&mut a, &format!("{R}/port[id='{n}']"));
    }
    assert_eq!(entries(&a, R, "port"), vec_text(&["9", "10", "100"]));
    // Liste de feuilles système.
    for v in ["z", "y"] {
        created(&mut a, &format!("{}/etiquettes[.='{v}']", i("a")));
    }
    assert_eq!(entries(&a, &i("a"), "etiquettes"), vec_text(&["y", "z"]));
    // Plusieurs clés : tri clé par clé.
    for (ad, vrf) in [("1", "z"), ("1", "a"), ("0", "z")] {
        created(&mut a, &format!("{R}/voisin[adresse='{ad}'][vrf='{vrf}']"));
    }
    assert_eq!(entries(&a, R, "voisin"), vec_text(&["0|z", "1|a", "1|z"]));
    // Les valeurs numériques de ports-libres sont aussi triées numériquement.
    for v in [100, 20, 3] {
        created(&mut a, &format!("{R}/ports-libres[.='{v}']"));
    }
    assert_eq!(
        entries(&a, R, "ports-libres"),
        vec_text(&["3", "20", "100"])
    );
}

// exigence: RFC7950-7.8.5-MUST-1
#[test]
fn a14_order_user() {
    let mut a = tree();
    for n in [30, 10, 20] {
        created(&mut a, &rule(n));
    }
    assert_eq!(entries(&a, R, "regle"), vec_text(&["30", "10", "20"]));
    for v in ["z", "a"] {
        created(&mut a, &format!("{}/groupes[.='{v}']", i("x")));
    }
    assert_eq!(entries(&a, &i("x"), "groupes"), vec_text(&["z", "a"]));
    // Réécrire une entrée existante ne la déplace pas.
    txt(&mut a, &format!("{}/action", rule(10)), "accepter");
    assert_eq!(entries(&a, R, "regle"), vec_text(&["30", "10", "20"]));
    succeeded(
        a.define_leaf(
            &cur_path(&format!("{}/groupes[.='z']", i("x"))),
            DataValue::Chain("z".to_owned()),
        ),
        "groupe existant",
    );
    assert_eq!(entries(&a, &i("x"), "groupes"), vec_text(&["z", "a"]));
}

// exigence: RFC7950-7.8.6-MUST-1
#[test]
fn a15_place() {
    let mut a = tree();
    for n in [30, 10, 20] {
        created(&mut a, &rule(n));
    }
    let size = a.size();
    succeeded(a.place(&cur_path(&rule(5)), Position::First), "premier");
    assert_eq!(entries(&a, R, "regle"), vec_text(&["5", "30", "10", "20"]));
    assert_eq!(a.size(), size + 2);
    succeeded(
        a.place(&cur_path(&rule(15)), Position::After(key_seq(10))),
        "apres",
    );
    assert_eq!(
        entries(&a, R, "regle"),
        vec_text(&["5", "30", "10", "15", "20"])
    );
    succeeded(
        a.place(&cur_path(&rule(25)), Position::Before(key_seq(5))),
        "avant",
    );
    assert_eq!(
        entries(&a, R, "regle"),
        vec_text(&["25", "5", "30", "10", "15", "20"])
    );
    let size = a.size();
    succeeded(a.place(&cur_path(&rule(30)), Position::Last), "dernier");
    assert_eq!(
        entries(&a, R, "regle"),
        vec_text(&["25", "5", "10", "15", "20", "30"])
    );
    assert_eq!(a.size(), size);
    // Déplacement d'une entrée existante vers l'avant et vers l'arrière.
    succeeded(
        a.place(&cur_path(&rule(25)), Position::After(key_seq(20))),
        "apres 20",
    );
    assert_eq!(
        entries(&a, R, "regle"),
        vec_text(&["5", "10", "15", "20", "25", "30"])
    );
    succeeded(
        a.place(&cur_path(&rule(30)), Position::Before(key_seq(5))),
        "avant 5",
    );
    assert_eq!(
        entries(&a, R, "regle"),
        vec_text(&["30", "5", "10", "15", "20", "25"])
    );
    // Le contenu d'une entrée déplacée est conservé.
    txt(&mut a, &format!("{}/action", rule(10)), "refuser");
    succeeded(a.place(&cur_path(&rule(10)), Position::First), "premier 10");
    assert_eq!(
        value_of(&a, &format!("{}/action", rule(10))),
        Some(DataValue::Enumeration("refuser".to_owned()))
    );
    // Référence absente.
    let prior = a.clone();
    match a.place(&cur_path(&rule(40)), Position::After(key_seq(99))) {
        Err(DataError::InstanceMissing { path, reference }) => {
            assert_eq!(path, cur_path(&rule(40)));
            assert_eq!(reference, "[seq='99']");
        }
        other => panic!("InstanceManquante attendue, obtenu {other:?}"),
    }
    assert_eq!(a, prior);
    assert!(!exists(&a, &rule(40)));
    // Référence à soi-même.
    match a.place(&cur_path(&rule(5)), Position::Before(key_seq(5))) {
        Err(DataError::InvalidAttribute { path, .. }) => assert_eq!(path, cur_path(&rule(5))),
        other => panic!("AttributInvalide attendue, obtenu {other:?}"),
    }
    assert_eq!(a, prior);
}

// exigence: RFC7950-7.7.9-MUST-1
#[test]
fn a16_place_list_leaves() {
    let g = |v: &str| format!("{}/groupes[.='{v}']", i("a"));
    let pv = |v: &str| Predicate::DataValue(v.to_owned());
    let mut a = tree();
    for v in ["g3", "g1", "g2"] {
        created(&mut a, &g(v));
    }
    let size = a.size();
    succeeded(a.place(&cur_path(&g("g0")), Position::First), "premier");
    assert_eq!(
        entries(&a, &i("a"), "groupes"),
        vec_text(&["g0", "g3", "g1", "g2"])
    );
    assert_eq!(a.size(), size + 1);
    succeeded(a.place(&cur_path(&g("g15")), Position::After(pv("g1"))), "apres");
    assert_eq!(
        entries(&a, &i("a"), "groupes"),
        vec_text(&["g0", "g3", "g1", "g15", "g2"])
    );
    succeeded(a.place(&cur_path(&g("g25")), Position::Before(pv("g0"))), "avant");
    assert_eq!(
        entries(&a, &i("a"), "groupes"),
        vec_text(&["g25", "g0", "g3", "g1", "g15", "g2"])
    );
    let size = a.size();
    succeeded(a.place(&cur_path(&g("g3")), Position::Last), "dernier");
    assert_eq!(
        entries(&a, &i("a"), "groupes"),
        vec_text(&["g25", "g0", "g1", "g15", "g2", "g3"])
    );
    assert_eq!(a.size(), size);
    let prior = a.clone();
    match a.place(&cur_path(&g("g40")), Position::After(pv("g99"))) {
        Err(DataError::InstanceMissing { path, reference }) => {
            assert_eq!(path, cur_path(&g("g40")));
            assert_eq!(reference, "[.='g99']");
        }
        other => panic!("InstanceManquante attendue, obtenu {other:?}"),
    }
    assert_eq!(a, prior);
}

// exigence: RFC7950-7.8.6-MUST-1
#[test]
fn a17_place_list_system() {
    let mut a = tree();
    created(&mut a, &i("a"));
    created(&mut a, &i("b"));
    let prior = a.clone();
    match a.place(&cur_path(&i("c")), Position::First) {
        Err(DataError::IncompatibleKind { path, .. }) => assert_eq!(path, cur_path(&i("c"))),
        other => panic!("GenreIncompatible attendue, obtenu {other:?}"),
    }
    assert_eq!(a, prior);
    let e = format!("{}/etiquettes[.='x']", i("a"));
    assert!(matches!(
        a.place(&cur_path(&e), Position::Last),
        Err(DataError::IncompatibleKind { .. })
    ));
    assert_eq!(a, prior);
}

// exigence: RFC7950-7.8.5-MUST-1
#[test]
fn a18_order_of_children() {
    let mut a = tree();
    let v = "/t-donnees:racine/voisin[adresse='1'][vrf='v']";
    txt(&mut a, &format!("{v}/poids"), "5");
    txt(&mut a, &format!("{v}/vrf"), "v");
    txt(&mut a, &format!("{v}/adresse"), "1");
    let names: Vec<String> = view(&a, v)
        .children()
        .iter()
        .map(|e| e.name().to_owned())
        .collect();
    assert_eq!(names, vec_text(&["adresse", "vrf", "poids"]));
    // Hors clés : ordre du schéma, pas ordre d'écriture.
    txt(&mut a, &format!("{}/vlan", i("a")), "7");
    txt(&mut a, &format!("{}/mtu", i("a")), "1400");
    txt(&mut a, &format!("{}/description", i("a")), "d");
    let names: Vec<String> = view(&a, &i("a"))
        .children()
        .iter()
        .map(|e| e.name().to_owned())
        .collect();
    assert_eq!(names, vec_text(&["nom", "description", "mtu", "vlan"]));
}

// exigence: RFC7950-7.8.5-MUST-1
#[test]
fn a19_semantic_equality() {
    let mut x = tree();
    let mut y = tree();
    for n in ["a", "b"] {
        txt(&mut x, &format!("{}/mtu", i(n)), "1400");
    }
    for n in ["b", "a"] {
        txt(&mut y, &format!("{}/mtu", i(n)), "1400");
    }
    assert_eq!(x, y);
    // L'ordre des listes utilisateur compte.
    let mut r1 = tree();
    let mut r2 = tree();
    for n in [1, 2] {
        created(&mut r1, &rule(n));
    }
    for n in [2, 1] {
        created(&mut r2, &rule(n));
    }
    assert_ne!(r1, r2);
    // Valeurs lues sous deux formes lexicales.
    let mut p = tree();
    let mut q = tree();
    txt(&mut p, &format!("{}/vlan", i("a")), "+7");
    txt(&mut q, &format!("{}/vlan", i("a")), "7");
    assert_eq!(p, q);
    txt(&mut q, &format!("{}/vlan", i("a")), "8");
    assert_ne!(p, q);
    // Un nœud de plus ou de moins.
    assert_ne!(x, tree());
    let mut z = x.clone();
    assert_eq!(x, z);
    created(&mut z, &i("c"));
    assert_ne!(x, z);
    // La marque « valeur par défaut » est ignorée.
    let mtu = format!("{}/mtu", i("a"));
    let mut explicit = tree();
    succeeded(
        explicit.define_leaf(&cur_path(&mtu), DataValue::Uint16(1500)),
        "explicite",
    );
    let mut brand = tree();
    succeeded(
        brand.define_default(&cur_path(&mtu), DataValue::Uint16(1500)),
        "défaut",
    );
    assert!(view(&brand, &mtu).is_default());
    assert!(!view(&explicit, &mtu).is_default());
    assert_eq!(explicit, brand);
    // Deux schémas d'empreintes différentes ne sont jamais égaux.
    let without_aug = DataTree::new(ctx_without_augmented());
    assert_ne!(tree(), without_aug);
}

// exigence: RFC7950-7.8.5-MUST-1
#[test]
fn a20_traversal_prefix() {
    let mut a = tree();
    txt(&mut a, &format!("{R}/nom-hote"), "h");
    txt(&mut a, &format!("{}/mtu", i("b")), "1500");
    txt(&mut a, &format!("{}/description", i("b")), "d");
    txt(&mut a, &format!("{}/mtu", i("a")), "1400");
    created(&mut a, &i("c"));
    txt(&mut a, &format!("{}/action", rule(2)), "accepter");
    txt(&mut a, &format!("{}/action", rule(1)), "refuser");
    let expected = vec_text(&[
        "/t-donnees:racine",
        "/t-donnees:racine/nom-hote",
        "/t-donnees:racine/interface[nom='a']",
        "/t-donnees:racine/interface[nom='a']/nom",
        "/t-donnees:racine/interface[nom='a']/mtu",
        "/t-donnees:racine/interface[nom='b']",
        "/t-donnees:racine/interface[nom='b']/nom",
        "/t-donnees:racine/interface[nom='b']/description",
        "/t-donnees:racine/interface[nom='b']/mtu",
        "/t-donnees:racine/interface[nom='c']",
        "/t-donnees:racine/interface[nom='c']/nom",
        "/t-donnees:racine/regle[seq='2']",
        "/t-donnees:racine/regle[seq='2']/seq",
        "/t-donnees:racine/regle[seq='2']/action",
        "/t-donnees:racine/regle[seq='1']",
        "/t-donnees:racine/regle[seq='1']/seq",
        "/t-donnees:racine/regle[seq='1']/action",
    ]);
    assert_eq!(paths(&a), expected);
    assert_eq!(a.size(), expected.len());
    for (path, v) in a.browse() {
        let reread = view(&a, &path.to_string());
        assert_eq!(reread.path(), path);
        assert_eq!(v.path(), path);
        assert_eq!(reread.name(), v.name());
        assert_eq!(reread.value(), v.value());
    }
    let roots = a.roots();
    assert_eq!(roots.len(), 1);
    assert_eq!(roots[0].path(), cur_path(R));
}

// exigence: RFC7950-7.8.5-MUST-1
#[test]
fn a21_view_node() {
    let mut a = tree();
    txt(&mut a, &format!("{}/mtu", i("a")), "1400");
    created(&mut a, &format!("{}/groupes[.='g1']", i("a")));
    let mtu = view(&a, &format!("{}/mtu", i("a")));
    assert_eq!(mtu.name(), "mtu");
    assert_eq!(mtu.module(), "t-donnees");
    assert_eq!(mtu.path(), cur_path(&format!("{}/mtu", i("a"))));
    assert_eq!(mtu.step(), Step::simple(Some("t-donnees"), "mtu"));
    assert_eq!(mtu.value(), Some(&DataValue::Uint16(1400)));
    assert_eq!(mtu.schema().name(), "mtu");
    assert!(mtu.children().is_empty());
    assert!(!mtu.is_default());

    let entry = view(&a, &i("a"));
    assert_eq!(
        entry.step(),
        Step::new_value(
            Some("t-donnees"),
            "interface",
            Predicate::Keys(vec![("nom".to_owned(), "a".to_owned())])
        )
    );
    assert_eq!(entry.value(), None);
    let children = entry.children();
    assert_eq!(children.len(), 3);
    for e in &children {
        let found = match entry.child(&e.step()) {
            Some(r) => r,
            None => panic!("enfant {} introuvable", e.path()),
        };
        assert_eq!(found.path(), e.path());
        assert_eq!(found.value(), e.value());
    }
    // Pas non normalisé (module absent) ; pas inexistant.
    let by_name = entry.child(&Step::simple(None, "mtu"));
    assert_eq!(by_name.map(|v| v.path()), Some(mtu.path()));
    assert!(entry.child(&Step::simple(None, "description")).is_none());
    let g = view(&a, &format!("{}/groupes[.='g1']", i("a")));
    assert_eq!(g.step().predicate, Predicate::DataValue("g1".to_owned()));
    assert_eq!(g.value(), Some(&DataValue::Chain("g1".to_owned())));
}

// exigence: BRIEF-TEST-3
#[test]
fn a22_subtree_and_graft() {
    let mut source = tree();
    txt(&mut source, &format!("{}/mtu", i("a")), "1400");
    txt(&mut source, &format!("{}/description", i("a")), "x");
    created(&mut source, &format!("{}/groupes[.='g1']", i("a")));
    txt(&mut source, &format!("{}/mtu", i("b")), "1500");
    let sub = match source.sub_tree(&cur_path(&i("a"))) {
        Some(s) => s,
        None => panic!("sous-arbre absent"),
    };
    assert_eq!(sub.path(), cur_path(&i("a")));
    assert_eq!(sub.size(), 5);
    assert!(source.sub_tree(&cur_path(&i("zz"))).is_none());

    let mut target = tree();
    succeeded(target.graft(&cur_path(&i("a")), sub.clone()), "greffe");
    assert_eq!(target.size(), 6);
    assert_eq!(target.sub_tree(&cur_path(&i("a"))), Some(sub.clone()));
    assert_eq!(
        value_of(&target, &format!("{}/description", i("a"))),
        Some(DataValue::Chain("x".to_owned()))
    );
    assert!(!exists(&target, &i("b")));

    // Greffe sur une entrée existante : remplacement complet.
    let mut other = tree();
    txt(&mut other, &format!("{}/etiquettes[.='e']", i("a")), "e");
    txt(&mut other, &format!("{}/vlan", i("a")), "3");
    succeeded(other.graft(&cur_path(&i("a")), sub.clone()), "remplacement");
    assert!(!exists(&other, &format!("{}/etiquettes[.='e']", i("a"))));
    assert!(!exists(&other, &format!("{}/vlan", i("a"))));
    assert_eq!(other, target);

    // Mauvais chemin pour ce sous-arbre.
    let prior = target.clone();
    match target.graft(&cur_path(&i("b")), sub) {
        Err(DataError::InvalidPredicate { .. }) => {}
        other => panic!("PredicatInvalide attendue, obtenu {other:?}"),
    }
    assert_eq!(target, prior);
}

// exigence: BRIEF-TEST-3
#[test]
fn a23_extract() {
    let mut a = tree();
    txt(&mut a, &format!("{}/mtu", i("a")), "1400");
    txt(&mut a, &format!("{}/description", i("a")), "d");
    txt(&mut a, &format!("{}/mtu", i("b")), "1500");
    txt(&mut a, &format!("{}/action", rule(10)), "accepter");
    txt(&mut a, &format!("{}/commentaire", rule(10)), "c");
    txt(&mut a, &format!("{}/action", rule(20)), "refuser");
    let small = a.extract(&[
        cur_path(&format!("{}/mtu", i("a"))),
        cur_path(&rule(10)),
        cur_path("/t-donnees:racine/absent"),
    ]);
    assert_eq!(
        paths(&small),
        vec_text(&[
            "/t-donnees:racine",
            "/t-donnees:racine/interface[nom='a']",
            "/t-donnees:racine/interface[nom='a']/nom",
            "/t-donnees:racine/interface[nom='a']/mtu",
            "/t-donnees:racine/regle[seq='10']",
            "/t-donnees:racine/regle[seq='10']/seq",
            "/t-donnees:racine/regle[seq='10']/action",
            "/t-donnees:racine/regle[seq='10']/commentaire",
        ])
    );
    assert_eq!(small.size(), 8);
    assert!(!exists(&small, &format!("{}/description", i("a"))));
    assert!(!exists(&small, &i("b")));
    assert!(!exists(&small, &rule(20)));
    // L'ordre des chemins est sans effet ; un ancêtre l'emporte.
    let inverse = a.extract(&[
        cur_path(&rule(10)),
        cur_path(&format!("{}/mtu", i("a"))),
        cur_path(&rule(10)),
    ]);
    assert_eq!(inverse, small);
    let everything = a.extract(&[cur_path(R), cur_path(&i("a"))]);
    assert_eq!(everything, a);
    assert_eq!(a.extract(&[]).size(), 0);
}

// exigence: BRIEF-TEST-3
#[test]
fn a24_schema_different() {
    let mut a = tree();
    created(&mut a, &i("b"));
    let mut other = DataTree::new(ctx_without_augmented());
    txt(&mut other, &format!("{}/mtu", i("a")), "1400");
    assert_ne!(a.fingerprint_schema(), other.fingerprint_schema());
    let sub = match other.sub_tree(&cur_path(&i("a"))) {
        Some(s) => s,
        None => panic!("sous-arbre absent"),
    };
    assert_eq!(sub.fingerprint_schema(), other.fingerprint_schema());
    let prior = a.clone();
    let has_fingerprint = a.fingerprint_schema();
    match a.graft(&cur_path(&i("a")), sub) {
        Err(DataError::SchemaDifferent { expected, found }) => {
            assert_ne!(expected, found);
            assert_eq!(expected, has_fingerprint);
            assert_eq!(found, other.fingerprint_schema());
        }
        r => panic!("SchemaDifferent attendue, obtenu {r:?}"),
    }
    assert_eq!(a, prior);
}

// exigence: BRIEF-TEST-3
#[test]
fn a25_state_allowed_in_tree() {
    let mut a = tree();
    let entries = format!("{}/compteurs/entrees", i("a"));
    assert_eq!(a.define_leaf(&cur_path(&entries), DataValue::Uint64(3)), Ok(()));
    assert_eq!(value_of(&a, &entries), Some(DataValue::Uint64(3)));
    assert_eq!(a.size(), 5);
}

// exigence: BRIEF-TEST-3
#[test]
fn a26_datastores() {
    let expected_all = [
        (IdDatastore::Running, "ietf-datastores:running", "running"),
        (
            IdDatastore::Candidate,
            "ietf-datastores:candidate",
            "candidate",
        ),
        (IdDatastore::Startup, "ietf-datastores:startup", "startup"),
        (
            IdDatastore::Intended,
            "ietf-datastores:intended",
            "intended",
        ),
        (
            IdDatastore::Operational,
            "ietf-datastores:operational",
            "operational",
        ),
    ];
    for (id, identity, name) in expected_all {
        assert_eq!(id.identity(), identity);
        assert_eq!(id.name(), name);
        // Chaque datastore démarre vide.
        let a = tree();
        assert!(a.is_empty());
    }
}
