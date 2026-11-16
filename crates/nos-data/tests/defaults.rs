//! Tests d'acceptation (WP115T) : valeurs par défaut et modes `with-defaults` de `nos_data::defaults`.
//!
//! Les propriétés (T21, T22, T23) sont dans `prop_validation.rs`. Les modules YANG sont inventés.
//! Notation : `i(n)` est le chemin `/t-data:root/interface[name='n']`.
//!
//! Le contenu d'un arbre est comparé sous forme d'ensemble de lignes (chemin, valeur canonique,
//! marque « défaut »), car l'ordre relatif de deux racines de modules différents n'est pas figé par le
//! contrat. L'ordre des défauts d'une liste de feuilles est vérifié à part.

use std::sync::{Arc, OnceLock};

use nos_data::tree::DataTree;
use nos_data::path::DataPath;
use nos_data::defaults::{
    CapabilityWithDefaults, DefaultMode, full_form, explicit_form, reduced_form,
    view_recovery,
};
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

const T_DEFAULTS: &str = r#"
module t-defauts {
  yang-version 1.1; namespace "urn:nos:test:defauts"; prefix tdf;
  typedef vitesse { type enumeration { enum lent; enum rapide; } default lent; }
  container reglages {
    choice style { default simple;
      case simple { leaf niveau { type uint8; default 1; } }
      case avance { leaf profondeur { type uint8; default 5; } leaf trace { type boolean; } } }
    container journal { presence "journal actif"; leaf taille { type uint32; default 1024; } }
    leaf allure { type vitesse; }
    leaf allure-imposee { type vitesse; mandatory true; }
  }
}
"#;

fn succeeded<T, E: std::fmt::Debug>(r: Result<T, E>, what: &str) -> T {
    match r {
        Ok(v) => v,
        Err(e) => panic!("{what} : {e:?}"),
    }
}

/// Contexte D : `t-data` + `t-defaults`.
fn ctx() -> Arc<YangContext> {
    static C: OnceLock<Arc<YangContext>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| {
        let b = succeeded(
            ContextBuilder::new().add_module_text(T_DATA, FormatSource::Yang),
            "module t-donnees",
        );
        let b = succeeded(
            b.add_module_text(T_DEFAULTS, FormatSource::Yang),
            "module t-defauts",
        );
        Arc::new(succeeded(b.compile(), "compilation du schéma de test"))
    }))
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

const R: &str = "/t-donnees:racine";
const G: &str = "/t-defauts:reglages";

fn txt(a: &mut DataTree, path: &str, text: &str) {
    succeeded(a.define_text(&cur_path(path), text), path);
}

fn created(a: &mut DataTree, path: &str) {
    succeeded(a.create(&cur_path(path)), path);
}

/// (chemin, valeur canonique, marque « défaut »)
type Line = (String, Option<String>, bool);

fn line(path: &str, value: Option<&str>, brand: bool) -> Line {
    (path.to_owned(), value.map(str::to_owned), brand)
}

/// Contenu dans l'ordre du parcours.
fn content(a: &DataTree) -> Vec<Line> {
    a.browse()
        .map(|(c, v)| {
            (
                c.to_string(),
                v.value().map(DataValue::canonical_form),
                v.is_default(),
            )
        })
        .collect()
}

fn set(a: &DataTree) -> Vec<Line> {
    sorted(content(a))
}

fn sorted(mut v: Vec<Line>) -> Vec<Line> {
    v.sort();
    v
}

/// Valeur canonique et marque d'un nœud, s'il existe.
fn leaf(a: &DataTree, path: &str) -> Option<(String, bool)> {
    a.obtain(&cur_path(path)).map(|v| {
        (
            v.value().map(DataValue::canonical_form).unwrap_or_default(),
            v.is_default(),
        )
    })
}

/// Valeurs des entrées sous `path_prefix` (chemin de la liste de feuilles), dans l'ordre du parcours.
fn entries(a: &DataTree, path_prefix: &str) -> Vec<(String, bool)> {
    a.browse()
        .filter(|(c, _)| c.to_string().starts_with(path_prefix))
        .map(|(_, v)| {
            (
                v.value().map(DataValue::canonical_form).unwrap_or_default(),
                v.is_default(),
            )
        })
        .collect()
}

fn without_brand(a: &DataTree) -> bool {
    a.browse().all(|(_, v)| !v.is_default())
}

/// Défauts globaux de D pour un arbre qui contient déjà `root` et `settings` (explicites ou créés).
fn base_defaults() -> Vec<Line> {
    vec![
        line(R, None, false),
        line("/t-donnees:racine/actif", Some("true"), true),
        line("/t-donnees:racine/serveurs[.='ntp1']", Some("ntp1"), true),
        line("/t-donnees:racine/serveurs[.='ntp2']", Some("ntp2"), true),
        line(G, None, false),
        line("/t-defauts:reglages/niveau", Some("1"), true),
        line("/t-defauts:reglages/allure", Some("lent"), true),
    ]
}

/// Entrée `a` de `interface` avec ses défauts (marqués) : mtu, etat, vlan.
fn entry_a_with_defaults() -> Vec<Line> {
    let p = i("a");
    vec![
        line(&p, None, false),
        line(&format!("{p}/nom"), Some("a"), false),
        line(&format!("{p}/mtu"), Some("1500"), true),
        line(&format!("{p}/etat"), Some("active"), true),
        line(&format!("{p}/vlan"), Some("1"), true),
    ]
}

fn more(mut base: Vec<Line>, extra: Vec<Line>) -> Vec<Line> {
    base.extend(extra);
    sorted(base)
}

// Arbres d'entrée de T02 à T11 -------------------------------------------------------------------

fn t02() -> DataTree {
    let mut a = tree();
    created(&mut a, &i("a"));
    a
}

fn t03() -> DataTree {
    let mut a = t02();
    created(&mut a, &format!("{}/surveillance", i("a")));
    created(&mut a, &format!("{G}/journal"));
    a
}

fn t04_vlans() -> DataTree {
    let mut a = t02();
    created(&mut a, &format!("{}/vlans[.='20']", i("a")));
    a
}

fn t04_trace() -> DataTree {
    let mut a = tree();
    txt(&mut a, &format!("{G}/trace"), "true");
    a
}

fn t05() -> DataTree {
    let mut a = tree();
    txt(&mut a, &format!("{G}/allure-imposee"), "rapide");
    a
}

fn t06() -> DataTree {
    let mut a = tree();
    created(&mut a, &format!("{R}/serveurs[.='ntp9']"));
    a
}

fn t07() -> DataTree {
    let mut a = tree();
    txt(&mut a, &format!("{}/mtu", i("a")), "1500");
    txt(&mut a, &format!("{}/mtu", i("b")), "9000");
    created(&mut a, &i("c"));
    a
}

fn t08() -> DataTree {
    let mut a = tree();
    txt(&mut a, &format!("{R}/actif"), "true");
    txt(&mut a, &format!("{}/mtu", i("a")), "1500");
    txt(&mut a, &format!("{}/mtu", i("b")), "9000");
    created(&mut a, &format!("{R}/serveurs[.='ntp1']"));
    created(&mut a, &format!("{R}/serveurs[.='ntp2']"));
    a
}

fn t09() -> DataTree {
    let mut a = tree();
    created(&mut a, &format!("{R}/serveurs[.='ntp2']"));
    created(&mut a, &format!("{R}/serveurs[.='ntp1']"));
    a
}

fn t10_root() -> DataTree {
    let mut a = tree();
    txt(&mut a, &format!("{R}/actif"), "true");
    a
}

fn t10_presence() -> DataTree {
    let mut a = tree();
    txt(&mut a, &format!("{}/surveillance/periode", i("a")), "30");
    a
}

fn t11_depth() -> DataTree {
    let mut a = tree();
    txt(&mut a, &format!("{G}/profondeur"), "5");
    a
}

fn t11_depth_trace() -> DataTree {
    let mut a = tree();
    txt(&mut a, &format!("{G}/profondeur"), "5");
    txt(&mut a, &format!("{G}/trace"), "true");
    a
}

fn all() -> Vec<(&'static str, DataTree)> {
    vec![
        ("vide", tree()),
        ("t02", t02()),
        ("t03", t03()),
        ("t04_vlans", t04_vlans()),
        ("t04_trace", t04_trace()),
        ("t05", t05()),
        ("t06", t06()),
        ("t07", t07()),
        ("t08", t08()),
        ("t09", t09()),
        ("t10_root", t10_root()),
        ("t10_presence", t10_presence()),
        ("t11_depth", t11_depth()),
        ("t11_depth_trace", t11_depth_trace()),
    ]
}

// T01
// exigence: RFC7950-7.6.1-MUST-1, RFC7950-7.6.1-MUST-2, RFC7950-7.7.2-MUST-1
#[test]
fn t01_complete_empty_tree() {
    let c = full_form(&tree());
    assert_eq!(set(&c), sorted(base_defaults()));
    assert_eq!(c.size(), 7);
    // Les défauts d'une liste de feuilles suivent l'ordre des énoncés `default`.
    assert_eq!(
        entries(&c, "/t-donnees:racine/serveurs"),
        vec![("ntp1".to_owned(), true), ("ntp2".to_owned(), true)]
    );
}

// T02
// exigence: RFC7950-7.3.4-MUST-1, RFC7950-7.6.1-MUST-2, RFC7950-7.6.1-MUST-3
#[test]
fn t02_complete_list_entry() {
    let c = full_form(&t02());
    assert_eq!(set(&c), more(base_defaults(), entry_a_with_defaults()));
    assert_eq!(c.size(), 12);
    // Conteneur avec présence absent : pas de `period`.
    assert!(
        c.obtain(&cur_path(&format!("{}/surveillance", i("a"))))
            .is_none()
    );
    assert!(
        c.obtain(&cur_path(&format!("{}/surveillance/periode", i("a"))))
            .is_none()
    );
}

// T03
// exigence: RFC7950-7.6.1-MUST-3
#[test]
fn t03_complete_under_presence() {
    let c = full_form(&t03());
    let p = i("a");
    assert_eq!(
        leaf(&c, &format!("{p}/surveillance/periode")),
        Some(("30".to_owned(), true))
    );
    assert_eq!(
        leaf(&c, &format!("{G}/journal/taille")),
        Some(("1024".to_owned(), true))
    );
    let v = c.obtain(&cur_path(&format!("{p}/surveillance/periode")));
    assert_eq!(
        v.and_then(|v| v.value().cloned()),
        Some(DataValue::Uint16(30))
    );
    let v = c.obtain(&cur_path(&format!("{G}/journal/taille")));
    assert_eq!(
        v.and_then(|v| v.value().cloned()),
        Some(DataValue::Uint32(1024))
    );
    let expected = more(base_defaults(), {
        let mut e = entry_a_with_defaults();
        e.push(line(&format!("{p}/surveillance"), None, false));
        e.push(line(
            &format!("{p}/surveillance/periode"),
            Some("30"),
            true,
        ));
        e.push(line(&format!("{G}/journal"), None, false));
        e.push(line(&format!("{G}/journal/taille"), Some("1024"), true));
        e
    });
    assert_eq!(set(&c), expected);
}

// T04
// exigence: RFC7950-7.6.1-MUST-2
#[test]
fn t04_complete_non_default_case() {
    // Cas `trunk` présent : pas de `vlan`.
    let c = full_form(&t04_vlans());
    assert!(c.obtain(&cur_path(&format!("{}/vlan", i("a")))).is_none());
    assert_eq!(
        leaf(&c, &format!("{}/vlans[.='20']", i("a"))),
        Some(("20".to_owned(), false))
    );
    assert_eq!(
        leaf(&c, &format!("{}/mtu", i("a"))),
        Some(("1500".to_owned(), true))
    );

    // Cas `avance` présent (par `trace`) : `depth` ajouté, `level` non.
    let c = full_form(&t04_trace());
    assert_eq!(
        leaf(&c, &format!("{G}/profondeur")),
        Some(("5".to_owned(), true))
    );
    assert!(c.obtain(&cur_path(&format!("{G}/niveau"))).is_none());
    assert_eq!(
        leaf(&c, &format!("{G}/trace")),
        Some(("true".to_owned(), false))
    );
}

// T05
// exigence: RFC7950-7.6.1-MUST-4
#[test]
fn t05_complete_mandatory_without_default() {
    // `pace-imposed` n'est jamais ajoutée ; `pace` l'est (défaut du typedef).
    let c = full_form(&tree());
    assert!(c.obtain(&cur_path(&format!("{G}/allure-imposee"))).is_none());
    assert_eq!(
        leaf(&c, &format!("{G}/allure")),
        Some(("lent".to_owned(), true))
    );

    // Écrite par le client, elle reste telle quelle et sans marque.
    let c = full_form(&t05());
    assert_eq!(
        leaf(&c, &format!("{G}/allure-imposee")),
        Some(("rapide".to_owned(), false))
    );
    assert_eq!(
        leaf(&c, &format!("{G}/allure")),
        Some(("lent".to_owned(), true))
    );
}

// T06
// exigence: RFC7950-7.7.2-MUST-1
#[test]
fn t06_complete_non_empty_leaf_list() {
    let c = full_form(&t06());
    assert_eq!(
        entries(&c, "/t-donnees:racine/serveurs"),
        vec![("ntp9".to_owned(), false)]
    );
    assert!(c.obtain(&cur_path(&format!("{R}/serveurs[.='ntp1']"))).is_none());
    // Les autres défauts sont tout de même ajoutés.
    assert_eq!(
        leaf(&c, &format!("{R}/actif")),
        Some(("true".to_owned(), true))
    );
}

// T07
// exigence: RFC7950-7.6.1-MUST-4
#[test]
fn t07_complete_guards_explicit() {
    let c = full_form(&t07());
    assert_eq!(
        leaf(&c, &format!("{}/mtu", i("a"))),
        Some(("1500".to_owned(), false))
    );
    assert_eq!(
        leaf(&c, &format!("{}/mtu", i("b"))),
        Some(("9000".to_owned(), false))
    );
    // Une entrée sans `mtu` reçoit le défaut marqué.
    assert_eq!(
        leaf(&c, &format!("{}/mtu", i("c"))),
        Some(("1500".to_owned(), true))
    );
}

// T08
// exigence: RFC6243-2.2-MUST-1, RFC6243-2.2.1-MUST-1
#[test]
fn t08_reduced_removes_default_values() {
    let r = reduced_form(&t08());
    let expected = sorted(vec![
        line(R, None, false),
        line(&i("a"), None, false),
        line(&format!("{}/nom", i("a")), Some("a"), false),
        line(&i("b"), None, false),
        line(&format!("{}/nom", i("b")), Some("b"), false),
        line(&format!("{}/mtu", i("b")), Some("9000"), false),
    ]);
    assert_eq!(set(&r), expected);
}

// T09
// exigence: RFC6243-2.2.1-MUST-1
#[test]
fn t09_reduced_user_order_counts() {
    let r = reduced_form(&t09());
    assert_eq!(
        entries(&r, "/t-donnees:racine/serveurs"),
        vec![("ntp2".to_owned(), false), ("ntp1".to_owned(), false)]
    );
    assert!(r == t09());
}

// T10
// exigence: RFC6243-2.2-MUST-1
#[test]
fn t10_reduced_containers() {
    // Conteneur sans présence devenu vide : il disparaît.
    let r = reduced_form(&t10_root());
    assert!(r.is_empty(), "contenu : {:?}", content(&r));

    // Conteneur avec présence : il reste, sans `period`.
    let r = reduced_form(&t10_presence());
    let p = format!("{}/surveillance", i("a"));
    assert!(r.obtain(&cur_path(&p)).is_some());
    assert!(r.obtain(&cur_path(&format!("{p}/periode"))).is_none());
    assert!(r.obtain(&cur_path(&i("a"))).is_some());
}

// T11
// exigence: RFC7950-7.6.1-MUST-2
#[test]
fn t11_reduced_guards_case() {
    // Cas `avance` (non par défaut) dont la seule feuille est à son défaut : gardée.
    let r = reduced_form(&t11_depth());
    assert_eq!(
        leaf(&r, &format!("{G}/profondeur")),
        Some(("5".to_owned(), false))
    );

    // Avec un nœud non retirable dans le même cas : `depth` est retiré.
    let r = reduced_form(&t11_depth_trace());
    assert!(r.obtain(&cur_path(&format!("{G}/profondeur"))).is_none());
    assert_eq!(
        leaf(&r, &format!("{G}/trace")),
        Some(("true".to_owned(), false))
    );

    // Cas par défaut : ses feuilles à défaut sont toutes retirées.
    let mut a = tree();
    txt(&mut a, &format!("{G}/niveau"), "1");
    txt(&mut a, &format!("{G}/allure"), "lent");
    let r = reduced_form(&a);
    assert!(r.is_empty(), "contenu : {:?}", content(&r));
}

// T12
// exigence: RFC6243-3.3-MUST-2
#[test]
fn t12_explicit_removes_marks() {
    let a = t02();
    let e = explicit_form(&full_form(&a));
    assert!(e == a, "contenu : {:?}", content(&e));
    assert!(without_brand(&e));

    // Arbre vide : tout ce que `full_form` a ajouté disparaît, conteneurs compris.
    assert!(explicit_form(&full_form(&tree())).is_empty());

    // Une feuille explicite égale à son défaut est gardée.
    let b = t07();
    let e = explicit_form(&full_form(&b));
    assert!(e == b);
    assert_eq!(
        leaf(&e, &format!("{}/mtu", i("a"))),
        Some(("1500".to_owned(), false))
    );
    assert!(explicit_form(&b) == b);
}

// T13
// exigence: RFC6243-2.2-MUST-1
#[test]
fn t13_idempotence() {
    for (name, a) in all() {
        let c = full_form(&a);
        assert_eq!(
            content(&full_form(&c)),
            content(&c),
            "complète sur {name}"
        );
        let r = reduced_form(&a);
        assert_eq!(
            content(&reduced_form(&r)),
            content(&r),
            "réduite sur {name}"
        );
        let e = explicit_form(&full_form(&a));
        assert_eq!(
            content(&explicit_form(&e)),
            content(&e),
            "explicite sur {name}"
        );
    }
}

// T14
// exigence: RFC6243-2.2.1-MUST-1, RFC6243-3.1-MUST-1
#[test]
fn t14_equivalences() {
    for (name, a) in all() {
        assert!(
            reduced_form(&full_form(&a)) == reduced_form(&a),
            "réduite(complète(A)) sur {name}"
        );
        assert!(
            full_form(&reduced_form(&a)) == full_form(&a),
            "complète(réduite(A)) sur {name}"
        );
    }
}

/// Arbre mixte pour T15 à T18 : `mtu` écrit par le client à sa valeur par défaut.
fn mixed() -> DataTree {
    let mut a = tree();
    txt(&mut a, &format!("{}/mtu", i("a")), "1500");
    txt(&mut a, &format!("{}/description", i("a")), "lien amont");
    a
}

// T15
// exigence: RFC6243-3.1-MUST-1
#[test]
fn t15_recovery_report_all() {
    let a = mixed();
    let v = view_recovery(&a, DefaultMode::ReportAll);
    assert_eq!(content(&v), content(&full_form(&a)));
    assert!(v == full_form(&a));
    assert_eq!(
        leaf(&v, &format!("{R}/actif")),
        Some(("true".to_owned(), true))
    );
}

// T16
// exigence: RFC6243-3.2-MUST-1
#[test]
fn t16_recovery_trim() {
    let a = mixed();
    let v = view_recovery(&a, DefaultMode::Reduce);
    assert_eq!(content(&v), content(&reduced_form(&a)));
    assert!(v.obtain(&cur_path(&format!("{}/mtu", i("a")))).is_none());
    assert!(v.obtain(&cur_path(&format!("{}/description", i("a")))).is_some());
}

// T17
// exigence: RFC6243-3.3-MUST-1, RFC6243-3.3-MUST-2
#[test]
fn t17_recovery_explicit() {
    let a = mixed();
    let v = view_recovery(&a, DefaultMode::Explicit);
    // Le `mtu` écrit par le client est gardé ; aucun défaut du serveur n'est ajouté.
    assert_eq!(
        leaf(&v, &format!("{}/mtu", i("a"))),
        Some(("1500".to_owned(), false))
    );
    assert!(v == a);
    assert_eq!(v.size(), a.size());

    // Les défauts du serveur (marqués) ne sont pas rapportés.
    let v = view_recovery(&full_form(&a), DefaultMode::Explicit);
    assert!(v == a, "contenu : {:?}", content(&v));
    assert!(without_brand(&v));
}

// T18
// exigence: RFC6243-3.4-MUST-1
#[test]
fn t18_recovery_report_all_tagged() {
    let a = mixed();
    let v = view_recovery(&a, DefaultMode::ReportAllBrands);
    assert_eq!(content(&v), content(&full_form(&a)));
    // Le nœud posé par le client n'est pas marqué ; les nœuds ajoutés le sont.
    assert_eq!(
        leaf(&v, &format!("{}/mtu", i("a"))),
        Some(("1500".to_owned(), false))
    );
    assert_eq!(
        leaf(&v, &format!("{}/etat", i("a"))),
        Some(("active".to_owned(), true))
    );
    assert_eq!(
        leaf(&v, &format!("{R}/actif")),
        Some(("true".to_owned(), true))
    );
    assert_eq!(
        leaf(&v, &format!("{}/description", i("a"))),
        Some(("lien amont".to_owned(), false))
    );
}

const URI: &str = "urn:ietf:params:netconf:capability:with-defaults:1.0";

fn parse(uri: &str) -> Result<Option<CapabilityWithDefaults>, DataError> {
    CapabilityWithDefaults::parse(uri)
}

fn must_be_refused(uri: &str) {
    match parse(uri) {
        Err(DataError::InvalidCapability { uri: received_entry, .. }) => {
            assert_eq!(received_entry, uri);
        }
        other => panic!("{uri} : CapaciteInvalide attendue, obtenu {other:?}"),
    }
}

// T19
// exigence: RFC6243-4.3-MUST-1
#[test]
fn t19_capacity_with_defaults() {
    let c = succeeded(
        parse(&format!(
            "{URI}?basic-mode=explicit&also-supported=report-all,report-all-tagged"
        )),
        "explicit",
    );
    assert_eq!(
        c,
        Some(CapabilityWithDefaults {
            base: DefaultMode::Explicit,
            also: vec![DefaultMode::ReportAll, DefaultMode::ReportAllBrands],
        })
    );
    let c = c.unwrap_or_else(|| panic!("capacité absente"));
    assert!(c.supported(DefaultMode::Explicit));
    assert!(c.supported(DefaultMode::ReportAllBrands));
    assert!(!c.supported(DefaultMode::Reduce));

    let c = succeeded(parse(&format!("{URI}?basic-mode=trim")), "trim");
    assert_eq!(
        c,
        Some(CapabilityWithDefaults {
            base: DefaultMode::Reduce,
            also: vec![],
        })
    );

    // Paramètre `basic-mode` obligatoire, valeurs connues seulement.
    must_be_refused(URI);
    must_be_refused(&format!("{URI}?also-supported=trim"));
    must_be_refused(&format!("{URI}?basic-mode=autre"));
    must_be_refused(&format!("{URI}?basic-mode=trim&also-supported=inconnu"));

    // Une autre capacité n'est pas concernée.
    assert_eq!(
        succeeded(parse("urn:ietf:params:netconf:base:1.1"), "base"),
        None
    );
}

// T19 (suite : règles de lecture du contrat)
// exigence: RFC6243-4.3-MUST-1
#[test]
fn t19b_capacity_read_rules() {
    // Espaces tolérés autour des virgules, doublons fusionnés, mode égal à la base ignoré.
    let c = succeeded(
        parse(&format!(
            "{URI}?basic-mode=trim&also-supported=trim, explicit ,report-all,explicit"
        )),
        "liste",
    );
    assert_eq!(
        c,
        Some(CapabilityWithDefaults {
            base: DefaultMode::Reduce,
            also: vec![DefaultMode::Explicit, DefaultMode::ReportAll],
        })
    );

    // Paramètre inconnu ignoré.
    let c = succeeded(
        parse(&format!("{URI}?basic-mode=report-all&x=y")),
        "inconnu",
    );
    assert_eq!(
        c,
        Some(CapabilityWithDefaults {
            base: DefaultMode::ReportAll,
            also: vec![],
        })
    );

    // Refus : `basic-mode` répété, `also-supported` répété, `report-all-tagged` comme base,
    // paramètre sans `=`.
    must_be_refused(&format!("{URI}?basic-mode=trim&basic-mode=explicit"));
    must_be_refused(&format!(
        "{URI}?basic-mode=trim&also-supported=explicit&also-supported=report-all"
    ));
    must_be_refused(&format!("{URI}?basic-mode=report-all-tagged"));
    must_be_refused(&format!("{URI}?basic-mode=trim&oups"));

    // Comparaison exacte de l'URI avant le `?`.
    assert_eq!(
        succeeded(
            parse("urn:ietf:params:netconf:capability:with-defaults:1.1?basic-mode=trim"),
            "autre version"
        ),
        None
    );
    assert_eq!(
        succeeded(
            parse("urn:ietf:params:netconf:capability:candidate:1.0"),
            "candidate"
        ),
        None
    );

    // L'erreur porte l'étiquette `invalid-value`.
    match parse(URI) {
        Err(e) => assert_eq!(e.netconf_label(), "invalid-value"),
        Ok(other) => panic!("refus attendu, obtenu {other:?}"),
    }
}

// T20
// exigence: NSO-DEVICE-DEFAUTS-03, NSO-DEVICE-DEFAUTS-04, RFC6243-2.1.1-MUST-1, RFC6243-2.2.1-MUST-1
#[test]
fn t20_no_false_drift_trim() {
    // Copie gardée : `active` écrit explicitement à sa valeur par défaut.
    let mut kept = tree();
    txt(&mut kept, &format!("{R}/actif"), "true");
    txt(
        &mut kept,
        &format!("{}/description", i("a")),
        "lien amont",
    );
    txt(&mut kept, &format!("{}/mtu", i("a")), "1500");

    // Lue d'un équipement en mode `trim` : aucune valeur par défaut.
    let mut read_trimmed = tree();
    txt(
        &mut read_trimmed,
        &format!("{}/description", i("a")),
        "lien amont",
    );

    // Lue d'un équipement en mode `report-all` : toutes les valeurs par défaut sont présentes.
    let mut read_all = tree();
    txt(&mut read_all, &format!("{R}/actif"), "true");
    created(&mut read_all, &format!("{R}/serveurs[.='ntp1']"));
    created(&mut read_all, &format!("{R}/serveurs[.='ntp2']"));
    txt(
        &mut read_all,
        &format!("{}/description", i("a")),
        "lien amont",
    );
    txt(&mut read_all, &format!("{}/mtu", i("a")), "1500");
    txt(&mut read_all, &format!("{}/etat", i("a")), "active");
    txt(&mut read_all, &format!("{}/vlan", i("a")), "1");
    txt(&mut read_all, &format!("{G}/niveau"), "1");
    txt(&mut read_all, &format!("{G}/allure"), "lent");

    // Les copies brutes diffèrent (le faux écart que la réduction doit supprimer).
    assert!(kept != read_trimmed);
    assert!(kept != read_all);
    assert!(reduced_form(&kept) == reduced_form(&read_trimmed));
    assert!(reduced_form(&kept) == reduced_form(&read_all));
    assert!(reduced_form(&read_all) == reduced_form(&read_trimmed));

    // Un vrai écart reste visible.
    let mut other = tree();
    txt(&mut other, &format!("{}/description", i("a")), "lien amont");
    txt(&mut other, &format!("{}/mtu", i("a")), "9000");
    assert!(reduced_form(&kept) != reduced_form(&other));
    assert!(reduced_form(&read_trimmed) != reduced_form(&other));
}
