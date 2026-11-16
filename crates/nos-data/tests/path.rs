//! Tests d'acceptation (WP112T) : chemins d'instance de `nos_data::path`.
//!
//! Les propriétés (P09, P10) sont dans `prop_arbre.rs`. Le module YANG est inventé pour ces tests.

use std::sync::{Arc, OnceLock};

use nos_data::path::{DataPath, Step, Predicate};
use nos_data::errors::DataError;
use nos_yang::context::{ContextBuilder, YangContext, FormatSource};
use nos_yang::schema::NodeKind;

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

fn succeeded<T, E: std::fmt::Debug>(r: Result<T, E>, what: &str) -> T {
    match r {
        Ok(v) => v,
        Err(e) => panic!("{what} : {e:?}"),
    }
}

fn ctx() -> Arc<YangContext> {
    static C: OnceLock<Arc<YangContext>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| {
        let b = succeeded(
            ContextBuilder::new().add_module_text(T_DATA, FormatSource::Yang),
            "module t-donnees",
        );
        let b = succeeded(
            b.add_module_text(T_AUG, FormatSource::Yang),
            "module t-aug",
        );
        Arc::new(succeeded(b.compile(), "compilation du schéma de test"))
    }))
}

fn cur_path(text: &str) -> DataPath {
    succeeded(DataPath::parse(text), text)
}

/// Résout `text` et rend le texte normalisé.
fn normalized(text: &str) -> String {
    let c = ctx();
    let (n, _) = succeeded(cur_path(text).resolve(&c), text);
    n.to_string()
}

fn key(name: &str, value: &str) -> Predicate {
    Predicate::Keys(vec![(name.to_owned(), value.to_owned())])
}

// exigence: RFC7950-9.13.2-MUST-1, RFC7950-9.13.2-MUST-2
#[test]
fn p01_round_trip_canonical_forms() {
    let forms = [
        "/t-donnees:racine",
        "/t-donnees:racine/interface[nom='ge-0/0/1']/mtu",
        "/t-donnees:racine/voisin[adresse='10.0.0.1'][vrf='rouge']",
        "/t-donnees:racine/interface[nom='a']/groupes[.='g1']",
        "/t-donnees:racine/interface[nom=\"l'un\"]",
        "/t-donnees:racine/interface[nom='a']/t-aug:cout",
    ];
    for s in forms {
        let c = cur_path(s);
        assert_eq!(c.to_string(), s);
        assert_eq!(s.parse::<DataPath>(), Ok(c));
    }
    assert_eq!(
        cur_path("/t-donnees:racine"),
        DataPath::from_steps(vec![Step::simple(Some("t-donnees"), "racine")])
    );
    // Le module est hérité du pas précédent tant qu'il ne change pas.
    let c = cur_path("/t-donnees:racine/interface[nom='a']/t-aug:cout");
    assert_eq!(c.depth(), 3);
    assert_eq!(
        c.steps(),
        &[
            Step::simple(Some("t-donnees"), "racine"),
            Step::new_value(Some("t-donnees"), "interface", key("nom", "a")),
            Step::simple(Some("t-aug"), "cout"),
        ]
    );
    let c = cur_path("/t-donnees:racine/interface[nom=\"l'un\"]");
    assert_eq!(c.steps()[1].predicate, key("nom", "l'un"));
    let c = cur_path("/t-donnees:racine/interface[nom='a']/groupes[.='g1']");
    assert_eq!(c.steps()[2].predicate, Predicate::DataValue("g1".to_owned()));
    assert_eq!(DataPath::root().to_string(), "/");
}

// exigence: RFC7950-9.13.2-MUST-1
#[test]
fn p02_normalization_text() {
    let c = cur_path("/t-donnees:racine/t-donnees:interface[ nom = 'a' ]/mtu");
    assert_eq!(c.to_string(), "/t-donnees:racine/interface[nom='a']/mtu");
    assert_eq!(
        c.steps(),
        &[
            Step::simple(Some("t-donnees"), "racine"),
            Step::new_value(Some("t-donnees"), "interface", key("nom", "a")),
            Step::simple(Some("t-donnees"), "mtu"),
        ]
    );
}

// exigence: RFC7950-9.13-MUST-1
#[test]
fn p03_errors_syntax() {
    // (texte, position exacte en octets). `None` : le contrat ne tranche pas la position
    // (début du pas ou fin du texte) ; elle est alors seulement bornée par la longueur du texte.
    let case: [(&str, Option<usize>); 6] = [
        ("", Some(0)),
        ("racine", Some(0)),
        ("/racine", None),
        ("/t-donnees:racine[", Some("/t-donnees:racine[".len())),
        ("/t-donnees:racine/x[nom='a]", None),
        ("//", Some(1)),
    ];
    for (text, position) in case {
        match DataPath::parse(text) {
            Err(DataError::SyntaxPath {
                text: t,
                position: p,
                reason,
            }) => {
                assert_eq!(t, text);
                match position {
                    Some(expected_value) => assert_eq!(p, expected_value, "position pour {text:?}"),
                    None => assert!(p <= text.len(), "position {p} hors du texte {text:?}"),
                }
                assert!(!reason.is_empty(), "raison vide pour {text:?}");
            }
            other => panic!("{text:?} devait donner CheminSyntaxe, obtenu {other:?}"),
        }
    }
}

// exigence: RFC7950-9.13.2-MUST-1
#[test]
fn p04_resolve_node() {
    let c = ctx();
    let (norm, node) = succeeded(
        cur_path("/t-donnees:racine/interface[nom='a']/mtu").resolve(&c),
        "mtu",
    );
    assert_eq!(node.name(), "mtu");
    assert_eq!(node.module(), "t-donnees");
    assert_eq!(node.kind(), NodeKind::Leaf);
    assert_eq!(norm.to_string(), "/t-donnees:racine/interface[nom='a']/mtu");
    assert_eq!(norm.depth(), 3);
    // Idempotence.
    let (norm2, _) = succeeded(norm.resolve(&c), "idempotence");
    assert_eq!(norm2, norm);
    // Choix et cas sont transparents ; un nœud d'augmentation se résout.
    let (_, vlan) = succeeded(
        cur_path("/t-donnees:racine/interface[nom='a']/vlan").resolve(&c),
        "vlan",
    );
    assert_eq!(vlan.name(), "vlan");
    let (_, cost) = succeeded(
        cur_path("/t-donnees:racine/interface[nom='a']/t-aug:cout").resolve(&c),
        "cout",
    );
    assert_eq!(cost.module(), "t-aug");
}

// exigence: RFC7950-9.13.2-MUST-1
#[test]
fn p05_resolve_unknown_node() {
    let c = ctx();
    for text in [
        "/t-donnees:racine/absent",
        "/t-donnees:racine/interface[nom='a']/t-donnees:cout",
    ] {
        match cur_path(text).resolve(&c) {
            Err(DataError::UnknownPath { path }) => assert_eq!(path, cur_path(text)),
            other => panic!("{text} devait donner CheminInconnu, obtenu {other:?}"),
        }
    }
}

// exigence: RFC7950-7.8.2-MUST-4, RFC7950-9.13-MUST-1
#[test]
fn p06_resolve_keys() {
    // Clés remises dans l'ordre de `key`.
    assert_eq!(
        normalized("/t-donnees:racine/voisin[vrf='r'][adresse='1']"),
        "/t-donnees:racine/voisin[adresse='1'][vrf='r']"
    );
    // Valeur de clé canonisée.
    assert_eq!(
        normalized("/t-donnees:racine/regle[seq='+07']"),
        "/t-donnees:racine/regle[seq='7']"
    );
    let c = ctx();
    match cur_path("/t-donnees:racine/voisin[adresse='1']").resolve(&c) {
        Err(DataError::MissingKeys { path, keys }) => {
            assert_eq!(path, cur_path("/t-donnees:racine/voisin[adresse='1']"));
            assert_eq!(keys, vec!["vrf".to_owned()]);
        }
        other => panic!("clé vrf manquante attendue, obtenu {other:?}"),
    }
    match cur_path("/t-donnees:racine/voisin").resolve(&c) {
        Err(DataError::MissingKeys { path, keys }) => {
            assert_eq!(path, cur_path("/t-donnees:racine/voisin"));
            assert_eq!(keys, vec!["adresse".to_owned(), "vrf".to_owned()]);
        }
        other => panic!("clés manquantes attendues, obtenu {other:?}"),
    }
    // Valeur de clé invalide pour son type.
    match cur_path("/t-donnees:racine/regle[seq='x']").resolve(&c) {
        Err(DataError::InvalidValue { value, .. }) => assert_eq!(value, "x"),
        other => panic!("ValeurInvalide attendue, obtenu {other:?}"),
    }
}

// exigence: RFC7950-9.13-MUST-1
#[test]
fn p07_predicate_forbidden() {
    let c = ctx();
    for text in [
        "/t-donnees:racine[nom='x']",
        "/t-donnees:racine/interface[.='x']",
        "/t-donnees:racine/interface[nom='a']/groupes[nom='x']",
    ] {
        match cur_path(text).resolve(&c) {
            Err(DataError::InvalidPredicate { path, reason }) => {
                assert_eq!(path, cur_path(text));
                assert!(!reason.is_empty());
            }
            other => panic!("{text} devait donner PredicatInvalide, obtenu {other:?}"),
        }
    }
}

// exigence: RFC7950-9.13-MUST-1
#[test]
fn p08_navigation() {
    let leaf = cur_path("/t-donnees:racine/interface[nom='a']/mtu");
    let entry = cur_path("/t-donnees:racine/interface[nom='a']");
    let root = DataPath::root();
    assert_eq!(leaf.parent(), Some(entry.clone()));
    assert_eq!(cur_path("/t-donnees:racine").parent(), Some(root.clone()));
    assert_eq!(root.parent(), None);
    assert_eq!(leaf.depth(), 3);
    assert_eq!(root.depth(), 0);
    assert!(root.is_root());
    assert!(!leaf.is_root());
    assert_eq!(
        leaf.last_step(),
        Some(&Step::simple(Some("t-donnees"), "mtu"))
    );
    assert_eq!(root.last_step(), None);
    assert_eq!(
        entry.join(Step::simple(Some("t-donnees"), "mtu")),
        leaf
    );
    assert!(entry.is_prefix_of(&leaf));
    assert!(leaf.is_prefix_of(&leaf));
    assert!(!leaf.is_prefix_of(&entry));
    assert!(!cur_path("/t-donnees:racine/interface[nom='b']").is_prefix_of(&leaf));
    assert!(root.is_prefix_of(&leaf));
    assert!(root.is_prefix_of(&root));
    assert!(!leaf.is_prefix_of(&root));
}
