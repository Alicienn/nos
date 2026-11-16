//! Tests d'acceptation (WP112T) : valeurs typées et formes canoniques de `nos_data::value`.
//!
//! Les propriétés (V15, V16) sont dans `prop_arbre.rs`. Le module YANG est inventé pour ces tests.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::sync::{Arc, OnceLock};

use nos_data::path::DataPath;
use nos_data::errors::DataError;
use nos_data::value::DataValue;
use nos_yang::context::{ContextBuilder, YangContext, FormatSource, Identity};
use nos_yang::schema::{TypeKind, NodeSchema};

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

const MTU: &str = "/t-donnees:racine/interface/mtu";
const VLAN: &str = "/t-donnees:racine/interface/vlan";
const WEIGHT: &str = "/t-donnees:racine/interface/poids";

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

fn node<'c>(c: &'c YangContext, path: &str) -> NodeSchema<'c> {
    succeeded(c.node(path), path)
}

fn read(path: &str, text: &str) -> Result<DataValue, DataError> {
    let c = ctx();
    let n = node(&c, path);
    DataValue::from_lexical(n, text)
}

fn accepted(path: &str, text: &str) -> DataValue {
    succeeded(read(path, text), text)
}

fn refused(path: &str, text: &str) {
    match read(path, text) {
        Err(DataError::InvalidValue {
            path: c,
            value,
            label_app,
            ..
        }) => {
            assert_eq!(c.to_string(), path, "chemin d'erreur pour {text:?}");
            assert_eq!(value, text);
            assert_eq!(label_app, None);
        }
        other => panic!("« {text} » devait être refusé par ValeurInvalide, obtenu {other:?}"),
    }
}

fn fingerprint<T: Hash>(v: &T) -> u64 {
    let mut h = DefaultHasher::new();
    v.hash(&mut h);
    h.finish()
}

fn chains(names: &[&str]) -> Vec<String> {
    names.iter().map(|s| (*s).to_owned()).collect()
}

// exigence: RFC7950-8.1-MUST-6
#[test]
fn v01_integers_bounds() {
    // (chemin, min, max, sous le min, au-dessus du max, valeur min, valeur max)
    let case: Vec<(&str, &str, &str, &str, &str, DataValue, DataValue)> = vec![
        (
            "/t-donnees:racine/voisin/poids",
            "0",
            "255",
            "-1",
            "256",
            DataValue::Uint8(0),
            DataValue::Uint8(255),
        ),
        (
            VLAN,
            "0",
            "65535",
            "-1",
            "65536",
            DataValue::Uint16(0),
            DataValue::Uint16(65535),
        ),
        (
            MTU,
            "68",
            "9216",
            "67",
            "9217",
            DataValue::Uint16(68),
            DataValue::Uint16(9216),
        ),
        (
            "/t-donnees:racine/regle/seq",
            "0",
            "4294967295",
            "-1",
            "4294967296",
            DataValue::Uint32(0),
            DataValue::Uint32(u32::MAX),
        ),
        (
            "/t-donnees:racine/interface/compteurs/entrees",
            "0",
            "18446744073709551615",
            "-1",
            "18446744073709551616",
            DataValue::Uint64(0),
            DataValue::Uint64(u64::MAX),
        ),
    ];
    for (path, min, max, sub, on, v_min, v_max) in case {
        assert_eq!(accepted(path, min), v_min, "{path} borne min");
        assert_eq!(accepted(path, max), v_max, "{path} borne max");
        assert_eq!(v_min.canonical_form(), min);
        assert_eq!(v_max.canonical_form(), max);
        refused(path, sub);
        refused(path, on);
    }
}

// exigence: BRIEF-TEST-3
#[test]
fn v02_integers_forms() {
    let v = accepted(MTU, "+1500");
    assert_eq!(v, DataValue::Uint16(1500));
    assert_eq!(v.canonical_form(), "1500");
    let v = accepted(MTU, "01500");
    assert_eq!(v, DataValue::Uint16(1500));
    assert_eq!(v.canonical_form(), "1500");
    for text in [
        "0x10", "1e3", " 1500", "", "1500 ", "1.0", "--1", "67", "9217",
    ] {
        refused(MTU, text);
    }
}

// exigence: RFC7950-9.3.2-MUST-1
#[test]
fn v03_decimal64() {
    let v = accepted(WEIGHT, "1.50");
    assert_eq!(
        v,
        DataValue::Decimal64 {
            mantissa: 150,
            digits: 2
        }
    );
    assert_eq!(v.canonical_form(), "1.5");
    let v = accepted(WEIGHT, "7");
    assert_eq!(
        v,
        DataValue::Decimal64 {
            mantissa: 700,
            digits: 2
        }
    );
    assert_eq!(v.canonical_form(), "7.0");
    let v = accepted(WEIGHT, "-0.00");
    assert_eq!(
        v,
        DataValue::Decimal64 {
            mantissa: 0,
            digits: 2
        }
    );
    assert_eq!(v.canonical_form(), "0.0");
    let v = accepted(WEIGHT, "-12.340");
    assert_eq!(
        v,
        DataValue::Decimal64 {
            mantissa: -1234,
            digits: 2
        }
    );
    assert_eq!(v.canonical_form(), "-12.34");
    for text in ["1.234", ".", "1.", ".5", "1e3", "", " 1.5"] {
        refused(WEIGHT, text);
    }
}

// exigence: RFC7950-9.4.4-MUST-1
#[test]
fn v04_string_length_in_characters() {
    let description = "/t-donnees:racine/interface/description";
    let eighty = "é".repeat(80);
    assert_eq!(
        accepted(description, &eighty),
        DataValue::Chain(eighty.clone())
    );
    assert_eq!(accepted(description, ""), DataValue::Chain(String::new()));
    refused(description, &"é".repeat(81));
}

// exigence: RFC7950-9.5.1-MUST-1
#[test]
fn v05_boolean() {
    let active = "/t-donnees:racine/actif";
    assert_eq!(accepted(active, "true"), DataValue::Boolean(true));
    assert_eq!(accepted(active, "false"), DataValue::Boolean(false));
    assert_eq!(DataValue::Boolean(true).canonical_form(), "true");
    assert_eq!(DataValue::Boolean(false).canonical_form(), "false");
    for text in ["1", "0", "TRUE", "True", "vrai", "", " true"] {
        refused(active, text);
    }
}

// exigence: BRIEF-TEST-3
#[test]
fn v06_enumeration() {
    let state = "/t-donnees:racine/interface/etat";
    let v = accepted(state, "active");
    assert_eq!(v, DataValue::Enumeration("active".to_owned()));
    assert_eq!(v.canonical_form(), "active");
    assert_eq!(
        accepted(state, "inactive"),
        DataValue::Enumeration("inactive".to_owned())
    );
    refused(state, "Active");
    refused(state, "autre");
    refused(state, "");
}

// exigence: BRIEF-TEST-3
#[test]
fn v07_bits() {
    let flags = "/t-donnees:racine/interface/drapeaux";
    let v = accepted(flags, "c a");
    assert_eq!(v, DataValue::Bits(chains(&["a", "c"])));
    assert_eq!(v.canonical_form(), "a c");
    let v = accepted(flags, "  b   a ");
    assert_eq!(v, DataValue::Bits(chains(&["a", "b"])));
    assert_eq!(v.canonical_form(), "a b");
    let v = accepted(flags, "");
    assert_eq!(v, DataValue::Bits(Vec::new()));
    assert_eq!(v.canonical_form(), "");
    refused(flags, "d");
    refused(flags, "a d");
}

// exigence: BRIEF-TEST-3
#[test]
fn v08_binary() {
    let key = "/t-donnees:racine/interface/cle-publique";
    let v = accepted(key, "AAEC");
    assert_eq!(v, DataValue::Binary(vec![0, 1, 2]));
    assert_eq!(v.canonical_form(), "AAEC");
    refused(key, "***");
}

// exigence: BRIEF-TEST-3
#[test]
fn v09_empty() {
    let iteration = "/t-donnees:racine/interface/boucle-locale";
    let v = accepted(iteration, "");
    assert_eq!(v, DataValue::Empty);
    assert_eq!(v.canonical_form(), "");
    refused(iteration, "x");
}

// exigence: RFC7950-9.10.3-MUST-1
#[test]
fn v10_identityref() {
    let kind = "/t-donnees:racine/interface/genre";
    assert_eq!(
        accepted(kind, "t-donnees:ethernet"),
        DataValue::Identityref(Identity::new_value("t-donnees", "ethernet"))
    );
    let v = accepted(kind, "t-aug:rapide");
    assert_eq!(
        v,
        DataValue::Identityref(Identity::new_value("t-aug", "rapide"))
    );
    assert_eq!(v.canonical_form(), "t-aug:rapide");
    refused(kind, "t-donnees:type-if");
    refused(kind, "t-inconnu:x");
    // Sans préfixe : accepté si l'identité est celle du module du nœud.
    let v = accepted(kind, "ethernet");
    assert_eq!(
        v,
        DataValue::Identityref(Identity::new_value("t-donnees", "ethernet"))
    );
    assert_eq!(v.canonical_form(), "t-donnees:ethernet");
    // `fast` est une identité de t-aug : refusée sans module.
    refused(kind, "rapide");
}

// exigence: BRIEF-TEST-3
#[test]
fn v11_union_first_member() {
    let speed = "/t-donnees:racine/interface/vitesse";
    assert_eq!(accepted(speed, "100"), DataValue::Uint32(100));
    assert_eq!(
        accepted(speed, "auto"),
        DataValue::Enumeration("auto".to_owned())
    );
    assert_eq!(accepted(speed, "+100"), DataValue::Uint32(100));
    refused(speed, "-1");
    refused(speed, "4294967296");

    // I14 : conforme_a refuse une variante que M1 ne retiendrait pas pour ce membre.
    let c = ctx();
    let n = node(&c, speed);
    assert_eq!(DataValue::Uint32(100).conforms_to(n), Ok(()));
    assert_eq!(DataValue::Enumeration("auto".to_owned()).conforms_to(n), Ok(()));
    assert!(matches!(
        DataValue::Uint16(100).conforms_to(n),
        Err(DataError::InvalidValue { .. })
    ));
    assert!(matches!(
        DataValue::Uint64(100).conforms_to(n),
        Err(DataError::InvalidValue { .. })
    ));
}

// exigence: RFC7950-9.9.2-MUST-2
#[test]
fn v12_leafref_target_type() {
    let principal = "/t-donnees:racine/port/principal";
    let v = accepted(principal, "ge0");
    assert_eq!(v, DataValue::Chain("ge0".to_owned()));
    assert_eq!(v.canonical_form(), "ge0");
}

// exigence: RFC7950-9.13-MUST-1
#[test]
fn v13_instance_identifier() {
    let target = "/t-donnees:racine/port/cible";
    let text = "/t-donnees:racine/interface[nom='ge0']";
    let v = accepted(target, text);
    let expected = succeeded(DataPath::parse(text), text);
    assert_eq!(v, DataValue::InstanceIdentifier(expected));
    assert_eq!(v.canonical_form(), text);
    match &v {
        DataValue::InstanceIdentifier(c) => assert_eq!(c.to_string(), text),
        other => panic!("variante inattendue : {other:?}"),
    }
    // Clé de liste manquante : refus (par M1 ou par la résolution du chemin).
    match read(target, "/t-donnees:racine/interface") {
        Err(DataError::InvalidValue { .. } | DataError::MissingKeys { .. }) => {}
        other => panic!("une clé manquante devait être refusée, obtenu {other:?}"),
    }
}

// exigence: RFC7950-9.1-MUST-1
#[test]
fn v14_equality_and_order() {
    let a = accepted(VLAN, "+7");
    let b = accepted(VLAN, "7");
    assert_eq!(a, b);
    assert_eq!(fingerprint(&a), fingerprint(&b));
    assert_ne!(a, accepted(VLAN, "8"));
    assert!(DataValue::Uint32(9) < DataValue::Uint32(10));
    assert!(DataValue::Uint32(10) > DataValue::Uint32(9));
    assert!(DataValue::Chain("10".to_owned()) < DataValue::Chain("9".to_owned()));
    assert!(accepted(WEIGHT, "1.5") < accepted(WEIGHT, "10.0"));
    assert!(accepted(WEIGHT, "-1.5") < accepted(WEIGHT, "1.5"));
    assert!(DataValue::Boolean(false) < DataValue::Boolean(true));
    assert_eq!(DataValue::Uint16(1).kind(), TypeKind::Uint16);
    assert_eq!(
        DataValue::Decimal64 {
            mantissa: 1,
            digits: 2
        }
        .kind(),
        TypeKind::Decimal64 { digits: 2 }
    );

    let c = ctx();
    let mtu = node(&c, MTU);
    assert_eq!(DataValue::Uint16(1500).conforms_to(mtu), Ok(()));
    for denied in [
        DataValue::Chain("x".to_owned()),
        DataValue::Uint16(9217),
        DataValue::Uint16(67),
        DataValue::Uint32(1500),
    ] {
        match denied.conforms_to(mtu) {
            Err(DataError::InvalidValue { .. }) => {}
            other => panic!("{denied:?} devait être refusée pour mtu, obtenu {other:?}"),
        }
    }
    let weight = node(&c, WEIGHT);
    let good = DataValue::Decimal64 {
        mantissa: 150,
        digits: 2,
    };
    assert_eq!(good.conforms_to(weight), Ok(()));
    let bad = DataValue::Decimal64 {
        mantissa: 150,
        digits: 3,
    };
    assert!(matches!(
        bad.conforms_to(weight),
        Err(DataError::InvalidValue { .. })
    ));
    let flags = node(&c, "/t-donnees:racine/interface/drapeaux");
    assert_eq!(
        DataValue::Bits(chains(&["a", "c"])).conforms_to(flags),
        Ok(())
    );
    // Les bits doivent être dans l'ordre des positions (forme canonique).
    assert!(matches!(
        DataValue::Bits(chains(&["c", "a"])).conforms_to(flags),
        Err(DataError::InvalidValue { .. })
    ));
}
