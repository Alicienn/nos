//! Tests d'acceptation (WP112T) : valeurs typées et formes canoniques de `nos_data::valeur`.
//!
//! Les propriétés (V15, V16) sont dans `prop_arbre.rs`. Le module YANG est inventé pour ces tests.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::sync::{Arc, OnceLock};

use nos_data::chemin::CheminDonnees;
use nos_data::erreurs::ErreurDonnees;
use nos_data::valeur::Valeur;
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource, Identite};
use nos_yang::schema::{GenreType, NoeudSchema};

const T_DONNEES: &str = r#"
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
const POIDS: &str = "/t-donnees:racine/interface/poids";

fn reussi<T, E: std::fmt::Debug>(r: Result<T, E>, quoi: &str) -> T {
    match r {
        Ok(v) => v,
        Err(e) => panic!("{quoi} : {e:?}"),
    }
}

fn ctx() -> Arc<ContexteYang> {
    static C: OnceLock<Arc<ContexteYang>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| {
        let b = reussi(
            ConstructeurContexte::nouveau().ajouter_module_texte(T_DONNEES, FormatSource::Yang),
            "module t-donnees",
        );
        let b = reussi(
            b.ajouter_module_texte(T_AUG, FormatSource::Yang),
            "module t-aug",
        );
        Arc::new(reussi(b.compiler(), "compilation du schéma de test"))
    }))
}

fn noeud<'c>(c: &'c ContexteYang, chemin: &str) -> NoeudSchema<'c> {
    reussi(c.noeud(chemin), chemin)
}

fn lire(chemin: &str, texte: &str) -> Result<Valeur, ErreurDonnees> {
    let c = ctx();
    let n = noeud(&c, chemin);
    Valeur::depuis_lexical(n, texte)
}

fn accepte(chemin: &str, texte: &str) -> Valeur {
    reussi(lire(chemin, texte), texte)
}

fn refuse(chemin: &str, texte: &str) {
    match lire(chemin, texte) {
        Err(ErreurDonnees::ValeurInvalide {
            chemin: c,
            valeur,
            etiquette_app,
            ..
        }) => {
            assert_eq!(c.to_string(), chemin, "chemin d'erreur pour {texte:?}");
            assert_eq!(valeur, texte);
            assert_eq!(etiquette_app, None);
        }
        autre => panic!("« {texte} » devait être refusé par ValeurInvalide, obtenu {autre:?}"),
    }
}

fn empreinte<T: Hash>(v: &T) -> u64 {
    let mut h = DefaultHasher::new();
    v.hash(&mut h);
    h.finish()
}

fn chaines(noms: &[&str]) -> Vec<String> {
    noms.iter().map(|s| (*s).to_owned()).collect()
}

// exigence: RFC7950-8.1-MUST-6
#[test]
fn v01_entiers_bornes() {
    // (chemin, min, max, sous le min, au-dessus du max, valeur min, valeur max)
    let cas: Vec<(&str, &str, &str, &str, &str, Valeur, Valeur)> = vec![
        (
            "/t-donnees:racine/voisin/poids",
            "0",
            "255",
            "-1",
            "256",
            Valeur::Uint8(0),
            Valeur::Uint8(255),
        ),
        (
            VLAN,
            "0",
            "65535",
            "-1",
            "65536",
            Valeur::Uint16(0),
            Valeur::Uint16(65535),
        ),
        (
            MTU,
            "68",
            "9216",
            "67",
            "9217",
            Valeur::Uint16(68),
            Valeur::Uint16(9216),
        ),
        (
            "/t-donnees:racine/regle/seq",
            "0",
            "4294967295",
            "-1",
            "4294967296",
            Valeur::Uint32(0),
            Valeur::Uint32(u32::MAX),
        ),
        (
            "/t-donnees:racine/interface/compteurs/entrees",
            "0",
            "18446744073709551615",
            "-1",
            "18446744073709551616",
            Valeur::Uint64(0),
            Valeur::Uint64(u64::MAX),
        ),
    ];
    for (chemin, min, max, sous, sur, v_min, v_max) in cas {
        assert_eq!(accepte(chemin, min), v_min, "{chemin} borne min");
        assert_eq!(accepte(chemin, max), v_max, "{chemin} borne max");
        assert_eq!(v_min.canonique(), min);
        assert_eq!(v_max.canonique(), max);
        refuse(chemin, sous);
        refuse(chemin, sur);
    }
}

// exigence: BRIEF-TEST-3
#[test]
fn v02_entiers_formes() {
    let v = accepte(MTU, "+1500");
    assert_eq!(v, Valeur::Uint16(1500));
    assert_eq!(v.canonique(), "1500");
    let v = accepte(MTU, "01500");
    assert_eq!(v, Valeur::Uint16(1500));
    assert_eq!(v.canonique(), "1500");
    for texte in [
        "0x10", "1e3", " 1500", "", "1500 ", "1.0", "--1", "67", "9217",
    ] {
        refuse(MTU, texte);
    }
}

// exigence: RFC7950-9.3.2-MUST-1
#[test]
fn v03_decimal64() {
    let v = accepte(POIDS, "1.50");
    assert_eq!(
        v,
        Valeur::Decimal64 {
            mantisse: 150,
            chiffres: 2
        }
    );
    assert_eq!(v.canonique(), "1.5");
    let v = accepte(POIDS, "7");
    assert_eq!(
        v,
        Valeur::Decimal64 {
            mantisse: 700,
            chiffres: 2
        }
    );
    assert_eq!(v.canonique(), "7.0");
    let v = accepte(POIDS, "-0.00");
    assert_eq!(
        v,
        Valeur::Decimal64 {
            mantisse: 0,
            chiffres: 2
        }
    );
    assert_eq!(v.canonique(), "0.0");
    let v = accepte(POIDS, "-12.340");
    assert_eq!(
        v,
        Valeur::Decimal64 {
            mantisse: -1234,
            chiffres: 2
        }
    );
    assert_eq!(v.canonique(), "-12.34");
    for texte in ["1.234", ".", "1.", ".5", "1e3", "", " 1.5"] {
        refuse(POIDS, texte);
    }
}

// exigence: RFC7950-9.4.4-MUST-1
#[test]
fn v04_chaine_longueur_en_caracteres() {
    let description = "/t-donnees:racine/interface/description";
    let quatre_vingts = "é".repeat(80);
    assert_eq!(
        accepte(description, &quatre_vingts),
        Valeur::Chaine(quatre_vingts.clone())
    );
    assert_eq!(accepte(description, ""), Valeur::Chaine(String::new()));
    refuse(description, &"é".repeat(81));
}

// exigence: RFC7950-9.5.1-MUST-1
#[test]
fn v05_booleen() {
    let actif = "/t-donnees:racine/actif";
    assert_eq!(accepte(actif, "true"), Valeur::Booleen(true));
    assert_eq!(accepte(actif, "false"), Valeur::Booleen(false));
    assert_eq!(Valeur::Booleen(true).canonique(), "true");
    assert_eq!(Valeur::Booleen(false).canonique(), "false");
    for texte in ["1", "0", "TRUE", "True", "vrai", "", " true"] {
        refuse(actif, texte);
    }
}

// exigence: BRIEF-TEST-3
#[test]
fn v06_enumeration() {
    let etat = "/t-donnees:racine/interface/etat";
    let v = accepte(etat, "active");
    assert_eq!(v, Valeur::Enumeration("active".to_owned()));
    assert_eq!(v.canonique(), "active");
    assert_eq!(
        accepte(etat, "inactive"),
        Valeur::Enumeration("inactive".to_owned())
    );
    refuse(etat, "Active");
    refuse(etat, "autre");
    refuse(etat, "");
}

// exigence: BRIEF-TEST-3
#[test]
fn v07_bits() {
    let drapeaux = "/t-donnees:racine/interface/drapeaux";
    let v = accepte(drapeaux, "c a");
    assert_eq!(v, Valeur::Bits(chaines(&["a", "c"])));
    assert_eq!(v.canonique(), "a c");
    let v = accepte(drapeaux, "  b   a ");
    assert_eq!(v, Valeur::Bits(chaines(&["a", "b"])));
    assert_eq!(v.canonique(), "a b");
    let v = accepte(drapeaux, "");
    assert_eq!(v, Valeur::Bits(Vec::new()));
    assert_eq!(v.canonique(), "");
    refuse(drapeaux, "d");
    refuse(drapeaux, "a d");
}

// exigence: BRIEF-TEST-3
#[test]
fn v08_binaire() {
    let cle = "/t-donnees:racine/interface/cle-publique";
    let v = accepte(cle, "AAEC");
    assert_eq!(v, Valeur::Binaire(vec![0, 1, 2]));
    assert_eq!(v.canonique(), "AAEC");
    refuse(cle, "***");
}

// exigence: BRIEF-TEST-3
#[test]
fn v09_vide() {
    let boucle = "/t-donnees:racine/interface/boucle-locale";
    let v = accepte(boucle, "");
    assert_eq!(v, Valeur::Vide);
    assert_eq!(v.canonique(), "");
    refuse(boucle, "x");
}

// exigence: RFC7950-9.10.3-MUST-1
#[test]
fn v10_identityref() {
    let genre = "/t-donnees:racine/interface/genre";
    assert_eq!(
        accepte(genre, "t-donnees:ethernet"),
        Valeur::Identityref(Identite::nouvelle("t-donnees", "ethernet"))
    );
    let v = accepte(genre, "t-aug:rapide");
    assert_eq!(
        v,
        Valeur::Identityref(Identite::nouvelle("t-aug", "rapide"))
    );
    assert_eq!(v.canonique(), "t-aug:rapide");
    refuse(genre, "t-donnees:type-if");
    refuse(genre, "t-inconnu:x");
    // Sans préfixe : accepté si l'identité est celle du module du nœud.
    let v = accepte(genre, "ethernet");
    assert_eq!(
        v,
        Valeur::Identityref(Identite::nouvelle("t-donnees", "ethernet"))
    );
    assert_eq!(v.canonique(), "t-donnees:ethernet");
    // `rapide` est une identité de t-aug : refusée sans module.
    refuse(genre, "rapide");
}

// exigence: BRIEF-TEST-3
#[test]
fn v11_union_premier_membre() {
    let vitesse = "/t-donnees:racine/interface/vitesse";
    assert_eq!(accepte(vitesse, "100"), Valeur::Uint32(100));
    assert_eq!(
        accepte(vitesse, "auto"),
        Valeur::Enumeration("auto".to_owned())
    );
    assert_eq!(accepte(vitesse, "+100"), Valeur::Uint32(100));
    refuse(vitesse, "-1");
    refuse(vitesse, "4294967296");

    // I14 : conforme_a refuse une variante que M1 ne retiendrait pas pour ce membre.
    let c = ctx();
    let n = noeud(&c, vitesse);
    assert_eq!(Valeur::Uint32(100).conforme_a(n), Ok(()));
    assert_eq!(Valeur::Enumeration("auto".to_owned()).conforme_a(n), Ok(()));
    assert!(matches!(
        Valeur::Uint16(100).conforme_a(n),
        Err(ErreurDonnees::ValeurInvalide { .. })
    ));
    assert!(matches!(
        Valeur::Uint64(100).conforme_a(n),
        Err(ErreurDonnees::ValeurInvalide { .. })
    ));
}

// exigence: RFC7950-9.9.2-MUST-2
#[test]
fn v12_leafref_type_de_la_cible() {
    let principal = "/t-donnees:racine/port/principal";
    let v = accepte(principal, "ge0");
    assert_eq!(v, Valeur::Chaine("ge0".to_owned()));
    assert_eq!(v.canonique(), "ge0");
}

// exigence: RFC7950-9.13-MUST-1
#[test]
fn v13_instance_identifier() {
    let cible = "/t-donnees:racine/port/cible";
    let texte = "/t-donnees:racine/interface[nom='ge0']";
    let v = accepte(cible, texte);
    let attendu = reussi(CheminDonnees::analyser(texte), texte);
    assert_eq!(v, Valeur::InstanceIdentifier(attendu));
    assert_eq!(v.canonique(), texte);
    match &v {
        Valeur::InstanceIdentifier(c) => assert_eq!(c.to_string(), texte),
        autre => panic!("variante inattendue : {autre:?}"),
    }
    // Clé de liste manquante : refus (par M1 ou par la résolution du chemin).
    match lire(cible, "/t-donnees:racine/interface") {
        Err(ErreurDonnees::ValeurInvalide { .. } | ErreurDonnees::ClesManquantes { .. }) => {}
        autre => panic!("une clé manquante devait être refusée, obtenu {autre:?}"),
    }
}

// exigence: RFC7950-9.1-MUST-1
#[test]
fn v14_egalite_et_ordre() {
    let a = accepte(VLAN, "+7");
    let b = accepte(VLAN, "7");
    assert_eq!(a, b);
    assert_eq!(empreinte(&a), empreinte(&b));
    assert_ne!(a, accepte(VLAN, "8"));
    assert!(Valeur::Uint32(9) < Valeur::Uint32(10));
    assert!(Valeur::Uint32(10) > Valeur::Uint32(9));
    assert!(Valeur::Chaine("10".to_owned()) < Valeur::Chaine("9".to_owned()));
    assert!(accepte(POIDS, "1.5") < accepte(POIDS, "10.0"));
    assert!(accepte(POIDS, "-1.5") < accepte(POIDS, "1.5"));
    assert!(Valeur::Booleen(false) < Valeur::Booleen(true));
    assert_eq!(Valeur::Uint16(1).genre(), GenreType::Uint16);
    assert_eq!(
        Valeur::Decimal64 {
            mantisse: 1,
            chiffres: 2
        }
        .genre(),
        GenreType::Decimal64 { chiffres: 2 }
    );

    let c = ctx();
    let mtu = noeud(&c, MTU);
    assert_eq!(Valeur::Uint16(1500).conforme_a(mtu), Ok(()));
    for refusee in [
        Valeur::Chaine("x".to_owned()),
        Valeur::Uint16(9217),
        Valeur::Uint16(67),
        Valeur::Uint32(1500),
    ] {
        match refusee.conforme_a(mtu) {
            Err(ErreurDonnees::ValeurInvalide { .. }) => {}
            autre => panic!("{refusee:?} devait être refusée pour mtu, obtenu {autre:?}"),
        }
    }
    let poids = noeud(&c, POIDS);
    let bon = Valeur::Decimal64 {
        mantisse: 150,
        chiffres: 2,
    };
    assert_eq!(bon.conforme_a(poids), Ok(()));
    let mauvais = Valeur::Decimal64 {
        mantisse: 150,
        chiffres: 3,
    };
    assert!(matches!(
        mauvais.conforme_a(poids),
        Err(ErreurDonnees::ValeurInvalide { .. })
    ));
    let drapeaux = noeud(&c, "/t-donnees:racine/interface/drapeaux");
    assert_eq!(
        Valeur::Bits(chaines(&["a", "c"])).conforme_a(drapeaux),
        Ok(())
    );
    // Les bits doivent être dans l'ordre des positions (forme canonique).
    assert!(matches!(
        Valeur::Bits(chaines(&["c", "a"])).conforme_a(drapeaux),
        Err(ErreurDonnees::ValeurInvalide { .. })
    ));
}
