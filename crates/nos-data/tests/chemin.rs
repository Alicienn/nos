//! Tests d'acceptation (WP112T) : chemins d'instance de `nos_data::chemin`.
//!
//! Les propriétés (P09, P10) sont dans `prop_arbre.rs`. Le module YANG est inventé pour ces tests.

use std::sync::{Arc, OnceLock};

use nos_data::chemin::{CheminDonnees, Etape, Predicat};
use nos_data::erreurs::ErreurDonnees;
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};
use nos_yang::schema::GenreNoeud;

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

fn ch(texte: &str) -> CheminDonnees {
    reussi(CheminDonnees::analyser(texte), texte)
}

/// Résout `texte` et rend le texte normalisé.
fn normalise(texte: &str) -> String {
    let c = ctx();
    let (n, _) = reussi(ch(texte).resoudre(&c), texte);
    n.to_string()
}

fn cle(nom: &str, valeur: &str) -> Predicat {
    Predicat::Cles(vec![(nom.to_owned(), valeur.to_owned())])
}

// exigence: RFC7950-9.13.2-MUST-1, RFC7950-9.13.2-MUST-2
#[test]
fn p01_aller_retour_formes_canoniques() {
    let formes = [
        "/t-donnees:racine",
        "/t-donnees:racine/interface[nom='ge-0/0/1']/mtu",
        "/t-donnees:racine/voisin[adresse='10.0.0.1'][vrf='rouge']",
        "/t-donnees:racine/interface[nom='a']/groupes[.='g1']",
        "/t-donnees:racine/interface[nom=\"l'un\"]",
        "/t-donnees:racine/interface[nom='a']/t-aug:cout",
    ];
    for s in formes {
        let c = ch(s);
        assert_eq!(c.to_string(), s);
        assert_eq!(s.parse::<CheminDonnees>(), Ok(c));
    }
    assert_eq!(
        ch("/t-donnees:racine"),
        CheminDonnees::depuis_etapes(vec![Etape::simple(Some("t-donnees"), "racine")])
    );
    // Le module est hérité du pas précédent tant qu'il ne change pas.
    let c = ch("/t-donnees:racine/interface[nom='a']/t-aug:cout");
    assert_eq!(c.profondeur(), 3);
    assert_eq!(
        c.etapes(),
        &[
            Etape::simple(Some("t-donnees"), "racine"),
            Etape::nouvelle(Some("t-donnees"), "interface", cle("nom", "a")),
            Etape::simple(Some("t-aug"), "cout"),
        ]
    );
    let c = ch("/t-donnees:racine/interface[nom=\"l'un\"]");
    assert_eq!(c.etapes()[1].predicat, cle("nom", "l'un"));
    let c = ch("/t-donnees:racine/interface[nom='a']/groupes[.='g1']");
    assert_eq!(c.etapes()[2].predicat, Predicat::Valeur("g1".to_owned()));
    assert_eq!(CheminDonnees::racine().to_string(), "/");
}

// exigence: RFC7950-9.13.2-MUST-1
#[test]
fn p02_normalisation_texte() {
    let c = ch("/t-donnees:racine/t-donnees:interface[ nom = 'a' ]/mtu");
    assert_eq!(c.to_string(), "/t-donnees:racine/interface[nom='a']/mtu");
    assert_eq!(
        c.etapes(),
        &[
            Etape::simple(Some("t-donnees"), "racine"),
            Etape::nouvelle(Some("t-donnees"), "interface", cle("nom", "a")),
            Etape::simple(Some("t-donnees"), "mtu"),
        ]
    );
}

// exigence: RFC7950-9.13-MUST-1
#[test]
fn p03_erreurs_syntaxe() {
    // (texte, position exacte en octets). `None` : le contrat ne tranche pas la position
    // (début du pas ou fin du texte) ; elle est alors seulement bornée par la longueur du texte.
    let cas: [(&str, Option<usize>); 6] = [
        ("", Some(0)),
        ("racine", Some(0)),
        ("/racine", None),
        ("/t-donnees:racine[", Some("/t-donnees:racine[".len())),
        ("/t-donnees:racine/x[nom='a]", None),
        ("//", Some(1)),
    ];
    for (texte, position) in cas {
        match CheminDonnees::analyser(texte) {
            Err(ErreurDonnees::CheminSyntaxe {
                texte: t,
                position: p,
                raison,
            }) => {
                assert_eq!(t, texte);
                match position {
                    Some(attendue) => assert_eq!(p, attendue, "position pour {texte:?}"),
                    None => assert!(p <= texte.len(), "position {p} hors du texte {texte:?}"),
                }
                assert!(!raison.is_empty(), "raison vide pour {texte:?}");
            }
            autre => panic!("{texte:?} devait donner CheminSyntaxe, obtenu {autre:?}"),
        }
    }
}

// exigence: RFC7950-9.13.2-MUST-1
#[test]
fn p04_resoudre_noeud() {
    let c = ctx();
    let (norm, noeud) = reussi(
        ch("/t-donnees:racine/interface[nom='a']/mtu").resoudre(&c),
        "mtu",
    );
    assert_eq!(noeud.nom(), "mtu");
    assert_eq!(noeud.module(), "t-donnees");
    assert_eq!(noeud.genre(), GenreNoeud::Feuille);
    assert_eq!(norm.to_string(), "/t-donnees:racine/interface[nom='a']/mtu");
    assert_eq!(norm.profondeur(), 3);
    // Idempotence.
    let (norm2, _) = reussi(norm.resoudre(&c), "idempotence");
    assert_eq!(norm2, norm);
    // Choix et cas sont transparents ; un nœud d'augmentation se résout.
    let (_, vlan) = reussi(
        ch("/t-donnees:racine/interface[nom='a']/vlan").resoudre(&c),
        "vlan",
    );
    assert_eq!(vlan.nom(), "vlan");
    let (_, cout) = reussi(
        ch("/t-donnees:racine/interface[nom='a']/t-aug:cout").resoudre(&c),
        "cout",
    );
    assert_eq!(cout.module(), "t-aug");
}

// exigence: RFC7950-9.13.2-MUST-1
#[test]
fn p05_resoudre_noeud_inconnu() {
    let c = ctx();
    for texte in [
        "/t-donnees:racine/absent",
        "/t-donnees:racine/interface[nom='a']/t-donnees:cout",
    ] {
        match ch(texte).resoudre(&c) {
            Err(ErreurDonnees::CheminInconnu { chemin }) => assert_eq!(chemin, ch(texte)),
            autre => panic!("{texte} devait donner CheminInconnu, obtenu {autre:?}"),
        }
    }
}

// exigence: RFC7950-7.8.2-MUST-4, RFC7950-9.13-MUST-1
#[test]
fn p06_resoudre_cles() {
    // Clés remises dans l'ordre de `key`.
    assert_eq!(
        normalise("/t-donnees:racine/voisin[vrf='r'][adresse='1']"),
        "/t-donnees:racine/voisin[adresse='1'][vrf='r']"
    );
    // Valeur de clé canonisée.
    assert_eq!(
        normalise("/t-donnees:racine/regle[seq='+07']"),
        "/t-donnees:racine/regle[seq='7']"
    );
    let c = ctx();
    match ch("/t-donnees:racine/voisin[adresse='1']").resoudre(&c) {
        Err(ErreurDonnees::ClesManquantes { chemin, cles }) => {
            assert_eq!(chemin, ch("/t-donnees:racine/voisin[adresse='1']"));
            assert_eq!(cles, vec!["vrf".to_owned()]);
        }
        autre => panic!("clé vrf manquante attendue, obtenu {autre:?}"),
    }
    match ch("/t-donnees:racine/voisin").resoudre(&c) {
        Err(ErreurDonnees::ClesManquantes { chemin, cles }) => {
            assert_eq!(chemin, ch("/t-donnees:racine/voisin"));
            assert_eq!(cles, vec!["adresse".to_owned(), "vrf".to_owned()]);
        }
        autre => panic!("clés manquantes attendues, obtenu {autre:?}"),
    }
    // Valeur de clé invalide pour son type.
    match ch("/t-donnees:racine/regle[seq='x']").resoudre(&c) {
        Err(ErreurDonnees::ValeurInvalide { valeur, .. }) => assert_eq!(valeur, "x"),
        autre => panic!("ValeurInvalide attendue, obtenu {autre:?}"),
    }
}

// exigence: RFC7950-9.13-MUST-1
#[test]
fn p07_predicat_interdit() {
    let c = ctx();
    for texte in [
        "/t-donnees:racine[nom='x']",
        "/t-donnees:racine/interface[.='x']",
        "/t-donnees:racine/interface[nom='a']/groupes[nom='x']",
    ] {
        match ch(texte).resoudre(&c) {
            Err(ErreurDonnees::PredicatInvalide { chemin, raison }) => {
                assert_eq!(chemin, ch(texte));
                assert!(!raison.is_empty());
            }
            autre => panic!("{texte} devait donner PredicatInvalide, obtenu {autre:?}"),
        }
    }
}

// exigence: RFC7950-9.13-MUST-1
#[test]
fn p08_navigation() {
    let feuille = ch("/t-donnees:racine/interface[nom='a']/mtu");
    let entree = ch("/t-donnees:racine/interface[nom='a']");
    let racine = CheminDonnees::racine();
    assert_eq!(feuille.parent(), Some(entree.clone()));
    assert_eq!(ch("/t-donnees:racine").parent(), Some(racine.clone()));
    assert_eq!(racine.parent(), None);
    assert_eq!(feuille.profondeur(), 3);
    assert_eq!(racine.profondeur(), 0);
    assert!(racine.est_racine());
    assert!(!feuille.est_racine());
    assert_eq!(
        feuille.derniere_etape(),
        Some(&Etape::simple(Some("t-donnees"), "mtu"))
    );
    assert_eq!(racine.derniere_etape(), None);
    assert_eq!(
        entree.joindre(Etape::simple(Some("t-donnees"), "mtu")),
        feuille
    );
    assert!(entree.est_prefixe_de(&feuille));
    assert!(feuille.est_prefixe_de(&feuille));
    assert!(!feuille.est_prefixe_de(&entree));
    assert!(!ch("/t-donnees:racine/interface[nom='b']").est_prefixe_de(&feuille));
    assert!(racine.est_prefixe_de(&feuille));
    assert!(racine.est_prefixe_de(&racine));
    assert!(!feuille.est_prefixe_de(&racine));
}
