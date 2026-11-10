//! Tests d'acceptation (WP112T) : arbre de données typé de `nos_data::arbre`.
//!
//! Les propriétés (A27, A28, A29) sont dans `prop_arbre.rs`. Le module YANG est inventé pour ces tests.
//! Notation : `i(n)` est le chemin `/t-donnees:racine/interface[nom='n']`.

use std::sync::{Arc, OnceLock};

use nos_data::arbre::{ArbreDonnees, IdDatastore, Position, VueNoeud};
use nos_data::chemin::{CheminDonnees, Etape, Predicat};
use nos_data::erreurs::ErreurDonnees;
use nos_data::valeur::Valeur;
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};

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

const R: &str = "/t-donnees:racine";

fn reussi<T, E: std::fmt::Debug>(r: Result<T, E>, quoi: &str) -> T {
    match r {
        Ok(v) => v,
        Err(e) => panic!("{quoi} : {e:?}"),
    }
}

fn contexte(avec_aug: bool) -> Arc<ContexteYang> {
    let b = reussi(
        ConstructeurContexte::nouveau().ajouter_module_texte(T_DONNEES, FormatSource::Yang),
        "module t-donnees",
    );
    let b = if avec_aug {
        reussi(
            b.ajouter_module_texte(T_AUG, FormatSource::Yang),
            "module t-aug",
        )
    } else {
        b
    };
    Arc::new(reussi(b.compiler(), "compilation du schéma de test"))
}

fn ctx() -> Arc<ContexteYang> {
    static C: OnceLock<Arc<ContexteYang>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| contexte(true)))
}

fn ctx_sans_aug() -> Arc<ContexteYang> {
    static C: OnceLock<Arc<ContexteYang>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| contexte(false)))
}

fn arbre() -> ArbreDonnees {
    ArbreDonnees::nouveau(ctx())
}

fn ch(texte: &str) -> CheminDonnees {
    reussi(CheminDonnees::analyser(texte), texte)
}

fn i(nom: &str) -> String {
    format!("/t-donnees:racine/interface[nom='{nom}']")
}

fn regle(seq: u32) -> String {
    format!("/t-donnees:racine/regle[seq='{seq}']")
}

fn txt(a: &mut ArbreDonnees, chemin: &str, texte: &str) {
    reussi(a.definir_texte(&ch(chemin), texte), chemin);
}

fn cree(a: &mut ArbreDonnees, chemin: &str) -> bool {
    reussi(a.creer(&ch(chemin)), chemin)
}

fn vue<'a>(a: &'a ArbreDonnees, chemin: &str) -> VueNoeud<'a> {
    match a.obtenir(&ch(chemin)) {
        Some(v) => v,
        None => panic!("nœud absent : {chemin}"),
    }
}

fn valeur_de(a: &ArbreDonnees, chemin: &str) -> Option<Valeur> {
    a.obtenir(&ch(chemin)).and_then(|v| v.valeur().cloned())
}

fn existe(a: &ArbreDonnees, chemin: &str) -> bool {
    a.obtenir(&ch(chemin)).is_some()
}

/// Chemins (texte) des enfants du nœud `parent`, dans l'ordre de l'arbre.
fn fils(a: &ArbreDonnees, parent: &str) -> Vec<String> {
    vue(a, parent)
        .enfants()
        .iter()
        .map(|e| e.chemin().to_string())
        .collect()
}

/// Valeurs de prédicat des enfants de `parent` qui s'appellent `nom` (clé unique ou valeur).
fn entrees(a: &ArbreDonnees, parent: &str, nom: &str) -> Vec<String> {
    vue(a, parent)
        .enfants()
        .iter()
        .filter(|e| e.nom() == nom)
        .map(|e| match e.etape().predicat {
            Predicat::Cles(c) => c
                .iter()
                .map(|(_, v)| v.clone())
                .collect::<Vec<_>>()
                .join("|"),
            Predicat::Valeur(v) => v,
            Predicat::Aucun => String::new(),
        })
        .collect()
}

fn chemins(a: &ArbreDonnees) -> Vec<String> {
    a.parcourir().map(|(c, _)| c.to_string()).collect()
}

fn cle_seq(n: u32) -> Predicat {
    Predicat::Cles(vec![("seq".to_owned(), n.to_string())])
}

fn texte_vec(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_owned()).collect()
}

// exigence: RFC7950-7.8.2-MUST-4
#[test]
fn a01_arbre_vide() {
    let a = arbre();
    assert!(a.est_vide());
    assert_eq!(a.taille(), 0);
    assert!(a.obtenir(&ch(&i("a"))).is_none());
    assert!(a.obtenir(&ch(R)).is_none());
    assert!(a.obtenir(&CheminDonnees::racine()).is_none());
    assert_eq!(a.parcourir().count(), 0);
    assert!(a.racines().is_empty());
}

// exigence: RFC7950-7.8.2-MUST-4
#[test]
fn a02_definir_cree_les_parents() {
    let mut a = arbre();
    reussi(
        a.definir_feuille(&ch(&format!("{}/mtu", i("a"))), Valeur::Uint16(1400)),
        "mtu",
    );
    assert_eq!(a.taille(), 4);
    assert!(!a.est_vide());
    assert!(existe(&a, R));
    assert!(existe(&a, &i("a")));
    assert_eq!(
        valeur_de(&a, &format!("{}/nom", i("a"))),
        Some(Valeur::Chaine("a".to_owned()))
    );
    assert_eq!(
        valeur_de(&a, &format!("{}/mtu", i("a"))),
        Some(Valeur::Uint16(1400))
    );
    assert_eq!(valeur_de(&a, R), None);
    assert_eq!(valeur_de(&a, &i("a")), None);
}

// exigence: RFC7950-8.1-MUST-6
#[test]
fn a03_definir_texte() {
    let mut a = arbre();
    txt(&mut a, &format!("{}/mtu", i("a")), "+1400");
    assert_eq!(
        valeur_de(&a, &format!("{}/mtu", i("a"))),
        Some(Valeur::Uint16(1400))
    );
    match a.definir_texte(&ch(&format!("{}/mtu", i("a"))), "9217") {
        Err(ErreurDonnees::ValeurInvalide { chemin, valeur, .. }) => {
            assert_eq!(chemin, ch(&format!("{}/mtu", i("a"))));
            assert_eq!(valeur, "9217");
        }
        autre => panic!("ValeurInvalide attendue, obtenu {autre:?}"),
    }
    assert_eq!(
        valeur_de(&a, &format!("{}/mtu", i("a"))),
        Some(Valeur::Uint16(1400))
    );
}

// exigence: RFC7950-8.1-MUST-6
#[test]
fn a04_type_incompatible() {
    let mtu = format!("{}/mtu", i("a"));
    // Sur un arbre vide : rien n'est créé, même pas les parents.
    let mut a = arbre();
    for mauvaise in [Valeur::Chaine("x".to_owned()), Valeur::Uint16(9217)] {
        match a.definir_feuille(&ch(&mtu), mauvaise.clone()) {
            Err(ErreurDonnees::ValeurInvalide { .. }) => {}
            autre => panic!("ValeurInvalide attendue pour {mauvaise:?}, obtenu {autre:?}"),
        }
        assert!(a.est_vide());
        assert_eq!(a.taille(), 0);
    }
    // Sur un arbre non vide : arbre strictement inchangé.
    txt(&mut a, &mtu, "1400");
    let avant = a.clone();
    for mauvaise in [Valeur::Chaine("x".to_owned()), Valeur::Uint16(9217)] {
        assert!(matches!(
            a.definir_feuille(&ch(&mtu), mauvaise),
            Err(ErreurDonnees::ValeurInvalide { .. })
        ));
        assert_eq!(a, avant);
        assert_eq!(a.taille(), 4);
        assert_eq!(valeur_de(&a, &mtu), Some(Valeur::Uint16(1400)));
    }
}

// exigence: RFC7950-8.1-MUST-6
#[test]
fn a05_genre_incompatible() {
    let mut a = arbre();
    match a.definir_feuille(&ch(R), Valeur::Uint16(1)) {
        Err(ErreurDonnees::GenreIncompatible { chemin, .. }) => assert_eq!(chemin, ch(R)),
        autre => panic!("GenreIncompatible attendue, obtenu {autre:?}"),
    }
    // Liste de feuilles sans prédicat [.='…'] : refusée par la résolution du chemin.
    let groupes = format!("{}/groupes", i("a"));
    match a.definir_feuille(&ch(&groupes), Valeur::Chaine("g".to_owned())) {
        Err(ErreurDonnees::ClesManquantes { chemin, cles }) => {
            assert_eq!(chemin, ch(&groupes));
            assert_eq!(cles, texte_vec(&["."]));
        }
        autre => panic!("ClesManquantes attendue, obtenu {autre:?}"),
    }
    // Prédicat différent de la valeur.
    let g_x = format!("{}/groupes[.='x']", i("a"));
    match a.definir_feuille(&ch(&g_x), Valeur::Chaine("y".to_owned())) {
        Err(ErreurDonnees::PredicatInvalide { chemin, .. }) => assert_eq!(chemin, ch(&g_x)),
        autre => panic!("PredicatInvalide attendue, obtenu {autre:?}"),
    }
    // Un conteneur ne prend pas de texte.
    assert!(matches!(
        a.definir_texte(&ch(R), "x"),
        Err(ErreurDonnees::GenreIncompatible { .. })
    ));
    assert!(a.est_vide());
}

// exigence: RFC7950-8.1-MUST-7
#[test]
fn a06_cle_immuable() {
    let mut a = arbre();
    assert!(cree(&mut a, &i("a")));
    let nom = format!("{}/nom", i("a"));
    let avant = a.clone();
    match a.definir_feuille(&ch(&nom), Valeur::Chaine("b".to_owned())) {
        Err(ErreurDonnees::CleImmuable { chemin }) => assert_eq!(chemin, ch(&nom)),
        autre => panic!("CleImmuable attendue, obtenu {autre:?}"),
    }
    assert_eq!(a, avant);
    // Même valeur : sans effet.
    reussi(
        a.definir_feuille(&ch(&nom), Valeur::Chaine("a".to_owned())),
        "clé identique",
    );
    assert_eq!(a, avant);
    assert_eq!(a.taille(), avant.taille());
    match a.supprimer(&ch(&nom)) {
        Err(ErreurDonnees::CleImmuable { chemin }) => assert_eq!(chemin, ch(&nom)),
        autre => panic!("CleImmuable attendue, obtenu {autre:?}"),
    }
    assert_eq!(a, avant);
    assert!(existe(&a, &nom));
}

// exigence: RFC7950-8.1-MUST-6
#[test]
fn a07_remplacer_valeur() {
    let mtu = format!("{}/mtu", i("a"));
    let mut a = arbre();
    reussi(a.definir_feuille(&ch(&mtu), Valeur::Uint16(1400)), "1");
    let taille = a.taille();
    reussi(a.definir_feuille(&ch(&mtu), Valeur::Uint16(1600)), "2");
    assert_eq!(valeur_de(&a, &mtu), Some(Valeur::Uint16(1600)));
    assert_eq!(a.taille(), taille);
}

// exigence: BRIEF-TEST-3
#[test]
fn a08_creer() {
    let mut a = arbre();
    let surv = format!("{}/surveillance", i("a"));
    assert_eq!(a.creer(&ch(&surv)), Ok(true));
    assert_eq!(a.creer(&ch(&surv)), Ok(false));
    let g = format!("{}/groupes[.='g']", i("a"));
    assert_eq!(a.creer(&ch(&g)), Ok(true));
    assert_eq!(a.creer(&ch(&g)), Ok(false));
    assert_eq!(valeur_de(&a, &g), Some(Valeur::Chaine("g".to_owned())));
    let boucle = format!("{}/boucle-locale", i("a"));
    assert_eq!(a.creer(&ch(&boucle)), Ok(true));
    assert_eq!(valeur_de(&a, &boucle), Some(Valeur::Vide));
    // Entrée de liste : création avec ses clés.
    assert_eq!(a.creer(&ch(&i("b"))), Ok(true));
    assert_eq!(
        valeur_de(&a, &format!("{}/nom", i("b"))),
        Some(Valeur::Chaine("b".to_owned()))
    );
    // Une feuille d'un autre type que empty ne se crée pas sans valeur.
    let mtu = format!("{}/mtu", i("a"));
    match a.creer(&ch(&mtu)) {
        Err(ErreurDonnees::GenreIncompatible { chemin, .. }) => assert_eq!(chemin, ch(&mtu)),
        autre => panic!("GenreIncompatible attendue, obtenu {autre:?}"),
    }
    assert!(!existe(&a, &mtu));
}

// exigence: RFC7950-8.1-MUST-7
#[test]
fn a09_supprimer() {
    let mut a = arbre();
    txt(&mut a, &format!("{}/mtu", i("b")), "1500");
    let avant = a.taille();
    assert_eq!(avant, 4);
    txt(&mut a, &format!("{}/mtu", i("a")), "1400");
    txt(&mut a, &format!("{}/description", i("a")), "x");
    cree(&mut a, &format!("{}/groupes[.='g']", i("a")));
    assert_eq!(a.taille(), avant + 5);
    assert_eq!(a.supprimer(&ch(&i("a"))), Ok(true));
    assert_eq!(a.taille(), avant);
    assert!(!existe(&a, &i("a")));
    assert!(!existe(&a, &format!("{}/mtu", i("a"))));
    assert_eq!(a.supprimer(&ch(&i("a"))), Ok(false));
    assert_eq!(a.taille(), avant);
    assert!(existe(&a, &i("b")));
}

// exigence: RFC7950-8.1-MUST-7
#[test]
fn a10_pas_de_conteneur_vide() {
    let mut a = arbre();
    let hote = format!("{R}/nom-hote");
    txt(&mut a, &hote, "h");
    assert_eq!(a.taille(), 2);
    assert_eq!(a.supprimer(&ch(&hote)), Ok(true));
    assert!(a.est_vide());
    assert!(!existe(&a, R));
    assert_eq!(a.taille(), 0);
    // Un conteneur sans présence ne se crée pas vide.
    match a.creer(&ch(R)) {
        Err(ErreurDonnees::GenreIncompatible { chemin, .. }) => assert_eq!(chemin, ch(R)),
        autre => panic!("GenreIncompatible attendue, obtenu {autre:?}"),
    }
    assert!(a.est_vide());
    // Les entrées de liste restent, les conteneurs sans présence disparaissent avec leur dernier enfant.
    txt(&mut a, &format!("{}/mtu", i("a")), "1400");
    assert_eq!(a.supprimer(&ch(&format!("{}/mtu", i("a")))), Ok(true));
    assert_eq!(a.taille(), 3);
    assert!(existe(&a, &i("a")));
    assert_eq!(a.supprimer(&ch(&i("a"))), Ok(true));
    assert!(a.est_vide());
    // Un conteneur d'état sans présence disparaît avec sa dernière feuille.
    let entrees = format!("{}/compteurs/entrees", i("a"));
    reussi(
        a.definir_feuille(&ch(&entrees), Valeur::Uint64(3)),
        "entrees",
    );
    assert_eq!(a.taille(), 5);
    assert_eq!(a.supprimer(&ch(&entrees)), Ok(true));
    assert!(!existe(&a, &format!("{}/compteurs", i("a"))));
    assert_eq!(a.taille(), 3);
}

// exigence: BRIEF-TEST-3
#[test]
fn a11_presence_vide_conservee() {
    let mut a = arbre();
    let surv = format!("{}/surveillance", i("a"));
    assert_eq!(a.creer(&ch(&surv)), Ok(true));
    assert!(existe(&a, &surv));
    assert!(vue(&a, &surv).enfants().is_empty());
    assert_eq!(a.taille(), 4);
    // Elle reste quand on supprime son dernier enfant.
    txt(&mut a, &format!("{surv}/seuil"), "5");
    assert_eq!(a.taille(), 5);
    assert_eq!(a.supprimer(&ch(&format!("{surv}/seuil"))), Ok(true));
    assert!(existe(&a, &surv));
    assert_eq!(a.taille(), 4);
}

// exigence: RFC7950-8.1-MUST-8
#[test]
fn a12_choix_un_seul_cas() {
    let mut a = arbre();
    let vlan = format!("{}/vlan", i("a"));
    let vlans = format!("{}/vlans[.='20']", i("a"));
    txt(&mut a, &vlan, "10");
    assert_eq!(valeur_de(&a, &vlan), Some(Valeur::Uint16(10)));
    assert_eq!(a.creer(&ch(&vlans)), Ok(true));
    assert!(!existe(&a, &vlan));
    assert!(existe(&a, &vlans));
    assert_eq!(a.taille(), 4);
    // L'inverse aussi : écrire `vlan` supprime toutes les entrées de `vlans`.
    cree(&mut a, &format!("{}/vlans[.='30']", i("a")));
    assert_eq!(a.taille(), 5);
    txt(&mut a, &vlan, "11");
    assert_eq!(valeur_de(&a, &vlan), Some(Valeur::Uint16(11)));
    assert!(!existe(&a, &vlans));
    assert!(!existe(&a, &format!("{}/vlans[.='30']", i("a"))));
    assert_eq!(a.taille(), 4);
    assert!(existe(&a, &i("a")));
}

// exigence: RFC7950-7.8.5-MUST-1
#[test]
fn a13_ordre_systeme() {
    let mut a = arbre();
    for n in ["b", "a", "c"] {
        cree(&mut a, &i(n));
    }
    assert_eq!(fils(&a, R), texte_vec(&[&i("a"), &i("b"), &i("c")]));
    // Ordre des valeurs (numérique), pas des chaînes.
    for n in [10, 9, 100] {
        cree(&mut a, &format!("{R}/port[id='{n}']"));
    }
    assert_eq!(entrees(&a, R, "port"), texte_vec(&["9", "10", "100"]));
    // Liste de feuilles système.
    for v in ["z", "y"] {
        cree(&mut a, &format!("{}/etiquettes[.='{v}']", i("a")));
    }
    assert_eq!(entrees(&a, &i("a"), "etiquettes"), texte_vec(&["y", "z"]));
    // Plusieurs clés : tri clé par clé.
    for (ad, vrf) in [("1", "z"), ("1", "a"), ("0", "z")] {
        cree(&mut a, &format!("{R}/voisin[adresse='{ad}'][vrf='{vrf}']"));
    }
    assert_eq!(entrees(&a, R, "voisin"), texte_vec(&["0|z", "1|a", "1|z"]));
    // Les valeurs numériques de ports-libres sont aussi triées numériquement.
    for v in [100, 20, 3] {
        cree(&mut a, &format!("{R}/ports-libres[.='{v}']"));
    }
    assert_eq!(
        entrees(&a, R, "ports-libres"),
        texte_vec(&["3", "20", "100"])
    );
}

// exigence: RFC7950-7.8.5-MUST-1
#[test]
fn a14_ordre_utilisateur() {
    let mut a = arbre();
    for n in [30, 10, 20] {
        cree(&mut a, &regle(n));
    }
    assert_eq!(entrees(&a, R, "regle"), texte_vec(&["30", "10", "20"]));
    for v in ["z", "a"] {
        cree(&mut a, &format!("{}/groupes[.='{v}']", i("x")));
    }
    assert_eq!(entrees(&a, &i("x"), "groupes"), texte_vec(&["z", "a"]));
    // Réécrire une entrée existante ne la déplace pas.
    txt(&mut a, &format!("{}/action", regle(10)), "accepter");
    assert_eq!(entrees(&a, R, "regle"), texte_vec(&["30", "10", "20"]));
    reussi(
        a.definir_feuille(
            &ch(&format!("{}/groupes[.='z']", i("x"))),
            Valeur::Chaine("z".to_owned()),
        ),
        "groupe existant",
    );
    assert_eq!(entrees(&a, &i("x"), "groupes"), texte_vec(&["z", "a"]));
}

// exigence: RFC7950-7.8.6-MUST-1
#[test]
fn a15_placer() {
    let mut a = arbre();
    for n in [30, 10, 20] {
        cree(&mut a, &regle(n));
    }
    let taille = a.taille();
    reussi(a.placer(&ch(&regle(5)), Position::Premier), "premier");
    assert_eq!(entrees(&a, R, "regle"), texte_vec(&["5", "30", "10", "20"]));
    assert_eq!(a.taille(), taille + 2);
    reussi(
        a.placer(&ch(&regle(15)), Position::Apres(cle_seq(10))),
        "apres",
    );
    assert_eq!(
        entrees(&a, R, "regle"),
        texte_vec(&["5", "30", "10", "15", "20"])
    );
    reussi(
        a.placer(&ch(&regle(25)), Position::Avant(cle_seq(5))),
        "avant",
    );
    assert_eq!(
        entrees(&a, R, "regle"),
        texte_vec(&["25", "5", "30", "10", "15", "20"])
    );
    let taille = a.taille();
    reussi(a.placer(&ch(&regle(30)), Position::Dernier), "dernier");
    assert_eq!(
        entrees(&a, R, "regle"),
        texte_vec(&["25", "5", "10", "15", "20", "30"])
    );
    assert_eq!(a.taille(), taille);
    // Déplacement d'une entrée existante vers l'avant et vers l'arrière.
    reussi(
        a.placer(&ch(&regle(25)), Position::Apres(cle_seq(20))),
        "apres 20",
    );
    assert_eq!(
        entrees(&a, R, "regle"),
        texte_vec(&["5", "10", "15", "20", "25", "30"])
    );
    reussi(
        a.placer(&ch(&regle(30)), Position::Avant(cle_seq(5))),
        "avant 5",
    );
    assert_eq!(
        entrees(&a, R, "regle"),
        texte_vec(&["30", "5", "10", "15", "20", "25"])
    );
    // Le contenu d'une entrée déplacée est conservé.
    txt(&mut a, &format!("{}/action", regle(10)), "refuser");
    reussi(a.placer(&ch(&regle(10)), Position::Premier), "premier 10");
    assert_eq!(
        valeur_de(&a, &format!("{}/action", regle(10))),
        Some(Valeur::Enumeration("refuser".to_owned()))
    );
    // Référence absente.
    let avant = a.clone();
    match a.placer(&ch(&regle(40)), Position::Apres(cle_seq(99))) {
        Err(ErreurDonnees::InstanceManquante { chemin, reference }) => {
            assert_eq!(chemin, ch(&regle(40)));
            assert_eq!(reference, "[seq='99']");
        }
        autre => panic!("InstanceManquante attendue, obtenu {autre:?}"),
    }
    assert_eq!(a, avant);
    assert!(!existe(&a, &regle(40)));
    // Référence à soi-même.
    match a.placer(&ch(&regle(5)), Position::Avant(cle_seq(5))) {
        Err(ErreurDonnees::AttributInvalide { chemin, .. }) => assert_eq!(chemin, ch(&regle(5))),
        autre => panic!("AttributInvalide attendue, obtenu {autre:?}"),
    }
    assert_eq!(a, avant);
}

// exigence: RFC7950-7.7.9-MUST-1
#[test]
fn a16_placer_liste_feuilles() {
    let g = |v: &str| format!("{}/groupes[.='{v}']", i("a"));
    let pv = |v: &str| Predicat::Valeur(v.to_owned());
    let mut a = arbre();
    for v in ["g3", "g1", "g2"] {
        cree(&mut a, &g(v));
    }
    let taille = a.taille();
    reussi(a.placer(&ch(&g("g0")), Position::Premier), "premier");
    assert_eq!(
        entrees(&a, &i("a"), "groupes"),
        texte_vec(&["g0", "g3", "g1", "g2"])
    );
    assert_eq!(a.taille(), taille + 1);
    reussi(a.placer(&ch(&g("g15")), Position::Apres(pv("g1"))), "apres");
    assert_eq!(
        entrees(&a, &i("a"), "groupes"),
        texte_vec(&["g0", "g3", "g1", "g15", "g2"])
    );
    reussi(a.placer(&ch(&g("g25")), Position::Avant(pv("g0"))), "avant");
    assert_eq!(
        entrees(&a, &i("a"), "groupes"),
        texte_vec(&["g25", "g0", "g3", "g1", "g15", "g2"])
    );
    let taille = a.taille();
    reussi(a.placer(&ch(&g("g3")), Position::Dernier), "dernier");
    assert_eq!(
        entrees(&a, &i("a"), "groupes"),
        texte_vec(&["g25", "g0", "g1", "g15", "g2", "g3"])
    );
    assert_eq!(a.taille(), taille);
    let avant = a.clone();
    match a.placer(&ch(&g("g40")), Position::Apres(pv("g99"))) {
        Err(ErreurDonnees::InstanceManquante { chemin, reference }) => {
            assert_eq!(chemin, ch(&g("g40")));
            assert_eq!(reference, "[.='g99']");
        }
        autre => panic!("InstanceManquante attendue, obtenu {autre:?}"),
    }
    assert_eq!(a, avant);
}

// exigence: RFC7950-7.8.6-MUST-1
#[test]
fn a17_placer_liste_systeme() {
    let mut a = arbre();
    cree(&mut a, &i("a"));
    cree(&mut a, &i("b"));
    let avant = a.clone();
    match a.placer(&ch(&i("c")), Position::Premier) {
        Err(ErreurDonnees::GenreIncompatible { chemin, .. }) => assert_eq!(chemin, ch(&i("c"))),
        autre => panic!("GenreIncompatible attendue, obtenu {autre:?}"),
    }
    assert_eq!(a, avant);
    let e = format!("{}/etiquettes[.='x']", i("a"));
    assert!(matches!(
        a.placer(&ch(&e), Position::Dernier),
        Err(ErreurDonnees::GenreIncompatible { .. })
    ));
    assert_eq!(a, avant);
}

// exigence: RFC7950-7.8.5-MUST-1
#[test]
fn a18_ordre_des_enfants() {
    let mut a = arbre();
    let v = "/t-donnees:racine/voisin[adresse='1'][vrf='v']";
    txt(&mut a, &format!("{v}/poids"), "5");
    txt(&mut a, &format!("{v}/vrf"), "v");
    txt(&mut a, &format!("{v}/adresse"), "1");
    let noms: Vec<String> = vue(&a, v)
        .enfants()
        .iter()
        .map(|e| e.nom().to_owned())
        .collect();
    assert_eq!(noms, texte_vec(&["adresse", "vrf", "poids"]));
    // Hors clés : ordre du schéma, pas ordre d'écriture.
    txt(&mut a, &format!("{}/vlan", i("a")), "7");
    txt(&mut a, &format!("{}/mtu", i("a")), "1400");
    txt(&mut a, &format!("{}/description", i("a")), "d");
    let noms: Vec<String> = vue(&a, &i("a"))
        .enfants()
        .iter()
        .map(|e| e.nom().to_owned())
        .collect();
    assert_eq!(noms, texte_vec(&["nom", "description", "mtu", "vlan"]));
}

// exigence: RFC7950-7.8.5-MUST-1
#[test]
fn a19_egalite_semantique() {
    let mut x = arbre();
    let mut y = arbre();
    for n in ["a", "b"] {
        txt(&mut x, &format!("{}/mtu", i(n)), "1400");
    }
    for n in ["b", "a"] {
        txt(&mut y, &format!("{}/mtu", i(n)), "1400");
    }
    assert_eq!(x, y);
    // L'ordre des listes utilisateur compte.
    let mut r1 = arbre();
    let mut r2 = arbre();
    for n in [1, 2] {
        cree(&mut r1, &regle(n));
    }
    for n in [2, 1] {
        cree(&mut r2, &regle(n));
    }
    assert_ne!(r1, r2);
    // Valeurs lues sous deux formes lexicales.
    let mut p = arbre();
    let mut q = arbre();
    txt(&mut p, &format!("{}/vlan", i("a")), "+7");
    txt(&mut q, &format!("{}/vlan", i("a")), "7");
    assert_eq!(p, q);
    txt(&mut q, &format!("{}/vlan", i("a")), "8");
    assert_ne!(p, q);
    // Un nœud de plus ou de moins.
    assert_ne!(x, arbre());
    let mut z = x.clone();
    assert_eq!(x, z);
    cree(&mut z, &i("c"));
    assert_ne!(x, z);
    // La marque « valeur par défaut » est ignorée.
    let mtu = format!("{}/mtu", i("a"));
    let mut explicite = arbre();
    reussi(
        explicite.definir_feuille(&ch(&mtu), Valeur::Uint16(1500)),
        "explicite",
    );
    let mut marque = arbre();
    reussi(
        marque.definir_defaut(&ch(&mtu), Valeur::Uint16(1500)),
        "défaut",
    );
    assert!(vue(&marque, &mtu).est_defaut());
    assert!(!vue(&explicite, &mtu).est_defaut());
    assert_eq!(explicite, marque);
    // Deux schémas d'empreintes différentes ne sont jamais égaux.
    let sans_aug = ArbreDonnees::nouveau(ctx_sans_aug());
    assert_ne!(arbre(), sans_aug);
}

// exigence: RFC7950-7.8.5-MUST-1
#[test]
fn a20_parcours_prefixe() {
    let mut a = arbre();
    txt(&mut a, &format!("{R}/nom-hote"), "h");
    txt(&mut a, &format!("{}/mtu", i("b")), "1500");
    txt(&mut a, &format!("{}/description", i("b")), "d");
    txt(&mut a, &format!("{}/mtu", i("a")), "1400");
    cree(&mut a, &i("c"));
    txt(&mut a, &format!("{}/action", regle(2)), "accepter");
    txt(&mut a, &format!("{}/action", regle(1)), "refuser");
    let attendu = texte_vec(&[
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
    assert_eq!(chemins(&a), attendu);
    assert_eq!(a.taille(), attendu.len());
    for (chemin, v) in a.parcourir() {
        let relu = vue(&a, &chemin.to_string());
        assert_eq!(relu.chemin(), chemin);
        assert_eq!(v.chemin(), chemin);
        assert_eq!(relu.nom(), v.nom());
        assert_eq!(relu.valeur(), v.valeur());
    }
    let racines = a.racines();
    assert_eq!(racines.len(), 1);
    assert_eq!(racines[0].chemin(), ch(R));
}

// exigence: RFC7950-7.8.5-MUST-1
#[test]
fn a21_vue_noeud() {
    let mut a = arbre();
    txt(&mut a, &format!("{}/mtu", i("a")), "1400");
    cree(&mut a, &format!("{}/groupes[.='g1']", i("a")));
    let mtu = vue(&a, &format!("{}/mtu", i("a")));
    assert_eq!(mtu.nom(), "mtu");
    assert_eq!(mtu.module(), "t-donnees");
    assert_eq!(mtu.chemin(), ch(&format!("{}/mtu", i("a"))));
    assert_eq!(mtu.etape(), Etape::simple(Some("t-donnees"), "mtu"));
    assert_eq!(mtu.valeur(), Some(&Valeur::Uint16(1400)));
    assert_eq!(mtu.schema().nom(), "mtu");
    assert!(mtu.enfants().is_empty());
    assert!(!mtu.est_defaut());

    let entree = vue(&a, &i("a"));
    assert_eq!(
        entree.etape(),
        Etape::nouvelle(
            Some("t-donnees"),
            "interface",
            Predicat::Cles(vec![("nom".to_owned(), "a".to_owned())])
        )
    );
    assert_eq!(entree.valeur(), None);
    let enfants = entree.enfants();
    assert_eq!(enfants.len(), 3);
    for e in &enfants {
        let retrouve = match entree.enfant(&e.etape()) {
            Some(r) => r,
            None => panic!("enfant {} introuvable", e.chemin()),
        };
        assert_eq!(retrouve.chemin(), e.chemin());
        assert_eq!(retrouve.valeur(), e.valeur());
    }
    // Pas non normalisé (module absent) ; pas inexistant.
    let par_nom = entree.enfant(&Etape::simple(None, "mtu"));
    assert_eq!(par_nom.map(|v| v.chemin()), Some(mtu.chemin()));
    assert!(entree.enfant(&Etape::simple(None, "description")).is_none());
    let g = vue(&a, &format!("{}/groupes[.='g1']", i("a")));
    assert_eq!(g.etape().predicat, Predicat::Valeur("g1".to_owned()));
    assert_eq!(g.valeur(), Some(&Valeur::Chaine("g1".to_owned())));
}

// exigence: BRIEF-TEST-3
#[test]
fn a22_sous_arbre_et_greffe() {
    let mut source = arbre();
    txt(&mut source, &format!("{}/mtu", i("a")), "1400");
    txt(&mut source, &format!("{}/description", i("a")), "x");
    cree(&mut source, &format!("{}/groupes[.='g1']", i("a")));
    txt(&mut source, &format!("{}/mtu", i("b")), "1500");
    let sous = match source.sous_arbre(&ch(&i("a"))) {
        Some(s) => s,
        None => panic!("sous-arbre absent"),
    };
    assert_eq!(sous.chemin(), ch(&i("a")));
    assert_eq!(sous.taille(), 5);
    assert!(source.sous_arbre(&ch(&i("zz"))).is_none());

    let mut cible = arbre();
    reussi(cible.greffer(&ch(&i("a")), sous.clone()), "greffe");
    assert_eq!(cible.taille(), 6);
    assert_eq!(cible.sous_arbre(&ch(&i("a"))), Some(sous.clone()));
    assert_eq!(
        valeur_de(&cible, &format!("{}/description", i("a"))),
        Some(Valeur::Chaine("x".to_owned()))
    );
    assert!(!existe(&cible, &i("b")));

    // Greffe sur une entrée existante : remplacement complet.
    let mut autre = arbre();
    txt(&mut autre, &format!("{}/etiquettes[.='e']", i("a")), "e");
    txt(&mut autre, &format!("{}/vlan", i("a")), "3");
    reussi(autre.greffer(&ch(&i("a")), sous.clone()), "remplacement");
    assert!(!existe(&autre, &format!("{}/etiquettes[.='e']", i("a"))));
    assert!(!existe(&autre, &format!("{}/vlan", i("a"))));
    assert_eq!(autre, cible);

    // Mauvais chemin pour ce sous-arbre.
    let avant = cible.clone();
    match cible.greffer(&ch(&i("b")), sous) {
        Err(ErreurDonnees::PredicatInvalide { .. }) => {}
        autre => panic!("PredicatInvalide attendue, obtenu {autre:?}"),
    }
    assert_eq!(cible, avant);
}

// exigence: BRIEF-TEST-3
#[test]
fn a23_extraire() {
    let mut a = arbre();
    txt(&mut a, &format!("{}/mtu", i("a")), "1400");
    txt(&mut a, &format!("{}/description", i("a")), "d");
    txt(&mut a, &format!("{}/mtu", i("b")), "1500");
    txt(&mut a, &format!("{}/action", regle(10)), "accepter");
    txt(&mut a, &format!("{}/commentaire", regle(10)), "c");
    txt(&mut a, &format!("{}/action", regle(20)), "refuser");
    let petit = a.extraire(&[
        ch(&format!("{}/mtu", i("a"))),
        ch(&regle(10)),
        ch("/t-donnees:racine/absent"),
    ]);
    assert_eq!(
        chemins(&petit),
        texte_vec(&[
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
    assert_eq!(petit.taille(), 8);
    assert!(!existe(&petit, &format!("{}/description", i("a"))));
    assert!(!existe(&petit, &i("b")));
    assert!(!existe(&petit, &regle(20)));
    // L'ordre des chemins est sans effet ; un ancêtre l'emporte.
    let inverse = a.extraire(&[
        ch(&regle(10)),
        ch(&format!("{}/mtu", i("a"))),
        ch(&regle(10)),
    ]);
    assert_eq!(inverse, petit);
    let tout = a.extraire(&[ch(R), ch(&i("a"))]);
    assert_eq!(tout, a);
    assert_eq!(a.extraire(&[]).taille(), 0);
}

// exigence: BRIEF-TEST-3
#[test]
fn a24_schema_different() {
    let mut a = arbre();
    cree(&mut a, &i("b"));
    let mut autre = ArbreDonnees::nouveau(ctx_sans_aug());
    txt(&mut autre, &format!("{}/mtu", i("a")), "1400");
    assert_ne!(a.empreinte_schema(), autre.empreinte_schema());
    let sous = match autre.sous_arbre(&ch(&i("a"))) {
        Some(s) => s,
        None => panic!("sous-arbre absent"),
    };
    assert_eq!(sous.empreinte_schema(), autre.empreinte_schema());
    let avant = a.clone();
    match a.greffer(&ch(&i("a")), sous) {
        Err(ErreurDonnees::SchemaDifferent { attendu, trouve }) => {
            assert_ne!(attendu, trouve);
            let mut obtenus = [attendu, trouve];
            let mut voulus = [a.empreinte_schema(), autre.empreinte_schema()];
            obtenus.sort_by_key(|e| e.octets());
            voulus.sort_by_key(|e| e.octets());
            assert_eq!(obtenus, voulus);
        }
        r => panic!("SchemaDifferent attendue, obtenu {r:?}"),
    }
    assert_eq!(a, avant);
}

// exigence: BRIEF-TEST-3
#[test]
fn a25_etat_autorise_dans_l_arbre() {
    let mut a = arbre();
    let entrees = format!("{}/compteurs/entrees", i("a"));
    assert_eq!(a.definir_feuille(&ch(&entrees), Valeur::Uint64(3)), Ok(()));
    assert_eq!(valeur_de(&a, &entrees), Some(Valeur::Uint64(3)));
    assert_eq!(a.taille(), 5);
}

// exigence: BRIEF-TEST-3
#[test]
fn a26_datastores() {
    let attendus = [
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
    for (id, identite, nom) in attendus {
        assert_eq!(id.identite(), identite);
        assert_eq!(id.nom(), nom);
        // Chaque datastore démarre vide.
        let a = arbre();
        assert!(a.est_vide());
    }
}
