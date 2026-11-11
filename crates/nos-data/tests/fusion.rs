//! Tests d'acceptation de `appliquer_edition` (WP114T, contrat WP102).
//!
//! Le module de test `t-donnees` / `t-aug` est inventé (même texte que WP112T). Notation :
//! `i(n)` = `/t-donnees:racine/interface[nom='n']`, `r(k)` = `/t-donnees:racine/regle[seq='k']`,
//! `g(n, v)` = `i(n)/groupes[.='v']`. « Inchangé » = l'arbre est égal (`==`) et `taille()` est égale.

use std::sync::{Arc, OnceLock};

use nos_data::arbre::{ArbreDonnees, Position};
use nos_data::chemin::{CheminDonnees, Predicat};
use nos_data::erreurs::ErreurDonnees;
use nos_data::fusion::{
    Edition, GenreOperation, Insertion, NoeudEdition, OperationParDefaut, appliquer_edition,
};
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

const RACINE: &str = "/t-donnees:racine";

/// Extraction qui fait échouer le test avec un message clair (les aides hors `#[test]` n'ont pas
/// droit à `unwrap`).
trait Attendu<T> {
    fn attendu(self) -> T;
}

impl<T, E: std::fmt::Debug> Attendu<T> for Result<T, E> {
    fn attendu(self) -> T {
        match self {
            Ok(v) => v,
            Err(e) => panic!("résultat attendu, obtenu l'erreur {e:?}"),
        }
    }
}

impl<T> Attendu<T> for Option<T> {
    fn attendu(self) -> T {
        match self {
            Some(v) => v,
            None => panic!("valeur attendue, obtenu None"),
        }
    }
}

fn ctx() -> Arc<ContexteYang> {
    static CTX: OnceLock<Arc<ContexteYang>> = OnceLock::new();
    CTX.get_or_init(|| {
        let c = ConstructeurContexte::nouveau()
            .ajouter_module_texte(T_DONNEES, FormatSource::Yang)
            .attendu()
            .ajouter_module_texte(T_AUG, FormatSource::Yang)
            .attendu()
            .compiler()
            .attendu();
        Arc::new(c)
    })
    .clone()
}

fn ctx_sans_aug() -> Arc<ContexteYang> {
    static CTX: OnceLock<Arc<ContexteYang>> = OnceLock::new();
    CTX.get_or_init(|| {
        let c = ConstructeurContexte::nouveau()
            .ajouter_module_texte(T_DONNEES, FormatSource::Yang)
            .attendu()
            .compiler()
            .attendu();
        Arc::new(c)
    })
    .clone()
}

fn p(texte: &str) -> CheminDonnees {
    CheminDonnees::analyser(texte).attendu()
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

fn mtu_de(n: &str) -> String {
    format!("{}/mtu", i(n))
}

fn vide() -> ArbreDonnees {
    ArbreDonnees::nouveau(ctx())
}

fn texte(a: &mut ArbreDonnees, chemin: &str, t: &str) {
    a.definir_texte(&p(chemin), t).attendu();
}

fn creer(a: &mut ArbreDonnees, chemin: &str) {
    a.creer(&p(chemin)).attendu();
}

fn regles(ks: &[u32]) -> ArbreDonnees {
    let mut a = vide();
    for k in ks {
        creer(&mut a, &r(*k));
    }
    a
}

fn groupes(n: &str, vs: &[&str]) -> ArbreDonnees {
    let mut a = vide();
    creer(&mut a, &i(n));
    for v in vs {
        texte(&mut a, &g(n, v), v);
    }
    a
}

/// Valeurs de clé (ou de feuille) des enfants `nom` de `parent`, dans l'ordre de l'arbre.
fn ordre(a: &ArbreDonnees, parent: &str, nom: &str) -> Vec<String> {
    let Some(v) = a.obtenir(&p(parent)) else {
        return Vec::new();
    };
    v.enfants()
        .iter()
        .filter(|e| e.nom() == nom)
        .map(|e| match e.etape().predicat {
            Predicat::Cles(c) => c.into_iter().map(|(_, x)| x).collect::<Vec<_>>().join("/"),
            Predicat::Valeur(s) => s,
            Predicat::Aucun => String::new(),
        })
        .collect()
}

fn liste(xs: &[&str]) -> Vec<String> {
    xs.iter().map(|x| (*x).to_owned()).collect()
}

fn cles(k: u32) -> Predicat {
    Predicat::Cles(vec![("seq".to_owned(), k.to_string())])
}

fn ins(position: Position) -> Option<Insertion> {
    Some(Insertion { position })
}

fn valeur_de(a: &ArbreDonnees, chemin: &str) -> Option<Valeur> {
    a.obtenir(&p(chemin)).and_then(|v| v.valeur().cloned())
}

/// Construit une édition canonique par `Edition::ajouter`.
struct Ed {
    e: Edition,
}

impl Ed {
    fn nouveau() -> Ed {
        Ed {
            e: Edition::nouvelle(ctx()),
        }
    }

    fn n(
        mut self,
        chemin: &str,
        op: Option<GenreOperation>,
        v: Option<Valeur>,
        insertion: Option<Insertion>,
    ) -> Ed {
        self.e.ajouter(&p(chemin), op, v, insertion).attendu();
        self
    }
}

fn nd(
    chemin: &str,
    valeur: Option<Valeur>,
    operation: Option<GenreOperation>,
    insertion: Option<Insertion>,
    enfants: Vec<NoeudEdition>,
) -> NoeudEdition {
    NoeudEdition {
        chemin: p(chemin),
        valeur,
        operation,
        insertion,
        enfants,
    }
}

fn ok(a: &mut ArbreDonnees, e: &Edition, d: OperationParDefaut) {
    appliquer_edition(a, e, d).attendu();
}

/// L'arbre égale l'attendu et compte le même nombre de nœuds.
fn egal(a: &ArbreDonnees, attendu: &ArbreDonnees) {
    assert_eq!(a, attendu);
    assert_eq!(a.taille(), attendu.taille());
}

/// L'édition échoue et l'arbre est strictement inchangé ; rend l'erreur.
fn rejet(a: &mut ArbreDonnees, e: &Edition, d: OperationParDefaut) -> ErreurDonnees {
    let avant = a.clone();
    let t = a.taille();
    let err = match appliquer_edition(a, e, d) {
        Ok(()) => panic!("une erreur était attendue"),
        Err(x) => x,
    };
    assert_eq!(*a, avant);
    assert_eq!(a.taille(), t);
    err
}

fn fusion() -> OperationParDefaut {
    OperationParDefaut::Fusion
}

fn u16v(x: u16) -> Option<Valeur> {
    Some(Valeur::Uint16(x))
}

fn chaine(x: &str) -> Option<Valeur> {
    Some(Valeur::Chaine(x.to_owned()))
}

// exigence: BRIEF-TEST-3
#[test]
fn f01_fusion_cree_si_absent() {
    let mut a = vide();
    let e = Ed::nouveau().n(&mtu_de("a"), None, u16v(1400), None).e;
    ok(&mut a, &e, fusion());
    let mut attendu = vide();
    texte(&mut attendu, &mtu_de("a"), "1400");
    egal(&a, &attendu);
    assert_eq!(a.taille(), 4);
    assert!(a.obtenir(&p(RACINE)).is_some());
    assert!(a.obtenir(&p(&i("a"))).is_some());
    assert_eq!(valeur_de(&a, &mtu_de("a")), u16v(1400));
}

// exigence: BRIEF-TEST-3
#[test]
fn f02_fusion_modifie_valeur() {
    let mut a = vide();
    texte(&mut a, &mtu_de("a"), "1400");
    let e = Ed::nouveau().n(&mtu_de("a"), None, u16v(9000), None).e;
    ok(&mut a, &e, fusion());
    let mut attendu = vide();
    texte(&mut attendu, &mtu_de("a"), "9000");
    egal(&a, &attendu);
    assert_eq!(valeur_de(&a, &mtu_de("a")), u16v(9000));
    assert_eq!(a.taille(), 4);
}

// exigence: BRIEF-TEST-3
#[test]
fn f03_fusion_garde_les_freres() {
    let mut a = vide();
    texte(&mut a, &mtu_de("a"), "1400");
    texte(&mut a, &format!("{}/description", i("a")), "d");
    texte(&mut a, &mtu_de("b"), "1500");
    let mut attendu = a.clone();
    texte(&mut attendu, &mtu_de("a"), "9000");
    let e = Ed::nouveau().n(&mtu_de("a"), None, u16v(9000), None).e;
    ok(&mut a, &e, fusion());
    egal(&a, &attendu);
    assert_eq!(
        valeur_de(&a, &format!("{}/description", i("a"))),
        chaine("d")
    );
    assert_eq!(valeur_de(&a, &mtu_de("b")), u16v(1500));
}

// exigence: BRIEF-TEST-3
#[test]
fn f04_remplacement_entree() {
    let mut a = vide();
    texte(&mut a, &mtu_de("a"), "1400");
    texte(&mut a, &format!("{}/description", i("a")), "d");
    texte(&mut a, &format!("{}/description", i("b")), "y");
    let e = Ed::nouveau()
        .n(&i("a"), Some(GenreOperation::Remplacement), None, None)
        .n(&mtu_de("a"), None, u16v(9000), None)
        .e;
    ok(&mut a, &e, fusion());
    let mut attendu = vide();
    texte(&mut attendu, &mtu_de("a"), "9000");
    texte(&mut attendu, &format!("{}/description", i("b")), "y");
    egal(&a, &attendu);
    assert!(a.obtenir(&p(&format!("{}/description", i("a")))).is_none());
    assert!(a.obtenir(&p(&format!("{}/description", i("b")))).is_some());
}

// exigence: BRIEF-TEST-3
#[test]
fn f05_remplacement_cree() {
    let mut a = vide();
    texte(&mut a, &mtu_de("a"), "1400");
    let e = Ed::nouveau()
        .n(&i("c"), Some(GenreOperation::Remplacement), None, None)
        .n(&mtu_de("c"), None, u16v(2000), None)
        .e;
    ok(&mut a, &e, fusion());
    let mut attendu = vide();
    texte(&mut attendu, &mtu_de("a"), "1400");
    texte(&mut attendu, &mtu_de("c"), "2000");
    egal(&a, &attendu);
    assert_eq!(a, attendu);
    assert_eq!(valeur_de(&a, &mtu_de("c")), u16v(2000));
}

// exigence: RFC7950-8.3.2-MUST-1
#[test]
fn f06_creation_existe() {
    let mut a = vide();
    texte(&mut a, &mtu_de("a"), "1400");
    let e = Ed::nouveau()
        .n(
            &mtu_de("a"),
            Some(GenreOperation::Creation),
            u16v(9000),
            None,
        )
        .e;
    let err = rejet(&mut a, &e, fusion());
    assert_eq!(err.etiquette_netconf(), "data-exists");
    match err {
        ErreurDonnees::DonneesExistantes { chemin } => assert_eq!(chemin, p(&mtu_de("a"))),
        autre => panic!("DonneesExistantes attendue, obtenu {autre:?}"),
    }
    assert_eq!(valeur_de(&a, &mtu_de("a")), u16v(1400));
}

// exigence: BRIEF-TEST-3
#[test]
fn f07_creation_ok() {
    let mut a = vide();
    texte(&mut a, &mtu_de("a"), "1400");
    let e = Ed::nouveau()
        .n(&i("c"), Some(GenreOperation::Creation), None, None)
        .n(&mtu_de("c"), None, u16v(2000), None)
        .e;
    ok(&mut a, &e, fusion());
    let mut attendu = vide();
    texte(&mut attendu, &mtu_de("a"), "1400");
    texte(&mut attendu, &mtu_de("c"), "2000");
    egal(&a, &attendu);
    assert_eq!(a, attendu);
    assert_eq!(valeur_de(&a, &mtu_de("c")), u16v(2000));
}

// exigence: BRIEF-TEST-3
#[test]
fn f08_suppression_existe() {
    let mut a = vide();
    texte(&mut a, &mtu_de("a"), "1400");
    texte(&mut a, &mtu_de("b"), "1500");
    let e = Ed::nouveau()
        .n(&i("a"), Some(GenreOperation::Effacement), None, None)
        .e;
    ok(&mut a, &e, fusion());
    let mut attendu = vide();
    texte(&mut attendu, &mtu_de("b"), "1500");
    egal(&a, &attendu);
    assert!(a.obtenir(&p(&i("a"))).is_none());
}

// exigence: RFC7950-8.3.2-MUST-1
#[test]
fn f09_suppression_absente() {
    let mut a = vide();
    texte(&mut a, &mtu_de("a"), "1400");
    let e = Ed::nouveau()
        .n(&i("c"), Some(GenreOperation::Effacement), None, None)
        .e;
    let err = rejet(&mut a, &e, fusion());
    assert_eq!(err.etiquette_netconf(), "data-missing");
    match err {
        ErreurDonnees::DonneesManquantes { chemin } => assert_eq!(chemin, p(&i("c"))),
        autre => panic!("DonneesManquantes attendue, obtenu {autre:?}"),
    }
}

// exigence: BRIEF-TEST-3
#[test]
fn f10_retrait_silencieux() {
    let mut a = vide();
    texte(&mut a, &mtu_de("a"), "1400");
    let avant = a.clone();
    let e = Ed::nouveau()
        .n(&i("c"), Some(GenreOperation::Retrait), None, None)
        .e;
    ok(&mut a, &e, fusion());
    egal(&a, &avant);
    let e = Ed::nouveau()
        .n(&i("a"), Some(GenreOperation::Retrait), None, None)
        .e;
    ok(&mut a, &e, fusion());
    assert!(a.obtenir(&p(&i("a"))).is_none());
    assert!(a.est_vide());
    assert_eq!(a.taille(), 0);
}

// exigence: BRIEF-TEST-3
#[test]
fn f11_operation_heritee() {
    let mut a = vide();
    texte(&mut a, &format!("{RACINE}/nom-hote"), "h");
    texte(&mut a, &format!("{RACINE}/actif"), "false");
    texte(&mut a, &mtu_de("a"), "1400");
    texte(&mut a, &mtu_de("b"), "1500");
    creer(&mut a, &r(1));
    let e = Ed::nouveau()
        .n(RACINE, Some(GenreOperation::Remplacement), None, None)
        .n(&mtu_de("a"), None, u16v(1500), None)
        .e;
    ok(&mut a, &e, fusion());
    let mut attendu = vide();
    texte(&mut attendu, &mtu_de("a"), "1500");
    egal(&a, &attendu);
    assert!(a.obtenir(&p(&i("b"))).is_none());
    assert!(a.obtenir(&p(&format!("{RACINE}/nom-hote"))).is_none());
    assert!(a.obtenir(&p(&r(1))).is_none());
}

// exigence: BRIEF-TEST-3
#[test]
fn f12_operation_enfant_prioritaire() {
    let mut base = vide();
    texte(&mut base, &format!("{RACINE}/nom-hote"), "h");
    // Entrée I(a) avec `merge` : créée, malgré le défaut `none`.
    let mut a = base.clone();
    let e = Ed::nouveau()
        .n(&i("a"), Some(GenreOperation::Fusion), None, None)
        .n(&mtu_de("a"), None, u16v(1400), None)
        .e;
    ok(&mut a, &e, OperationParDefaut::Aucune);
    let mut attendu = base.clone();
    texte(&mut attendu, &mtu_de("a"), "1400");
    egal(&a, &attendu);
    // Entrée I(b) sans opération et absente : `data-missing`, rien n'est créé (I(a) non plus).
    let mut a = base.clone();
    let e = Ed::nouveau()
        .n(&i("a"), Some(GenreOperation::Fusion), None, None)
        .n(&i("b"), None, None, None)
        .e;
    let err = rejet(&mut a, &e, OperationParDefaut::Aucune);
    assert_eq!(err.etiquette_netconf(), "data-missing");
    match err {
        ErreurDonnees::DonneesManquantes { chemin } => assert_eq!(chemin, p(&i("b"))),
        autre => panic!("DonneesManquantes attendue, obtenu {autre:?}"),
    }
    egal(&a, &base);
}

// exigence: BRIEF-TEST-3
#[test]
fn f13_aucune_ne_cree_pas_les_parents() {
    let mut a = vide();
    texte(&mut a, &mtu_de("a"), "1400");
    let e = Ed::nouveau()
        .n(&mtu_de("a"), Some(GenreOperation::Effacement), None, None)
        .e;
    ok(&mut a, &e, OperationParDefaut::Aucune);
    let mut attendu = vide();
    creer(&mut attendu, &i("a"));
    egal(&a, &attendu);
    assert!(a.obtenir(&p(&mtu_de("a"))).is_none());
    // Même édition sur un arbre vide : le niveau absent le plus haut manque.
    let mut vide_a = vide();
    let err = rejet(&mut vide_a, &e, OperationParDefaut::Aucune);
    assert_eq!(err.etiquette_netconf(), "data-missing");
    match err {
        ErreurDonnees::DonneesManquantes { chemin } => assert_eq!(chemin, p(RACINE)),
        autre => panic!("DonneesManquantes attendue, obtenu {autre:?}"),
    }
    assert!(vide_a.est_vide());
}

// exigence: BRIEF-TEST-3
#[test]
fn f14_defaut_remplacement() {
    let mut a = vide();
    texte(&mut a, &format!("{RACINE}/nom-hote"), "ancien");
    texte(&mut a, &mtu_de("a"), "1400");
    texte(&mut a, &format!("{}/t-aug:cout", i("a")), "7");
    creer(&mut a, &r(1));
    let e = Ed::nouveau()
        .n(&format!("{RACINE}/nom-hote"), None, chaine("nouveau"), None)
        .e;
    ok(&mut a, &e, OperationParDefaut::Remplacement);
    let mut attendu = vide();
    texte(&mut attendu, &format!("{RACINE}/nom-hote"), "nouveau");
    egal(&a, &attendu);
    assert_eq!(a.taille(), 2);
}

// exigence: RFC7950-7.8.6-MUST-1
#[test]
fn f15_insert_liste() {
    let mut a = regles(&[10, 20, 30]);
    texte(&mut a, &format!("{}/action", r(10)), "refuser");
    // R(5) first.
    let e = Ed::nouveau().n(&r(5), None, None, ins(Position::Premier)).e;
    ok(&mut a, &e, fusion());
    assert_eq!(ordre(&a, RACINE, "regle"), liste(&["5", "10", "20", "30"]));
    // R(15) before R(20).
    let e = Ed::nouveau()
        .n(&r(15), None, None, ins(Position::Avant(cles(20))))
        .e;
    ok(&mut a, &e, fusion());
    assert_eq!(
        ordre(&a, RACINE, "regle"),
        liste(&["5", "10", "15", "20", "30"])
    );
    // R(25) after R(20).
    let e = Ed::nouveau()
        .n(&r(25), None, None, ins(Position::Apres(cles(20))))
        .e;
    ok(&mut a, &e, fusion());
    assert_eq!(
        ordre(&a, RACINE, "regle"),
        liste(&["5", "10", "15", "20", "25", "30"])
    );
    // R(10) existante, last : déplacée, sans doublon, contenu gardé.
    let e = Ed::nouveau()
        .n(&r(10), None, None, ins(Position::Dernier))
        .e;
    ok(&mut a, &e, fusion());
    assert_eq!(
        ordre(&a, RACINE, "regle"),
        liste(&["5", "15", "20", "25", "30", "10"])
    );
    assert_eq!(
        valeur_de(&a, &format!("{}/action", r(10))),
        Some(Valeur::Enumeration("refuser".to_owned()))
    );
    // racine + 6 entrées de 2 nœuds + `action`.
    assert_eq!(a.taille(), 14);
}

// exigence: RFC7950-7.7.9-MUST-1
#[test]
fn f16_insert_liste_feuilles() {
    let mut a = groupes("a", &["g10", "g20", "g30"]);
    let parent = i("a");
    let e = Ed::nouveau()
        .n(&g("a", "g5"), None, chaine("g5"), ins(Position::Premier))
        .e;
    ok(&mut a, &e, fusion());
    assert_eq!(
        ordre(&a, &parent, "groupes"),
        liste(&["g5", "g10", "g20", "g30"])
    );
    let e = Ed::nouveau()
        .n(
            &g("a", "g15"),
            None,
            chaine("g15"),
            ins(Position::Avant(Predicat::Valeur("g20".to_owned()))),
        )
        .e;
    ok(&mut a, &e, fusion());
    assert_eq!(
        ordre(&a, &parent, "groupes"),
        liste(&["g5", "g10", "g15", "g20", "g30"])
    );
    let e = Ed::nouveau()
        .n(
            &g("a", "g25"),
            None,
            chaine("g25"),
            ins(Position::Apres(Predicat::Valeur("g20".to_owned()))),
        )
        .e;
    ok(&mut a, &e, fusion());
    assert_eq!(
        ordre(&a, &parent, "groupes"),
        liste(&["g5", "g10", "g15", "g20", "g25", "g30"])
    );
    let e = Ed::nouveau()
        .n(&g("a", "g10"), None, chaine("g10"), ins(Position::Dernier))
        .e;
    ok(&mut a, &e, fusion());
    assert_eq!(
        ordre(&a, &parent, "groupes"),
        liste(&["g5", "g15", "g20", "g25", "g30", "g10"])
    );
    // racine + entrée (+ clé) + 6 entrées de liste de feuilles.
    assert_eq!(a.taille(), 9);
}

// exigence: RFC7950-7.8.6-MUST-1
#[test]
fn f17_create_sans_insert_en_dernier() {
    let mut a = regles(&[10, 20]);
    let e = Ed::nouveau()
        .n(&r(1), Some(GenreOperation::Creation), None, None)
        .e;
    ok(&mut a, &e, fusion());
    assert_eq!(ordre(&a, RACINE, "regle"), liste(&["10", "20", "1"]));
}

// exigence: RFC7950-7.8.6-MUST-1
#[test]
fn f18_merge_existant_sans_insert_ne_bouge_pas() {
    let mut a = regles(&[10, 20, 30]);
    texte(&mut a, &format!("{}/action", r(10)), "accepter");
    let e = Ed::nouveau()
        .n(&r(10), None, None, None)
        .n(
            &format!("{}/action", r(10)),
            None,
            Some(Valeur::Enumeration("refuser".to_owned())),
            None,
        )
        .e;
    ok(&mut a, &e, fusion());
    assert_eq!(ordre(&a, RACINE, "regle"), liste(&["10", "20", "30"]));
    assert_eq!(
        valeur_de(&a, &format!("{}/action", r(10))),
        Some(Valeur::Enumeration("refuser".to_owned()))
    );
    assert_eq!(a.taille(), 8);
}

// exigence: RFC7950-15.7-MUST-1
#[test]
fn f19_insert_reference_absente() {
    let mut a = regles(&[10, 20]);
    let e = Ed::nouveau()
        .n(&r(15), None, None, ins(Position::Avant(cles(99))))
        .e;
    let err = rejet(&mut a, &e, fusion());
    assert_eq!(err.etiquette_netconf(), "bad-attribute");
    assert_eq!(err.etiquette_application(), Some("missing-instance"));
    match err {
        ErreurDonnees::InstanceManquante { chemin, reference } => {
            assert_eq!(chemin, p(&r(15)));
            assert!(reference.contains("99"));
        }
        autre => panic!("InstanceManquante attendue, obtenu {autre:?}"),
    }
    assert!(a.obtenir(&p(&r(15))).is_none());
}

// exigence: RFC7950-7.8.6-MUST-1
#[test]
fn f20_insert_liste_systeme() {
    // Édition construite à la main : `Edition::ajouter` refuse déjà cet attribut.
    let mut a = vide();
    texte(&mut a, &mtu_de("a"), "1400");
    let entree = nd(
        &i("a"),
        None,
        None,
        ins(Position::Premier),
        vec![nd(
            &format!("{}/nom", i("a")),
            chaine("a"),
            None,
            None,
            Vec::new(),
        )],
    );
    let e = Edition {
        schema: ctx(),
        racines: vec![nd(RACINE, None, None, None, vec![entree])],
    };
    let err = rejet(&mut a, &e, fusion());
    assert_eq!(err.etiquette_netconf(), "unknown-attribute");
    match err {
        ErreurDonnees::AttributInconnu { chemin, attribut } => {
            assert_eq!(chemin, p(&i("a")));
            assert_eq!(attribut, "insert");
        }
        autre => panic!("AttributInconnu attendue, obtenu {autre:?}"),
    }
    // Liste de feuilles `ordered-by system` (`etiquettes`).
    let etiquette = format!("{}/etiquettes[.='x']", i("a"));
    let entree = nd(
        &i("a"),
        None,
        None,
        None,
        vec![
            nd(
                &format!("{}/nom", i("a")),
                chaine("a"),
                None,
                None,
                Vec::new(),
            ),
            nd(
                &etiquette,
                chaine("x"),
                None,
                ins(Position::Dernier),
                Vec::new(),
            ),
        ],
    );
    let e = Edition {
        schema: ctx(),
        racines: vec![nd(RACINE, None, None, None, vec![entree])],
    };
    let err = rejet(&mut a, &e, fusion());
    assert_eq!(err.etiquette_netconf(), "unknown-attribute");
    match err {
        ErreurDonnees::AttributInconnu { chemin, attribut } => {
            assert_eq!(chemin, p(&etiquette));
            assert_eq!(attribut, "insert");
        }
        autre => panic!("AttributInconnu attendue, obtenu {autre:?}"),
    }
}

// exigence: RFC7950-7.8.6-MUST-1
#[test]
fn f21_ordre_des_elements() {
    let mut a = regles(&[1]);
    let e = Ed::nouveau()
        .n(&r(3), None, None, ins(Position::Avant(cles(1))))
        .n(&r(2), None, None, ins(Position::Apres(cles(3))))
        .e;
    ok(&mut a, &e, fusion());
    assert_eq!(ordre(&a, RACINE, "regle"), liste(&["3", "2", "1"]));
    // Ordre inverse : au moment de traiter R(2), R(3) n'existe pas encore.
    let mut a = regles(&[1]);
    let e = Ed::nouveau()
        .n(&r(2), None, None, ins(Position::Apres(cles(3))))
        .n(&r(3), None, None, ins(Position::Avant(cles(1))))
        .e;
    let err = rejet(&mut a, &e, fusion());
    assert_eq!(err.etiquette_netconf(), "bad-attribute");
    match err {
        ErreurDonnees::InstanceManquante { chemin, .. } => assert_eq!(chemin, p(&r(2))),
        autre => panic!("InstanceManquante attendue, obtenu {autre:?}"),
    }
    assert_eq!(ordre(&a, RACINE, "regle"), liste(&["1"]));
}

// exigence: RFC7950-7.8.6-MUST-1
#[test]
fn f22_replace_liste_entiere() {
    let mut a = regles(&[1, 2]);
    texte(&mut a, &format!("{RACINE}/nom-hote"), "h");
    let e = Ed::nouveau()
        .n(RACINE, Some(GenreOperation::Remplacement), None, None)
        .n(&r(30), None, None, None)
        .n(&r(10), None, None, None)
        .n(&r(20), None, None, None)
        .e;
    ok(&mut a, &e, fusion());
    assert_eq!(ordre(&a, RACINE, "regle"), liste(&["30", "10", "20"]));
    egal(&a, &regles(&[30, 10, 20]));
    assert!(a.obtenir(&p(&format!("{RACINE}/nom-hote"))).is_none());
}

// exigence: BRIEF-TEST-3
#[test]
fn f23_atomicite() {
    let mut a = vide();
    texte(&mut a, &mtu_de("a"), "1400");
    let e = Ed::nouveau()
        .n(&format!("{RACINE}/nom-hote"), None, chaine("x"), None)
        .n(&mtu_de("c"), None, u16v(1600), None)
        .n(
            &mtu_de("a"),
            Some(GenreOperation::Creation),
            u16v(9000),
            None,
        )
        .e;
    let err = rejet(&mut a, &e, fusion());
    assert_eq!(err.etiquette_netconf(), "data-exists");
    assert!(a.obtenir(&p(&format!("{RACINE}/nom-hote"))).is_none());
    assert!(a.obtenir(&p(&i("c"))).is_none());
    assert_eq!(valeur_de(&a, &mtu_de("a")), u16v(1400));
}

// exigence: RFC7950-8.1-MUST-8
#[test]
fn f24_choix_bascule() {
    let mut a = vide();
    texte(&mut a, &format!("{}/vlan", i("a")), "10");
    let e = Ed::nouveau()
        .n(&format!("{}/vlans[.='20']", i("a")), None, u16v(20), None)
        .e;
    ok(&mut a, &e, fusion());
    let mut attendu = vide();
    texte(&mut attendu, &format!("{}/vlans[.='20']", i("a")), "20");
    egal(&a, &attendu);
    assert!(a.obtenir(&p(&format!("{}/vlan", i("a")))).is_none());
    // Dans l'autre sens : écrire `vlan` supprime les `vlans`.
    let mut b = vide();
    texte(&mut b, &format!("{}/vlans[.='20']", i("a")), "20");
    texte(&mut b, &format!("{}/vlans[.='30']", i("a")), "30");
    let e = Ed::nouveau()
        .n(&format!("{}/vlan", i("a")), None, u16v(5), None)
        .e;
    ok(&mut b, &e, fusion());
    let mut attendu = vide();
    texte(&mut attendu, &format!("{}/vlan", i("a")), "5");
    egal(&b, &attendu);
}

// exigence: BRIEF-TEST-3
#[test]
fn f25_conteneur_vide_disparait() {
    let mut a = vide();
    texte(&mut a, &format!("{RACINE}/nom-hote"), "h");
    let e = Ed::nouveau()
        .n(
            &format!("{RACINE}/nom-hote"),
            Some(GenreOperation::Effacement),
            None,
            None,
        )
        .e;
    ok(&mut a, &e, fusion());
    assert!(a.est_vide());
    assert!(a.obtenir(&p(RACINE)).is_none());
    // Conteneur avec présence : il reste vide.
    let seuil = format!("{}/surveillance/seuil", i("a"));
    let mut a = vide();
    texte(&mut a, &seuil, "5");
    let e = Ed::nouveau()
        .n(&seuil, Some(GenreOperation::Effacement), None, None)
        .e;
    ok(&mut a, &e, fusion());
    let mut attendu = vide();
    creer(&mut attendu, &format!("{}/surveillance", i("a")));
    egal(&a, &attendu);
    assert!(a.obtenir(&p(&format!("{}/surveillance", i("a")))).is_some());
    assert!(a.obtenir(&p(&seuil)).is_none());
}

// exigence: RFC6243-2.3.3-MUST-2, RFC6243-2.3.3-MUST-4
#[test]
fn f26_defaut_mode_explicite() {
    let chemin = mtu_de("a");
    let mut a = vide();
    a.definir_defaut(&p(&chemin), Valeur::Uint16(1500))
        .attendu();
    assert!(a.obtenir(&p(&chemin)).is_some_and(|v| v.est_defaut()));
    let e = Ed::nouveau()
        .n(&chemin, Some(GenreOperation::Creation), u16v(1500), None)
        .e;
    ok(&mut a, &e, fusion());
    assert!(a.obtenir(&p(&chemin)).is_some_and(|v| !v.est_defaut()));
    assert_eq!(valeur_de(&a, &chemin), u16v(1500));
    // Sur un arbre identique, `delete` d'un nœud marqué : il est absent.
    let mut b = vide();
    b.definir_defaut(&p(&chemin), Valeur::Uint16(1500))
        .attendu();
    let e = Ed::nouveau()
        .n(&chemin, Some(GenreOperation::Effacement), None, None)
        .e;
    let err = rejet(&mut b, &e, fusion());
    assert_eq!(err.etiquette_netconf(), "data-missing");
    match err {
        ErreurDonnees::DonneesManquantes { chemin: c } => assert_eq!(c, p(&chemin)),
        autre => panic!("DonneesManquantes attendue, obtenu {autre:?}"),
    }
    assert!(b.obtenir(&p(&chemin)).is_some_and(|v| v.est_defaut()));
}

// exigence: BRIEF-TEST-3
#[test]
fn f27_schema_different() {
    let mut a = vide();
    texte(&mut a, &mtu_de("a"), "1400");
    let mut e = Edition::nouvelle(ctx_sans_aug());
    e.ajouter(&p(&mtu_de("b")), None, u16v(1500), None)
        .attendu();
    let err = rejet(&mut a, &e, fusion());
    assert_eq!(err.etiquette_netconf(), "operation-failed");
    match err {
        ErreurDonnees::SchemaDifferent { attendu, trouve } => {
            assert_eq!(attendu, a.empreinte_schema());
            assert_eq!(trouve, e.empreinte_schema());
            assert_ne!(attendu, trouve);
        }
        autre => panic!("SchemaDifferent attendue, obtenu {autre:?}"),
    }
    // Édition vide du même schéma : rien ne change.
    let avant = a.clone();
    ok(&mut a, &Edition::nouvelle(ctx()), fusion());
    egal(&a, &avant);
}

// exigence: BRIEF-TEST-3
#[test]
fn f28_suppression_feuille_avec_valeur() {
    let mut a = vide();
    texte(&mut a, &mtu_de("a"), "1400");
    // `delete` avec une autre valeur : la donnée visée n'existe pas.
    let e = Ed::nouveau()
        .n(
            &mtu_de("a"),
            Some(GenreOperation::Effacement),
            u16v(9000),
            None,
        )
        .e;
    let err = rejet(&mut a, &e, fusion());
    assert_eq!(err.etiquette_netconf(), "data-missing");
    // `remove` avec une autre valeur : rien, sans erreur.
    let avant = a.clone();
    let e = Ed::nouveau()
        .n(
            &mtu_de("a"),
            Some(GenreOperation::Retrait),
            u16v(9000),
            None,
        )
        .e;
    ok(&mut a, &e, fusion());
    egal(&a, &avant);
    // Même valeur : suppression normale.
    let e = Ed::nouveau()
        .n(
            &mtu_de("a"),
            Some(GenreOperation::Effacement),
            u16v(1400),
            None,
        )
        .e;
    ok(&mut a, &e, fusion());
    let mut attendu = vide();
    creer(&mut attendu, &i("a"));
    egal(&a, &attendu);
}

// exigence: RFC7950-7.8.6-MUST-1
#[test]
fn f29_replace_entree_utilisateur_garde_sa_place() {
    let mut a = regles(&[1, 2, 3]);
    texte(&mut a, &format!("{}/action", r(2)), "refuser");
    let e = Ed::nouveau()
        .n(&r(2), Some(GenreOperation::Remplacement), None, None)
        .n(&format!("{}/commentaire", r(2)), None, chaine("c"), None)
        .n(&r(9), Some(GenreOperation::Remplacement), None, None)
        .e;
    ok(&mut a, &e, fusion());
    assert_eq!(ordre(&a, RACINE, "regle"), liste(&["1", "2", "3", "9"]));
    assert!(a.obtenir(&p(&format!("{}/action", r(2)))).is_none());
    assert_eq!(valeur_de(&a, &format!("{}/commentaire", r(2))), chaine("c"));
}

// exigence: RFC7950-7.7.9-MUST-1
#[test]
fn f30_suppression_entree_liste_de_feuilles() {
    let mut a = groupes("a", &["x", "y"]);
    let e = Ed::nouveau()
        .n(
            &g("a", "x"),
            Some(GenreOperation::Effacement),
            chaine("x"),
            None,
        )
        .e;
    ok(&mut a, &e, fusion());
    assert_eq!(ordre(&a, &i("a"), "groupes"), liste(&["y"]));
    // Une entrée absente donne `data-missing`.
    let e = Ed::nouveau()
        .n(
            &g("a", "x"),
            Some(GenreOperation::Effacement),
            chaine("x"),
            None,
        )
        .e;
    let err = rejet(&mut a, &e, fusion());
    assert_eq!(err.etiquette_netconf(), "data-missing");
}
