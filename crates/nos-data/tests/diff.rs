//! Tests d'acceptation de `diff`, `appliquer`, `Difference::inverse`, `resume`, `chemins_touches` et
//! `en_edition` (WP114T, contrat WP102).
//!
//! Le module de test `t-donnees` / `t-aug` est inventé (même texte que WP112T). Notation :
//! `i(n)` = `/t-donnees:racine/interface[nom='n']`, `r(k)` = `/t-donnees:racine/regle[seq='k']`,
//! `g(n, v)` = `i(n)/groupes[.='v']`. Les tests qui attendent des changements comparent la liste
//! complète de `changements()` (chemins, genres, valeurs, positions, ordre).

use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use nos_data::arbre::{ArbreDonnees, Position};
use nos_data::chemin::{CheminDonnees, Predicat};
use nos_data::diff::{Changement, Difference, GenreChangement, ResumeDifference, appliquer, diff};
use nos_data::erreurs::ErreurDonnees;
use nos_data::fusion::{
    Edition, GenreOperation, Insertion, NoeudEdition, OperationParDefaut, Suppression,
    appliquer_edition,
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

fn desc_de(n: &str) -> String {
    format!("{}/description", i(n))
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

/// Arbre dont les feuilles sont données par (chemin, texte), dans l'ordre.
fn arb(items: &[(String, &str)]) -> ArbreDonnees {
    let mut a = vide();
    for (chemin, t) in items {
        texte(&mut a, chemin, t);
    }
    a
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

fn etiquettes(n: &str, vs: &[&str]) -> ArbreDonnees {
    let mut a = vide();
    creer(&mut a, &i(n));
    for v in vs {
        texte(&mut a, &format!("{}/etiquettes[.='{v}']", i(n)), v);
    }
    a
}

fn cles(k: u32) -> Predicat {
    Predicat::Cles(vec![("seq".to_owned(), k.to_string())])
}

fn pos_r(k: u32) -> Position {
    Position::Avant(cles(k))
}

fn pos_g(v: &str) -> Position {
    Position::Avant(Predicat::Valeur(v.to_owned()))
}

fn ins(position: Position) -> Option<Insertion> {
    Some(Insertion { position })
}

fn u16v(x: u16) -> Option<Valeur> {
    Some(Valeur::Uint16(x))
}

fn chaine(x: &str) -> Option<Valeur> {
    Some(Valeur::Chaine(x.to_owned()))
}

fn enumeration(x: &str) -> Valeur {
    Valeur::Enumeration(x.to_owned())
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

fn cle_i(n: &str) -> NoeudEdition {
    nd(&format!("{}/nom", i(n)), chaine(n), None, None, Vec::new())
}

fn cle_r(k: u32) -> NoeudEdition {
    nd(
        &format!("{}/seq", r(k)),
        Some(Valeur::Uint32(k)),
        None,
        None,
        Vec::new(),
    )
}

fn racine_edition(enfants: Vec<NoeudEdition>) -> Vec<NoeudEdition> {
    vec![nd(RACINE, None, None, None, enfants)]
}

// --- Construction des changements attendus ---

fn cree(b: &ArbreDonnees, chemin: &str, position: Option<Position>) -> Changement {
    Changement {
        chemin: p(chemin),
        genre: GenreChangement::Cree {
            contenu: b.sous_arbre(&p(chemin)).attendu(),
            position,
        },
    }
}

fn supprime(a: &ArbreDonnees, chemin: &str, ancienne_position: Option<Position>) -> Changement {
    Changement {
        chemin: p(chemin),
        genre: GenreChangement::Supprime {
            ancien: a.sous_arbre(&p(chemin)).attendu(),
            ancienne_position,
        },
    }
}

fn modifie(chemin: &str, avant: Valeur, apres: Valeur) -> Changement {
    Changement {
        chemin: p(chemin),
        genre: GenreChangement::ValeurModifiee { avant, apres },
    }
}

fn deplace(chemin: &str, avant: Position, apres: Position) -> Changement {
    Changement {
        chemin: p(chemin),
        genre: GenreChangement::Deplace { avant, apres },
    }
}

fn changements(a: &ArbreDonnees, b: &ArbreDonnees) -> Vec<Changement> {
    diff(a, b).attendu().changements().to_vec()
}

fn chemins(d: &Difference) -> Vec<CheminDonnees> {
    d.changements().iter().map(|c| c.chemin.clone()).collect()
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

fn egal(a: &ArbreDonnees, attendu: &ArbreDonnees) {
    assert_eq!(a, attendu);
    assert_eq!(a.taille(), attendu.taille());
}

// --- Situations (A, B) ---

fn s02() -> (ArbreDonnees, ArbreDonnees) {
    let a = arb(&[(desc_de("a"), "x")]);
    let mut b = a.clone();
    texte(&mut b, &mtu_de("a"), "1400");
    (a, b)
}

fn s04() -> (ArbreDonnees, ArbreDonnees) {
    (arb(&[(mtu_de("a"), "1400")]), arb(&[(mtu_de("a"), "9000")]))
}

fn s05() -> (ArbreDonnees, ArbreDonnees) {
    let a = arb(&[(mtu_de("a"), "1400")]);
    let mut b = a.clone();
    texte(&mut b, &mtu_de("c"), "1500");
    texte(&mut b, &desc_de("c"), "d");
    (a, b)
}

fn s09() -> (ArbreDonnees, ArbreDonnees) {
    (regles(&[1, 2, 3, 4, 5]), regles(&[1, 3, 4, 2, 5]))
}

fn s10a() -> (ArbreDonnees, ArbreDonnees) {
    (regles(&[1, 2, 3, 4]), regles(&[4, 3, 2, 1]))
}

fn s10b() -> (ArbreDonnees, ArbreDonnees) {
    (regles(&[1, 2, 3]), regles(&[3, 1, 2]))
}

fn s11() -> (ArbreDonnees, ArbreDonnees) {
    (regles(&[1, 2, 3]), regles(&[2, 3, 1]))
}

fn s12a() -> (ArbreDonnees, ArbreDonnees) {
    (
        groupes("a", &["x", "y", "z"]),
        groupes("a", &["z", "x", "y"]),
    )
}

fn s12b() -> (ArbreDonnees, ArbreDonnees) {
    (groupes("a", &["x", "y"]), groupes("a", &["x", "w", "y"]))
}

fn s13a() -> (ArbreDonnees, ArbreDonnees) {
    (regles(&[1, 3]), regles(&[1, 2, 3]))
}

fn s13b() -> (ArbreDonnees, ArbreDonnees) {
    (regles(&[1]), regles(&[1, 2]))
}

fn s14() -> (ArbreDonnees, ArbreDonnees) {
    (etiquettes("a", &["a", "b"]), etiquettes("a", &["b", "c"]))
}

fn s15a() -> (ArbreDonnees, ArbreDonnees) {
    let mut a = vide();
    creer(&mut a, &i("a"));
    let mut b = a.clone();
    creer(&mut b, &format!("{}/surveillance", i("a")));
    (a, b)
}

fn s15b() -> (ArbreDonnees, ArbreDonnees) {
    let mut a = vide();
    creer(&mut a, &i("a"));
    let mut b = a.clone();
    texte(&mut b, &format!("{}/surveillance/seuil", i("a")), "5");
    (a, b)
}

fn s16() -> (ArbreDonnees, ArbreDonnees) {
    (
        arb(&[(format!("{}/vlan", i("a")), "10")]),
        arb(&[
            (format!("{}/vlans[.='20']", i("a")), "20"),
            (format!("{}/vlans[.='30']", i("a")), "30"),
        ]),
    )
}

fn s17() -> (ArbreDonnees, ArbreDonnees) {
    let mut a = regles(&[1, 2, 3]);
    texte(&mut a, &format!("{RACINE}/nom-hote"), "alpha");
    texte(&mut a, &desc_de("a"), "d");
    texte(&mut a, &mtu_de("a"), "1400");
    texte(&mut a, &mtu_de("b"), "1500");
    let mut b = regles(&[2, 3, 1]);
    texte(&mut b, &format!("{RACINE}/nom-hote"), "beta");
    texte(&mut b, &desc_de("a"), "d");
    texte(&mut b, &mtu_de("a"), "9000");
    texte(&mut b, &format!("{}/t-aug:cout", i("a")), "7");
    texte(&mut b, &mtu_de("c"), "1600");
    (a, b)
}

/// Les situations de D02 à D17, dans les deux sens.
fn paires() -> Vec<(ArbreDonnees, ArbreDonnees)> {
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
    let inverses: Vec<(ArbreDonnees, ArbreDonnees)> =
        v.iter().map(|(a, b)| (b.clone(), a.clone())).collect();
    v.extend(inverses);
    v
}

/// Arbre avec trois interfaces, des listes de feuilles et des règles ; `inverse` change l'ordre
/// d'insertion des listes `ordered-by system`.
fn gros(inverse: bool) -> ArbreDonnees {
    let mut a = vide();
    let mut noms = ["a", "b", "c"];
    let mut etiq = ["x", "y"];
    if inverse {
        noms.reverse();
        etiq.reverse();
    }
    for n in noms {
        texte(&mut a, &mtu_de(n), "1400");
    }
    for e in etiq {
        texte(&mut a, &format!("{}/etiquettes[.='{e}']", i("b")), e);
    }
    for k in [3, 1, 2] {
        creer(&mut a, &r(k));
    }
    a
}

// exigence: BRIEF-TEST-3
#[test]
fn d01_identiques() {
    let a = gros(false);
    let d = diff(&a, &a).attendu();
    assert!(d.est_vide());
    assert!(d.changements().is_empty());
    let a2 = gros(true);
    assert_eq!(a, a2);
    let d = diff(&a, &a2).attendu();
    assert!(d.est_vide());
    assert!(d.changements().is_empty());
    assert!(diff(&vide(), &vide()).attendu().est_vide());
}

// exigence: BRIEF-TEST-3
#[test]
fn d02_feuille_creee() {
    let (a, b) = s02();
    assert_eq!(changements(&a, &b), vec![cree(&b, &mtu_de("a"), None)]);
}

// exigence: BRIEF-TEST-3
#[test]
fn d03_feuille_supprimee() {
    let (b, a) = s02();
    assert_eq!(changements(&a, &b), vec![supprime(&a, &mtu_de("a"), None)]);
    let c = changements(&a, &b);
    match &c[0].genre {
        GenreChangement::Supprime { ancien, .. } => {
            assert_eq!(ancien.vue().valeur(), Some(&Valeur::Uint16(1400)));
        }
        autre => panic!("Supprime attendu, obtenu {autre:?}"),
    }
}

// exigence: BRIEF-TEST-3
#[test]
fn d04_valeur_modifiee() {
    let (a, b) = s04();
    assert_eq!(
        changements(&a, &b),
        vec![modifie(
            &mtu_de("a"),
            Valeur::Uint16(1400),
            Valeur::Uint16(9000)
        )]
    );
}

// exigence: BRIEF-TEST-3
#[test]
fn d05_sous_arbre_cree_un_changement() {
    let (a, b) = s05();
    let c = changements(&a, &b);
    assert_eq!(c, vec![cree(&b, &i("c"), None)]);
    match &c[0].genre {
        GenreChangement::Cree { contenu, position } => {
            // entrée, clé, mtu, description
            assert_eq!(contenu.taille(), 4);
            assert_eq!(*position, None);
        }
        autre => panic!("Cree attendu, obtenu {autre:?}"),
    }
}

// exigence: BRIEF-TEST-3
#[test]
fn d06_sous_arbre_supprime_un_changement() {
    let (b, a) = s05();
    let c = changements(&a, &b);
    assert_eq!(c, vec![supprime(&a, &i("c"), None)]);
    match &c[0].genre {
        GenreChangement::Supprime {
            ancien,
            ancienne_position,
        } => {
            assert_eq!(ancien.taille(), 4);
            assert_eq!(*ancienne_position, None);
        }
        autre => panic!("Supprime attendu, obtenu {autre:?}"),
    }
}

// exigence: RFC7950-9.1-MUST-2
#[test]
fn d07_canonique_egal() {
    let a = arb(&[(mtu_de("a"), "+1400")]);
    let b = arb(&[(mtu_de("a"), "1400")]);
    assert_eq!(a, b);
    assert!(diff(&a, &b).attendu().est_vide());
    assert!(diff(&b, &a).attendu().est_vide());
}

// exigence: BRIEF-TEST-3
#[test]
fn d08_ordre_systeme_ignore() {
    let a = arb(&[
        (mtu_de("b"), "1500"),
        (mtu_de("a"), "1400"),
        (mtu_de("c"), "1600"),
    ]);
    let b = arb(&[
        (mtu_de("a"), "1400"),
        (mtu_de("b"), "1500"),
        (mtu_de("c"), "1600"),
    ]);
    assert_eq!(a, b);
    assert!(diff(&a, &b).attendu().changements().is_empty());
    assert!(diff(&b, &a).attendu().changements().is_empty());
}

// exigence: RFC7950-7.8.6-MUST-1
#[test]
fn d09_deplacement_unique() {
    let (a, b) = s09();
    assert_eq!(
        changements(&a, &b),
        vec![deplace(&r(2), pos_r(3), pos_r(5))]
    );
}

// exigence: RFC7950-7.8.6-MUST-1
#[test]
fn d10_deplacements_minimaux() {
    // Départage : la sous-suite commune {1} est la plus petite pour l'ordre de `Valeur`.
    let (a, b) = s10a();
    assert_eq!(
        changements(&a, &b),
        vec![
            deplace(&r(4), Position::Dernier, pos_r(3)),
            deplace(&r(3), pos_r(4), pos_r(2)),
            deplace(&r(2), pos_r(3), pos_r(1)),
        ]
    );
    let (a, b) = s10b();
    assert_eq!(
        changements(&a, &b),
        vec![deplace(&r(3), Position::Dernier, pos_r(1))]
    );
}

// exigence: RFC7950-7.8.6-MUST-1
#[test]
fn d11_deplacement_en_dernier() {
    let (a, b) = s11();
    assert_eq!(
        changements(&a, &b),
        vec![deplace(&r(1), pos_r(2), Position::Dernier)]
    );
}

// exigence: RFC7950-7.7.9-MUST-1
#[test]
fn d12_liste_feuilles_utilisateur() {
    let (a, b) = s12a();
    assert_eq!(
        changements(&a, &b),
        vec![deplace(&g("a", "z"), Position::Dernier, pos_g("x"))]
    );
    let (a, b) = s12b();
    assert_eq!(
        changements(&a, &b),
        vec![cree(&b, &g("a", "w"), Some(pos_g("y")))]
    );
}

// exigence: RFC7950-7.8.6-MUST-1
#[test]
fn d13_creation_dans_liste_utilisateur() {
    let (a, b) = s13a();
    assert_eq!(changements(&a, &b), vec![cree(&b, &r(2), Some(pos_r(3)))]);
    let (a, b) = s13b();
    assert_eq!(
        changements(&a, &b),
        vec![cree(&b, &r(2), Some(Position::Dernier))]
    );
}

// exigence: BRIEF-TEST-3
#[test]
fn d14_liste_feuilles_systeme() {
    let (a, b) = s14();
    let etiquette = |v: &str| format!("{}/etiquettes[.='{v}']", i("a"));
    assert_eq!(
        changements(&a, &b),
        vec![
            supprime(&a, &etiquette("a"), None),
            cree(&b, &etiquette("c"), None),
        ]
    );
}

// exigence: BRIEF-TEST-3
#[test]
fn d15_presence() {
    let surveillance = format!("{}/surveillance", i("a"));
    let (a, b) = s15a();
    let c = changements(&a, &b);
    assert_eq!(c, vec![cree(&b, &surveillance, None)]);
    match &c[0].genre {
        GenreChangement::Cree { contenu, .. } => assert_eq!(contenu.taille(), 1),
        autre => panic!("Cree attendu, obtenu {autre:?}"),
    }
    let (a, b) = s15b();
    let c = changements(&a, &b);
    assert_eq!(c, vec![cree(&b, &surveillance, None)]);
    match &c[0].genre {
        GenreChangement::Cree { contenu, .. } => {
            assert_eq!(contenu.taille(), 2);
            let noms: Vec<&str> = contenu.vue().enfants().iter().map(|e| e.nom()).collect();
            assert_eq!(noms, vec!["seuil"]);
        }
        autre => panic!("Cree attendu, obtenu {autre:?}"),
    }
}

// exigence: RFC7950-8.1-MUST-8
#[test]
fn d16_choix_bascule() {
    let (a, b) = s16();
    let vlans = |v: &str| format!("{}/vlans[.='{v}']", i("a"));
    // Ordre du schéma (`vlan` avant `vlans`), entrées de la liste système triées.
    assert_eq!(
        changements(&a, &b),
        vec![
            supprime(&a, &format!("{}/vlan", i("a")), None),
            cree(&b, &vlans("20"), None),
            cree(&b, &vlans("30"), None),
        ]
    );
    // Dans l'autre sens : mêmes changements, quel que soit leur ordre.
    let inverse = changements(&b, &a);
    assert_eq!(inverse.len(), 3);
    for attendu in [
        supprime(&b, &vlans("20"), None),
        supprime(&b, &vlans("30"), None),
        cree(&a, &format!("{}/vlan", i("a")), None),
    ] {
        assert!(inverse.contains(&attendu), "manque {attendu:?}");
    }
}

fn changements_d17(a: &ArbreDonnees, b: &ArbreDonnees) -> Vec<Changement> {
    vec![
        modifie(
            &format!("{RACINE}/nom-hote"),
            Valeur::Chaine("alpha".to_owned()),
            Valeur::Chaine("beta".to_owned()),
        ),
        modifie(&mtu_de("a"), Valeur::Uint16(1400), Valeur::Uint16(9000)),
        cree(b, &format!("{}/t-aug:cout", i("a")), None),
        supprime(a, &i("b"), None),
        cree(b, &i("c"), None),
        deplace(&r(1), pos_r(2), Position::Dernier),
    ]
}

// exigence: BRIEF-TEST-3
#[test]
fn d17_ordre_des_changements() {
    let (a, b) = s17();
    // Préfixe de l'union : `nom-hote`, puis les interfaces triées (a : ses feuilles dans l'ordre du
    // schéma, l'augment ensuite ; b supprimée ; c créée), puis les règles.
    assert_eq!(changements(&a, &b), changements_d17(&a, &b));
}

// exigence: BRIEF-SIG-1
#[test]
fn d18_inverse() {
    for (a, b) in paires() {
        let d = diff(&a, &b).attendu();
        let di = diff(&b, &a).attendu();
        assert_eq!(d.inverse(), di);
        assert_eq!(di.inverse(), d);
        assert_eq!(d.inverse().inverse(), d);
        let (rd, ri) = (d.resume(), di.resume());
        assert_eq!(rd.crees, ri.supprimes);
        assert_eq!(rd.supprimes, ri.crees);
        assert_eq!(rd.modifies, ri.modifies);
        assert_eq!(rd.deplaces, ri.deplaces);
    }
    // Les positions sont échangées, pas oubliées.
    let (a, b) = s09();
    let inverse = diff(&a, &b).attendu().inverse();
    assert_eq!(
        inverse.changements().to_vec(),
        vec![deplace(&r(2), pos_r(5), pos_r(3))]
    );
    let (a, b) = s13a();
    let inverse = diff(&a, &b).attendu().inverse();
    assert_eq!(
        inverse.changements().to_vec(),
        vec![supprime(&b, &r(2), Some(pos_r(3)))]
    );
}

// exigence: BRIEF-SIG-1
#[test]
fn d19_appliquer() {
    for (a, b) in paires() {
        let d = diff(&a, &b).attendu();
        let mut c = a.clone();
        appliquer(&mut c, &d).attendu();
        egal(&c, &b);
        assert_eq!(c, b);
    }
}

fn conflit(c: &mut ArbreDonnees, d: &Difference, chemin: &str) {
    let avant = c.clone();
    let err = match appliquer(c, d) {
        Ok(()) => panic!("un conflit était attendu"),
        Err(e) => e,
    };
    assert_eq!(err.etiquette_netconf(), "operation-failed");
    match err {
        ErreurDonnees::Conflit { chemin: ch, raison } => {
            assert_eq!(ch, p(chemin));
            assert!(!raison.is_empty());
        }
        autre => panic!("Conflit attendu, obtenu {autre:?}"),
    }
    egal(c, &avant);
}

// exigence: BRIEF-TEST-3
#[test]
fn d20_appliquer_conflit() {
    // La valeur `avant` diffère.
    let (a, b) = s04();
    let d = diff(&a, &b).attendu();
    let mut c = arb(&[(mtu_de("a"), "1500")]);
    conflit(&mut c, &d, &mtu_de("a"));
    // Le nœud à créer existe déjà.
    let a = arb(&[(mtu_de("a"), "1400")]);
    let mut b = a.clone();
    texte(&mut b, &mtu_de("c"), "1600");
    let d = diff(&a, &b).attendu();
    let mut c = a.clone();
    texte(&mut c, &mtu_de("c"), "1700");
    conflit(&mut c, &d, &i("c"));
    // Le nœud à supprimer manque.
    let a = arb(&[(mtu_de("a"), "1400"), (mtu_de("b"), "1500")]);
    let b = arb(&[(mtu_de("a"), "1400")]);
    let d = diff(&a, &b).attendu();
    let mut c = b.clone();
    conflit(&mut c, &d, &i("b"));
    // Le nœud à supprimer existe mais son contenu diffère.
    let mut c = arb(&[(mtu_de("a"), "1400"), (mtu_de("b"), "1450")]);
    conflit(&mut c, &d, &i("b"));
    assert_eq!(c.taille(), 7);
    assert!(c.obtenir(&p(&i("b"))).is_some());
}

fn edition_d17(suppression: Suppression) -> Vec<NoeudEdition> {
    let entree_a = nd(
        &i("a"),
        None,
        None,
        None,
        vec![
            cle_i("a"),
            nd(&mtu_de("a"), u16v(9000), None, None, Vec::new()),
            nd(
                &format!("{}/t-aug:cout", i("a")),
                Some(Valeur::Uint32(7)),
                None,
                None,
                Vec::new(),
            ),
        ],
    );
    let entree_b = nd(
        &i("b"),
        None,
        Some(GenreOperation::from(suppression)),
        None,
        vec![cle_i("b")],
    );
    let entree_c = nd(
        &i("c"),
        None,
        None,
        None,
        vec![
            cle_i("c"),
            nd(&mtu_de("c"), u16v(1600), None, None, Vec::new()),
        ],
    );
    let regle_1 = nd(&r(1), None, None, ins(Position::Dernier), vec![cle_r(1)]);
    racine_edition(vec![
        nd(
            &format!("{RACINE}/nom-hote"),
            chaine("beta"),
            None,
            None,
            Vec::new(),
        ),
        entree_a,
        entree_b,
        entree_c,
        regle_1,
    ])
}

// exigence: BRIEF-SIG-1
#[test]
fn d21_en_edition_forme() {
    let (a, b) = s17();
    let d = diff(&a, &b).attendu();
    let e = d.en_edition(Suppression::Delete);
    assert_eq!(e.racines, edition_d17(Suppression::Delete));
    let e = d.en_edition(Suppression::Remove);
    assert_eq!(e.racines, edition_d17(Suppression::Remove));
    // L'édition envoyée produit exactement B.
    for s in [Suppression::Delete, Suppression::Remove] {
        let mut c = a.clone();
        appliquer_edition(&mut c, &d.en_edition(s), OperationParDefaut::Fusion).attendu();
        egal(&c, &b);
    }
}

// exigence: RFC7950-7.8.6-MUST-1
#[test]
fn d22_en_edition_ordre_inverse() {
    let (a, b) = s10a();
    let d = diff(&a, &b).attendu();
    let e = d.en_edition(Suppression::Delete);
    let entree = |k: u32, suivant: u32| nd(&r(k), None, None, ins(pos_r(suivant)), vec![cle_r(k)]);
    // Ordre inverse de B (4, 3, 2, 1) : 2, 3, 4 ; chacune avant l'entrée qui la suit dans B.
    assert_eq!(
        e.racines,
        racine_edition(vec![entree(2, 1), entree(3, 2), entree(4, 3)])
    );
    let mut c = a.clone();
    appliquer_edition(&mut c, &e, OperationParDefaut::Fusion).attendu();
    egal(&c, &b);
    assert_eq!(ordre(&c, RACINE, "regle"), liste(&["4", "3", "2", "1"]));
    // Une entrée déplacée en dernier porte `last`.
    let (a, b) = s11();
    let e = diff(&a, &b).attendu().en_edition(Suppression::Delete);
    assert_eq!(
        e.racines,
        racine_edition(vec![nd(
            &r(1),
            None,
            None,
            ins(Position::Dernier),
            vec![cle_r(1)]
        )])
    );
}

// exigence: BRIEF-TEST-3
#[test]
fn d23_resume_et_chemins() {
    let (a, b) = s17();
    let d = diff(&a, &b).attendu();
    assert_eq!(
        d.resume(),
        ResumeDifference {
            crees: 2,
            supprimes: 1,
            modifies: 2,
            deplaces: 1,
        }
    );
    let ordre_changements = chemins(&d);
    let mut tri = ordre_changements.clone();
    tri.sort();
    tri.dedup();
    // Le test est discriminant : l'ordre des changements n'est pas l'ordre trié.
    assert_ne!(ordre_changements, tri);
    assert_eq!(d.chemins_touches(), tri);
    assert_eq!(d.chemins_touches().len(), 6);
    assert!(diff(&a, &a).attendu().chemins_touches().is_empty());
    assert_eq!(diff(&a, &a).attendu().resume(), ResumeDifference::default());
}

// exigence: BRIEF-TEST-3
#[test]
fn d24_defauts_marques_ignores() {
    let mut a = vide();
    a.definir_defaut(&p(&mtu_de("a")), Valeur::Uint16(1500))
        .attendu();
    let b = arb(&[(mtu_de("a"), "1500")]);
    assert_eq!(a, b);
    assert!(diff(&a, &b).attendu().changements().is_empty());
    assert!(diff(&b, &a).attendu().changements().is_empty());
    // Le nœud marqué existe pour `diff` : sa valeur change.
    let c = arb(&[(mtu_de("a"), "9000")]);
    assert_eq!(
        changements(&a, &c),
        vec![modifie(
            &mtu_de("a"),
            Valeur::Uint16(1500),
            Valeur::Uint16(9000)
        )]
    );
}

// exigence: BRIEF-TEST-3
#[test]
fn d25_schemas_differents() {
    let a = arb(&[(mtu_de("a"), "1400")]);
    let mut b = ArbreDonnees::nouveau(ctx_sans_aug());
    texte(&mut b, &mtu_de("a"), "1400");
    let err = match diff(&a, &b) {
        Ok(_) => panic!("SchemaDifferent attendu"),
        Err(e) => e,
    };
    assert_eq!(err.etiquette_netconf(), "operation-failed");
    match err {
        ErreurDonnees::SchemaDifferent { attendu, trouve } => {
            assert_eq!(attendu, a.empreinte_schema());
            assert_eq!(trouve, b.empreinte_schema());
            assert_ne!(attendu, trouve);
        }
        autre => panic!("SchemaDifferent attendu, obtenu {autre:?}"),
    }
    // `appliquer` compare l'empreinte de l'arbre et celle de la différence.
    let d = diff(&b, &b).attendu();
    let avant = a.clone();
    let mut c = a.clone();
    match appliquer(&mut c, &d) {
        Ok(()) => panic!("SchemaDifferent attendu"),
        Err(ErreurDonnees::SchemaDifferent { attendu, trouve }) => {
            assert_eq!(attendu, a.empreinte_schema());
            assert_eq!(trouve, d.empreinte_schema());
        }
        Err(autre) => panic!("SchemaDifferent attendu, obtenu {autre:?}"),
    }
    egal(&c, &avant);
}

// exigence: BRIEF-TEST-3
#[test]
fn d26_complexite() {
    // (a) 20 000 interfaces, une seule valeur change.
    let mut a = vide();
    for n in 0..20_000 {
        texte(&mut a, &mtu_de(&format!("i{n:05}")), "1400");
    }
    let mut b = a.clone();
    texte(&mut b, &mtu_de("i12345"), "9000");
    let debut = Instant::now();
    let d = diff(&a, &b).attendu();
    let duree = debut.elapsed();
    assert_eq!(
        d.changements().to_vec(),
        vec![modifie(
            &mtu_de("i12345"),
            Valeur::Uint16(1400),
            Valeur::Uint16(9000)
        )]
    );
    assert!(duree < Duration::from_secs(5), "diff trop lent : {duree:?}");
    // (b) liste `regle` de 10 000 entrées, la 5000e passe en dernier.
    let tous: Vec<u32> = (1..=10_000).collect();
    let mut deplace_b: Vec<u32> = tous.iter().copied().filter(|k| *k != 5000).collect();
    deplace_b.push(5000);
    let a = regles(&tous);
    let b = regles(&deplace_b);
    let debut = Instant::now();
    let d = diff(&a, &b).attendu();
    let duree = debut.elapsed();
    assert_eq!(
        d.changements().to_vec(),
        vec![deplace(&r(5000), pos_r(5001), Position::Dernier)]
    );
    assert!(duree < Duration::from_secs(5), "diff trop lent : {duree:?}");
}

// exigence: RFC7950-8.1-MUST-8
#[test]
fn d27_en_edition_choix_suppressions_d_abord() {
    let vlans = |v: u16| format!("{}/vlans[.='{v}']", i("a"));
    let vlan = format!("{}/vlan", i("a"));
    let entree = |enfants: Vec<NoeudEdition>| {
        let mut tous = vec![cle_i("a")];
        tous.extend(enfants);
        racine_edition(vec![nd(&i("a"), None, None, None, tous)])
    };
    // vlan 10 -> vlans 20, 30 : `delete` de `vlan`, puis les créations.
    let (a, b) = s16();
    let e = diff(&a, &b).attendu().en_edition(Suppression::Delete);
    assert_eq!(
        e.racines,
        entree(vec![
            nd(
                &vlan,
                None,
                Some(GenreOperation::Effacement),
                None,
                Vec::new()
            ),
            nd(&vlans(20), u16v(20), None, None, Vec::new()),
            nd(&vlans(30), u16v(30), None, None, Vec::new()),
        ])
    );
    let mut c = a.clone();
    appliquer_edition(&mut c, &e, OperationParDefaut::Fusion).attendu();
    egal(&c, &b);
    // vlans 20, 30 -> vlan 10 : les `delete` passent avant la création, malgré l'ordre du schéma.
    let e = diff(&b, &a).attendu().en_edition(Suppression::Delete);
    assert_eq!(
        e.racines,
        entree(vec![
            nd(
                &vlans(20),
                u16v(20),
                Some(GenreOperation::Effacement),
                None,
                Vec::new()
            ),
            nd(
                &vlans(30),
                u16v(30),
                Some(GenreOperation::Effacement),
                None,
                Vec::new()
            ),
            nd(&vlan, u16v(10), None, None, Vec::new()),
        ])
    );
    let mut c = b.clone();
    appliquer_edition(&mut c, &e, OperationParDefaut::Fusion).attendu();
    egal(&c, &a);
}

// exigence: BRIEF-SIG-1
#[test]
fn d28_edition_vide_pour_difference_vide() {
    let a = gros(false);
    let e = diff(&a, &a).attendu().en_edition(Suppression::Delete);
    assert!(e.est_vide());
    assert!(e.racines.is_empty());
}

fn contrat_a_b() -> (ArbreDonnees, ArbreDonnees) {
    let mut a = regles(&[1, 2, 3, 4]);
    let mut b = regles(&[3, 1, 5, 2]);
    for k in [1, 2, 3, 4] {
        texte(&mut a, &format!("{}/action", r(k)), "accepter");
    }
    for k in [2, 3, 5] {
        texte(&mut b, &format!("{}/action", r(k)), "accepter");
    }
    texte(&mut b, &format!("{}/action", r(1)), "refuser");
    (a, b)
}

// exigence: RFC7950-7.8.6-MUST-1
#[test]
fn d29_exemple_du_contrat() {
    let (a, b) = contrat_a_b();
    assert_eq!(
        changements(&a, &b),
        vec![
            deplace(&r(3), pos_r(4), pos_r(1)),
            supprime(&a, &r(4), Some(Position::Dernier)),
            modifie(
                &format!("{}/action", r(1)),
                enumeration("accepter"),
                enumeration("refuser")
            ),
            cree(&b, &r(5), Some(pos_r(2))),
        ]
    );
    let d = diff(&a, &b).attendu();
    assert_eq!(
        d.resume(),
        ResumeDifference {
            crees: 1,
            supprimes: 1,
            modifies: 1,
            deplaces: 1,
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
    let attendu = |suppression: Suppression| {
        racine_edition(vec![
            nd(
                &r(4),
                None,
                Some(GenreOperation::from(suppression)),
                None,
                vec![cle_r(4)],
            ),
            nd(
                &r(1),
                None,
                None,
                None,
                vec![cle_r(1), action(1, "refuser")],
            ),
            nd(
                &r(5),
                None,
                None,
                ins(pos_r(2)),
                vec![cle_r(5), action(5, "accepter")],
            ),
            nd(&r(3), None, None, ins(pos_r(1)), vec![cle_r(3)]),
        ])
    };
    for s in [Suppression::Delete, Suppression::Remove] {
        let e = d.en_edition(s);
        assert_eq!(e.racines, attendu(s));
        let mut c = a.clone();
        appliquer_edition(&mut c, &e, OperationParDefaut::Fusion).attendu();
        egal(&c, &b);
        assert_eq!(ordre(&c, RACINE, "regle"), liste(&["3", "1", "5", "2"]));
    }
    let mut c = a.clone();
    appliquer(&mut c, &d).attendu();
    egal(&c, &b);
}

// exigence: BRIEF-TEST-3
#[test]
fn d30_edition_est_une_edition_du_meme_schema() {
    let (a, b) = s17();
    let e: Edition = diff(&a, &b).attendu().en_edition(Suppression::Delete);
    assert_eq!(e.empreinte_schema(), a.empreinte_schema());
}

// exigence: RFC7950-7.8.6-MUST-1
#[test]
fn d31_departage_ensembles_de_plusieurs_entrees() {
    // Plus longues sous-suites communes : (1, 2) et (3, 4). L'ensemble {1, 2} est le plus petit :
    // 1 et 2 restent en place, 3 et 4 sont déplacées (dans l'ordre de B).
    let (a, b) = (regles(&[1, 2, 3, 4]), regles(&[3, 4, 1, 2]));
    assert_eq!(
        changements(&a, &b),
        vec![
            deplace(&r(3), pos_r(4), pos_r(4)),
            deplace(&r(4), Position::Dernier, pos_r(1)),
        ]
    );
    // Sens inverse : la règle est symétrique, {1, 2} reste en place, 3 et 4 sont déplacées.
    assert_eq!(
        changements(&b, &a),
        vec![
            deplace(&r(3), pos_r(4), pos_r(4)),
            deplace(&r(4), pos_r(1), Position::Dernier),
        ]
    );
}

// exigence: BRIEF-TEST-3
#[test]
fn d32_chemins_touches_tri_textuel() {
    let mut a = regles(&[9, 10]);
    let mut b = regles(&[9, 10]);
    for k in [9, 10] {
        texte(&mut a, &format!("{}/action", r(k)), "accepter");
        texte(&mut b, &format!("{}/action", r(k)), "refuser");
    }
    let d = diff(&a, &b).attendu();
    // Ordre des changements : celui de B (9 puis 10).
    assert_eq!(
        chemins(&d),
        vec![
            p(&format!("{}/action", r(9))),
            p(&format!("{}/action", r(10)))
        ]
    );
    // Tri textuel : `[seq='10']` avant `[seq='9']`.
    assert_eq!(
        d.chemins_touches(),
        vec![
            p("/t-donnees:racine/regle[seq='10']/action"),
            p("/t-donnees:racine/regle[seq='9']/action"),
        ]
    );
}
