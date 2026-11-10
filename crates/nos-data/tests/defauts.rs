//! Tests d'acceptation (WP115T) : valeurs par défaut et modes `with-defaults` de `nos_data::defauts`.
//!
//! Les propriétés (T21, T22, T23) sont dans `prop_validation.rs`. Les modules YANG sont inventés.
//! Notation : `i(n)` est le chemin `/t-donnees:racine/interface[nom='n']`.
//!
//! Le contenu d'un arbre est comparé sous forme d'ensemble de lignes (chemin, valeur canonique,
//! marque « défaut »), car l'ordre relatif de deux racines de modules différents n'est pas figé par le
//! contrat. L'ordre des défauts d'une liste de feuilles est vérifié à part.

use std::sync::{Arc, OnceLock};

use nos_data::arbre::ArbreDonnees;
use nos_data::chemin::CheminDonnees;
use nos_data::defauts::{
    CapaciteAvecDefauts, ModeDefauts, forme_complete, forme_explicite, forme_reduite,
    vue_recuperation,
};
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

const T_DEFAUTS: &str = r#"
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

fn reussi<T, E: std::fmt::Debug>(r: Result<T, E>, quoi: &str) -> T {
    match r {
        Ok(v) => v,
        Err(e) => panic!("{quoi} : {e:?}"),
    }
}

/// Contexte D : `t-donnees` + `t-defauts`.
fn ctx() -> Arc<ContexteYang> {
    static C: OnceLock<Arc<ContexteYang>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| {
        let b = reussi(
            ConstructeurContexte::nouveau().ajouter_module_texte(T_DONNEES, FormatSource::Yang),
            "module t-donnees",
        );
        let b = reussi(
            b.ajouter_module_texte(T_DEFAUTS, FormatSource::Yang),
            "module t-defauts",
        );
        Arc::new(reussi(b.compiler(), "compilation du schéma de test"))
    }))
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

const R: &str = "/t-donnees:racine";
const G: &str = "/t-defauts:reglages";

fn txt(a: &mut ArbreDonnees, chemin: &str, texte: &str) {
    reussi(a.definir_texte(&ch(chemin), texte), chemin);
}

fn cree(a: &mut ArbreDonnees, chemin: &str) {
    reussi(a.creer(&ch(chemin)), chemin);
}

/// (chemin, valeur canonique, marque « défaut »)
type Ligne = (String, Option<String>, bool);

fn ligne(chemin: &str, valeur: Option<&str>, marque: bool) -> Ligne {
    (chemin.to_owned(), valeur.map(str::to_owned), marque)
}

/// Contenu dans l'ordre du parcours.
fn contenu(a: &ArbreDonnees) -> Vec<Ligne> {
    a.parcourir()
        .map(|(c, v)| {
            (
                c.to_string(),
                v.valeur().map(Valeur::canonique),
                v.est_defaut(),
            )
        })
        .collect()
}

fn ensemble(a: &ArbreDonnees) -> Vec<Ligne> {
    trie(contenu(a))
}

fn trie(mut v: Vec<Ligne>) -> Vec<Ligne> {
    v.sort();
    v
}

/// Valeur canonique et marque d'un nœud, s'il existe.
fn feuille(a: &ArbreDonnees, chemin: &str) -> Option<(String, bool)> {
    a.obtenir(&ch(chemin)).map(|v| {
        (
            v.valeur().map(Valeur::canonique).unwrap_or_default(),
            v.est_defaut(),
        )
    })
}

/// Valeurs des entrées sous `prefixe` (chemin de la liste de feuilles), dans l'ordre du parcours.
fn entrees(a: &ArbreDonnees, prefixe: &str) -> Vec<(String, bool)> {
    a.parcourir()
        .filter(|(c, _)| c.to_string().starts_with(prefixe))
        .map(|(_, v)| {
            (
                v.valeur().map(Valeur::canonique).unwrap_or_default(),
                v.est_defaut(),
            )
        })
        .collect()
}

fn sans_marque(a: &ArbreDonnees) -> bool {
    a.parcourir().all(|(_, v)| !v.est_defaut())
}

/// Défauts globaux de D pour un arbre qui contient déjà `racine` et `reglages` (explicites ou créés).
fn base_defauts() -> Vec<Ligne> {
    vec![
        ligne(R, None, false),
        ligne("/t-donnees:racine/actif", Some("true"), true),
        ligne("/t-donnees:racine/serveurs[.='ntp1']", Some("ntp1"), true),
        ligne("/t-donnees:racine/serveurs[.='ntp2']", Some("ntp2"), true),
        ligne(G, None, false),
        ligne("/t-defauts:reglages/niveau", Some("1"), true),
        ligne("/t-defauts:reglages/allure", Some("lent"), true),
    ]
}

/// Entrée `a` de `interface` avec ses défauts (marqués) : mtu, etat, vlan.
fn entree_a_avec_defauts() -> Vec<Ligne> {
    let p = i("a");
    vec![
        ligne(&p, None, false),
        ligne(&format!("{p}/nom"), Some("a"), false),
        ligne(&format!("{p}/mtu"), Some("1500"), true),
        ligne(&format!("{p}/etat"), Some("active"), true),
        ligne(&format!("{p}/vlan"), Some("1"), true),
    ]
}

fn plus(mut base: Vec<Ligne>, extra: Vec<Ligne>) -> Vec<Ligne> {
    base.extend(extra);
    trie(base)
}

// Arbres d'entrée de T02 à T11 -------------------------------------------------------------------

fn t02() -> ArbreDonnees {
    let mut a = arbre();
    cree(&mut a, &i("a"));
    a
}

fn t03() -> ArbreDonnees {
    let mut a = t02();
    cree(&mut a, &format!("{}/surveillance", i("a")));
    cree(&mut a, &format!("{G}/journal"));
    a
}

fn t04_vlans() -> ArbreDonnees {
    let mut a = t02();
    cree(&mut a, &format!("{}/vlans[.='20']", i("a")));
    a
}

fn t04_trace() -> ArbreDonnees {
    let mut a = arbre();
    txt(&mut a, &format!("{G}/trace"), "true");
    a
}

fn t05() -> ArbreDonnees {
    let mut a = arbre();
    txt(&mut a, &format!("{G}/allure-imposee"), "rapide");
    a
}

fn t06() -> ArbreDonnees {
    let mut a = arbre();
    cree(&mut a, &format!("{R}/serveurs[.='ntp9']"));
    a
}

fn t07() -> ArbreDonnees {
    let mut a = arbre();
    txt(&mut a, &format!("{}/mtu", i("a")), "1500");
    txt(&mut a, &format!("{}/mtu", i("b")), "9000");
    cree(&mut a, &i("c"));
    a
}

fn t08() -> ArbreDonnees {
    let mut a = arbre();
    txt(&mut a, &format!("{R}/actif"), "true");
    txt(&mut a, &format!("{}/mtu", i("a")), "1500");
    txt(&mut a, &format!("{}/mtu", i("b")), "9000");
    cree(&mut a, &format!("{R}/serveurs[.='ntp1']"));
    cree(&mut a, &format!("{R}/serveurs[.='ntp2']"));
    a
}

fn t09() -> ArbreDonnees {
    let mut a = arbre();
    cree(&mut a, &format!("{R}/serveurs[.='ntp2']"));
    cree(&mut a, &format!("{R}/serveurs[.='ntp1']"));
    a
}

fn t10_racine() -> ArbreDonnees {
    let mut a = arbre();
    txt(&mut a, &format!("{R}/actif"), "true");
    a
}

fn t10_presence() -> ArbreDonnees {
    let mut a = arbre();
    txt(&mut a, &format!("{}/surveillance/periode", i("a")), "30");
    a
}

fn t11_profondeur() -> ArbreDonnees {
    let mut a = arbre();
    txt(&mut a, &format!("{G}/profondeur"), "5");
    a
}

fn t11_profondeur_trace() -> ArbreDonnees {
    let mut a = arbre();
    txt(&mut a, &format!("{G}/profondeur"), "5");
    txt(&mut a, &format!("{G}/trace"), "true");
    a
}

fn tous() -> Vec<(&'static str, ArbreDonnees)> {
    vec![
        ("vide", arbre()),
        ("t02", t02()),
        ("t03", t03()),
        ("t04_vlans", t04_vlans()),
        ("t04_trace", t04_trace()),
        ("t05", t05()),
        ("t06", t06()),
        ("t07", t07()),
        ("t08", t08()),
        ("t09", t09()),
        ("t10_racine", t10_racine()),
        ("t10_presence", t10_presence()),
        ("t11_profondeur", t11_profondeur()),
        ("t11_profondeur_trace", t11_profondeur_trace()),
    ]
}

// T01
// exigence: RFC7950-7.6.1-MUST-1, RFC7950-7.6.1-MUST-2, RFC7950-7.7.2-MUST-1
#[test]
fn t01_complete_arbre_vide() {
    let c = forme_complete(&arbre());
    assert_eq!(ensemble(&c), trie(base_defauts()));
    assert_eq!(c.taille(), 7);
    // Les défauts d'une liste de feuilles suivent l'ordre des énoncés `default`.
    assert_eq!(
        entrees(&c, "/t-donnees:racine/serveurs"),
        vec![("ntp1".to_owned(), true), ("ntp2".to_owned(), true)]
    );
}

// T02
// exigence: RFC7950-7.3.4-MUST-1, RFC7950-7.6.1-MUST-2, RFC7950-7.6.1-MUST-3
#[test]
fn t02_complete_entree_de_liste() {
    let c = forme_complete(&t02());
    assert_eq!(ensemble(&c), plus(base_defauts(), entree_a_avec_defauts()));
    assert_eq!(c.taille(), 12);
    // Conteneur avec présence absent : pas de `periode`.
    assert!(
        c.obtenir(&ch(&format!("{}/surveillance", i("a"))))
            .is_none()
    );
    assert!(
        c.obtenir(&ch(&format!("{}/surveillance/periode", i("a"))))
            .is_none()
    );
}

// T03
// exigence: RFC7950-7.6.1-MUST-3
#[test]
fn t03_complete_sous_presence() {
    let c = forme_complete(&t03());
    let p = i("a");
    assert_eq!(
        feuille(&c, &format!("{p}/surveillance/periode")),
        Some(("30".to_owned(), true))
    );
    assert_eq!(
        feuille(&c, &format!("{G}/journal/taille")),
        Some(("1024".to_owned(), true))
    );
    let v = c.obtenir(&ch(&format!("{p}/surveillance/periode")));
    assert_eq!(
        v.and_then(|v| v.valeur().cloned()),
        Some(Valeur::Uint16(30))
    );
    let v = c.obtenir(&ch(&format!("{G}/journal/taille")));
    assert_eq!(
        v.and_then(|v| v.valeur().cloned()),
        Some(Valeur::Uint32(1024))
    );
    let attendu = plus(base_defauts(), {
        let mut e = entree_a_avec_defauts();
        e.push(ligne(&format!("{p}/surveillance"), None, false));
        e.push(ligne(
            &format!("{p}/surveillance/periode"),
            Some("30"),
            true,
        ));
        e.push(ligne(&format!("{G}/journal"), None, false));
        e.push(ligne(&format!("{G}/journal/taille"), Some("1024"), true));
        e
    });
    assert_eq!(ensemble(&c), attendu);
}

// T04
// exigence: RFC7950-7.6.1-MUST-2
#[test]
fn t04_complete_cas_non_defaut() {
    // Cas `tronc` présent : pas de `vlan`.
    let c = forme_complete(&t04_vlans());
    assert!(c.obtenir(&ch(&format!("{}/vlan", i("a")))).is_none());
    assert_eq!(
        feuille(&c, &format!("{}/vlans[.='20']", i("a"))),
        Some(("20".to_owned(), false))
    );
    assert_eq!(
        feuille(&c, &format!("{}/mtu", i("a"))),
        Some(("1500".to_owned(), true))
    );

    // Cas `avance` présent (par `trace`) : `profondeur` ajouté, `niveau` non.
    let c = forme_complete(&t04_trace());
    assert_eq!(
        feuille(&c, &format!("{G}/profondeur")),
        Some(("5".to_owned(), true))
    );
    assert!(c.obtenir(&ch(&format!("{G}/niveau"))).is_none());
    assert_eq!(
        feuille(&c, &format!("{G}/trace")),
        Some(("true".to_owned(), false))
    );
}

// T05
// exigence: RFC7950-7.6.1-MUST-4
#[test]
fn t05_complete_obligatoire_sans_defaut() {
    // `allure-imposee` n'est jamais ajoutée ; `allure` l'est (défaut du typedef).
    let c = forme_complete(&arbre());
    assert!(c.obtenir(&ch(&format!("{G}/allure-imposee"))).is_none());
    assert_eq!(
        feuille(&c, &format!("{G}/allure")),
        Some(("lent".to_owned(), true))
    );

    // Écrite par le client, elle reste telle quelle et sans marque.
    let c = forme_complete(&t05());
    assert_eq!(
        feuille(&c, &format!("{G}/allure-imposee")),
        Some(("rapide".to_owned(), false))
    );
    assert_eq!(
        feuille(&c, &format!("{G}/allure")),
        Some(("lent".to_owned(), true))
    );
}

// T06
// exigence: RFC7950-7.7.2-MUST-1
#[test]
fn t06_complete_liste_feuilles_non_vide() {
    let c = forme_complete(&t06());
    assert_eq!(
        entrees(&c, "/t-donnees:racine/serveurs"),
        vec![("ntp9".to_owned(), false)]
    );
    assert!(c.obtenir(&ch(&format!("{R}/serveurs[.='ntp1']"))).is_none());
    // Les autres défauts sont tout de même ajoutés.
    assert_eq!(
        feuille(&c, &format!("{R}/actif")),
        Some(("true".to_owned(), true))
    );
}

// T07
// exigence: RFC7950-7.6.1-MUST-4
#[test]
fn t07_complete_garde_l_explicite() {
    let c = forme_complete(&t07());
    assert_eq!(
        feuille(&c, &format!("{}/mtu", i("a"))),
        Some(("1500".to_owned(), false))
    );
    assert_eq!(
        feuille(&c, &format!("{}/mtu", i("b"))),
        Some(("9000".to_owned(), false))
    );
    // Une entrée sans `mtu` reçoit le défaut marqué.
    assert_eq!(
        feuille(&c, &format!("{}/mtu", i("c"))),
        Some(("1500".to_owned(), true))
    );
}

// T08
// exigence: RFC6243-2.2-MUST-1, RFC6243-2.2.1-MUST-1
#[test]
fn t08_reduite_retire_valeurs_defaut() {
    let r = forme_reduite(&t08());
    let attendu = trie(vec![
        ligne(R, None, false),
        ligne(&i("a"), None, false),
        ligne(&format!("{}/nom", i("a")), Some("a"), false),
        ligne(&i("b"), None, false),
        ligne(&format!("{}/nom", i("b")), Some("b"), false),
        ligne(&format!("{}/mtu", i("b")), Some("9000"), false),
    ]);
    assert_eq!(ensemble(&r), attendu);
}

// T09
// exigence: RFC6243-2.2.1-MUST-1
#[test]
fn t09_reduite_ordre_utilisateur_compte() {
    let r = forme_reduite(&t09());
    assert_eq!(
        entrees(&r, "/t-donnees:racine/serveurs"),
        vec![("ntp2".to_owned(), false), ("ntp1".to_owned(), false)]
    );
    assert!(r == t09());
}

// T10
// exigence: RFC6243-2.2-MUST-1
#[test]
fn t10_reduite_conteneurs() {
    // Conteneur sans présence devenu vide : il disparaît.
    let r = forme_reduite(&t10_racine());
    assert!(r.est_vide(), "contenu : {:?}", contenu(&r));

    // Conteneur avec présence : il reste, sans `periode`.
    let r = forme_reduite(&t10_presence());
    let p = format!("{}/surveillance", i("a"));
    assert!(r.obtenir(&ch(&p)).is_some());
    assert!(r.obtenir(&ch(&format!("{p}/periode"))).is_none());
    assert!(r.obtenir(&ch(&i("a"))).is_some());
}

// T11
// exigence: RFC7950-7.6.1-MUST-2
#[test]
fn t11_reduite_garde_le_cas() {
    // Cas `avance` (non par défaut) dont la seule feuille est à son défaut : gardée.
    let r = forme_reduite(&t11_profondeur());
    assert_eq!(
        feuille(&r, &format!("{G}/profondeur")),
        Some(("5".to_owned(), false))
    );

    // Avec un nœud non retirable dans le même cas : `profondeur` est retiré.
    let r = forme_reduite(&t11_profondeur_trace());
    assert!(r.obtenir(&ch(&format!("{G}/profondeur"))).is_none());
    assert_eq!(
        feuille(&r, &format!("{G}/trace")),
        Some(("true".to_owned(), false))
    );

    // Cas par défaut : ses feuilles à défaut sont toutes retirées.
    let mut a = arbre();
    txt(&mut a, &format!("{G}/niveau"), "1");
    txt(&mut a, &format!("{G}/allure"), "lent");
    let r = forme_reduite(&a);
    assert!(r.est_vide(), "contenu : {:?}", contenu(&r));
}

// T12
// exigence: RFC6243-3.3-MUST-2
#[test]
fn t12_explicite_retire_les_marques() {
    let a = t02();
    let e = forme_explicite(&forme_complete(&a));
    assert!(e == a, "contenu : {:?}", contenu(&e));
    assert!(sans_marque(&e));

    // Arbre vide : tout ce que `forme_complete` a ajouté disparaît, conteneurs compris.
    assert!(forme_explicite(&forme_complete(&arbre())).est_vide());

    // Une feuille explicite égale à son défaut est gardée.
    let b = t07();
    let e = forme_explicite(&forme_complete(&b));
    assert!(e == b);
    assert_eq!(
        feuille(&e, &format!("{}/mtu", i("a"))),
        Some(("1500".to_owned(), false))
    );
    assert!(forme_explicite(&b) == b);
}

// T13
// exigence: RFC6243-2.2-MUST-1
#[test]
fn t13_idempotence() {
    for (nom, a) in tous() {
        let c = forme_complete(&a);
        assert_eq!(
            contenu(&forme_complete(&c)),
            contenu(&c),
            "complète sur {nom}"
        );
        let r = forme_reduite(&a);
        assert_eq!(
            contenu(&forme_reduite(&r)),
            contenu(&r),
            "réduite sur {nom}"
        );
        let e = forme_explicite(&forme_complete(&a));
        assert_eq!(
            contenu(&forme_explicite(&e)),
            contenu(&e),
            "explicite sur {nom}"
        );
    }
}

// T14
// exigence: RFC6243-2.2.1-MUST-1, RFC6243-3.1-MUST-1
#[test]
fn t14_equivalences() {
    for (nom, a) in tous() {
        assert!(
            forme_reduite(&forme_complete(&a)) == forme_reduite(&a),
            "réduite(complète(A)) sur {nom}"
        );
        assert!(
            forme_complete(&forme_reduite(&a)) == forme_complete(&a),
            "complète(réduite(A)) sur {nom}"
        );
    }
}

/// Arbre mixte pour T15 à T18 : `mtu` écrit par le client à sa valeur par défaut.
fn mixte() -> ArbreDonnees {
    let mut a = arbre();
    txt(&mut a, &format!("{}/mtu", i("a")), "1500");
    txt(&mut a, &format!("{}/description", i("a")), "lien amont");
    a
}

// T15
// exigence: RFC6243-3.1-MUST-1
#[test]
fn t15_recuperation_report_all() {
    let a = mixte();
    let v = vue_recuperation(&a, ModeDefauts::RapporterTout);
    assert_eq!(contenu(&v), contenu(&forme_complete(&a)));
    assert!(v == forme_complete(&a));
    assert_eq!(
        feuille(&v, &format!("{R}/actif")),
        Some(("true".to_owned(), true))
    );
}

// T16
// exigence: RFC6243-3.2-MUST-1
#[test]
fn t16_recuperation_trim() {
    let a = mixte();
    let v = vue_recuperation(&a, ModeDefauts::Reduire);
    assert_eq!(contenu(&v), contenu(&forme_reduite(&a)));
    assert!(v.obtenir(&ch(&format!("{}/mtu", i("a")))).is_none());
    assert!(v.obtenir(&ch(&format!("{}/description", i("a")))).is_some());
}

// T17
// exigence: RFC6243-3.3-MUST-1, RFC6243-3.3-MUST-2
#[test]
fn t17_recuperation_explicit() {
    let a = mixte();
    let v = vue_recuperation(&a, ModeDefauts::Explicite);
    // Le `mtu` écrit par le client est gardé ; aucun défaut du serveur n'est ajouté.
    assert_eq!(
        feuille(&v, &format!("{}/mtu", i("a"))),
        Some(("1500".to_owned(), false))
    );
    assert!(v == a);
    assert_eq!(v.taille(), a.taille());

    // Les défauts du serveur (marqués) ne sont pas rapportés.
    let v = vue_recuperation(&forme_complete(&a), ModeDefauts::Explicite);
    assert!(v == a, "contenu : {:?}", contenu(&v));
    assert!(sans_marque(&v));
}

// T18
// exigence: RFC6243-3.4-MUST-1
#[test]
fn t18_recuperation_report_all_tagged() {
    let a = mixte();
    let v = vue_recuperation(&a, ModeDefauts::RapporterToutMarque);
    assert_eq!(contenu(&v), contenu(&forme_complete(&a)));
    // Le nœud posé par le client n'est pas marqué ; les nœuds ajoutés le sont.
    assert_eq!(
        feuille(&v, &format!("{}/mtu", i("a"))),
        Some(("1500".to_owned(), false))
    );
    assert_eq!(
        feuille(&v, &format!("{}/etat", i("a"))),
        Some(("active".to_owned(), true))
    );
    assert_eq!(
        feuille(&v, &format!("{R}/actif")),
        Some(("true".to_owned(), true))
    );
    assert_eq!(
        feuille(&v, &format!("{}/description", i("a"))),
        Some(("lien amont".to_owned(), false))
    );
}

const URI: &str = "urn:ietf:params:netconf:capability:with-defaults:1.0";

fn analyser(uri: &str) -> Result<Option<CapaciteAvecDefauts>, ErreurDonnees> {
    CapaciteAvecDefauts::analyser(uri)
}

fn doit_etre_refusee(uri: &str) {
    match analyser(uri) {
        Err(ErreurDonnees::CapaciteInvalide { uri: recue, .. }) => {
            assert_eq!(recue, uri);
        }
        autre => panic!("{uri} : CapaciteInvalide attendue, obtenu {autre:?}"),
    }
}

// T19
// exigence: RFC6243-4.3-MUST-1
#[test]
fn t19_capacite_with_defaults() {
    let c = reussi(
        analyser(&format!(
            "{URI}?basic-mode=explicit&also-supported=report-all,report-all-tagged"
        )),
        "explicit",
    );
    assert_eq!(
        c,
        Some(CapaciteAvecDefauts {
            base: ModeDefauts::Explicite,
            aussi: vec![ModeDefauts::RapporterTout, ModeDefauts::RapporterToutMarque],
        })
    );
    let c = c.unwrap_or_else(|| panic!("capacité absente"));
    assert!(c.supporte(ModeDefauts::Explicite));
    assert!(c.supporte(ModeDefauts::RapporterToutMarque));
    assert!(!c.supporte(ModeDefauts::Reduire));

    let c = reussi(analyser(&format!("{URI}?basic-mode=trim")), "trim");
    assert_eq!(
        c,
        Some(CapaciteAvecDefauts {
            base: ModeDefauts::Reduire,
            aussi: vec![],
        })
    );

    // Paramètre `basic-mode` obligatoire, valeurs connues seulement.
    doit_etre_refusee(URI);
    doit_etre_refusee(&format!("{URI}?also-supported=trim"));
    doit_etre_refusee(&format!("{URI}?basic-mode=autre"));
    doit_etre_refusee(&format!("{URI}?basic-mode=trim&also-supported=inconnu"));

    // Une autre capacité n'est pas concernée.
    assert_eq!(
        reussi(analyser("urn:ietf:params:netconf:base:1.1"), "base"),
        None
    );
}

// T19 (suite : règles de lecture du contrat)
// exigence: RFC6243-4.3-MUST-1
#[test]
fn t19b_capacite_regles_de_lecture() {
    // Espaces tolérés autour des virgules, doublons fusionnés, mode égal à la base ignoré.
    let c = reussi(
        analyser(&format!(
            "{URI}?basic-mode=trim&also-supported=trim, explicit ,report-all,explicit"
        )),
        "liste",
    );
    assert_eq!(
        c,
        Some(CapaciteAvecDefauts {
            base: ModeDefauts::Reduire,
            aussi: vec![ModeDefauts::Explicite, ModeDefauts::RapporterTout],
        })
    );

    // Paramètre inconnu ignoré.
    let c = reussi(
        analyser(&format!("{URI}?basic-mode=report-all&x=y")),
        "inconnu",
    );
    assert_eq!(
        c,
        Some(CapaciteAvecDefauts {
            base: ModeDefauts::RapporterTout,
            aussi: vec![],
        })
    );

    // Refus : `basic-mode` répété, `also-supported` répété, `report-all-tagged` comme base,
    // paramètre sans `=`.
    doit_etre_refusee(&format!("{URI}?basic-mode=trim&basic-mode=explicit"));
    doit_etre_refusee(&format!(
        "{URI}?basic-mode=trim&also-supported=explicit&also-supported=report-all"
    ));
    doit_etre_refusee(&format!("{URI}?basic-mode=report-all-tagged"));
    doit_etre_refusee(&format!("{URI}?basic-mode=trim&oups"));

    // Comparaison exacte de l'URI avant le `?`.
    assert_eq!(
        reussi(
            analyser("urn:ietf:params:netconf:capability:with-defaults:1.1?basic-mode=trim"),
            "autre version"
        ),
        None
    );
    assert_eq!(
        reussi(
            analyser("urn:ietf:params:netconf:capability:candidate:1.0"),
            "candidate"
        ),
        None
    );

    // L'erreur porte l'étiquette `invalid-value`.
    match analyser(URI) {
        Err(e) => assert_eq!(e.etiquette_netconf(), "invalid-value"),
        Ok(autre) => panic!("refus attendu, obtenu {autre:?}"),
    }
}

// T20
// exigence: NSO-DEVICE-DEFAUTS-03, NSO-DEVICE-DEFAUTS-04, RFC6243-2.1.1-MUST-1, RFC6243-2.2.1-MUST-1
#[test]
fn t20_pas_de_faux_ecart_trim() {
    // Copie gardée : `actif` écrit explicitement à sa valeur par défaut.
    let mut gardee = arbre();
    txt(&mut gardee, &format!("{R}/actif"), "true");
    txt(
        &mut gardee,
        &format!("{}/description", i("a")),
        "lien amont",
    );
    txt(&mut gardee, &format!("{}/mtu", i("a")), "1500");

    // Lue d'un équipement en mode `trim` : aucune valeur par défaut.
    let mut lue_trim = arbre();
    txt(
        &mut lue_trim,
        &format!("{}/description", i("a")),
        "lien amont",
    );

    // Lue d'un équipement en mode `report-all` : toutes les valeurs par défaut sont présentes.
    let mut lue_tout = arbre();
    txt(&mut lue_tout, &format!("{R}/actif"), "true");
    cree(&mut lue_tout, &format!("{R}/serveurs[.='ntp1']"));
    cree(&mut lue_tout, &format!("{R}/serveurs[.='ntp2']"));
    txt(
        &mut lue_tout,
        &format!("{}/description", i("a")),
        "lien amont",
    );
    txt(&mut lue_tout, &format!("{}/mtu", i("a")), "1500");
    txt(&mut lue_tout, &format!("{}/etat", i("a")), "active");
    txt(&mut lue_tout, &format!("{}/vlan", i("a")), "1");
    txt(&mut lue_tout, &format!("{G}/niveau"), "1");
    txt(&mut lue_tout, &format!("{G}/allure"), "lent");

    // Les copies brutes diffèrent (le faux écart que la réduction doit supprimer).
    assert!(gardee != lue_trim);
    assert!(gardee != lue_tout);
    assert!(forme_reduite(&gardee) == forme_reduite(&lue_trim));
    assert!(forme_reduite(&gardee) == forme_reduite(&lue_tout));
    assert!(forme_reduite(&lue_tout) == forme_reduite(&lue_trim));

    // Un vrai écart reste visible.
    let mut autre = arbre();
    txt(&mut autre, &format!("{}/description", i("a")), "lien amont");
    txt(&mut autre, &format!("{}/mtu", i("a")), "9000");
    assert!(forme_reduite(&gardee) != forme_reduite(&autre));
    assert!(forme_reduite(&lue_trim) != forme_reduite(&autre));
}
