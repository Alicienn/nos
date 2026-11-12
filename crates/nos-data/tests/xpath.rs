//! Tests d'acceptation (WP210T) : évaluation XPath 1.0 sur l'arbre de données (`nos_data::xpath`).
//!
//! Les propriétés sont dans `prop_xpath.rs`. Les modules YANG sont inventés et écrits ici : `ex-xp`
//! (préfixe `xp`, le module des interfaces) et `ex-yp` (préfixe `yp`, qui a lui aussi un conteneur
//! `interfaces` : il sert aux cas de préfixes et de noms sans préfixe).
//!
//! Écarts à la spec WP210T, tranchés en faveur du contrat WP201 (`WP201-contrat-j2-data.md`) :
//! - un nom sans préfixe appartient au module du **nœud courant** (`current()`), pas au module de la
//!   table `Prefixes` ;
//! - `deref()`, `enum-value()`, `bit-is-set()` sur un autre type : ensemble vide, `NaN`, `false` ;
//! - `name()` est `module:nom`, `local-name()` le nom, `namespace-uri()` l'espace de noms ;
//! - les axes `following` et `preceding` ont un sens dans l'arbre de données ; seuls `attribute` et
//!   `namespace` rendent l'ensemble vide ;
//! - l'arbre de `xpath_limite_ensemble` a 3 000 entrées (9 000 nœuds) et non 20 000 : la limite de
//!   100 est dépassée de la même façon et le test reste rapide en profil `dev`.
//!
//! Données de l'arbre standard (`arbre_standard`), entrées insérées dans le désordre :
//! `eth0` (mtu 1500, enabled true, kind ethernet, tags a et b, mode up, flags `a`, ref `eth1`,
//! cible `eth1`), `eth1` (mtu 9000, enabled false, kind gigabit, tag c, mode down, flags `a b`, ref
//! `zz`, cible `nope`) et `lo` (mtu 500). Ordre du document : `eth0`, `eth1`, `lo` (clés).

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use nos_data::arbre::ArbreDonnees;
use nos_data::chemin::CheminDonnees;
use nos_data::erreurs::{ErreurXPath, LimiteXPath};
use nos_data::xpath::{
    ContexteXPath, Expression, FonctionXPath, LimitesXPath, Prefixes, ValeurXPath,
};
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};

const EX_XP: &str = r#"
module ex-xp {
  yang-version 1.1; namespace "urn:example:xp"; prefix xp;
  identity lien;
  identity ethernet { base lien; }
  identity gigabit { base ethernet; }
  container interfaces {
    list interface {
      key name;
      leaf name { type string; }
      leaf mtu { type uint16; }
      leaf enabled { type boolean; }
      leaf kind { type identityref { base lien; } }
      leaf address { type string; }
      leaf desc { type string; }
      leaf ref { type leafref { path "/xp:interfaces/xp:interface/xp:name"; } }
      leaf-list tag { type string; }
      leaf mode { type enumeration { enum up { value 1; } enum down { value 2; } } }
      leaf flags { type bits { bit a { position 0; } bit b { position 1; } } }
      leaf cible { type instance-identifier { require-instance false; } }
      leaf vitesse { type union { type uint8; type enumeration { enum auto; } } }
      leaf bouclee { type empty; }
    }
  }
  container vide { leaf v { type string; } }
}
"#;

const EX_YP: &str = r#"
module ex-yp {
  yang-version 1.1; namespace "urn:example:yp"; prefix yp;
  import ex-xp { prefix xp; }
  identity rapide { base xp:gigabit; }
  container interfaces {
    leaf z { type string; }
    list interface { key name; leaf name { type string; } }
  }
}
"#;

fn reussi<T, E: std::fmt::Debug>(r: Result<T, E>, quoi: &str) -> T {
    match r {
        Ok(v) => v,
        Err(e) => panic!("{quoi} : {e:?}"),
    }
}

fn schema() -> Arc<ContexteYang> {
    static C: OnceLock<Arc<ContexteYang>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| {
        let mut b = ConstructeurContexte::nouveau();
        for m in [EX_XP, EX_YP] {
            b = reussi(
                b.ajouter_module_texte(m, FormatSource::Yang),
                "module de test",
            );
        }
        Arc::new(reussi(b.compiler(), "compilation du schéma de test"))
    }))
}

/// Chemin normalisé d'un chemin texte (`""` et `"/"` : la racine).
fn norm(a: &ArbreDonnees, texte: &str) -> CheminDonnees {
    if texte.is_empty() || texte == "/" {
        return CheminDonnees::racine();
    }
    let brut = reussi(CheminDonnees::analyser(texte), texte);
    reussi(brut.resoudre(a.schema()), texte).0
}

fn txt(a: &mut ArbreDonnees, chemin: &str, texte: &str) {
    reussi(a.definir_texte(&norm(a, chemin), texte), chemin);
}

fn cree(a: &mut ArbreDonnees, chemin: &str) {
    reussi(a.creer(&norm(a, chemin)), chemin);
}

/// Chemin texte normalisé de l'entrée `nom` de `interface`.
fn e(nom: &str) -> String {
    format!("/ex-xp:interfaces/interface[name='{nom}']")
}

fn remplir_entree(a: &mut ArbreDonnees, nom: &str) {
    let base = e(nom);
    match nom {
        "eth0" => {
            txt(a, &format!("{base}/mtu"), "1500");
            txt(a, &format!("{base}/enabled"), "true");
            txt(a, &format!("{base}/kind"), "ex-xp:ethernet");
            txt(a, &format!("{base}/address"), "10.0.0.1/24");
            txt(a, &format!("{base}/desc"), "café €uro");
            txt(a, &format!("{base}/ref"), "eth1");
            txt(a, &format!("{base}/tag[.='a']"), "a");
            txt(a, &format!("{base}/tag[.='b']"), "b");
            txt(a, &format!("{base}/mode"), "up");
            txt(a, &format!("{base}/flags"), "a");
            txt(a, &format!("{base}/cible"), &e("eth1"));
            txt(a, &format!("{base}/vitesse"), "auto");
            cree(a, &format!("{base}/bouclee"));
        }
        "eth1" => {
            txt(a, &format!("{base}/mtu"), "9000");
            txt(a, &format!("{base}/enabled"), "false");
            txt(a, &format!("{base}/kind"), "ex-xp:gigabit");
            txt(a, &format!("{base}/address"), "192.168.1.1/16");
            txt(a, &format!("{base}/ref"), "zz");
            txt(a, &format!("{base}/tag[.='c']"), "c");
            txt(a, &format!("{base}/mode"), "down");
            txt(a, &format!("{base}/flags"), "a b");
            txt(a, &format!("{base}/cible"), &e("nope"));
            txt(a, &format!("{base}/vitesse"), "100");
        }
        _ => {
            txt(a, &format!("{base}/mtu"), "500");
            txt(a, &format!("{base}/desc"), "boucle");
        }
    }
}

/// Arbre standard ; `ordre` est l'ordre d'insertion des trois entrées.
fn arbre_ordre(ordre: &[&str]) -> ArbreDonnees {
    let mut a = ArbreDonnees::nouveau(schema());
    for nom in ordre {
        remplir_entree(&mut a, nom);
    }
    txt(&mut a, "/ex-yp:interfaces/z", "zed");
    cree(&mut a, "/ex-yp:interfaces/interface[name='y1']");
    a
}

fn arbre_standard() -> ArbreDonnees {
    arbre_ordre(&["lo", "eth1", "eth0"])
}

fn prefixes() -> Prefixes {
    Prefixes::nouveau()
        .avec("xp", "ex-xp")
        .avec("yp", "ex-yp")
        .avec_module_courant("ex-xp")
}

fn analyser(texte: &str) -> Result<Expression, ErreurXPath> {
    Expression::analyser(texte, &prefixes())
}

/// Contexte dont le nœud courant est `au` (chemin texte ; `""` : la racine).
fn ctx<'a>(a: &'a ArbreDonnees, au: &str) -> ContexteXPath<'a> {
    ContexteXPath::nouveau(a, &norm(a, au))
}

fn evaluer(c: &ContexteXPath<'_>, texte: &str) -> Result<ValeurXPath, ErreurXPath> {
    analyser(texte)?.evaluer(c)
}

fn valeur(c: &ContexteXPath<'_>, texte: &str) -> ValeurXPath {
    reussi(evaluer(c, texte), texte)
}

/// Chemins (forme texte) de l'ensemble de nœuds rendu par `texte`.
fn noeuds(c: &ContexteXPath<'_>, texte: &str) -> Vec<String> {
    match valeur(c, texte) {
        ValeurXPath::Noeuds(n) => n.iter().map(ToString::to_string).collect(),
        autre => panic!("{texte} : ensemble de nœuds attendu, reçu {autre:?}"),
    }
}

fn chaine(c: &ContexteXPath<'_>, texte: &str) -> String {
    match valeur(c, texte) {
        ValeurXPath::Chaine(s) => s,
        autre => panic!("{texte} : chaîne attendue, reçu {autre:?}"),
    }
}

fn nombre(c: &ContexteXPath<'_>, texte: &str) -> f64 {
    match valeur(c, texte) {
        ValeurXPath::Nombre(n) => n,
        autre => panic!("{texte} : nombre attendu, reçu {autre:?}"),
    }
}

fn booleen(c: &ContexteXPath<'_>, texte: &str) -> bool {
    match valeur(c, texte) {
        ValeurXPath::Booleen(b) => b,
        autre => panic!("{texte} : booléen attendu, reçu {autre:?}"),
    }
}

/// L'erreur de l'analyse ou, à défaut, de l'évaluation de `texte`.
fn erreur(c: &ContexteXPath<'_>, texte: &str) -> ErreurXPath {
    match analyser(texte) {
        Err(e) => e,
        Ok(x) => match x.evaluer(c) {
            Err(e) => e,
            Ok(v) => panic!("{texte} : erreur attendue, reçu {v:?}"),
        },
    }
}

fn noms(liste: &[&str]) -> Vec<String> {
    liste.iter().map(|s| (*s).to_owned()).collect()
}

// exigence: RFC7950-6.4-MUST-1
#[test]
fn xpath_chemin_absolu_feuille() {
    let a = arbre_standard();
    let c = ctx(&a, "");
    let t = "/xp:interfaces/xp:interface[xp:name='eth0']/xp:mtu";
    assert_eq!(
        noeuds(&c, t),
        noms(&["/ex-xp:interfaces/interface[name='eth0']/mtu"])
    );
    assert_eq!(chaine(&c, &format!("string({t})")), "1500");
    assert_eq!(nombre(&c, &format!("number({t})")), 1500.0);
    // La racine est le chemin vide.
    assert_eq!(noeuds(&c, "/"), noms(&["/"]));
}

// exigence: RFC7950-6.4-MUST-1
#[test]
fn xpath_chemin_relatif_parent() {
    let a = arbre_standard();
    let c = ctx(&a, &format!("{}/mtu", e("eth0")));
    assert_eq!(
        noeuds(&c, "../xp:name"),
        noms(&["/ex-xp:interfaces/interface[name='eth0']/name"])
    );
    assert_eq!(
        noeuds(&c, "../../xp:interface"),
        noms(&[
            "/ex-xp:interfaces/interface[name='eth0']",
            "/ex-xp:interfaces/interface[name='eth1']",
            "/ex-xp:interfaces/interface[name='lo']"
        ])
    );
    assert_eq!(
        noeuds(&c, "../../xp:interface[xp:name='lo']/xp:mtu"),
        noms(&["/ex-xp:interfaces/interface[name='lo']/mtu"])
    );
    assert_eq!(
        noeuds(&c, "."),
        noms(&["/ex-xp:interfaces/interface[name='eth0']/mtu"])
    );
}

// exigence: RFC7950-6.4-MUST-1
#[test]
fn xpath_predicat_cle_liste() {
    let a = arbre_standard();
    let c = ctx(&a, "/ex-xp:interfaces");
    assert_eq!(
        noeuds(&c, "interface[name='eth0']/mtu"),
        noms(&["/ex-xp:interfaces/interface[name='eth0']/mtu"])
    );
    assert_eq!(
        noeuds(&c, "interface[mtu>1000]"),
        noms(&[
            "/ex-xp:interfaces/interface[name='eth0']",
            "/ex-xp:interfaces/interface[name='eth1']"
        ])
    );
    assert_eq!(
        noeuds(&c, "interface[position()=2]"),
        noms(&["/ex-xp:interfaces/interface[name='eth1']"])
    );
    assert_eq!(
        noeuds(&c, "interface[last()]"),
        noms(&["/ex-xp:interfaces/interface[name='lo']"])
    );
    assert_eq!(
        noeuds(&c, "interface[3]"),
        noms(&["/ex-xp:interfaces/interface[name='lo']"])
    );
}

// exigence: RFC7950-6.4-MUST-1
#[test]
fn xpath_predicat_sans_correspondance() {
    let a = arbre_standard();
    let c = ctx(&a, "/ex-xp:interfaces");
    assert_eq!(
        valeur(&c, "interface[name='absente']/mtu"),
        ValeurXPath::Noeuds(Vec::new())
    );
    assert_eq!(
        valeur(&c, "interface[mtu>99999]"),
        ValeurXPath::Noeuds(Vec::new())
    );
    // Un nom absent du schéma ne trouve rien : ce n'est pas une erreur.
    assert_eq!(valeur(&c, "inexistant"), ValeurXPath::Noeuds(Vec::new()));
}

// exigence: RFC7950-6.4-SHOULD-1
#[test]
fn xpath_ordre_du_document_deterministe() {
    let attendu = noms(&[
        "/ex-xp:interfaces/interface[name='eth0']/name",
        "/ex-xp:interfaces/interface[name='eth1']/name",
        "/ex-xp:interfaces/interface[name='lo']/name",
    ]);
    for ordre in [
        ["lo", "eth1", "eth0"],
        ["eth1", "lo", "eth0"],
        ["eth0", "eth1", "lo"],
    ] {
        let a = arbre_ordre(&ordre);
        let c = ctx(&a, "");
        for _ in 0..10 {
            assert_eq!(
                noeuds(&c, "//xp:interface/xp:name"),
                attendu,
                "ordre {ordre:?}"
            );
        }
    }
}

// exigence: RFC7950-6.4-MUST-2
#[test]
fn xpath_prefixe_resolu_par_le_module_d_origine() {
    let a = arbre_standard();
    let c = ctx(&a, "");
    // Deux modules déclarent chacun le préfixe `p` pour des modules différents.
    let p1 = Prefixes::nouveau()
        .avec("p", "ex-xp")
        .avec_module_courant("ex-xp");
    let p2 = Prefixes::nouveau()
        .avec("p", "ex-yp")
        .avec_module_courant("ex-yp");
    let compte = "count(/p:interfaces/p:interface)";
    let z = "string(/p:interfaces/p:z)";
    let e1 = reussi(Expression::analyser(compte, &p1), compte);
    let e2 = reussi(Expression::analyser(compte, &p2), compte);
    assert_eq!(reussi(e1.evaluer(&c), compte), ValeurXPath::Nombre(3.0));
    assert_eq!(reussi(e2.evaluer(&c), compte), ValeurXPath::Nombre(1.0));
    let z1 = reussi(Expression::analyser(z, &p1), z);
    let z2 = reussi(Expression::analyser(z, &p2), z);
    assert_eq!(
        reussi(z1.evaluer(&c), z),
        ValeurXPath::Chaine(String::new())
    );
    assert_eq!(
        reussi(z2.evaluer(&c), z),
        ValeurXPath::Chaine("zed".to_owned())
    );
    // L'expression garde sa table.
    assert_eq!(e2.prefixes().module("p"), Some("ex-yp"));
    assert_eq!(e2.texte(), compte);
}

// exigence: RFC7950-6.4-MUST-2
#[test]
fn xpath_prefixe_inconnu_erreur() {
    let a = arbre_standard();
    let c = ctx(&a, "");
    // Préfixe absent de la table : erreur à l'analyse, qui nomme le préfixe.
    assert_eq!(
        analyser("/zz:interfaces").err(),
        Some(ErreurXPath::PrefixeInconnu {
            prefixe: "zz".to_owned()
        })
    );
    assert_eq!(
        analyser("count(/xp:interfaces/zz:interface)").err(),
        Some(ErreurXPath::PrefixeInconnu {
            prefixe: "zz".to_owned()
        })
    );
    // Préfixe de la table dont le module n'est pas dans le schéma : erreur à l'évaluation.
    let p = Prefixes::nouveau().avec("zz", "ex-absent");
    let x = reussi(
        Expression::analyser("/zz:interfaces", &p),
        "préfixe de la table",
    );
    assert!(matches!(
        x.evaluer(&c),
        Err(ErreurXPath::PrefixeInconnu { .. })
    ));
}

// exigence: NSO-TEMPLATE-FONCTION-01, NSO-TEMPLATE-SI-03
#[test]
fn xpath_conversions_xpath_1_0() {
    let a = arbre_standard();
    let c = ctx(&a, "");
    assert_eq!(chaine(&c, "string(/absent)"), "");
    assert!(nombre(&c, "number('abc')").is_nan());
    assert!(booleen(&c, "boolean(/xp:interfaces/xp:interface)"));
    assert_eq!(chaine(&c, "string(true())"), "true");
    assert_eq!(chaine(&c, "string(false())"), "false");
    assert_eq!(nombre(&c, "number(true())"), 1.0);
    assert_eq!(nombre(&c, "number(false())"), 0.0);
    assert!(!booleen(&c, "boolean('')"));
    assert!(!booleen(&c, "boolean(0)"));
    assert!(!booleen(&c, "boolean(0 div 0)"));
    assert!(!booleen(&c, "boolean(/xp:absente)"));
    assert!(booleen(&c, "boolean('false')"));
    assert!(booleen(&c, "boolean(-1)"));
    assert_eq!(nombre(&c, "number('  12 ')"), 12.0);
    assert_eq!(
        nombre(&c, "number(/xp:interfaces/xp:interface[1]/xp:mtu)"),
        1500.0
    );
    assert!(nombre(&c, "number(/xp:interfaces/xp:interface[1]/xp:enabled)").is_nan());
    assert_eq!(chaine(&c, "string(2)"), "2");
    assert_eq!(chaine(&c, "string(1.5)"), "1.5");
    assert_eq!(chaine(&c, "string(0 div 0)"), "NaN");
    assert_eq!(chaine(&c, "string(1 div 0)"), "Infinity");
    assert_eq!(chaine(&c, "string(-1 div 0)"), "-Infinity");
    // Les conversions de `ValeurXPath` sont celles des fonctions.
    assert_eq!(
        reussi(ValeurXPath::Nombre(2.0).en_chaine(&c), "en_chaine"),
        "2"
    );
    assert_eq!(
        reussi(ValeurXPath::Booleen(true).en_chaine(&c), "en_chaine"),
        "true"
    );
    assert_eq!(
        reussi(
            ValeurXPath::Chaine(" 12 ".to_owned()).en_nombre(&c),
            "en_nombre"
        ),
        12.0
    );
    assert!(
        reussi(
            ValeurXPath::Chaine("abc".to_owned()).en_nombre(&c),
            "en_nombre"
        )
        .is_nan()
    );
    assert_eq!(
        reussi(ValeurXPath::Booleen(true).en_nombre(&c), "en_nombre"),
        1.0
    );
    assert!(ValeurXPath::Chaine("a".to_owned()).en_booleen());
    assert!(!ValeurXPath::Chaine(String::new()).en_booleen());
    assert!(!ValeurXPath::Noeuds(Vec::new()).en_booleen());
    assert!(!ValeurXPath::Nombre(f64::NAN).en_booleen());
    assert!(!ValeurXPath::Nombre(0.0).en_booleen());
    assert!(ValeurXPath::Nombre(-2.0).en_booleen());
    assert!(!ValeurXPath::Booleen(false).en_booleen());
}

// exigence: NSO-TEMPLATE-SI-03
#[test]
fn xpath_comparaisons_ensembles() {
    let a = arbre_standard();
    let c = ctx(&a, "");
    // Sémantique existentielle : vrai si UN nœud convient.
    assert!(booleen(&c, "xp:interfaces/xp:interface/xp:mtu = 1500"));
    assert!(booleen(&c, "xp:interfaces/xp:interface/xp:mtu != 1500"));
    assert!(!booleen(&c, "xp:interfaces/xp:interface/xp:mtu = 123"));
    assert!(booleen(&c, "//xp:mtu > 8000"));
    assert!(booleen(&c, "//xp:mtu < 600"));
    assert!(!booleen(&c, "//xp:mtu > 9000"));
    // Deux ensembles : une paire suffit (`name` eth1 égale `ref` eth1).
    assert!(booleen(
        &c,
        "//xp:interface/xp:name = //xp:interface/xp:ref"
    ));
    assert!(booleen(&c, "//xp:interface/xp:ref = 'zz'"));
    assert!(booleen(&c, "//xp:interface/xp:ref != 'zz'"));
    assert!(!booleen(
        &c,
        "//xp:interface/xp:kind = //xp:interface/xp:name"
    ));
    // Ensemble vide : toute comparaison avec une chaîne ou un nombre est fausse, `!=` aussi.
    assert!(!booleen(&c, "//xp:absente = ''"));
    assert!(!booleen(&c, "//xp:absente != ''"));
    assert!(!booleen(&c, "//xp:absente = 0"));
    // Ensemble contre booléen : `boolean(ensemble)` est comparé.
    assert!(booleen(&c, "//xp:absente = false()"));
    assert!(booleen(&c, "//xp:mtu = true()"));
    // Chaîne et nombre : la valeur de la feuille est convertie.
    assert!(booleen(
        &c,
        "//xp:interface[xp:mtu = '1500']/xp:name = 'eth0'"
    ));
    assert!(booleen(&c, "1 = 1.0"));
    assert!(!booleen(&c, "'a' = 'b'"));
}

// Fonction XPath de YANG (RFC 7950 section 10) : aucun MUST extrait, test unitaire de la fonction.
// exigence: BRIEF-TEST-1
#[test]
fn xpath_current_dans_predicat() {
    let a = arbre_standard();
    // `current()` est le nœud de contexte de départ (la feuille `ref` d'eth0, valeur eth1), pas le
    // nœud du prédicat (sinon toutes les entrées conviendraient).
    let c = ctx(&a, &format!("{}/ref", e("eth0")));
    assert_eq!(
        noeuds(&c, "/xp:interfaces/xp:interface[xp:name=current()]"),
        noms(&["/ex-xp:interfaces/interface[name='eth1']"])
    );
    assert_eq!(chaine(&c, "string(current())"), "eth1");
    assert_eq!(
        noeuds(&c, "current()"),
        noms(&["/ex-xp:interfaces/interface[name='eth0']/ref"])
    );
    assert_eq!(chaine(&c, "string(current()/../xp:mtu)"), "1500");
    // Même dans un prédicat imbriqué.
    assert_eq!(
        noeuds(
            &c,
            "//xp:interface[xp:mtu > 100][xp:name = current()]/xp:mtu"
        ),
        noms(&["/ex-xp:interfaces/interface[name='eth1']/mtu"])
    );
}

// exigence: NSO-TEMPLATE-FONCTION-03
// Fonction XPath de YANG (RFC 7950 section 10) : aucun MUST extrait, test unitaire de la fonction.
// exigence: BRIEF-TEST-1
#[test]
fn xpath_deref_leafref() {
    let a = arbre_standard();
    let c = ctx(&a, &format!("{}/mtu", e("eth0")));
    assert_eq!(
        noeuds(&c, "deref(../xp:ref)"),
        noms(&["/ex-xp:interfaces/interface[name='eth1']/name"])
    );
    assert_eq!(
        noeuds(&c, "deref(../xp:ref)/../xp:mtu"),
        noms(&["/ex-xp:interfaces/interface[name='eth1']/mtu"])
    );
    assert_eq!(chaine(&c, "string(deref(../xp:ref)/../xp:mtu)"), "9000");
    // `instance-identifier` : le nœud désigné.
    assert_eq!(
        noeuds(&c, "deref(../xp:cible)"),
        noms(&["/ex-xp:interfaces/interface[name='eth1']"])
    );
    // Tout autre type : ensemble vide, pas une erreur (RFC 7950 §10.3.1).
    assert_eq!(
        valeur(&c, "deref(../xp:mtu)"),
        ValeurXPath::Noeuds(Vec::new())
    );
    assert_eq!(
        valeur(&c, "deref(../xp:name)"),
        ValeurXPath::Noeuds(Vec::new())
    );
    assert_eq!(
        valeur(&c, "deref(../xp:absente)"),
        ValeurXPath::Noeuds(Vec::new())
    );
}

// exigence: NSO-TEMPLATE-FONCTION-03
#[test]
fn xpath_deref_sans_cible() {
    let a = arbre_standard();
    let c = ctx(&a, &format!("{}/mtu", e("eth1")));
    // `ref` vaut `zz` : aucune entrée de ce nom.
    assert_eq!(
        valeur(&c, "deref(../xp:ref)"),
        ValeurXPath::Noeuds(Vec::new())
    );
    assert_eq!(
        valeur(&c, "deref(../xp:ref)/../xp:mtu"),
        ValeurXPath::Noeuds(Vec::new())
    );
    // `cible` désigne `nope`, absente.
    assert_eq!(
        valeur(&c, "deref(../xp:cible)"),
        ValeurXPath::Noeuds(Vec::new())
    );
    assert!(!booleen(&c, "boolean(deref(../xp:ref))"));
}

// exigence: NSO-TEMPLATE-FONCTION-02
#[test]
fn xpath_re_match() {
    let a = arbre_standard();
    let c = ctx(&a, &e("eth0"));
    assert!(booleen(&c, "re-match('eth0', 'eth[0-9]')"));
    assert!(!booleen(&c, "re-match('xeth0', 'eth[0-9]')"));
    // Ancrée aussi à la fin.
    assert!(!booleen(&c, "re-match('eth0x', 'eth[0-9]')"));
    assert!(booleen(&c, "re-match('abc', '.*')"));
    assert!(booleen(&c, "re-match('', '.*')"));
    assert!(booleen(&c, "re-match(xp:address, '[0-9.]+/[0-9]+')"));
    assert!(!booleen(&c, "re-match(xp:address, '[0-9]+')"));
    // Motif invalide.
    assert!(matches!(
        erreur(&c, "re-match('eth0', '[')"),
        ErreurXPath::Type { .. }
    ));
}

// Fonction XPath de YANG (RFC 7950 section 10) : aucun MUST extrait, test unitaire de la fonction.
// exigence: BRIEF-TEST-1
#[test]
fn xpath_derived_from() {
    let a = arbre_standard();
    let eth0 = ctx(&a, &e("eth0")); // kind = ethernet
    let eth1 = ctx(&a, &e("eth1")); // kind = gigabit
    assert!(booleen(&eth0, "derived-from(xp:kind, 'xp:lien')"));
    // L'identité elle-même n'est pas « dérivée » d'elle-même.
    assert!(!booleen(&eth0, "derived-from(xp:kind, 'xp:ethernet')"));
    assert!(booleen(
        &eth0,
        "derived-from-or-self(xp:kind, 'xp:ethernet')"
    ));
    assert!(!booleen(&eth0, "derived-from(xp:kind, 'xp:gigabit')"));
    // Dérivation sur deux niveaux.
    assert!(booleen(&eth1, "derived-from(xp:kind, 'xp:lien')"));
    assert!(booleen(&eth1, "derived-from(xp:kind, 'xp:ethernet')"));
    assert!(!booleen(&eth1, "derived-from(xp:kind, 'xp:gigabit')"));
    assert!(booleen(
        &eth1,
        "derived-from-or-self(xp:kind, 'xp:gigabit')"
    ));
    // `derived-from(ethernet, gigabit)` : faux (l'inverse n'est pas vrai).
    assert!(!booleen(
        &eth0,
        "derived-from-or-self(xp:kind, 'xp:gigabit')"
    ));
    // N'importe quel nœud de l'ensemble convient (RFC 7950 §10.4.1) : eth1 est le second.
    assert!(booleen(
        &eth0,
        "derived-from(../xp:interface/xp:kind, 'xp:ethernet')"
    ));
    // Ensemble vide, nœud d'un autre type.
    assert!(!booleen(&eth0, "derived-from(xp:absente, 'xp:lien')"));
    assert!(!booleen(&eth0, "derived-from(xp:mtu, 'xp:lien')"));
    // Identité sans préfixe : le module courant de la table.
    assert!(booleen(&eth1, "derived-from(xp:kind, 'lien')"));
    // Identité inconnue du schéma.
    assert!(matches!(
        erreur(&eth0, "derived-from(xp:kind, 'xp:inconnue')"),
        ErreurXPath::Type { .. }
    ));
}

// exigence: NSO-TEMPLATE-FONCTION-01
#[test]
fn xpath_enum_value_bit_is_set() {
    let a = arbre_standard();
    let eth0 = ctx(&a, &e("eth0"));
    let eth1 = ctx(&a, &e("eth1"));
    let lo = ctx(&a, &e("lo"));
    assert_eq!(nombre(&eth0, "enum-value(xp:mode)"), 1.0);
    assert_eq!(nombre(&eth1, "enum-value(xp:mode)"), 2.0);
    assert!(booleen(&eth0, "bit-is-set(xp:flags, 'a')"));
    assert!(!booleen(&eth0, "bit-is-set(xp:flags, 'b')"));
    assert!(booleen(&eth1, "bit-is-set(xp:flags, 'a')"));
    assert!(booleen(&eth1, "bit-is-set(xp:flags, 'b')"));
    // Autre type, ensemble vide : `NaN`, `false` (RFC 7950 §10.5.1, §10.6.1).
    assert!(nombre(&eth0, "enum-value(xp:mtu)").is_nan());
    assert!(nombre(&lo, "enum-value(xp:mode)").is_nan());
    assert!(nombre(&eth0, "enum-value(xp:absente)").is_nan());
    assert!(!booleen(&eth0, "bit-is-set(xp:mtu, 'a')"));
    assert!(!booleen(&lo, "bit-is-set(xp:flags, 'a')"));
    // Un bit inexistant n'est pas positionné.
    assert!(!booleen(&eth1, "bit-is-set(xp:flags, 'zz')"));
}

// exigence: NSO-TEMPLATE-VALEUR-02
#[test]
fn xpath_variable_fournie() {
    let a = arbre_standard();
    let c = ctx(&a, "").avec_variable("NOM", ValeurXPath::Chaine("eth0".to_owned()));
    assert_eq!(
        noeuds(&c, "/xp:interfaces/xp:interface[xp:name=$NOM]"),
        noms(&["/ex-xp:interfaces/interface[name='eth0']"])
    );
    let c = c.avec_variable("SEUIL", ValeurXPath::Nombre(1000.0));
    assert_eq!(nombre(&c, "count(//xp:interface[xp:mtu > $SEUIL])"), 2.0);
    assert_eq!(nombre(&c, "$SEUIL + 1"), 1001.0);
    // Une variable déjà définie est remplacée.
    let c = c.avec_variable("NOM", ValeurXPath::Chaine("lo".to_owned()));
    assert_eq!(
        noeuds(&c, "/xp:interfaces/xp:interface[xp:name=$NOM]"),
        noms(&["/ex-xp:interfaces/interface[name='lo']"])
    );
    assert_eq!(
        c.variable("NOM"),
        Some(&ValeurXPath::Chaine("lo".to_owned()))
    );
}

// exigence: NSO-TEMPLATE-VALEUR-02
#[test]
fn xpath_variable_absente() {
    let a = arbre_standard();
    let c = ctx(&a, "");
    assert_eq!(
        erreur(&c, "$INCONNUE"),
        ErreurXPath::VariableAbsente {
            nom: "INCONNUE".to_owned()
        }
    );
    assert_eq!(
        erreur(&c, "/xp:interfaces/xp:interface[xp:name=$NOM]"),
        ErreurXPath::VariableAbsente {
            nom: "NOM".to_owned()
        }
    );
}

// exigence: RFC7950-6.4-MUST-3
#[test]
fn xpath_fonction_inconnue_nomme_la_fonction() {
    let a = arbre_standard();
    let c = ctx(&a, "");
    // L'analyse ne contrôle pas les noms de fonctions (contrat WP201 § 2.2, règle 6).
    assert!(analyser("sort-by(//xp:name, 'x')").is_ok());
    assert_eq!(
        erreur(&c, "sort-by(//xp:name, 'x')"),
        ErreurXPath::FonctionInconnue {
            nom: "sort-by".to_owned()
        }
    );
    assert_eq!(
        erreur(&c, "1 + inexistante()"),
        ErreurXPath::FonctionInconnue {
            nom: "inexistante".to_owned()
        }
    );
}

// exigence: NSO-TEMPLATE-FONCTION-02
#[test]
fn xpath_fonctions_chaine() {
    let a = arbre_standard();
    let c = ctx(&a, &e("eth0"));
    assert_eq!(chaine(&c, "concat('a', 'b', 'c')"), "abc");
    assert_eq!(chaine(&c, "concat('é', '€')"), "é€");
    assert!(booleen(&c, "contains('abcdef', 'cd')"));
    assert!(!booleen(&c, "contains('abcdef', 'dc')"));
    assert!(booleen(&c, "contains('abc', '')"));
    assert!(booleen(&c, "starts-with('abc', 'ab')"));
    assert!(!booleen(&c, "starts-with('abc', 'bc')"));
    assert_eq!(chaine(&c, "substring('12345', 2, 3)"), "234");
    assert_eq!(chaine(&c, "substring('12345', 2)"), "2345");
    assert_eq!(chaine(&c, "substring('12345', 1.5, 2.6)"), "234");
    assert_eq!(chaine(&c, "substring('12345', 0, 3)"), "12");
    assert_eq!(chaine(&c, "substring('12345', 10)"), "");
    assert_eq!(chaine(&c, "substring-before(xp:address, '/')"), "10.0.0.1");
    assert_eq!(chaine(&c, "substring-after(xp:address, '/')"), "24");
    assert_eq!(chaine(&c, "substring-before('abc', 'x')"), "");
    assert_eq!(chaine(&c, "substring-after('abc', 'x')"), "");
    assert_eq!(chaine(&c, "normalize-space('  a   b ')"), "a b");
    assert_eq!(chaine(&c, "translate('bar', 'abc', 'ABC')"), "BAr");
    assert_eq!(chaine(&c, "translate('--aaa--', 'abc-', 'ABC')"), "AAA");
    assert_eq!(nombre(&c, "string-length('abc')"), 3.0);
    // Unicode : les positions sont comptées en caractères, pas en octets.
    assert_eq!(nombre(&c, "string-length('é€')"), 2.0);
    assert_eq!(nombre(&c, "string-length(xp:desc)"), 9.0);
    assert_eq!(chaine(&c, "substring('é€xyz', 2, 2)"), "€x");
    assert_eq!(chaine(&c, "substring('é€xyz', 1, 1)"), "é");
    assert_eq!(chaine(&c, "substring-before('é€/z', '/')"), "é€");
    assert_eq!(chaine(&c, "substring-after('é€/z', '€')"), "/z");
    assert_eq!(chaine(&c, "translate('é€', 'é€', 'eE')"), "eE");
    assert_eq!(chaine(&c, "normalize-space(xp:desc)"), "café €uro");
    // Sans argument : le nœud de contexte.
    assert_eq!(
        nombre(&ctx(&a, &format!("{}/name", e("eth0"))), "string-length()"),
        4.0
    );
    // Mauvais nombre d'arguments.
    assert!(matches!(
        erreur(&c, "concat('a')"),
        ErreurXPath::Type { .. }
    ));
    assert!(matches!(
        erreur(&c, "contains('a')"),
        ErreurXPath::Type { .. }
    ));
}

// exigence: NSO-TEMPLATE-FONCTION-03
// Fonction XPath de YANG (RFC 7950 section 10) : aucun MUST extrait, test unitaire de la fonction.
// exigence: BRIEF-TEST-1
#[test]
fn xpath_fonctions_ensemble() {
    let a = arbre_standard();
    let racine = ctx(&a, "");
    let c = ctx(&a, &format!("{}/mtu", e("eth0")));
    assert_eq!(nombre(&racine, "count(//xp:interface)"), 3.0);
    assert_eq!(nombre(&racine, "count(//xp:absente)"), 0.0);
    assert_eq!(nombre(&racine, "sum(//xp:mtu)"), 11000.0);
    assert_eq!(nombre(&racine, "sum(//xp:absente)"), 0.0);
    assert!(nombre(&racine, "sum(//xp:name)").is_nan());
    assert_eq!(
        noeuds(&racine, "/xp:interfaces/xp:interface[position()=last()]"),
        noms(&["/ex-xp:interfaces/interface[name='lo']"])
    );
    assert_eq!(
        nombre(&racine, "count(//xp:interface[position() < 3])"),
        2.0
    );
    assert!(booleen(&racine, "not(//xp:absente)"));
    assert!(!booleen(&racine, "not(//xp:mtu)"));
    assert!(!booleen(&racine, "not(true())"));
    // Noms.
    assert_eq!(chaine(&c, "name()"), "ex-xp:mtu");
    assert_eq!(chaine(&c, "local-name()"), "mtu");
    assert_eq!(chaine(&c, "namespace-uri()"), "urn:example:xp");
    assert_eq!(chaine(&c, "name(..)"), "ex-xp:interface");
    assert_eq!(chaine(&c, "local-name(..)"), "interface");
    assert_eq!(chaine(&c, "local-name(/yp:interfaces)"), "interfaces");
    assert_eq!(chaine(&c, "name(/yp:interfaces)"), "ex-yp:interfaces");
    assert_eq!(
        chaine(&c, "namespace-uri(/yp:interfaces)"),
        "urn:example:yp"
    );
    // Premier nœud en ordre du document ; ensemble vide et racine : chaîne vide.
    assert_eq!(chaine(&c, "name(//xp:interface)"), "ex-xp:interface");
    assert_eq!(chaine(&c, "name(//xp:absente)"), "");
    assert_eq!(chaine(&c, "local-name(//xp:absente)"), "");
    assert_eq!(chaine(&c, "namespace-uri(//xp:absente)"), "");
    assert_eq!(chaine(&racine, "name()"), "");
    assert_eq!(chaine(&racine, "local-name()"), "");
    assert_eq!(chaine(&racine, "namespace-uri()"), "");
    // Nombres.
    assert_eq!(nombre(&racine, "floor(1.5)"), 1.0);
    assert_eq!(nombre(&racine, "ceiling(1.2)"), 2.0);
    assert_eq!(nombre(&racine, "round(2.5)"), 3.0);
    assert_eq!(nombre(&racine, "7 mod 3"), 1.0);
    assert_eq!(nombre(&racine, "-7 mod 3"), -1.0);
    assert_eq!(nombre(&racine, "7 div 2"), 3.5);
    assert_eq!(nombre(&racine, "2 * 3 + 4 - 1"), 9.0);
    // `id()` rend toujours l'ensemble vide, `lang()` toujours faux (contrat WP201 § 2.2, règle 4).
    assert_eq!(valeur(&racine, "id('x')"), ValeurXPath::Noeuds(Vec::new()));
    assert!(!booleen(&racine, "lang('en')"));
    // Mauvais type d'argument.
    assert!(matches!(
        erreur(&racine, "count(1)"),
        ErreurXPath::Type { .. }
    ));
    assert!(matches!(
        erreur(&racine, "sum('a')"),
        ErreurXPath::Type { .. }
    ));
}

// exigence: RFC7950-6.4-MUST-1
#[test]
fn xpath_axes() {
    let a = arbre_standard();
    let mtu1 = ctx(&a, &format!("{}/mtu", e("eth1")));
    let entree1 = ctx(&a, &e("eth1"));
    let interfaces = ctx(&a, "/ex-xp:interfaces");

    assert_eq!(
        noeuds(&mtu1, "ancestor::*"),
        noms(&[
            "/ex-xp:interfaces",
            "/ex-xp:interfaces/interface[name='eth1']"
        ])
    );
    assert_eq!(nombre(&mtu1, "count(ancestor-or-self::*)"), 3.0);
    assert_eq!(
        noeuds(&mtu1, "ancestor::xp:interfaces"),
        noms(&["/ex-xp:interfaces"])
    );
    assert_eq!(nombre(&interfaces, "count(descendant::xp:name)"), 3.0);
    assert_eq!(nombre(&interfaces, "count(descendant::xp:tag)"), 3.0);
    assert_eq!(
        nombre(
            &interfaces,
            "count(descendant-or-self::*) - count(descendant::*)"
        ),
        1.0
    );
    assert_eq!(
        noeuds(&interfaces, "descendant-or-self::xp:interfaces"),
        noms(&["/ex-xp:interfaces"])
    );
    assert_eq!(nombre(&mtu1, "count(descendant-or-self::*)"), 1.0);
    assert_eq!(nombre(&mtu1, "count(descendant::*)"), 0.0);
    assert_eq!(
        noeuds(&entree1, "following-sibling::xp:interface"),
        noms(&["/ex-xp:interfaces/interface[name='lo']"])
    );
    assert_eq!(
        noeuds(&entree1, "preceding-sibling::xp:interface"),
        noms(&["/ex-xp:interfaces/interface[name='eth0']"])
    );
    let kind1 = ctx(&a, &format!("{}/kind", e("eth1")));
    assert_eq!(
        noeuds(&kind1, "preceding-sibling::*"),
        noms(&[
            "/ex-xp:interfaces/interface[name='eth1']/name",
            "/ex-xp:interfaces/interface[name='eth1']/mtu",
            "/ex-xp:interfaces/interface[name='eth1']/enabled"
        ])
    );
    // Axe inverse : la proximité compte, le résultat reste en ordre du document.
    assert_eq!(
        noeuds(&kind1, "preceding-sibling::*[1]"),
        noms(&["/ex-xp:interfaces/interface[name='eth1']/enabled"])
    );
    assert_eq!(
        noeuds(&mtu1, "following-sibling::*[1]"),
        noms(&["/ex-xp:interfaces/interface[name='eth1']/enabled"])
    );
    assert_eq!(noeuds(&mtu1, "self::xp:mtu").len(), 1);
    assert_eq!(noeuds(&mtu1, "self::xp:name").len(), 0);
    assert_eq!(nombre(&racine_de(&a), "count(//xp:mtu)"), 3.0);
    assert_eq!(nombre(&racine_de(&a), "count(/descendant::xp:mtu)"), 3.0);
    assert_eq!(
        noeuds(&mtu1, "."),
        noms(&["/ex-xp:interfaces/interface[name='eth1']/mtu"])
    );
    assert_eq!(
        noeuds(&mtu1, ".."),
        noms(&["/ex-xp:interfaces/interface[name='eth1']"])
    );
    assert_eq!(noeuds(&mtu1, "child::xp:absente"), Vec::<String>::new());
    // `following` et `preceding` : hors des descendants et des ancêtres.
    assert_eq!(
        noeuds(&entree1, "following::xp:mtu"),
        noms(&["/ex-xp:interfaces/interface[name='lo']/mtu"])
    );
    assert_eq!(
        noeuds(&entree1, "preceding::xp:mtu"),
        noms(&["/ex-xp:interfaces/interface[name='eth0']/mtu"])
    );
    // `attribute` et `namespace` : toujours vides dans un arbre de données.
    assert_eq!(nombre(&entree1, "count(attribute::*)"), 0.0);
    assert_eq!(nombre(&entree1, "count(@*)"), 0.0);
    assert_eq!(nombre(&entree1, "count(namespace::*)"), 0.0);
}

fn racine_de(a: &ArbreDonnees) -> ContexteXPath<'_> {
    ctx(a, "")
}

// exigence: RFC7950-6.4-SHOULD-1
#[test]
fn xpath_union() {
    let a = arbre_standard();
    let c = ctx(&a, "");
    let attendu = noms(&[
        "/ex-xp:interfaces/interface[name='eth0']/mtu",
        "/ex-xp:interfaces/interface[name='eth0']/enabled",
        "/ex-xp:interfaces/interface[name='eth1']/mtu",
        "/ex-xp:interfaces/interface[name='eth1']/enabled",
        "/ex-xp:interfaces/interface[name='lo']/mtu",
    ]);
    assert_eq!(noeuds(&c, "//xp:mtu | //xp:enabled"), attendu);
    // L'ordre des opérandes est sans effet.
    assert_eq!(noeuds(&c, "//xp:enabled | //xp:mtu"), attendu);
    // Pas de doublon.
    assert_eq!(noeuds(&c, "//xp:mtu | //xp:mtu").len(), 3);
    assert_eq!(noeuds(&c, "//xp:mtu | //xp:interface/xp:mtu").len(), 3);
    // Une union de valeurs qui ne sont pas des ensembles de nœuds.
    assert!(matches!(erreur(&c, "1 | 2"), ErreurXPath::Type { .. }));
}

// exigence: RFC7950-6.4-MUST-1
#[test]
fn xpath_leaf_list_valeur_point() {
    let a = arbre_standard();
    let c = ctx(&a, &e("eth0"));
    assert_eq!(
        noeuds(&c, "xp:tag[.='a']"),
        noms(&["/ex-xp:interfaces/interface[name='eth0']/tag[.='a']"])
    );
    assert_eq!(
        valeur(&c, "xp:tag[.='zz']"),
        ValeurXPath::Noeuds(Vec::new())
    );
    assert_eq!(nombre(&c, "count(xp:tag)"), 2.0);
    assert_eq!(chaine(&c, "string(xp:tag[2])"), "b");
    assert_eq!(chaine(&c, "string(xp:tag[.='a'])"), "a");
    assert_eq!(nombre(&c, "count(//xp:tag[. = 'c'])"), 1.0);
}

// exigence: RFC7950-6.4-MUST-1
#[test]
fn xpath_string_conteneur() {
    let a = arbre_standard();
    let c = ctx(&a, "");
    // Concaténation, en ordre du document, des formes canoniques des feuilles descendantes.
    assert_eq!(
        chaine(&c, "string(/xp:interfaces/xp:interface[3])"),
        "lo500boucle"
    );
    assert_eq!(
        chaine(&c, "string(/xp:interfaces/xp:interface[xp:name='lo'])"),
        "lo500boucle"
    );
    // Plusieurs nœuds : la valeur du premier.
    assert_eq!(chaine(&c, "string(//xp:mtu)"), "1500");
    // Conteneur sans feuille descendante.
    assert_eq!(chaine(&c, "string(/yp:interfaces/yp:interface)"), "y1");
}

// exigence: RFC7950-6.4-MUST-1, NSO-TEMPLATE-FONCTION-01
#[test]
fn xpath_valeurs_chaine_types() {
    // Valeurs-chaînes des types (contrat WP201 § 2.2, règle 7).
    let a = arbre_standard();
    let eth0 = ctx(&a, &e("eth0"));
    let eth1 = ctx(&a, &e("eth1"));
    assert_eq!(chaine(&eth0, "string(xp:kind)"), "xp:ethernet");
    assert_eq!(chaine(&eth1, "string(xp:kind)"), "xp:gigabit");
    assert_eq!(chaine(&eth0, "string(xp:flags)"), "a");
    assert_eq!(chaine(&eth1, "string(xp:flags)"), "a b");
    assert_eq!(chaine(&eth0, "string(xp:mode)"), "up");
    assert_eq!(chaine(&eth0, "string(xp:enabled)"), "true");
    assert_eq!(chaine(&eth1, "string(xp:enabled)"), "false");
    assert_eq!(
        chaine(&eth1, "string(xp:cible)"),
        "/ex-xp:interfaces/interface[name='nope']"
    );
    assert_eq!(chaine(&eth0, "string(xp:vitesse)"), "auto");
    assert_eq!(chaine(&eth1, "string(xp:vitesse)"), "100");
    assert_eq!(chaine(&eth0, "string(xp:bouclee)"), "");
    assert_eq!(nombre(&eth0, "count(xp:bouclee)"), 1.0);
    // Identityref : le préfixe est celui du module qui DÉFINIT l'identité (`ex-yp`), pas celui du
    // module de la feuille (`ex-xp`).
    let mut b = ArbreDonnees::nouveau(schema());
    txt(&mut b, &format!("{}/kind", e("eth9")), "ex-yp:rapide");
    let eth9 = ctx(&b, &e("eth9"));
    assert_eq!(chaine(&eth9, "string(xp:kind)"), "yp:rapide");
    assert!(booleen(&eth9, "derived-from(xp:kind, 'xp:gigabit')"));
}

// exigence: RFC7950-6.4-MUST-1
#[test]
fn xpath_conteneur_sans_presence_vide() {
    // Un conteneur sans `presence` dont le parent existe existe, même vide (RFC 7950 §6.4.1).
    let a = ArbreDonnees::nouveau(schema());
    let c = ctx(&a, "");
    assert_eq!(nombre(&c, "count(/xp:vide)"), 1.0);
    assert_eq!(chaine(&c, "string(/xp:vide)"), "");
    assert_eq!(nombre(&c, "count(/xp:vide/xp:v)"), 0.0);
    assert_eq!(nombre(&c, "count(/xp:interfaces/xp:interface)"), 0.0);
    // La racine existe toujours, même pour un arbre vide.
    assert_eq!(noeuds(&c, "/"), noms(&["/"]));
    assert_eq!(noeuds(&c, "."), noms(&["/"]));
}

// exigence: RFC7950-6.4-MUST-1
#[test]
fn xpath_noms_sans_prefixe_module_du_noeud_courant() {
    let a = arbre_standard();
    // Nœud courant dans `ex-xp` : `interface` est `xp:interface`.
    let xp = ctx(&a, "/ex-xp:interfaces");
    assert_eq!(nombre(&xp, "count(interface)"), 3.0);
    assert_eq!(nombre(&xp, "count(/interfaces/interface)"), 3.0);
    // Nœud courant dans `ex-yp` : le même nom désigne le nœud de `ex-yp`.
    let yp = ctx(&a, "/ex-yp:interfaces");
    assert_eq!(nombre(&yp, "count(interface)"), 1.0);
    assert_eq!(nombre(&yp, "count(/interfaces/interface)"), 1.0);
    assert_eq!(nombre(&yp, "count(/xp:interfaces/interface)"), 0.0);
    assert_eq!(nombre(&yp, "count(/yp:interfaces/interface)"), 1.0);
    assert_eq!(nombre(&yp, "count(/xp:interfaces/xp:interface)"), 3.0);
    // Nœud courant : la racine : un nom sans préfixe est cherché dans tous les modules.
    let racine = ctx(&a, "");
    assert_eq!(nombre(&racine, "count(/interfaces)"), 2.0);
}

// exigence: RFC7950-6.4-MUST-1
#[test]
fn xpath_noeuds_masques_et_factices() {
    let a = arbre_standard();
    let eth1 = norm(&a, &e("eth1"));
    let eth0 = norm(&a, &e("eth0"));
    let eth0_mtu = norm(&a, &format!("{}/mtu", e("eth0")));
    let absent = norm(&a, &e("nope"));

    // Masque : le nœud et ses descendants disparaissent de tout ensemble et des axes.
    let m = ctx(&a, "").avec_noeuds_masques(vec![eth1.clone()]);
    assert_eq!(nombre(&m, "count(//xp:interface)"), 2.0);
    assert_eq!(nombre(&m, "count(//xp:mtu)"), 2.0);
    assert_eq!(nombre(&m, "count(//xp:tag)"), 2.0);
    assert_eq!(
        valeur(&m, "/xp:interfaces/xp:interface[xp:name='eth1']"),
        ValeurXPath::Noeuds(Vec::new())
    );
    let m0 = ctx(&a, &e("eth0")).avec_noeuds_masques(vec![eth1.clone()]);
    assert_eq!(
        noeuds(&m0, "following-sibling::xp:interface"),
        noms(&["/ex-xp:interfaces/interface[name='lo']"])
    );
    assert_eq!(m.noeuds_masques().len(), 1);
    // Les masques s'additionnent ; un chemin absent est ignoré.
    let m2 = m.avec_noeuds_masques(vec![eth0.clone(), absent.clone()]);
    assert_eq!(nombre(&m2, "count(//xp:interface)"), 1.0);
    let ignore = ctx(&a, "").avec_noeuds_masques(vec![absent.clone()]);
    assert_eq!(nombre(&ignore, "count(//xp:interface)"), 3.0);

    // Nœud factice : présent, sans valeur ni enfant.
    let f = ctx(&a, "").avec_noeuds_factices(vec![eth0.clone()]);
    assert_eq!(nombre(&f, "count(/xp:interfaces/xp:interface)"), 3.0);
    assert_eq!(chaine(&f, "string(/xp:interfaces/xp:interface[1])"), "");
    assert_eq!(nombre(&f, "count(/xp:interfaces/xp:interface[1]/*)"), 0.0);
    assert_eq!(nombre(&f, "count(//xp:tag)"), 1.0);
    assert_eq!(f.noeuds_factices().len(), 1);
    let fm = ctx(&a, "").avec_noeuds_factices(vec![eth0_mtu]);
    assert_eq!(nombre(&fm, "count(//xp:mtu)"), 3.0);
    assert_eq!(chaine(&fm, "string(//xp:interface[1]/xp:mtu)"), "");

    // Un masque l'emporte sur un nœud factice.
    let mf = ctx(&a, "")
        .avec_noeuds_factices(vec![eth1.clone()])
        .avec_noeuds_masques(vec![eth1]);
    assert_eq!(nombre(&mf, "count(//xp:interface)"), 2.0);
}

// exigence: RFC7950-6.4-MUST-1
#[test]
fn xpath_contexte_absent() {
    let a = arbre_standard();
    let absent = norm(&a, &e("zz"));
    let c = ContexteXPath::nouveau(&a, &absent);
    assert!(matches!(erreur(&c, "."), ErreurXPath::NoeudInconnu { .. }));
    assert!(matches!(
        erreur(&c, "../xp:mtu"),
        ErreurXPath::NoeudInconnu { .. }
    ));
    let x = reussi(analyser("/xp:interfaces"), "analyse");
    assert!(matches!(
        x.evaluer_noeuds(&c),
        Err(ErreurXPath::NoeudInconnu { .. })
    ));
    assert!(matches!(
        x.evaluer_booleen(&c),
        Err(ErreurXPath::NoeudInconnu { .. })
    ));
    // Une feuille absente aussi.
    let feuille = norm(&a, &format!("{}/mtu", e("zz")));
    let c2 = ContexteXPath::nouveau(&a, &feuille);
    assert!(matches!(erreur(&c2, "."), ErreurXPath::NoeudInconnu { .. }));
}

// exigence: RFC7950-6.4-MUST-1
#[test]
fn xpath_arbre_accessible_limite() {
    let complet = arbre_standard();
    let eth0_mtu = norm(&complet, &format!("{}/mtu", e("eth0")));
    let petit = complet.extraire(&[eth0_mtu]);
    let t = "/xp:interfaces/xp:interface[xp:name='eth1']";
    // Hors de l'arbre fourni : rien, même si l'entrée existe dans l'arbre complet.
    assert_eq!(valeur(&ctx(&petit, ""), t), ValeurXPath::Noeuds(Vec::new()));
    assert_eq!(
        noeuds(&ctx(&complet, ""), t),
        noms(&["/ex-xp:interfaces/interface[name='eth1']"])
    );
    assert_eq!(nombre(&ctx(&petit, ""), "count(//xp:interface)"), 1.0);
    assert_eq!(nombre(&ctx(&complet, ""), "count(//xp:interface)"), 3.0);
    assert_eq!(nombre(&ctx(&petit, ""), "count(//xp:tag)"), 0.0);
    assert_eq!(
        nombre(&ctx(&petit, ""), "count(/yp:interfaces/yp:interface)"),
        0.0
    );
    // Un nœud de contexte qui n'est pas dans l'arbre fourni.
    let eth1 = norm(&complet, &e("eth1"));
    let hors = ContexteXPath::nouveau(&petit, &eth1);
    assert!(matches!(
        erreur(&hors, "."),
        ErreurXPath::NoeudInconnu { .. }
    ));
}

fn parentheses(n: usize) -> String {
    format!("{}1{}", "(".repeat(n), ")".repeat(n))
}

// exigence: BRIEF-TEST-7
#[test]
fn xpath_limite_profondeur() {
    let a = arbre_standard();
    let c = ctx(&a, "");
    let debut = Instant::now();
    assert_eq!(
        analyser(&parentheses(10_000)).err(),
        Some(ErreurXPath::LimiteDepassee {
            limite: LimiteXPath::Profondeur
        })
    );
    assert!(debut.elapsed().as_secs_f64() < 1.0, "analyse trop lente");
    // Défaut : 64.
    assert_eq!(
        analyser(&parentheses(100)).err(),
        Some(ErreurXPath::LimiteDepassee {
            limite: LimiteXPath::Profondeur
        })
    );
    assert!(analyser(&parentheses(10)).is_ok());
    // Limite choisie : 8.
    let l = LimitesXPath {
        profondeur: 8,
        ..LimitesXPath::default()
    };
    assert!(Expression::analyser_avec_limites(&parentheses(4), &prefixes(), &l).is_ok());
    assert_eq!(
        Expression::analyser_avec_limites(&parentheses(20), &prefixes(), &l).err(),
        Some(ErreurXPath::LimiteDepassee {
            limite: LimiteXPath::Profondeur
        })
    );
    // Prédicats et appels de fonction imbriqués comptent aussi.
    let predicats = format!("{}1{}", "a[".repeat(30), "]".repeat(30));
    assert_eq!(
        Expression::analyser_avec_limites(&predicats, &prefixes(), &l).err(),
        Some(ErreurXPath::LimiteDepassee {
            limite: LimiteXPath::Profondeur
        })
    );
    let appels = format!("{}1{}", "not(".repeat(30), ")".repeat(30));
    assert_eq!(
        Expression::analyser_avec_limites(&appels, &prefixes(), &l).err(),
        Some(ErreurXPath::LimiteDepassee {
            limite: LimiteXPath::Profondeur
        })
    );
    // La profondeur est aussi contrôlée à l'évaluation (imbrication d'appels, que l'analyse ne
    // peut pas supprimer comme des parenthèses).
    let appels6 = "not(".repeat(6) + "true()" + &")".repeat(6);
    let bas = ctx(&a, "").avec_limites(LimitesXPath {
        profondeur: 2,
        ..LimitesXPath::default()
    });
    assert_eq!(
        erreur(&bas, &appels6),
        ErreurXPath::LimiteDepassee {
            limite: LimiteXPath::Profondeur
        }
    );
    assert!(booleen(&c, &appels6));
}

fn grand_arbre(n: usize) -> ArbreDonnees {
    let mut a = ArbreDonnees::nouveau(schema());
    for i in 0..n {
        txt(&mut a, &format!("{}/mtu", e(&format!("n{i:05}"))), "1");
    }
    a
}

// exigence: BRIEF-TEST-7
#[test]
fn xpath_limite_ensemble() {
    let a = grand_arbre(3000);
    // Avec la limite par défaut : le résultat complet (les `name` et `mtu` de chaque entrée).
    let c = ctx(&a, "");
    assert_eq!(nombre(&c, "count(//*/*/*)"), 6000.0);
    // Avec `taille_ensemble = 100` : `LimiteDepassee`.
    let bas = ctx(&a, "").avec_limites(LimitesXPath {
        taille_ensemble: 100,
        ..LimitesXPath::default()
    });
    assert_eq!(
        erreur(&bas, "//*/*/*"),
        ErreurXPath::LimiteDepassee {
            limite: LimiteXPath::TailleEnsemble
        }
    );
    // Résultat intermédiaire compris, et union de deux grands ensembles.
    assert_eq!(
        erreur(&bas, "count(//xp:mtu)"),
        ErreurXPath::LimiteDepassee {
            limite: LimiteXPath::TailleEnsemble
        }
    );
    assert_eq!(
        erreur(&bas, "//xp:mtu | //xp:name"),
        ErreurXPath::LimiteDepassee {
            limite: LimiteXPath::TailleEnsemble
        }
    );
    // Sous la limite : accepté (3 nœuds pour 100).
    let petit = arbre_standard();
    let ok = ctx(&petit, "").avec_limites(LimitesXPath {
        taille_ensemble: 100,
        ..LimitesXPath::default()
    });
    assert_eq!(nombre(&ok, "count(//xp:mtu)"), 3.0);
}

// exigence: BRIEF-TEST-7
#[test]
fn xpath_limite_etapes() {
    let a = arbre_standard();
    let bas = ctx(&a, "").avec_limites(LimitesXPath {
        etapes: 1,
        ..LimitesXPath::default()
    });
    assert_eq!(
        erreur(&bas, "count(//*)"),
        ErreurXPath::LimiteDepassee {
            limite: LimiteXPath::Etapes
        }
    );
    // Les limites s'appliquent par expression : le compteur repart de zéro à chaque appel.
    let serre = ctx(&a, "").avec_limites(LimitesXPath {
        etapes: 1000,
        ..LimitesXPath::default()
    });
    let x = reussi(analyser("count(/xp:interfaces/xp:interface)"), "analyse");
    for _ in 0..10_000 {
        assert_eq!(
            reussi(x.evaluer(&serre), "évaluation"),
            ValeurXPath::Nombre(3.0)
        );
    }
}

// exigence: BRIEF-TEST-7
#[test]
fn xpath_limite_longueur() {
    let enorme = format!("'{}'", "a".repeat(1 << 20));
    assert_eq!(
        analyser(&enorme).err(),
        Some(ErreurXPath::LimiteDepassee {
            limite: LimiteXPath::LongueurTexte
        })
    );
    let somme = "1+".repeat(500_000) + "1";
    assert_eq!(
        analyser(&somme).err(),
        Some(ErreurXPath::LimiteDepassee {
            limite: LimiteXPath::LongueurTexte
        })
    );
    // Une longueur égale à la limite est acceptée ; un octet de plus ne l'est plus.
    let texte = "1+1+1+1";
    assert_eq!(texte.len(), 7);
    let l7 = LimitesXPath {
        longueur_texte: 7,
        ..LimitesXPath::default()
    };
    let l6 = LimitesXPath {
        longueur_texte: 6,
        ..LimitesXPath::default()
    };
    assert!(Expression::analyser_avec_limites(texte, &prefixes(), &l7).is_ok());
    assert_eq!(
        Expression::analyser_avec_limites(texte, &prefixes(), &l6).err(),
        Some(ErreurXPath::LimiteDepassee {
            limite: LimiteXPath::LongueurTexte
        })
    );
    // La limite compte des octets, pas des caractères : `é` en prend deux.
    let l3 = LimitesXPath {
        longueur_texte: 3,
        ..LimitesXPath::default()
    };
    assert!(Expression::analyser_avec_limites("'é'", &prefixes(), &l3).is_err());
    // Une chaîne calculée est bornée aussi.
    let a = arbre_standard();
    let c = ctx(&a, "").avec_limites(LimitesXPath {
        longueur_texte: 20,
        ..LimitesXPath::default()
    });
    assert_eq!(
        erreur(&c, "concat('aaaaaaaaaaaa','bbbbbbbbbbbb')"),
        ErreurXPath::LimiteDepassee {
            limite: LimiteXPath::LongueurTexte
        }
    );
    assert_eq!(
        chaine(&c, "concat('aaaaaaaaa','bbbbbbbbb')"),
        "aaaaaaaaabbbbbbbbb"
    );
}

// exigence: RFC7950-6.4-MUST-3
#[test]
fn xpath_syntaxe_invalide_position() {
    // (texte, position attendue en octets du premier caractère fautif).
    let cas: [(&str, usize); 11] = [
        ("a[", 2),
        ("//", 2),
        ("1 +", 3),
        ("foo(", 4),
        ("1 2", 2),
        ("@", 1),
        ("", 0),
        ("a]", 1),
        ("(1", 2),
        ("a[1", 3),
        // `é` prend deux octets : la position est en octets, pas en caractères.
        ("é)", 2),
    ];
    for (texte, position) in cas {
        match analyser(texte) {
            Err(ErreurXPath::Syntaxe {
                position: p,
                raison,
            }) => {
                assert_eq!(p, position, "position de l'erreur de {texte:?}");
                assert!(!raison.is_empty(), "raison vide pour {texte:?}");
            }
            autre => panic!("{texte:?} : Syntaxe attendue, reçu {autre:?}"),
        }
    }
    // Chaîne non fermée : une erreur de syntaxe dont la position est dans le texte.
    match analyser("'non fermée") {
        Err(ErreurXPath::Syntaxe { position, .. }) => {
            assert!(position <= "'non fermée".len(), "position hors du texte");
        }
        autre => panic!("Syntaxe attendue, reçu {autre:?}"),
    }
    // L'erreur de syntaxe passe avant toute lecture d'arbre : elle ne dépend pas de l'arbre.
    let a = arbre_standard();
    assert!(matches!(
        erreur(&ctx(&a, ""), "1 +"),
        ErreurXPath::Syntaxe { position: 3, .. }
    ));
    // Un texte valide reste valide.
    assert!(analyser("a[1]").is_ok());
}

/// Fonction de test : rend son premier argument.
#[derive(Debug)]
struct Premier;

impl FonctionXPath for Premier {
    fn appeler(
        &self,
        _contexte: &ContexteXPath<'_>,
        arguments: &[ValeurXPath],
    ) -> Result<ValeurXPath, ErreurXPath> {
        match arguments.first() {
            Some(v) => Ok(v.clone()),
            None => Err(ErreurXPath::Type {
                raison: "aucun argument".to_owned(),
            }),
        }
    }
}

/// Fonction de test : décrit le type de ses arguments et le nœud de contexte.
#[derive(Debug)]
struct Decrit;

impl FonctionXPath for Decrit {
    fn appeler(
        &self,
        contexte: &ContexteXPath<'_>,
        arguments: &[ValeurXPath],
    ) -> Result<ValeurXPath, ErreurXPath> {
        let mut types = Vec::new();
        for v in arguments {
            types.push(match v {
                ValeurXPath::Noeuds(n) => format!("noeuds:{}", n.len()),
                ValeurXPath::Chaine(s) => format!("chaine:{s}"),
                ValeurXPath::Nombre(n) => format!("nombre:{n}"),
                ValeurXPath::Booleen(b) => format!("booleen:{b}"),
            });
        }
        Ok(ValeurXPath::Chaine(format!(
            "{} | {}",
            types.join(","),
            contexte.noeud_contexte()
        )))
    }
}

/// Fonction de test : échoue toujours.
#[derive(Debug)]
struct Echoue;

impl FonctionXPath for Echoue {
    fn appeler(
        &self,
        _contexte: &ContexteXPath<'_>,
        _arguments: &[ValeurXPath],
    ) -> Result<ValeurXPath, ErreurXPath> {
        Err(ErreurXPath::Type {
            raison: "échec voulu".to_owned(),
        })
    }
}

// exigence: NSO-TEMPLATE-FONCTION-04
#[test]
fn xpath_fonction_externe_enregistree() {
    let a = arbre_standard();
    let c = ctx(&a, &e("eth0")).avec_fonction("sort-by", Arc::new(Premier));
    assert!(c.fonction("sort-by").is_some());
    // La fonction reçoit ses arguments évalués et rend sa valeur.
    assert_eq!(
        noeuds(&c, "sort-by(//xp:name, 'x')"),
        noms(&[
            "/ex-xp:interfaces/interface[name='eth0']/name",
            "/ex-xp:interfaces/interface[name='eth1']/name",
            "/ex-xp:interfaces/interface[name='lo']/name"
        ])
    );
    assert_eq!(chaine(&c, "sort-by('premier', 2)"), "premier");
    // Arguments de types différents, évalués avant l'appel ; le contexte est celui de l'appel.
    let d = ctx(&a, &e("eth0")).avec_fonction("decrit", Arc::new(Decrit));
    assert_eq!(
        chaine(&d, "decrit(1 + 1, 'a', //xp:mtu, 1 = 1)"),
        "nombre:2,chaine:a,noeuds:3,booleen:true | /ex-xp:interfaces/interface[name='eth0']"
    );
    assert_eq!(
        chaine(&d, "decrit()"),
        " | /ex-xp:interfaces/interface[name='eth0']"
    );
    // Une erreur de la fonction remonte telle quelle.
    let f = ctx(&a, "").avec_fonction("echoue", Arc::new(Echoue));
    assert_eq!(
        erreur(&f, "echoue()"),
        ErreurXPath::Type {
            raison: "échec voulu".to_owned()
        }
    );
    assert_eq!(
        erreur(&f, "count(//xp:mtu) + echoue()"),
        ErreurXPath::Type {
            raison: "échec voulu".to_owned()
        }
    );
    // Sans la fonction : `FonctionInconnue`.
    let sans = ctx(&a, "");
    assert!(sans.fonction("echoue").is_none());
    assert_eq!(
        erreur(&sans, "echoue()"),
        ErreurXPath::FonctionInconnue {
            nom: "echoue".to_owned()
        }
    );
}

// exigence: NSO-TEMPLATE-FONCTION-04
#[test]
fn xpath_fonction_de_base_gagne() {
    let a = arbre_standard();
    // Une fonction ajoutée ne remplace jamais une fonction de base ni de RFC 7950 §10.
    let c = ctx(&a, "")
        .avec_fonction("count", Arc::new(Echoue))
        .avec_fonction("re-match", Arc::new(Echoue))
        .avec_fonction("current", Arc::new(Echoue));
    assert_eq!(nombre(&c, "count(//xp:mtu)"), 3.0);
    assert!(booleen(&c, "re-match('a', 'a')"));
    assert_eq!(noeuds(&c, "current()"), noms(&["/"]));
}

// exigence: RFC7950-6.4-MUST-1
#[test]
fn xpath_evaluer_booleen_et_noeuds() {
    let a = arbre_standard();
    let c = ctx(&a, "");
    // `evaluer_booleen(e, c)` vaut `evaluer(e, c)?.en_booleen()` (X6).
    for texte in [
        "//xp:interface",
        "//xp:absente",
        "0",
        "1",
        "''",
        "'a'",
        "//xp:mtu > 1000",
        "not(//xp:mtu)",
        "0 div 0",
    ] {
        let x = reussi(analyser(texte), texte);
        let attendu = reussi(x.evaluer(&c), texte).en_booleen();
        assert_eq!(reussi(x.evaluer_booleen(&c), texte), attendu, "{texte}");
    }
    assert!(
        reussi(analyser("//xp:interface"), "a")
            .evaluer_booleen(&c)
            .unwrap_or(false)
    );
    // `evaluer_noeuds` : un ensemble de nœuds, sinon `Type`.
    let x = reussi(analyser("//xp:interface"), "analyse");
    assert_eq!(reussi(x.evaluer_noeuds(&c), "évaluer_noeuds").len(), 3);
    let n = reussi(analyser("1 + 1"), "analyse");
    assert!(matches!(
        n.evaluer_noeuds(&c),
        Err(ErreurXPath::Type { .. })
    ));
    let s = reussi(analyser("'a'"), "analyse");
    assert!(matches!(
        s.evaluer_noeuds(&c),
        Err(ErreurXPath::Type { .. })
    ));
}

// exigence: RFC7950-6.4-MUST-3
#[test]
fn xpath_analyse_pure_et_deterministe() {
    // `analyser` ne lit aucun arbre (X5) et rend deux fois la même expression (X1).
    let p = prefixes();
    let t = "count(/xp:interfaces/xp:interface[xp:mtu > $seuil]) > 0";
    let x1 = reussi(Expression::analyser(t, &p), t);
    let x2 = reussi(Expression::analyser(t, &p), t);
    assert_eq!(x1, x2);
    assert_eq!(x1.texte(), t);
    assert_eq!(x1.prefixes(), &p);
    // Les erreurs ne dépendent que du texte, de la table et des limites.
    assert_eq!(analyser("1 +"), analyser("1 +"));
    assert_eq!(analyser("/zz:a").err(), analyser("/zz:a").err());
}

// exigence: BRIEF-TEST-7
#[test]
fn xpath_aucune_panique_entrees_hostiles() {
    let a = arbre_standard();
    let hostiles: Vec<String> = vec![
        "\0".to_owned(),
        "a\0b".to_owned(),
        "'\0'".to_owned(),
        "[".repeat(5000),
        "]".repeat(5000),
        "a/".repeat(5000) + "a",
        "//*//*//*".to_owned(),
        "//*//*//*//*//*".to_owned(),
        "9".repeat(400),
        format!("0.{}", "0".repeat(400)),
        "1 div 0".to_owned(),
        "0 div 0".to_owned(),
        "-1 div 0".to_owned(),
        "1 mod 0".to_owned(),
        "e\u{301}\u{301}\u{301}".to_owned(),
        "caf\u{e9} | cafe\u{301}".to_owned(),
        "-".repeat(10_000) + "1",
        "(".repeat(200_000),
        "not(".repeat(1000),
        "$".to_owned(),
        "'".to_owned(),
        "\"".to_owned(),
        "*".to_owned(),
        "**".to_owned(),
        "* * *".to_owned(),
        "ancestor::".to_owned(),
        "::".to_owned(),
        "a::b".to_owned(),
        "()".to_owned(),
        "f(,)".to_owned(),
        "f(1,)".to_owned(),
        "..//..//..".to_owned(),
        "//xp:interface/ancestor::*/descendant::*/ancestor::*/descendant::*".to_owned(),
        "substring('abc', 1 div 0, 1 div 0)".to_owned(),
        "substring('abc', 0 div 0)".to_owned(),
        "substring('é€', -1 div 0, 1 div 0)".to_owned(),
        "translate('abc', '', 'x')".to_owned(),
        "concat('a'".to_owned(),
        "//xp:name[//xp:name[//xp:name]]".to_owned(),
        "\u{feff}1".to_owned(),
        "1\u{0}+1".to_owned(),
        "\u{202e}a".to_owned(),
    ];
    for texte in &hostiles {
        let abrege: String = texte.chars().take(40).collect();
        let sortie = catch_unwind(AssertUnwindSafe(|| {
            let c = ctx(&a, "");
            match Expression::analyser(texte, &prefixes()) {
                Ok(x) => x.evaluer(&c).map(|_| ()),
                Err(e) => Err(e),
            }
        }));
        assert!(sortie.is_ok(), "panique pour {abrege:?}");
    }
    // `a/a/a…` sur 5 000 niveaux : un nom absent du schéma ne trouve rien.
    let c = ctx(&a, "");
    let long = evaluer(&c, &("a/".repeat(5000) + "a"));
    assert!(
        matches!(&long, Ok(ValeurXPath::Noeuds(n)) if n.is_empty())
            || matches!(
                &long,
                Err(ErreurXPath::LimiteDepassee {
                    limite: LimiteXPath::Profondeur
                })
            ),
        "a/a/… : {long:?}"
    );
    // Octets NUL : erreur de syntaxe, pas de panique.
    assert!(matches!(
        analyser("\0").err(),
        Some(ErreurXPath::Syntaxe { position: 0, .. })
    ));
    // Division par zéro : l'infini et `NaN`, jamais une erreur.
    assert_eq!(nombre(&c, "1 div 0"), f64::INFINITY);
    assert_eq!(nombre(&c, "-1 div 0"), f64::NEG_INFINITY);
    assert!(nombre(&c, "0 div 0").is_nan());
    assert!(nombre(&c, "1 mod 0").is_nan());
}

// Cas de non-régression : formes XPath 1.0 courantes dans les `must` et les `when`. Chaque résultat
// est celui de XPath 1.0 (priorités §3.4, positions §2.4, `number()` §4.4, comparaisons §3.4),
// de RFC 7950 §6.4 et du contrat WP201 ; arbre standard.

fn nom_de(nom: &str) -> String {
    format!("/ex-xp:interfaces/interface[name='{nom}']/name")
}

// exigence: RFC7950-6.4-MUST-1
#[test]
fn xpath_non_regression_predicats_booleens() {
    let a = arbre_standard();
    let c = ctx(&a, "");
    assert_eq!(
        noeuds(
            &c,
            "/xp:interfaces/interface[mtu > 1000 and enabled = 'true']/name"
        ),
        vec![nom_de("eth0")]
    );
    assert_eq!(
        noeuds(&c, "/xp:interfaces/interface[mtu > 1000 or name='lo']/name"),
        vec![nom_de("eth0"), nom_de("eth1"), nom_de("lo")]
    );
    assert_eq!(
        noeuds(&c, "/xp:interfaces/interface[mtu < 600 or mtu > 2000]/name"),
        vec![nom_de("eth1"), nom_de("lo")]
    );
    let eth0 = ctx(&a, &e("eth0"));
    assert_eq!(nombre(&eth0, "count(tag[. = 'a'])"), 1.0);
    assert_eq!(nombre(&eth0, "count(tag[. != 'a'])"), 1.0);
    assert_eq!(chaine(&eth0, "string(tag[. != 'a'])"), "b");
    assert_eq!(nombre(&eth0, "count(tag[ 2 ])"), 1.0);
    assert_eq!(chaine(&eth0, "string(tag[2 + 0])"), "b");
}

// exigence: RFC7950-6.4-MUST-1
#[test]
fn xpath_non_regression_predicats_imbriques() {
    let a = arbre_standard();
    let c = ctx(&a, "");
    assert_eq!(
        nombre(
            &c,
            "count(/xp:interfaces/interface[mtu = /xp:interfaces/interface[2]/mtu])"
        ),
        1.0
    );
    assert_eq!(
        nombre(
            &c,
            "count(/xp:interfaces/interface[mtu < ../interface[2]/mtu])"
        ),
        2.0
    );
    // Un `]` dans un littéral ne ferme pas le prédicat.
    assert_eq!(
        valeur(&c, "/xp:interfaces/interface[name='e]th0']/name"),
        ValeurXPath::Noeuds(Vec::new())
    );
    assert_eq!(
        noeuds(
            &c,
            "/xp:interfaces/interface[name=\"e]th0\" or name='lo']/name"
        ),
        vec![nom_de("lo")]
    );
}

// exigence: RFC7950-6.4-MUST-1
#[test]
fn xpath_non_regression_parent_au_milieu() {
    let a = arbre_standard();
    let c = ctx(&a, "");
    assert_eq!(
        noeuds(&c, "/xp:interfaces/interface/../interface/name"),
        vec![nom_de("eth0"), nom_de("eth1"), nom_de("lo")]
    );
    assert_eq!(
        noeuds(&c, "/xp:interfaces/interface[1]/../interface[2]/name"),
        vec![nom_de("eth1")]
    );
    let eth0 = ctx(&a, &e("eth0"));
    assert_eq!(
        noeuds(&eth0, "tag/../mtu"),
        vec![format!("{}/mtu", e("eth0"))]
    );
    assert_eq!(chaine(&eth0, "string(tag[2]/../mtu)"), "1500");
}

// exigence: RFC7950-6.4-MUST-1
#[test]
fn xpath_non_regression_double_barre_au_milieu() {
    let a = arbre_standard();
    let c = ctx(&a, "");
    assert_eq!(nombre(&c, "count(/xp:interfaces//name)"), 3.0);
    assert_eq!(nombre(&ctx(&a, &e("eth0")), "count(.//tag)"), 2.0);
    assert_eq!(
        noeuds(&c, "/xp:interfaces//interface[name='lo']/mtu"),
        vec![format!("{}/mtu", e("lo"))]
    );
}

// exigence: RFC7950-6.4-MUST-1
#[test]
fn xpath_non_regression_positions_etoile() {
    let a = arbre_standard();
    let c = ctx(&a, "");
    let eth0 = "/xp:interfaces/interface[name='eth0']";
    assert_eq!(noeuds(&c, &format!("{eth0}/*[1]")), vec![nom_de("eth0")]);
    assert_eq!(nombre(&c, &format!("count({eth0}/*[1])")), 1.0);
    assert_eq!(nombre(&c, "count(/xp:interfaces/interface/*[1])"), 3.0);
    assert_eq!(
        noeuds(&c, &format!("{eth0}/*[2]")),
        vec![format!("{}/mtu", e("eth0"))]
    );
    // Dernier enfant d'`eth0` : la feuille vide `bouclee`.
    assert_eq!(
        noeuds(&c, &format!("{eth0}/*[last()]")),
        vec![format!("{}/bouclee", e("eth0"))]
    );
}

// exigence: RFC7950-6.4-MUST-1
#[test]
fn xpath_non_regression_predicats_chaines() {
    let a = arbre_standard();
    let c = ctx(&a, "");
    assert_eq!(
        noeuds(&c, "/xp:interfaces/interface[mtu > 1000][1]/name"),
        vec![nom_de("eth0")]
    );
    assert_eq!(
        noeuds(&c, "/xp:interfaces/interface[mtu > 1000][2]/name"),
        vec![nom_de("eth1")]
    );
    let eth0 = ctx(&a, &e("eth0"));
    assert_eq!(chaine(&eth0, "string(tag[last() - 1])"), "a");
    assert_eq!(nombre(&eth0, "count(tag[1.5])"), 0.0);
    assert_eq!(nombre(&eth0, "count(tag[-1])"), 0.0);
}

// exigence: RFC7950-6.4-MUST-3
#[test]
fn xpath_non_regression_operateurs_sans_espaces() {
    let a = arbre_standard();
    let eth0 = ctx(&a, &e("eth0"));
    assert_eq!(nombre(&eth0, "mtu*2"), 3000.0);
    assert_eq!(nombre(&eth0, "2*mtu"), 3000.0);
    assert_eq!(nombre(&ctx(&a, ""), "1-1"), 0.0);
    assert_eq!(nombre(&eth0, "mtu -1"), 1499.0);
    assert!(booleen(&eth0, "mtu='1500'and enabled"));
    assert!(booleen(&eth0, "(mtu=1500)and(enabled)"));
    assert!(booleen(&eth0, "mtu = 1500 and(enabled)"));
}

// exigence: RFC7950-6.4-MUST-3
#[test]
fn xpath_non_regression_blancs() {
    let a = arbre_standard();
    let eth0 = ctx(&a, &e("eth0"));
    // Les blancs de XPath 1.0 sont l'espace, la tabulation, le retour chariot et le saut de ligne.
    assert!(booleen(&eth0, "mtu = 1500\nand enabled"));
    assert!(booleen(&eth0, "mtu = 1500\tand enabled"));
    assert!(booleen(&eth0, "mtu = 1500\r\nand\n\tenabled"));
    assert!(booleen(&eth0, "\n  mtu\n=\n1500\n"));
}

// exigence: RFC7950-6.4-MUST-3
#[test]
fn xpath_non_regression_noms_operateurs() {
    // Un nom de nœud peut finir par `or`, `and`, `div` ou `mod`, ou s'écrire comme un opérateur.
    for texte in [
        "../vendor",
        "color",
        "band",
        "mod",
        "/xp:interfaces/mod",
        "div",
        "and",
        "or",
    ] {
        assert!(analyser(texte).is_ok(), "{texte} doit s'analyser");
    }
    let a = arbre_standard();
    let c = ctx(&a, "");
    assert_eq!(nombre(&c, "count(//vendor)"), 0.0);
    // `inf` et `nan` sont des noms de nœuds, pas des nombres.
    assert_eq!(nombre(&c, "count(inf)"), 0.0);
    assert_eq!(nombre(&c, "count(nan)"), 0.0);
    assert!(matches!(erreur(&c, "count(1)"), ErreurXPath::Type { .. }));
}

// exigence: NSO-TEMPLATE-FONCTION-01
#[test]
fn xpath_non_regression_number_chaine() {
    let a = arbre_standard();
    let c = ctx(&a, "");
    assert!(nombre(&c, "number('1e3')").is_nan());
    assert!(nombre(&c, "number('+5')").is_nan());
    assert!(nombre(&c, "number('inf')").is_nan());
    assert!(nombre(&c, "number('Infinity')").is_nan());
    assert!(nombre(&c, "number('NaN')").is_nan());
    assert_eq!(nombre(&c, "number('  -5  ')"), -5.0);
    assert_eq!(nombre(&c, "number('.5')"), 0.5);
    assert_eq!(nombre(&c, "number('5.')"), 5.0);
    assert!(nombre(&c, "number('0x10')").is_nan());
    assert!(!booleen(&c, "'1e3' = 1000"));
}

// exigence: RFC7950-6.4-MUST-1
#[test]
fn xpath_non_regression_priorite_union() {
    let a = arbre_standard();
    let c = ctx(&a, "");
    // `|` lie plus fort que `=` : on compare à l'union.
    assert!(booleen(
        &c,
        "/xp:interfaces/interface/name | /xp:interfaces/interface/mtu = 500"
    ));
    assert!(!booleen(
        &c,
        "/xp:interfaces/interface/name | /xp:interfaces/interface/mtu = 501"
    ));
    let e0 = "/xp:interfaces/interface[name='eth0']";
    assert!(booleen(&c, &format!("count({e0}/mtu | {e0}/name) = 2")));
}

// exigence: RFC7950-6.4-MUST-1
#[test]
fn xpath_non_regression_axes_au_milieu() {
    let a = arbre_standard();
    let c = ctx(&a, "");
    let e0 = "/xp:interfaces/interface[name='eth0']";
    assert_eq!(
        nombre(&c, "count(/xp:interfaces/child::interface/name)"),
        3.0
    );
    // `interfaces` (1), trois entrées, 14 enfants d'eth0, 11 d'eth1 et 3 de lo.
    assert_eq!(
        nombre(&c, "count(/xp:interfaces/descendant-or-self::node())"),
        32.0
    );
    assert_eq!(nombre(&c, &format!("count({e0}/child::node())")), 14.0);
    assert_eq!(nombre(&c, &format!("count({e0}/*)")), 14.0);
    assert_eq!(
        noeuds(
            &c,
            &format!("{e0}/following-sibling::interface[mtu > 1000]")
        ),
        vec![e("eth1")]
    );
    assert_eq!(
        noeuds(&c, &format!("{e0}/following-sibling::interface[2]")),
        vec![e("lo")]
    );
    assert_eq!(
        noeuds(
            &c,
            "/xp:interfaces/interface[name='lo']/preceding-sibling::interface[1]"
        ),
        vec![e("eth1")]
    );
    // Aucun nœud de texte dans un arbre de données.
    assert_eq!(nombre(&c, "count(//text())"), 0.0);
}

// exigence: NSO-TEMPLATE-FONCTION-03
#[test]
fn xpath_non_regression_deref_et_filtres() {
    let a = arbre_standard();
    let eth0 = ctx(&a, &e("eth0"));
    assert_eq!(
        noeuds(&eth0, "deref(current()/ref)/../mtu"),
        vec![format!("{}/mtu", e("eth1"))]
    );
    assert!(booleen(&eth0, "deref(ref)/../mtu > 1000"));
    assert!(!booleen(&eth0, "deref(ref)/../mtu > 9000"));
    let c = ctx(&a, "");
    assert_eq!(
        noeuds(&c, "(/xp:interfaces/interface)[2]/name"),
        vec![nom_de("eth1")]
    );
    assert_eq!(
        noeuds(&c, "(/xp:interfaces/interface)[last()]/name"),
        vec![nom_de("lo")]
    );
}

// exigence: RFC7950-6.4-MUST-1
#[test]
fn xpath_non_regression_relationnels_chaines() {
    let a = arbre_standard();
    let c = ctx(&a, "");
    // `(1 < 2)` vaut `true`, converti en 1 : 1 < 3.
    assert!(booleen(&c, "1 < 2 < 3"));
    // `(3 > 2)` vaut 1 ; 1 > 1 est faux.
    assert!(!booleen(&c, "3 > 2 > 1"));
    // `>` lie plus fort que `=`.
    assert!(booleen(&c, "2 > 1 = true()"));
}

// exigence: RFC7950-6.4-MUST-3
#[test]
fn xpath_non_regression_arite() {
    let a = arbre_standard();
    let c = ctx(&a, "");
    let eth0 = ctx(&a, &e("eth0"));
    assert!(matches!(erreur(&c, "not()"), ErreurXPath::Type { .. }));
    assert!(matches!(erreur(&c, "not(1, 2)"), ErreurXPath::Type { .. }));
    assert!(matches!(
        erreur(&eth0, "string(1, 2)"),
        ErreurXPath::Type { .. }
    ));
    assert!(matches!(
        erreur(&eth0, "count(tag, tag)"),
        ErreurXPath::Type { .. }
    ));
    assert!(matches!(erreur(&c, "true(1)"), ErreurXPath::Type { .. }));
    assert!(matches!(
        erreur(&c, "substring('a')"),
        ErreurXPath::Type { .. }
    ));
    assert!(matches!(
        erreur(&c, "position(1)"),
        ErreurXPath::Type { .. }
    ));
}

// exigence: BRIEF-TEST-7
#[test]
fn xpath_non_regression_profondeur_a_plat() {
    let a = arbre_standard();
    let c = ctx(&a, "");
    // Une chaîne d'opérateurs à plat n'ouvre aucun niveau : seuls parenthèses, prédicats et
    // listes d'arguments en ouvrent.
    let somme = vec!["1"; 70].join("+");
    assert_eq!(nombre(&c, &somme), 70.0);
    let ou = vec!["true()"; 70].join(" or ");
    assert!(booleen(&c, &ou));
    let et = vec!["1"; 70].join(" and ");
    assert!(booleen(&c, &et));
    let chemin = vec!["interface"; 70].join("/");
    assert_eq!(valeur(&c, &chemin), ValeurXPath::Noeuds(Vec::new()));
    // 70 prédicats imbriqués : analysés avec une grande profondeur, refusés à l'évaluation par la
    // limite par défaut (64), sans dépassement de pile.
    let imbriques = format!("{}1{}", "a[".repeat(70), "]".repeat(70));
    let grande = LimitesXPath {
        profondeur: 100_000,
        ..LimitesXPath::default()
    };
    let x = reussi(
        Expression::analyser_avec_limites(&imbriques, &prefixes(), &grande),
        "analyse profonde",
    );
    assert_eq!(
        x.evaluer(&c),
        Err(ErreurXPath::LimiteDepassee {
            limite: LimiteXPath::Profondeur
        })
    );
    // Appel, appel, parenthèse, prédicat : quatre niveaux pour une limite de 3.
    let trois = LimitesXPath {
        profondeur: 3,
        ..LimitesXPath::default()
    };
    assert_eq!(
        Expression::analyser_avec_limites("f(g((a[b])))", &prefixes(), &trois).err(),
        Some(ErreurXPath::LimiteDepassee {
            limite: LimiteXPath::Profondeur
        })
    );
}

// exigence: RFC7950-6.4-MUST-1
#[test]
fn xpath_axe_ancestor_ordre() {
    // Axes inverses : la position compte depuis le nœud de contexte (XPath 1.0 §2.4), le résultat
    // reste en ordre du document.
    let a = arbre_standard();
    let mtu = ctx(&a, &format!("{}/mtu", e("eth1")));
    assert_eq!(noeuds(&mtu, "ancestor::*[1]"), vec![e("eth1")]);
    assert_eq!(
        noeuds(&mtu, "ancestor::*[2]"),
        vec!["/ex-xp:interfaces".to_owned()]
    );
    assert_eq!(
        noeuds(&mtu, "ancestor::*[last()]"),
        vec!["/ex-xp:interfaces".to_owned()]
    );
    assert_eq!(nombre(&mtu, "count(ancestor::*)"), 2.0);
    assert_eq!(
        noeuds(&mtu, "ancestor-or-self::*[1]"),
        vec![format!("{}/mtu", e("eth1"))]
    );
    assert_eq!(noeuds(&mtu, "ancestor-or-self::*[2]"), vec![e("eth1")]);
    assert_eq!(
        noeuds(&mtu, "ancestor-or-self::*[last()]"),
        vec!["/ex-xp:interfaces".to_owned()]
    );
    assert_eq!(nombre(&mtu, "count(ancestor-or-self::*)"), 3.0);
    // Frères précédents depuis la feuille kind : enabled (1), mtu (2), name (3).
    let kind = ctx(&a, &format!("{}/kind", e("eth1")));
    assert_eq!(
        noeuds(&kind, "preceding-sibling::*[1]"),
        vec![format!("{}/enabled", e("eth1"))]
    );
    assert_eq!(
        noeuds(&kind, "preceding-sibling::*[2]"),
        vec![format!("{}/mtu", e("eth1"))]
    );
    assert_eq!(
        noeuds(&kind, "preceding-sibling::*[last()]"),
        vec![format!("{}/name", e("eth1"))]
    );
    // Depuis une entrée de liste : l'entrée précédente.
    let lo = ctx(&a, &e("lo"));
    assert_eq!(
        noeuds(&lo, "preceding-sibling::interface[1]"),
        vec![e("eth1")]
    );
    assert_eq!(
        noeuds(&lo, "preceding-sibling::interface[2]"),
        vec![e("eth0")]
    );
}

// Cas de la 2e relecture de WP210 (D1 à D13). Chaque résultat est vérifié contre XPath 1.0, RFC 7950
// §6.4 et le contrat WP201 ; arbre standard sauf mention.

/// Arbre de `n` entrées `n00000`… ayant `mtu` = 1 et `enabled` = true.
fn grand_arbre_enabled(n: usize) -> ArbreDonnees {
    let mut a = ArbreDonnees::nouveau(schema());
    for i in 0..n {
        let base = e(&format!("n{i:05}"));
        txt(&mut a, &format!("{base}/mtu"), "1");
        txt(&mut a, &format!("{base}/enabled"), "true");
    }
    a
}

/// Exécute `f` dans un thread de 2 Mo (un dépassement de pile ferait avorter le processus).
fn petit_thread<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    // Le schéma est compilé ici, hors du petit thread.
    let _ = schema();
    let h = reussi(
        std::thread::Builder::new()
            .stack_size(2 * 1024 * 1024)
            .spawn(f),
        "création du thread",
    );
    match h.join() {
        Ok(v) => v,
        Err(_) => panic!("panique dans le thread de 2 Mo"),
    }
}

/// Analyse et évalue `texte` sur l'arbre standard, à la racine, dans un thread de 2 Mo.
fn evaluer_en_petit_thread(texte: String) -> Result<ValeurXPath, ErreurXPath> {
    petit_thread(move || {
        let a = arbre_standard();
        let c = ctx(&a, "");
        evaluer(&c, &texte)
    })
}

fn suite(debut: &str, motif: &str, fois: usize) -> String {
    format!("{debut}{}", motif.repeat(fois))
}

// exigence: BRIEF-TEST-7
#[test]
fn xpath_relecture2_suites_a_plat_sans_depassement_de_pile() {
    // Une suite à plat est au niveau 0 : ni `LimiteDepassee(Profondeur)`, ni dépassement de pile.
    assert_eq!(
        evaluer_en_petit_thread(suite("1", "+1", 30_000)),
        Ok(ValeurXPath::Nombre(30_001.0))
    );
    assert_eq!(
        evaluer_en_petit_thread(suite("true()", " or true()", 6_000)),
        Ok(ValeurXPath::Booleen(true))
    );
    assert_eq!(
        evaluer_en_petit_thread(suite("false()", " and true()", 5_000)),
        Ok(ValeurXPath::Booleen(false))
    );
    assert_eq!(
        evaluer_en_petit_thread(suite("1", " - 1", 15_000)),
        Ok(ValeurXPath::Nombre(-14_999.0))
    );
    assert_eq!(
        evaluer_en_petit_thread(suite("1", " * 1", 15_000)),
        Ok(ValeurXPath::Nombre(1.0))
    );
    // `(1 = 1) = 1` : le booléen est comparé au booléen du nombre ; toute la suite reste vraie.
    assert_eq!(
        evaluer_en_petit_thread(suite("1", " = 1", 15_000)),
        Ok(ValeurXPath::Booleen(true))
    );
    let union = evaluer_en_petit_thread(suite("/xp:interfaces", " | /xp:interfaces", 3_000));
    let chemins = union.map(|v| match v {
        ValeurXPath::Noeuds(n) => n.iter().map(ToString::to_string).collect::<Vec<_>>(),
        autre => vec![format!("{autre:?}")],
    });
    assert_eq!(chemins, Ok(vec!["/ex-xp:interfaces".to_owned()]));
}

// exigence: BRIEF-TEST-7
#[test]
fn xpath_relecture2_longueur_maximale_exacte() {
    // 65 535 octets, puis exactement 65 536 (limite par défaut) : acceptés ; 65 537 : refusé.
    let base = suite("1", "+1", 32_767);
    assert_eq!(base.len(), 65_535);
    let un_de_plus = format!("{base} ");
    let exact = un_de_plus.clone();
    assert_eq!(exact.len(), 65_536);
    let trop = format!("{base}  ");
    assert_eq!(trop.len(), 65_537);
    assert_eq!(petit_thread(move || analyser(&base).map(|_| ())), Ok(()));
    assert_eq!(petit_thread(move || analyser(&exact).map(|_| ())), Ok(()));
    assert_eq!(
        petit_thread(move || analyser(&trop).err()),
        Some(ErreurXPath::LimiteDepassee {
            limite: LimiteXPath::LongueurTexte
        })
    );
    assert_eq!(
        evaluer_en_petit_thread(un_de_plus),
        Ok(ValeurXPath::Nombre(32_768.0))
    );
}

// exigence: BRIEF-TEST-7
#[test]
fn xpath_relecture2_etapes_comptent_le_travail() {
    let a = grand_arbre_enabled(1000);
    let bas = ctx(&a, "").avec_limites(LimitesXPath {
        etapes: 100,
        ..LimitesXPath::default()
    });
    let etapes = ErreurXPath::LimiteDepassee {
        limite: LimiteXPath::Etapes,
    };
    // Parcourir les 11 000 descendants d'`interfaces` est examiner 11 000 nœuds.
    assert_eq!(erreur(&bas, "string(/xp:interfaces)"), etapes);
    assert_eq!(erreur(&bas, "string-length(/xp:interfaces)"), etapes);
    assert_eq!(
        erreur(
            &bas,
            "/xp:interfaces/interface/mtu = /xp:interfaces/interface/enabled"
        ),
        etapes
    );
    assert_eq!(erreur(&bas, "sum(/xp:interfaces/interface/mtu)"), etapes);
    // Avec la limite par défaut : `1` n'égale jamais `true`.
    let c = ctx(&a, "");
    assert!(!booleen(
        &c,
        "/xp:interfaces/interface/mtu = /xp:interfaces/interface/enabled"
    ));
    assert_eq!(
        chaine(&c, "string(/xp:interfaces/interface[1])"),
        "n000001true"
    );
}

// exigence: BRIEF-TEST-7
#[test]
fn xpath_relecture2_valeur_chaine_entree_de_liste() {
    let a = grand_arbre_enabled(1000);
    let c = ctx(&a, "");
    let debut = Instant::now();
    assert_eq!(nombre(&c, "count(/xp:interfaces/interface[. = 'zz'])"), 0.0);
    assert_eq!(
        nombre(&c, "count(/xp:interfaces/interface[. = 'n000001true'])"),
        1.0
    );
    assert!(
        debut.elapsed().as_secs_f64() < 2.0,
        "valeur-chaîne d'une entrée trop lente : {:?}",
        debut.elapsed()
    );
    // Arbre standard : `lo` + `500` + `boucle`.
    let s = arbre_standard();
    let cs = ctx(&s, "");
    assert_eq!(
        chaine(&cs, "string(/xp:interfaces/interface[3])"),
        "lo500boucle"
    );
    assert_eq!(
        nombre(&cs, "string-length(/xp:interfaces/interface[3])"),
        11.0
    );
}

// exigence: RFC7950-6.4-MUST-1
#[test]
fn xpath_relecture2_axes_de_fratrie() {
    let a = arbre_standard();
    let c = ctx(&a, "");
    assert_eq!(
        nombre(
            &c,
            "count(/xp:interfaces/interface/following-sibling::interface)"
        ),
        2.0
    );
    assert_eq!(
        nombre(
            &c,
            "count(/xp:interfaces/interface/preceding-sibling::interface)"
        ),
        2.0
    );
    assert_eq!(
        noeuds(
            &c,
            "/xp:interfaces/interface[3]/preceding-sibling::interface[1]/name"
        ),
        vec![nom_de("eth1")]
    );
    assert_eq!(
        noeuds(
            &c,
            "/xp:interfaces/interface/following-sibling::interface[1]"
        ),
        vec![e("eth1"), e("lo")]
    );
}

// exigence: BRIEF-TEST-7
#[test]
fn xpath_relecture2_axes_de_fratrie_grand_arbre() {
    let a = grand_arbre_enabled(4000);
    let c = ctx(&a, "");
    let debut = Instant::now();
    assert_eq!(
        nombre(
            &c,
            "count(/xp:interfaces/interface/following-sibling::interface)"
        ),
        3999.0
    );
    assert_eq!(
        nombre(&c, "count(//interface[preceding-sibling::interface])"),
        3999.0
    );
    assert!(
        debut.elapsed().as_secs_f64() < 5.0,
        "axes de fratrie trop lents : {:?}",
        debut.elapsed()
    );
}

// exigence: RFC7950-6.4-MUST-1
#[test]
fn xpath_relecture2_tests_de_noeud_premier_pas() {
    let a = arbre_standard();
    let eth0 = ctx(&a, &e("eth0"));
    assert_eq!(nombre(&eth0, "count(node())"), 14.0);
    assert_eq!(nombre(&eth0, "count(*)"), 14.0);
    assert_eq!(nombre(&eth0, "count(text())"), 0.0);
    assert_eq!(nombre(&eth0, "count(comment())"), 0.0);
    assert_eq!(nombre(&eth0, "count(processing-instruction())"), 0.0);
    assert_eq!(nombre(&eth0, "count(child::comment())"), 0.0);
    assert_eq!(nombre(&eth0, "count(child::text())"), 0.0);
    assert_eq!(nombre(&eth0, "count(tag/text())"), 0.0);
    assert_eq!(nombre(&eth0, "count(self::node())"), 1.0);
}

// exigence: RFC7950-6.4-MUST-1
#[test]
fn xpath_relecture2_priorite_de_l_union() {
    let a = arbre_standard();
    let c = ctx(&a, "");
    let m1 = "/xp:interfaces/interface[1]/mtu";
    let m2 = "/xp:interfaces/interface[2]/mtu";
    let m3 = "/xp:interfaces/interface[3]/mtu";
    // `|` lie plus fort que `+`, `*` et le `-` unaire (XPath 1.0 §3.3 et §3.4).
    assert_eq!(nombre(&c, &format!("{m1} | {m2} + 1")), 1501.0);
    assert_eq!(nombre(&c, &format!("{m1} | {m2} * 2")), 3000.0);
    assert_eq!(nombre(&c, &format!("-{m1} | {m3}")), -1500.0);
    // La première valeur de l'union en ordre du document est `eth0/mtu`.
    assert_eq!(nombre(&c, &format!("1 + {m2} | {m1}")), 1501.0);
    assert!(booleen(
        &c,
        "/xp:interfaces/interface/mtu | /xp:interfaces/interface/name = 1500"
    ));
    assert_eq!(nombre(&c, &format!("count({m1} | {m2}) * 2")), 4.0);
}

// exigence: RFC7950-6.4-MUST-1
#[test]
fn xpath_relecture2_deref_respecte_les_masques() {
    let a = arbre_standard();
    let libre = ctx(&a, &e("eth0"));
    assert_eq!(nombre(&libre, "count(deref(ref))"), 1.0);
    let masque = ctx(&a, &e("eth0")).avec_noeuds_masques(vec![norm(&a, &e("eth1"))]);
    assert_eq!(nombre(&masque, "count(deref(ref))"), 0.0);
    assert_eq!(nombre(&masque, "count(../interface[name='eth1'])"), 0.0);
    // Une limite d'étapes basse borne aussi `deref`.
    let bas = ctx(&a, &e("eth0")).avec_limites(LimitesXPath {
        etapes: 3,
        ..LimitesXPath::default()
    });
    assert_eq!(
        erreur(&bas, "deref(ref)"),
        ErreurXPath::LimiteDepassee {
            limite: LimiteXPath::Etapes
        }
    );
}

// exigence: RFC7950-6.4-MUST-1
#[test]
fn xpath_relecture2_filtres_sur_une_primaire() {
    let a = arbre_standard();
    let eth0 = ctx(&a, &e("eth0"));
    assert_eq!(nombre(&eth0, "count(deref(ref)[1])"), 1.0);
    assert_eq!(nombre(&eth0, "count(deref(ref)[2])"), 0.0);
    assert_eq!(nombre(&eth0, "count(current()[1])"), 1.0);
    assert_eq!(chaine(&eth0, "string(current()[name='eth0']/name)"), "eth0");
    let avec_variable = ctx(&a, "").avec_variable(
        "x",
        ValeurXPath::Noeuds(vec![norm(&a, &e("eth0")), norm(&a, &e("eth1"))]),
    );
    assert_eq!(nombre(&avec_variable, "count($x[2])"), 1.0);
    assert_eq!(chaine(&avec_variable, "string($x[2]/name)"), "eth1");
    // Un filtre exige un ensemble de nœuds : erreur de type, pas de syntaxe.
    assert!(matches!(
        erreur(&ctx(&a, ""), "'a'[1]"),
        ErreurXPath::Type { .. }
    ));
}

// exigence: RFC7950-6.4-MUST-1
#[test]
fn xpath_relecture2_prefixe_etoile() {
    let a = arbre_standard();
    let c = ctx(&a, "");
    assert_eq!(nombre(&c, "count(/xp:interfaces/xp:*)"), 3.0);
    assert_eq!(nombre(&c, "count(/yp:*)"), 1.0);
    // 14 + 11 + 3 enfants des trois entrées.
    assert_eq!(nombre(&c, "count(/xp:interfaces/interface/xp:*)"), 28.0);
    assert_eq!(nombre(&ctx(&a, &e("eth0")), "count(xp:*)"), 14.0);
    assert_eq!(
        erreur(&c, "count(/zz:*)"),
        ErreurXPath::PrefixeInconnu {
            prefixe: "zz".to_owned()
        }
    );
    // `xp:` sans nom local est mal formé.
    assert!(matches!(
        analyser("xp:").err(),
        Some(ErreurXPath::Syntaxe { .. })
    ));
}

// exigence: RFC7950-6.4-MUST-3
#[test]
fn xpath_relecture2_barre_oblique_suivie_d_un_operateur() {
    let a = arbre_standard();
    let c = ctx(&a, "");
    assert!(booleen(&c, "/ = /"));
    assert_eq!(nombre(&c, "count(/ | /)"), 1.0);
    assert_eq!(
        noeuds(&c, "/ | /xp:interfaces"),
        vec!["/".to_owned(), "/ex-xp:interfaces".to_owned()]
    );
    assert!(booleen(&c, "count(/) = 1"));
    assert!(booleen(&c, "/ and true()"));
    // La valeur-chaîne de la racine n'est pas un nombre.
    assert!(!booleen(&c, "/ < 1"));
}

// exigence: BRIEF-TEST-7
#[test]
fn xpath_relecture2_profondeur_des_appels_a_l_evaluation() {
    let a = arbre_standard();
    let imbriques = "not(not(not(true())))";
    let large = ctx(&a, "").avec_limites(LimitesXPath {
        profondeur: 10,
        ..LimitesXPath::default()
    });
    assert!(!booleen(&large, imbriques));
    // Trois appels imbriqués dépassent une limite de 2, à l'évaluation aussi.
    let serre = ctx(&a, "").avec_limites(LimitesXPath {
        profondeur: 2,
        ..LimitesXPath::default()
    });
    assert_eq!(
        erreur(&serre, imbriques),
        ErreurXPath::LimiteDepassee {
            limite: LimiteXPath::Profondeur
        }
    );
    // Sous la limite : l'erreur est celle de la fonction inconnue, jamais une limite.
    match erreur(&large, "f(g((a[b])))") {
        ErreurXPath::FonctionInconnue { nom } => assert!(nom == "f" || nom == "g", "{nom}"),
        autre => panic!("FonctionInconnue attendue, reçu {autre:?}"),
    }
}

// exigence: RFC7950-6.4-MUST-1
#[test]
fn xpath_relecture2_module_des_noms_sans_prefixe() {
    let a = arbre_standard();
    // Nœud courant dans `ex-xp` : `name` est `ex-xp:name`, absent d'une entrée de `ex-yp`.
    let eth0 = ctx(&a, &e("eth0"));
    assert_eq!(
        nombre(&eth0, "count(/yp:interfaces/yp:interface[name='y1'])"),
        0.0
    );
    assert_eq!(
        nombre(&eth0, "count(/yp:interfaces/yp:interface[yp:name='y1'])"),
        1.0
    );
    assert_eq!(nombre(&eth0, "count(/yp:interfaces/z)"), 0.0);
    assert_eq!(nombre(&eth0, "count(/yp:interfaces/yp:z)"), 1.0);
    assert_eq!(
        nombre(&eth0, "count(/xp:interfaces/interface[name='eth0'])"),
        1.0
    );
    // Nœud courant : la racine : n'importe quel module.
    let racine = ctx(&a, "");
    assert_eq!(
        nombre(&racine, "count(/yp:interfaces/interface[name='y1'])"),
        1.0
    );
    assert_eq!(nombre(&racine, "count(/interfaces/interface)"), 4.0);
}
