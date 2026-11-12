//! Tests d'acceptation (WP211T) : validation complète de `nos_data::validation` (J2, contrat WP201) :
//! `must`, `when`, `leafref`, `unique`, `min/max-elements`, choix, suppressions automatiques et
//! validation partielle. Les propriétés sont dans `prop_validation_complete.rs`.
//!
//! Écarts à la spec WP211T, tranchés en faveur du contrat WP201 (proposition et squelette) :
//! - la validation travaille sur `forme_complete` : les feuilles à défaut comptent pour `unique` et
//!   `leafref` (tests `vc_unique_defaut_compte`, `vc_leafref_cible_par_defaut`) ;
//! - le `must` de l'entrée de liste est `not(mtu) or mtu >= 576` : une entrée sans `mtu` ne viole rien,
//!   et les cas `when` (`mtu` à 900) ne déclenchent pas le `must` du modèle ;
//! - `vc_suppressions_choice_autre_case` passe par une édition qui introduit l'autre cas : un arbre
//!   n'a jamais deux cas d'un même `choice` (I3), l'arbre retire l'ancien cas lui-même ;
//!   `appliquer_suppressions` n'a plus rien à retirer ; le retrait des nœuds d'un `case` dont le
//!   `when` est faux est vérifié par `vc_suppressions_when_sur_case` ;
//! - le `must` d'un conteneur sans `presence` absent n'est pas évalué (choix assumé du contrat, écart
//!   avec RFC 7950 §7.5.3 : `vc_must_conteneur_sans_presence`) ;
//! - `valider_modifications` rend `SchemaDifferent` pour une différence d'un autre schéma ;
//! - `etiquette_application_finale` rend le `error-app-tag` du modèle ;
//! - les tests de validation partielle comparent à `valider_complet` ; ils construisent la différence
//!   par `diff` (J1) entre l'arbre précédent et l'arbre final.
//!
//! Notation : `i(n)` est le chemin `/ex-vc:conf/interface[name='n']`.

use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use nos_data::arbre::ArbreDonnees;
use nos_data::chemin::CheminDonnees;
use nos_data::diff::{Difference, diff};
use nos_data::erreurs::{ErreurDonnees, ErreurValidation, GenreValidation, RapportValidation};
use nos_data::validation::{
    OptionsValidation, OptionsValidationComplete, Portee, appliquer_suppressions, valider,
    valider_complet, valider_modifications,
};
use nos_data::xpath::LimitesXPath;
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};

const EX_VC: &str = r#"
module ex-vc {
  yang-version 1.1; namespace "urn:nos:test:vc"; prefix vc;
  container conf {
    leaf plafond { type uint16; }
    leaf lien-zone { type leafref { path "/conf/machine/zone"; } }
    list interface {
      key name;
      unique "serial site";
      must "not(mtu) or mtu >= 576" { error-message "mtu trop petit"; error-app-tag "mtu-min"; }
      leaf name { type string; }
      leaf mtu { type uint16; }
      leaf ref { type leafref { path "/conf/interface/name"; require-instance true; } }
      leaf ref-libre { type leafref { path "/conf/interface/name"; require-instance false; } }
      leaf serial { type string; }
      leaf site { type string; }
      leaf limite { type uint16;
        must "not(/conf/plafond) or . <= /conf/plafond" { error-message "limite au-dessus du plafond"; } }
      leaf debit { type uint32; when "../mtu > 1000"; }
      container opt { presence "opt"; when "../debit"; leaf x { type string; mandatory true; } leaf y { type string; } }
      choice mode { mandatory true;
        case a { leaf a1 { type string; } }
        case b { leaf b1 { type string; } } }
      choice transport {
        case tcp { when "mtu > 1000"; leaf tcp1 { type uint16; } leaf tcp2 { type uint16; } }
        case udp { leaf udp1 { type uint16; } } }
    }
    list machine { key id; unique "serial zone";
      leaf id { type string; } leaf serial { type string; } leaf zone { type string; default "z0"; } }
    list vlan { key id; min-elements 1; max-elements 3; leaf id { type uint16; } }
    leaf-list tag { type string; }
    leaf-list ref-tag { type leafref { path "../tag"; } }
    container verif { must "../plafond"; leaf v { type string; } }
    container grp { leaf g { type string; when "/conf/plafond > 5"; } }
    container etat { config false; must "compteur < 10"; leaf compteur { type uint32; } }
  }
}
"#;

/// M1 refuse un cycle de `when` écrit avec des chemins directs (`../b` et `../a`) ; un test par nom
/// local (`../*[local-name()='b']`) passe la compilation et reste un vrai cycle de lecture.
const EX_VC_CYCLE: &str = r#"
module ex-vc-cycle {
  yang-version 1.1; namespace "urn:nos:test:vc-cycle"; prefix vcc;
  container c {
    leaf a { type string; when "../*[local-name()='b']"; }
    leaf b { type string; when "../*[local-name()='a']"; }
  }
}
"#;

const EX_VC_FONCTION: &str = r#"
module ex-vc-fonction {
  yang-version 1.1; namespace "urn:nos:test:vc-fonction"; prefix vcf;
  container c { leaf x { type string; must "count(1)"; } }
}
"#;

fn reussi<T, E: std::fmt::Debug>(r: Result<T, E>, quoi: &str) -> T {
    match r {
        Ok(v) => v,
        Err(e) => panic!("{quoi} : {e:?}"),
    }
}

fn construire(modules: &[&str]) -> Arc<ContexteYang> {
    let mut b = ConstructeurContexte::nouveau();
    for m in modules {
        b = reussi(
            b.ajouter_module_texte(m, FormatSource::Yang),
            "module de test",
        );
    }
    Arc::new(reussi(b.compiler(), "compilation du schéma de test"))
}

fn ctx() -> Arc<ContexteYang> {
    static C: OnceLock<Arc<ContexteYang>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| construire(&[EX_VC])))
}

fn ctx_cycle() -> Arc<ContexteYang> {
    static C: OnceLock<Arc<ContexteYang>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| construire(&[EX_VC_CYCLE])))
}

fn ctx_fonction() -> Arc<ContexteYang> {
    static C: OnceLock<Arc<ContexteYang>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| construire(&[EX_VC_FONCTION])))
}

fn ch(texte: &str) -> CheminDonnees {
    reussi(CheminDonnees::analyser(texte), texte)
}

fn i(nom: &str) -> String {
    format!("/ex-vc:conf/interface[name='{nom}']")
}

fn vlan(id: u16) -> String {
    format!("/ex-vc:conf/vlan[id='{id}']")
}

fn machine(id: &str) -> String {
    format!("/ex-vc:conf/machine[id='{id}']")
}

fn txt(a: &mut ArbreDonnees, chemin: &str, texte: &str) {
    reussi(a.definir_texte(&ch(chemin), texte), chemin);
}

fn cree(a: &mut ArbreDonnees, chemin: &str) {
    reussi(a.creer(&ch(chemin)), chemin);
}

fn retire(a: &mut ArbreDonnees, chemin: &str) {
    reussi(a.supprimer(&ch(chemin)), chemin);
}

/// Arbre valide minimal : `eth0` (`mtu` 1500, cas `a`) et le `vlan` 1 exigé par `min-elements`.
fn base() -> ArbreDonnees {
    let mut a = ArbreDonnees::nouveau(ctx());
    txt(&mut a, &format!("{}/mtu", i("eth0")), "1500");
    txt(&mut a, &format!("{}/a1", i("eth0")), "x");
    cree(&mut a, &vlan(1));
    a
}

/// Ajoute à `a` une entrée `nom` valide (`mtu` 1500, cas `a`), avec `serial` et `site` facultatifs.
fn ajouter_entree(a: &mut ArbreDonnees, nom: &str, serial: Option<&str>, site: Option<&str>) {
    txt(a, &format!("{}/mtu", i(nom)), "1500");
    txt(a, &format!("{}/a1", i(nom)), "x");
    if let Some(s) = serial {
        txt(a, &format!("{}/serial", i(nom)), s);
    }
    if let Some(s) = site {
        txt(a, &format!("{}/site", i(nom)), s);
    }
}

fn options() -> OptionsValidationComplete {
    OptionsValidationComplete::default()
}

fn options_tout() -> OptionsValidationComplete {
    OptionsValidationComplete {
        portee: Portee::Tout,
        ..OptionsValidationComplete::default()
    }
}

fn complet(a: &ArbreDonnees) -> Result<(), RapportValidation> {
    valider_complet(a, &options())
}

fn rapport_de<T>(r: Result<T, RapportValidation>, quoi: &str) -> RapportValidation {
    match r {
        Err(r) => r,
        Ok(_) => panic!("{quoi} : validation acceptée à tort"),
    }
}

/// Nom court du genre, pour comparer des listes sans les textes que le contrat laisse libres.
fn nom_genre(g: &GenreValidation) -> &'static str {
    match g {
        GenreValidation::ObligatoireManquant { .. } => "obligatoire",
        GenreValidation::ChoixObligatoireManquant { .. } => "choix",
        GenreValidation::NoeudNonConfig => "non-config",
        GenreValidation::NoeudInconnu => "inconnu",
        GenreValidation::ValeurInvalide { .. } => "valeur-invalide",
        GenreValidation::CleManquante { .. } => "cle",
        GenreValidation::MustViolation { .. } => "must",
        GenreValidation::WhenFaux { .. } => "when",
        GenreValidation::InstanceRequise { .. } => "instance",
        GenreValidation::ValeurNonUnique { .. } => "unique",
        GenreValidation::TropPeuDElements { .. } => "trop-peu",
        GenreValidation::TropDElements { .. } => "trop",
        GenreValidation::ExpressionInvalide { .. } => "expression",
        GenreValidation::SchemaDifferent { .. } => "schema",
    }
}

/// Le rapport comme liste (chemin, nom court du genre), dans l'ordre du rapport.
fn resume(r: &RapportValidation) -> Vec<(CheminDonnees, &'static str)> {
    r.erreurs
        .iter()
        .map(|e| (e.chemin.clone(), nom_genre(&e.genre)))
        .collect()
}

fn attendu(liste: &[(&str, &'static str)]) -> Vec<(CheminDonnees, &'static str)> {
    liste.iter().map(|(c, g)| (ch(c), *g)).collect()
}

fn trie_et_sans_doublon(r: &RapportValidation) -> bool {
    r.erreurs.windows(2).all(|w| w[0] < w[1])
}

fn erreur_en<'a>(r: &'a RapportValidation, chemin: &str) -> Option<&'a ErreurValidation> {
    let c = ch(chemin);
    r.erreurs.iter().find(|e| e.chemin == c)
}

// ---------------------------------------------------------------------------------------------
// must
// ---------------------------------------------------------------------------------------------

// exigence: RFC7950-7.5.3-MUST-1
#[test]
fn vc_must_vrai_aucune_violation() {
    let a = base();
    assert_eq!(complet(&a), Ok(()));
}

// exigence: RFC7950-15.4-MUST-1, RFC7950-8.1-MUST-11
#[test]
fn vc_must_faux_message_et_app_tag_du_modele() {
    let mut a = base();
    txt(&mut a, &format!("{}/mtu", i("eth0")), "100");
    let r = rapport_de(complet(&a), "mtu 100");
    assert_eq!(resume(&r), attendu(&[(&i("eth0"), "must")]));
    let e = &r.erreurs[0];
    assert_eq!(e.etiquette_netconf(), "operation-failed");
    assert_eq!(e.etiquette_application_finale(), Some("mtu-min"));
    assert_eq!(e.message, "mtu trop petit");
    assert_eq!(
        e.genre,
        GenreValidation::MustViolation {
            expression: "not(mtu) or mtu >= 576".to_owned(),
            message_modele: Some("mtu trop petit".to_owned()),
            etiquette_app_modele: Some("mtu-min".to_owned()),
        }
    );
    // L'étiquette de l'erreur d'ensemble suit la première erreur, avec le tag du modèle.
    let globale = ErreurDonnees::Validation(r);
    assert_eq!(globale.etiquette_application(), Some("mtu-min"));
}

// exigence: RFC7950-7.5.3-MUST-1
#[test]
fn vc_must_sur_liste_contexte_par_entree() {
    let mut a = base();
    ajouter_entree(&mut a, "eth1", None, None);
    txt(&mut a, &format!("{}/mtu", i("eth1")), "100");
    let r = rapport_de(complet(&a), "eth1 viole");
    assert_eq!(resume(&r), attendu(&[(&i("eth1"), "must")]));
}

// exigence: RFC7950-7.5.3-MUST-1
#[test]
fn vc_must_sur_liste_vide() {
    // Aucune entrée d'interface : aucun `must` à évaluer, le `vlan` suffit à l'arbre.
    let mut a = ArbreDonnees::nouveau(ctx());
    cree(&mut a, &vlan(1));
    assert_eq!(complet(&a), Ok(()));
}

// exigence: RFC7950-8.1-MUST-11
#[test]
fn vc_must_lit_ailleurs_dans_l_arbre() {
    let mut a = base();
    txt(&mut a, "/ex-vc:conf/plafond", "100");
    txt(&mut a, &format!("{}/limite", i("eth0")), "50");
    assert_eq!(complet(&a), Ok(()));

    // L'autre branche change : le `must` de `limite` lit `/conf/plafond`.
    txt(&mut a, "/ex-vc:conf/plafond", "10");
    let r = rapport_de(complet(&a), "plafond 10");
    let chemin = format!("{}/limite", i("eth0"));
    assert_eq!(resume(&r), attendu(&[(&chemin, "must")]));
    assert_eq!(r.erreurs[0].message, "limite au-dessus du plafond");
}

// exigence: RFC7950-7.5.3-MUST-1, RFC7950-15.4-MUST-1
#[test]
fn vc_must_conteneur_sans_presence_absent() {
    // Conteneur sans `presence` absent : son `must` (faux : `plafond` manque) n'est pas évalué.
    let a = base();
    assert!(a.obtenir(&ch("/ex-vc:conf/verif")).is_none());
    assert_eq!(complet(&a), Ok(()));

    // Présent (il a un enfant) : le `must` est évalué ; sans message ni tag du modèle.
    let mut b = base();
    txt(&mut b, "/ex-vc:conf/verif/v", "x");
    let r = rapport_de(complet(&b), "verif présent");
    assert_eq!(resume(&r), attendu(&[("/ex-vc:conf/verif", "must")]));
    let e = &r.erreurs[0];
    assert!(!e.message.is_empty());
    assert_eq!(e.etiquette_application(), Some("must-violation"));
    assert_eq!(e.etiquette_application_finale(), Some("must-violation"));
    assert!(matches!(
        &e.genre,
        GenreValidation::MustViolation {
            message_modele: None,
            etiquette_app_modele: None,
            ..
        }
    ));
}

// ---------------------------------------------------------------------------------------------
// when
// ---------------------------------------------------------------------------------------------

// exigence: RFC7950-8.1-MUST-10
#[test]
fn vc_when_faux_noeud_present() {
    let mut a = base();
    txt(&mut a, &format!("{}/mtu", i("eth0")), "900");
    txt(&mut a, &format!("{}/debit", i("eth0")), "100");
    let r = rapport_de(complet(&a), "debit sous when faux");
    let chemin = format!("{}/debit", i("eth0"));
    assert_eq!(resume(&r), attendu(&[(&chemin, "when")]));
    assert_eq!(
        r.erreurs[0].genre,
        GenreValidation::WhenFaux {
            expression: "../mtu > 1000".to_owned()
        }
    );
}

// exigence: RFC7950-8.1-MUST-10
#[test]
fn vc_when_vrai_accepte() {
    let mut a = base();
    txt(&mut a, &format!("{}/debit", i("eth0")), "100");
    assert_eq!(complet(&a), Ok(()));
}

// exigence: RFC7950-8.1-MUST-10
#[test]
fn vc_when_case_vrai_accepte() {
    // Le `when` du `case` `tcp` (`mtu > 1000`) a l'entrée pour contexte : vrai avec `mtu` à 1500.
    let mut a = base();
    txt(&mut a, &format!("{}/tcp1", i("eth0")), "80");
    assert_eq!(complet(&a), Ok(()));
}

// exigence: RFC7950-7.21.5-MUST-3
#[test]
fn vc_when_ordre_de_dependance() {
    let attendu_rapport = attendu(&[
        (&format!("{}/debit", i("eth0")), "when"),
        (&format!("{}/opt", i("eth0")), "when"),
    ]);

    // `mtu` d'abord, puis `debit`, puis `opt`.
    let mut a = base();
    txt(&mut a, &format!("{}/mtu", i("eth0")), "900");
    txt(&mut a, &format!("{}/debit", i("eth0")), "100");
    txt(&mut a, &format!("{}/opt/x", i("eth0")), "v");
    let r1 = rapport_de(complet(&a), "ordre 1");
    assert_eq!(resume(&r1), attendu_rapport);

    // Ordre d'insertion inverse : `opt`, puis `debit`, puis `mtu`.
    let mut b = ArbreDonnees::nouveau(ctx());
    txt(&mut b, &format!("{}/opt/x", i("eth0")), "v");
    txt(&mut b, &format!("{}/debit", i("eth0")), "100");
    txt(&mut b, &format!("{}/mtu", i("eth0")), "900");
    txt(&mut b, &format!("{}/a1", i("eth0")), "x");
    cree(&mut b, &vlan(1));
    let r2 = rapport_de(complet(&b), "ordre 2");
    assert_eq!(r1, r2);
}

// exigence: RFC7950-7.21.5-MUST-3
#[test]
fn vc_when_contexte_parent_et_factice() {
    // `when` du `case` `tcp` (contexte = l'entrée, le plus proche ancêtre nœud de données) : faux
    // avec `mtu` à 900. Les nœuds du `case` sont signalés (`when`), sans autre violation sur eux.
    // `debit` : `when` du nœud lui-même (contexte factice, `..` désigne l'entrée), aussi faux.
    let mut a = base();
    txt(&mut a, &format!("{}/mtu", i("eth0")), "900");
    txt(&mut a, &format!("{}/tcp1", i("eth0")), "80");
    txt(&mut a, &format!("{}/tcp2", i("eth0")), "81");
    txt(&mut a, &format!("{}/debit", i("eth0")), "100");
    let r = rapport_de(complet(&a), "when faux sur case et sur nœud");
    assert_eq!(
        resume(&r),
        attendu(&[
            (&format!("{}/debit", i("eth0")), "when"),
            (&format!("{}/tcp1", i("eth0")), "when"),
            (&format!("{}/tcp2", i("eth0")), "when"),
        ])
    );
    assert!(trie_et_sans_doublon(&r));

    // Même arbre avec `mtu` à 1500 : les deux `when` sont vrais.
    txt(&mut a, &format!("{}/mtu", i("eth0")), "1500");
    assert_eq!(complet(&a), Ok(()));
}

// exigence: RFC7950-7.21.5-MUST-4
#[test]
fn vc_when_dependance_circulaire_modele_invalide() {
    let mut a = ArbreDonnees::nouveau(ctx_cycle());
    txt(&mut a, "/ex-vc-cycle:c/a", "1");
    txt(&mut a, "/ex-vc-cycle:c/b", "2");

    let debut = Instant::now();
    let r = rapport_de(valider_complet(&a, &options()), "cycle de when");
    assert!(debut.elapsed() < Duration::from_secs(1), "pas de boucle");
    assert_eq!(
        resume(&r),
        attendu(&[
            ("/ex-vc-cycle:c/a", "expression"),
            ("/ex-vc-cycle:c/b", "expression")
        ])
    );

    // Les suppressions refusent aussi le cycle, et l'arbre reste intact (atomique).
    let avant = a.clone();
    let debut = Instant::now();
    let s = rapport_de(appliquer_suppressions(&mut a, &options()), "suppressions");
    assert!(debut.elapsed() < Duration::from_secs(1), "pas de boucle");
    assert!(
        s.erreurs
            .iter()
            .all(|e| nom_genre(&e.genre) == "expression")
    );
    assert!(a == avant, "arbre inchangé après une erreur");
}

// exigence: RFC7950-8.1-MUST-10
#[test]
fn vc_mandatory_sous_when_faux_sans_violation() {
    // `debit` absent : le `when` de `opt` est faux ; `opt` est absent, `x` obligatoire non vérifié.
    let a = base();
    assert!(a.obtenir(&ch(&format!("{}/opt", i("eth0")))).is_none());
    assert_eq!(complet(&a), Ok(()));
}

// exigence: RFC7950-8.1-MUST-10, RFC7950-7.9.4-MUST-1
#[test]
fn vc_when_vrai_obligatoire_manquant() {
    // `debit` présent : le `when` de `opt` est vrai ; `opt` existe (par `y`) sans son `x` obligatoire.
    let mut a = base();
    txt(&mut a, &format!("{}/debit", i("eth0")), "100");
    txt(&mut a, &format!("{}/opt/y", i("eth0")), "v");
    let r = rapport_de(complet(&a), "x manquant");
    assert_eq!(
        resume(&r),
        attendu(&[(&format!("{}/opt", i("eth0")), "obligatoire")])
    );
    assert_eq!(
        r.erreurs[0].genre,
        GenreValidation::ObligatoireManquant {
            nom: "x".to_owned()
        }
    );
}

// ---------------------------------------------------------------------------------------------
// suppressions automatiques
// ---------------------------------------------------------------------------------------------

// exigence: RFC7950-8.1-MUST-10
#[test]
fn vc_suppressions_when() {
    let mut a = base();
    txt(&mut a, &format!("{}/debit", i("eth0")), "100");
    txt(&mut a, &format!("{}/mtu", i("eth0")), "900");
    let debit = format!("{}/debit", i("eth0"));
    assert!(complet(&a).is_err(), "when faux avant les suppressions");

    let retires = reussi(appliquer_suppressions(&mut a, &options()), "suppressions");
    assert_eq!(retires, vec![ch(&debit)]);
    assert!(a.obtenir(&ch(&debit)).is_none());
    assert_eq!(complet(&a), Ok(()));
}

// exigence: RFC7950-8.1-MUST-10, RFC7950-7.21.5-MUST-3
#[test]
fn vc_suppressions_cascade() {
    let mut a = base();
    txt(&mut a, &format!("{}/debit", i("eth0")), "100");
    txt(&mut a, &format!("{}/opt/x", i("eth0")), "v");
    txt(&mut a, &format!("{}/mtu", i("eth0")), "900");

    // `debit` part, puis le `when` de `opt` (`../debit`) devient faux : `opt` part avec son `x`.
    let retires = reussi(appliquer_suppressions(&mut a, &options()), "suppressions");
    assert_eq!(
        retires,
        vec![
            ch(&format!("{}/debit", i("eth0"))),
            ch(&format!("{}/opt", i("eth0")))
        ]
    );
    assert!(a.obtenir(&ch(&format!("{}/opt/x", i("eth0")))).is_none());
    assert_eq!(complet(&a), Ok(()));
}

// exigence: RFC7950-8.1-MUST-10
#[test]
fn vc_suppressions_conteneur_vide_rendu() {
    // `g` est sous un `when` faux (`plafond` à 3) : son retrait vide `grp`, que l'arbre retire aussi.
    let mut a = base();
    txt(&mut a, "/ex-vc:conf/plafond", "3");
    txt(&mut a, "/ex-vc:conf/grp/g", "v");
    let retires = reussi(appliquer_suppressions(&mut a, &options()), "suppressions");
    assert_eq!(
        retires,
        vec![ch("/ex-vc:conf/grp"), ch("/ex-vc:conf/grp/g")]
    );
    assert!(a.obtenir(&ch("/ex-vc:conf/grp")).is_none());
    assert_eq!(complet(&a), Ok(()));
}

// exigence: RFC7950-8.1-MUST-10
#[test]
fn vc_suppressions_choice_autre_case() {
    // Le cas `a` est présent ; l'édition introduit le cas `b` : l'arbre n'a jamais deux cas d'un
    // même `choice`, l'ancien cas est retiré par l'édition.
    let mut a = base();
    let a1 = format!("{}/a1", i("eth0"));
    let b1 = format!("{}/b1", i("eth0"));
    assert!(a.obtenir(&ch(&a1)).is_some());
    txt(&mut a, &b1, "y");
    assert!(a.obtenir(&ch(&a1)).is_none(), "ancien cas retiré");
    assert!(a.obtenir(&ch(&b1)).is_some());

    // L'arbre édité est valide ; les suppressions n'ont rien à retirer et ne changent rien.
    assert_eq!(complet(&a), Ok(()));
    let avant = a.clone();
    let retires = reussi(appliquer_suppressions(&mut a, &options()), "suppressions");
    assert_eq!(retires, Vec::<CheminDonnees>::new());
    assert!(a == avant);
}

// exigence: RFC7950-8.1-MUST-10, RFC7950-7.21.5-MUST-3
#[test]
fn vc_suppressions_when_sur_case() {
    // Le `when` du `case` `tcp` (`mtu > 1000`) est faux : tous les nœuds du cas sont retirés.
    let mut a = base();
    txt(&mut a, &format!("{}/tcp1", i("eth0")), "80");
    txt(&mut a, &format!("{}/tcp2", i("eth0")), "81");
    txt(&mut a, &format!("{}/mtu", i("eth0")), "900");
    let r = rapport_de(complet(&a), "case sous when faux");
    assert_eq!(
        resume(&r),
        attendu(&[
            (&format!("{}/tcp1", i("eth0")), "when"),
            (&format!("{}/tcp2", i("eth0")), "when")
        ])
    );
    let retires = reussi(appliquer_suppressions(&mut a, &options()), "suppressions");
    assert_eq!(
        retires,
        vec![
            ch(&format!("{}/tcp1", i("eth0"))),
            ch(&format!("{}/tcp2", i("eth0")))
        ]
    );
    assert_eq!(complet(&a), Ok(()));
}

// exigence: RFC7950-8.1-MUST-10
#[test]
fn vc_suppressions_idempotentes() {
    let mut a = base();
    txt(&mut a, &format!("{}/debit", i("eth0")), "100");
    txt(&mut a, &format!("{}/opt/x", i("eth0")), "v");
    txt(&mut a, &format!("{}/mtu", i("eth0")), "900");
    let premiere = reussi(appliquer_suppressions(&mut a, &options()), "premier appel");
    assert!(!premiere.is_empty());
    let apres = a.clone();
    let seconde = reussi(appliquer_suppressions(&mut a, &options()), "second appel");
    assert_eq!(seconde, Vec::<CheminDonnees>::new());
    assert!(a == apres, "arbre identique");
}

// exigence: RFC7950-8.1-MUST-10
#[test]
fn vc_suppressions_desactivees() {
    let mut a = base();
    txt(&mut a, &format!("{}/debit", i("eth0")), "100");
    txt(&mut a, &format!("{}/mtu", i("eth0")), "900");
    let avant = a.clone();
    let sans = OptionsValidationComplete {
        suppressions_automatiques: false,
        ..OptionsValidationComplete::default()
    };
    let retires = reussi(appliquer_suppressions(&mut a, &sans), "désactivées");
    assert_eq!(retires, Vec::<CheminDonnees>::new());
    assert!(a == avant, "rien n'est retiré");
    // Le `when` faux reste une erreur de validation.
    let r = rapport_de(valider_complet(&a, &sans), "when faux");
    assert_eq!(
        resume(&r),
        attendu(&[(&format!("{}/debit", i("eth0")), "when")])
    );
}

// ---------------------------------------------------------------------------------------------
// choix obligatoire, leafref, unique, min/max-elements
// ---------------------------------------------------------------------------------------------

// exigence: RFC7950-7.9.4-MUST-1, RFC7950-15.6-MUST-1
#[test]
fn vc_choix_obligatoire_sans_case() {
    let mut a = base();
    txt(&mut a, &format!("{}/mtu", i("eth1")), "1500");
    let r = rapport_de(complet(&a), "eth1 sans cas");
    assert_eq!(resume(&r), attendu(&[(&i("eth1"), "choix")]));
    let e = &r.erreurs[0];
    assert_eq!(
        e.genre,
        GenreValidation::ChoixObligatoireManquant {
            nom: "mode".to_owned()
        }
    );
    assert_eq!(e.etiquette_application_finale(), Some("missing-choice"));
    assert_eq!(e.etiquette_netconf(), "data-missing");
}

// exigence: RFC7950-9.9-MUST-1
#[test]
fn vc_leafref_valeur_existante() {
    let mut a = base();
    txt(&mut a, &format!("{}/ref", i("eth0")), "eth0");
    assert_eq!(complet(&a), Ok(()));
}

// exigence: RFC7950-9.9.3-MUST-1, RFC7950-15.5-MUST-1, RFC7950-8.1-MUST-12
#[test]
fn vc_leafref_absent_instance_requise() {
    let mut a = base();
    txt(&mut a, &format!("{}/ref", i("eth0")), "zz");
    let r = rapport_de(complet(&a), "ref sans cible");
    let chemin = format!("{}/ref", i("eth0"));
    assert_eq!(resume(&r), attendu(&[(&chemin, "instance")]));
    let e = &r.erreurs[0];
    assert_eq!(
        e.genre,
        GenreValidation::InstanceRequise {
            valeur: "zz".to_owned()
        }
    );
    assert_eq!(e.etiquette_netconf(), "data-missing");
    assert_eq!(e.etiquette_application_finale(), Some("instance-required"));
}

// exigence: RFC7950-9.9.3-MUST-1
#[test]
fn vc_leafref_sans_require_instance() {
    let mut a = base();
    txt(&mut a, &format!("{}/ref-libre", i("eth0")), "zz");
    assert_eq!(complet(&a), Ok(()));
}

// exigence: RFC7950-9.9.2-MUST-3
#[test]
fn vc_leafref_vers_leaf_list() {
    let mut a = base();
    cree(&mut a, "/ex-vc:conf/tag[.='a']");
    cree(&mut a, "/ex-vc:conf/ref-tag[.='a']");
    assert_eq!(complet(&a), Ok(()));

    let mut b = base();
    cree(&mut b, "/ex-vc:conf/tag[.='b']");
    cree(&mut b, "/ex-vc:conf/ref-tag[.='a']");
    let r = rapport_de(complet(&b), "tag a absent");
    assert_eq!(
        resume(&r),
        attendu(&[("/ex-vc:conf/ref-tag[.='a']", "instance")])
    );
}

// exigence: RFC7950-9.9-MUST-1
#[test]
fn vc_leafref_feuille_defaut_compte() {
    // `machine` m1 n'a pas de `zone` explicite : la valeur par défaut `z0` est une cible valide.
    let mut a = base();
    txt(&mut a, &format!("{}/serial", machine("m1")), "S1");
    txt(&mut a, "/ex-vc:conf/lien-zone", "z0");
    assert!(a.obtenir(&ch(&format!("{}/zone", machine("m1")))).is_none());
    assert_eq!(complet(&a), Ok(()));

    // Une valeur qui n'est pas la valeur par défaut n'a pas de cible.
    txt(&mut a, "/ex-vc:conf/lien-zone", "z9");
    let r = rapport_de(complet(&a), "z9");
    assert_eq!(
        resume(&r),
        attendu(&[("/ex-vc:conf/lien-zone", "instance")])
    );
}

// exigence: RFC7950-8.1-MUST-13
#[test]
fn vc_unique_respecte() {
    let mut a = base();
    ajouter_entree(&mut a, "eth1", Some("S1"), Some("paris"));
    ajouter_entree(&mut a, "eth2", Some("S1"), Some("lyon"));
    assert_eq!(complet(&a), Ok(()));
}

// exigence: RFC7950-7.8.3-MUST-4, RFC7950-15.1-MUST-1
#[test]
fn vc_unique_viole_cite_les_deux_entrees() {
    let mut a = base();
    ajouter_entree(&mut a, "eth1", Some("S1"), Some("paris"));
    ajouter_entree(&mut a, "eth2", Some("S1"), Some("paris"));
    let r = rapport_de(complet(&a), "unique violé");
    assert_eq!(resume(&r), attendu(&[(&i("eth2"), "unique")]));
    let e = &r.erreurs[0];
    assert_eq!(
        e.genre,
        GenreValidation::ValeurNonUnique {
            autre_entree: ch(&i("eth1")),
            feuilles: vec![
                ch(&format!("{}/serial", i("eth2"))),
                ch(&format!("{}/site", i("eth2")))
            ],
        }
    );
    assert_eq!(
        e.message,
        format!(
            "unicité violée : les entrées {} et {} ont les mêmes valeurs pour serial, site",
            ch(&i("eth1")),
            ch(&i("eth2"))
        )
    );
    assert_eq!(e.etiquette_netconf(), "operation-failed");
    assert_eq!(e.etiquette_application_finale(), Some("data-not-unique"));
}

// exigence: RFC7950-7.8.3-MUST-4
#[test]
fn vc_unique_trois_entrees_deux_erreurs() {
    let mut a = base();
    ajouter_entree(&mut a, "eth1", Some("S1"), Some("paris"));
    ajouter_entree(&mut a, "eth2", Some("S1"), Some("paris"));
    ajouter_entree(&mut a, "eth3", Some("S1"), Some("paris"));
    let r = rapport_de(complet(&a), "trois entrées égales");
    assert_eq!(
        resume(&r),
        attendu(&[(&i("eth2"), "unique"), (&i("eth3"), "unique")])
    );
    // Chaque erreur désigne la première entrée du groupe.
    for e in &r.erreurs {
        assert!(matches!(
            &e.genre,
            GenreValidation::ValeurNonUnique { autre_entree, .. } if *autre_entree == ch(&i("eth1"))
        ));
    }
}

// exigence: RFC7950-7.8.3-MUST-4
#[test]
fn vc_unique_feuille_absente_ignoree() {
    let mut a = base();
    ajouter_entree(&mut a, "eth1", Some("S1"), Some("paris"));
    ajouter_entree(&mut a, "eth2", Some("S1"), None);
    assert_eq!(complet(&a), Ok(()));
}

// exigence: RFC7950-7.8.3-MUST-4
#[test]
fn vc_unique_feuille_defaut_compte() {
    // `zone` vaut `z0` par défaut : deux machines de même `serial` sans `zone` explicite sont égales.
    let mut a = base();
    txt(&mut a, &format!("{}/serial", machine("m1")), "S1");
    txt(&mut a, &format!("{}/serial", machine("m2")), "S1");
    let r = rapport_de(complet(&a), "défauts égaux");
    assert_eq!(resume(&r), attendu(&[(&machine("m2"), "unique")]));
    assert!(matches!(
        &r.erreurs[0].genre,
        GenreValidation::ValeurNonUnique { autre_entree, feuilles }
            if *autre_entree == ch(&machine("m1"))
                && *feuilles == vec![
                    ch(&format!("{}/serial", machine("m2"))),
                    ch(&format!("{}/zone", machine("m2")))
                ]
    ));

    // Une `zone` explicite différente de la valeur par défaut rend les entrées distinctes.
    txt(&mut a, &format!("{}/zone", machine("m2")), "z1");
    assert_eq!(complet(&a), Ok(()));
}

// exigence: RFC7950-7.7.5-MUST-1, RFC7950-15.3-MUST-1
#[test]
fn vc_min_elements() {
    let mut a = ArbreDonnees::nouveau(ctx());
    txt(&mut a, &format!("{}/mtu", i("eth0")), "1500");
    txt(&mut a, &format!("{}/a1", i("eth0")), "x");
    let r = rapport_de(complet(&a), "aucun vlan");
    assert_eq!(resume(&r), attendu(&[("/ex-vc:conf", "trop-peu")]));
    let e = &r.erreurs[0];
    assert_eq!(
        e.genre,
        GenreValidation::TropPeuDElements {
            nom: "vlan".to_owned(),
            minimum: 1,
            trouve: 0
        }
    );
    assert_eq!(e.etiquette_netconf(), "operation-failed");
    assert_eq!(e.etiquette_application_finale(), Some("too-few-elements"));
}

// exigence: RFC7950-7.7.5-MUST-1
#[test]
fn vc_min_elements_conteneur_absent() {
    // Arbre vide : `conf` (sans `presence`) est absent, mais le contrôle traverse quand même.
    let a = ArbreDonnees::nouveau(ctx());
    let r = rapport_de(complet(&a), "arbre vide");
    assert_eq!(resume(&r), attendu(&[("/ex-vc:conf", "trop-peu")]));
}

// exigence: RFC7950-15.2-MUST-1
#[test]
fn vc_max_elements() {
    let mut a = base();
    cree(&mut a, &vlan(2));
    cree(&mut a, &vlan(3));
    assert_eq!(complet(&a), Ok(()), "trois vlan : à la limite");
    cree(&mut a, &vlan(4));
    let r = rapport_de(complet(&a), "quatre vlan");
    assert_eq!(resume(&r), attendu(&[("/ex-vc:conf", "trop")]));
    let e = &r.erreurs[0];
    assert_eq!(
        e.genre,
        GenreValidation::TropDElements {
            nom: "vlan".to_owned(),
            maximum: 3,
            trouve: 4
        }
    );
    assert_eq!(e.etiquette_netconf(), "operation-failed");
    assert_eq!(e.etiquette_application_finale(), Some("too-many-elements"));
}

// ---------------------------------------------------------------------------------------------
// rapport complet, erreurs du modèle, étiquettes, portée, J1
// ---------------------------------------------------------------------------------------------

// exigence: RFC7950-8.1-MUST-14
#[test]
fn vc_toutes_les_violations_triees() {
    let mut a = base();
    // eth0 : `must` (mtu 100) et `leafref` sans cible.
    txt(&mut a, &format!("{}/mtu", i("eth0")), "100");
    txt(&mut a, &format!("{}/ref", i("eth0")), "zz");
    // eth1 et eth2 : mêmes `serial` et `site`.
    ajouter_entree(&mut a, "eth1", Some("S1"), Some("paris"));
    ajouter_entree(&mut a, "eth2", Some("S1"), Some("paris"));
    // eth3 : aucun cas du choix obligatoire.
    txt(&mut a, &format!("{}/mtu", i("eth3")), "1500");
    // Quatre `vlan` de trop.
    cree(&mut a, &vlan(2));
    cree(&mut a, &vlan(3));
    cree(&mut a, &vlan(4));

    let r = rapport_de(complet(&a), "cinq violations");
    assert_eq!(r.erreurs.len(), 5, "{r:?}");
    assert!(trie_et_sans_doublon(&r), "trié et sans doublon : {r:?}");
    let mut tries = r.erreurs.clone();
    tries.sort();
    assert_eq!(r.erreurs, tries);
    assert_eq!(
        resume(&r),
        attendu(&[
            ("/ex-vc:conf", "trop"),
            (&i("eth0"), "must"),
            (&format!("{}/ref", i("eth0")), "instance"),
            (&i("eth2"), "unique"),
            (&i("eth3"), "choix"),
        ])
    );
    // Déterminisme : mêmes entrées, même rapport.
    assert_eq!(complet(&a), Err(r));
}

// exigence: RFC7950-6.4-MUST-3
// Une fonction inconnue est refusée dès la compilation du modèle par M1 ; `count(1)` (argument qui
// n est pas un ensemble de nœuds) compile et échoue à l évaluation : erreur de type XPath.
#[test]
fn vc_erreur_xpath_dans_le_modele() {
    let mut a = ArbreDonnees::nouveau(ctx_fonction());
    txt(&mut a, "/ex-vc-fonction:c/x", "v");
    let r = rapport_de(valider_complet(&a, &options()), "count d un non-ensemble");
    assert_eq!(
        resume(&r),
        attendu(&[("/ex-vc-fonction:c/x", "expression")])
    );
    assert!(matches!(
        &r.erreurs[0].genre,
        GenreValidation::ExpressionInvalide { raison } if !raison.is_empty()
    ));
}

// exigence: BRIEF-TEST-7
#[test]
fn vc_limite_xpath_dans_le_modele() {
    let mut a = base();
    txt(&mut a, "/ex-vc:conf/plafond", "100");
    txt(&mut a, &format!("{}/limite", i("eth0")), "50");
    assert_eq!(complet(&a), Ok(()), "limites par défaut : valide");

    let serre = OptionsValidationComplete {
        limites: LimitesXPath {
            etapes: 1,
            ..LimitesXPath::default()
        },
        ..OptionsValidationComplete::default()
    };
    let r = rapport_de(valider_complet(&a, &serre), "limite dépassée");
    let chemin = format!("{}/limite", i("eth0"));
    let e = erreur_en(&r, &chemin);
    assert!(
        matches!(
            e.map(|e| &e.genre),
            Some(GenreValidation::ExpressionInvalide { .. })
        ),
        "{r:?}"
    );
}

// exigence: RFC7950-15.1-MUST-1, RFC7950-15.2-MUST-1, RFC7950-15.3-MUST-1, RFC7950-15.4-MUST-1, RFC7950-15.5-MUST-1, RFC7950-15.6-MUST-1
#[test]
fn vc_etiquettes_netconf_et_application() {
    let a = base();
    let schema_a = a.empreinte_schema();
    let schema_b = ctx_cycle().empreinte();
    let c = ch(&i("eth0"));
    let sans_modele = GenreValidation::MustViolation {
        expression: "x".to_owned(),
        message_modele: None,
        etiquette_app_modele: None,
    };
    let avec_modele = GenreValidation::MustViolation {
        expression: "x".to_owned(),
        message_modele: Some("m".to_owned()),
        etiquette_app_modele: Some("mon-tag".to_owned()),
    };
    // (genre, error-tag, error-app-tag par défaut, error-app-tag final attendu)
    let table: Vec<(GenreValidation, &str, Option<&str>, Option<&str>)> = vec![
        (
            GenreValidation::ValeurNonUnique {
                autre_entree: c.clone(),
                feuilles: vec![],
            },
            "operation-failed",
            Some("data-not-unique"),
            Some("data-not-unique"),
        ),
        (
            GenreValidation::TropDElements {
                nom: "vlan".to_owned(),
                maximum: 3,
                trouve: 4,
            },
            "operation-failed",
            Some("too-many-elements"),
            Some("too-many-elements"),
        ),
        (
            GenreValidation::TropPeuDElements {
                nom: "vlan".to_owned(),
                minimum: 1,
                trouve: 0,
            },
            "operation-failed",
            Some("too-few-elements"),
            Some("too-few-elements"),
        ),
        (
            sans_modele.clone(),
            "operation-failed",
            Some("must-violation"),
            Some("must-violation"),
        ),
        (
            avec_modele.clone(),
            "operation-failed",
            Some("must-violation"),
            Some("mon-tag"),
        ),
        (
            GenreValidation::InstanceRequise {
                valeur: "zz".to_owned(),
            },
            "data-missing",
            Some("instance-required"),
            Some("instance-required"),
        ),
        (
            GenreValidation::ChoixObligatoireManquant {
                nom: "mode".to_owned(),
            },
            "data-missing",
            Some("missing-choice"),
            Some("missing-choice"),
        ),
        (
            GenreValidation::WhenFaux {
                expression: "x".to_owned(),
            },
            "operation-failed",
            None,
            None,
        ),
        (
            GenreValidation::ExpressionInvalide {
                raison: "x".to_owned(),
            },
            "operation-failed",
            None,
            None,
        ),
        (
            GenreValidation::SchemaDifferent {
                attendu: schema_a,
                trouve: schema_b,
            },
            "operation-failed",
            None,
            None,
        ),
    ];
    for (genre, tag, app, finale) in &table {
        assert_eq!(genre.etiquette_netconf(), *tag, "{genre:?}");
        assert_eq!(genre.etiquette_application(), *app, "{genre:?}");
        assert_eq!(genre.etiquette_application_finale(), *finale, "{genre:?}");
        let e = ErreurValidation {
            chemin: c.clone(),
            genre: genre.clone(),
            message: "m".to_owned(),
        };
        assert_eq!(e.etiquette_netconf(), *tag);
        assert_eq!(e.etiquette_application(), *app);
        assert_eq!(e.etiquette_application_finale(), *finale);
    }
    // Le tag du modèle l'emporte pour `etiquette_application_finale`, pas pour l'ancienne méthode.
    assert_eq!(avec_modele.etiquette_application_finale(), Some("mon-tag"));
    assert_eq!(avec_modele.etiquette_application(), Some("must-violation"));
    // Pas de tag du modèle : le tag par défaut.
    assert_eq!(
        sans_modele.etiquette_application_finale(),
        Some("must-violation")
    );
}

// exigence: RFC7950-8.1-MUST-14
#[test]
fn vc_portee_config_ignore_config_false() {
    let mut a = base();
    txt(&mut a, "/ex-vc:conf/etat/compteur", "50");

    // Portée Config : le nœud `config false` est signalé par J1 et ne subit aucun autre contrôle.
    let r = rapport_de(valider_complet(&a, &options()), "portée Config");
    assert_eq!(resume(&r), attendu(&[("/ex-vc:conf/etat", "non-config")]));

    // Portée Tout : plus de signalement, et le `must` du nœud est évalué.
    let t = rapport_de(valider_complet(&a, &options_tout()), "portée Tout");
    assert_eq!(resume(&t), attendu(&[("/ex-vc:conf/etat", "must")]));

    // Valeur conforme : valide en portée Tout.
    txt(&mut a, "/ex-vc:conf/etat/compteur", "5");
    assert_eq!(valider_complet(&a, &options_tout()), Ok(()));
}

// exigence: RFC7950-8.1-MUST-14
#[test]
fn vc_non_regression_valider_j1() {
    // Arbre valide : J1 et J2 sont d'accord.
    let a = base();
    assert_eq!(valider(&a, &OptionsValidation::default()), Ok(()));
    assert_eq!(complet(&a), Ok(()));

    // eth0 : `must` (J2) ; eth3 : choix obligatoire sans cas (J1).
    let mut b = base();
    txt(&mut b, &format!("{}/mtu", i("eth0")), "100");
    txt(&mut b, &format!("{}/mtu", i("eth3")), "1500");
    let j1 = rapport_de(valider(&b, &OptionsValidation::default()), "J1");
    assert_eq!(resume(&j1), attendu(&[(&i("eth3"), "choix")]));
    let j2 = rapport_de(complet(&b), "J2");
    assert_eq!(
        resume(&j2),
        attendu(&[(&i("eth0"), "must"), (&i("eth3"), "choix")])
    );
    for e in &j1.erreurs {
        assert!(j2.erreurs.contains(e), "J1 inclus : {e:?}");
    }
}

// exigence: RFC7950-8.3.3-MUST-2
#[test]
fn vc_schema_different() {
    let a = base();
    let autre = ctx_cycle();
    let d = Difference::vide(Arc::clone(&autre));
    let r = rapport_de(valider_modifications(&a, &d, &options()), "autre schéma");
    assert_eq!(r.erreurs.len(), 1);
    assert_eq!(
        r.erreurs[0].genre,
        GenreValidation::SchemaDifferent {
            attendu: a.empreinte_schema(),
            trouve: autre.empreinte(),
        }
    );
    assert!(r.erreurs[0].chemin.est_racine());
}

// ---------------------------------------------------------------------------------------------
// validation partielle
// ---------------------------------------------------------------------------------------------

/// Différence entre l'arbre précédent et l'arbre final.
fn difference(avant: &ArbreDonnees, apres: &ArbreDonnees) -> Difference {
    reussi(diff(avant, apres), "diff")
}

// exigence: RFC7950-8.3.3-MUST-2
#[test]
fn vc_partielle_suppression_d_une_cible_leafref() {
    let mut a = base();
    ajouter_entree(&mut a, "eth1", None, None);
    txt(&mut a, &format!("{}/ref", i("eth1")), "eth0");
    assert_eq!(complet(&a), Ok(()), "arbre précédent valide");

    let mut b = a.clone();
    retire(&mut b, &i("eth0"));
    let d = difference(&a, &b);
    let ref_eth1 = format!("{}/ref", i("eth1"));
    assert!(
        !d.chemins_touches().contains(&ch(&ref_eth1)),
        "la feuille `ref` n'est pas dans la différence"
    );

    let partielle = valider_modifications(&b, &d, &options());
    let r = rapport_de(partielle.clone(), "cible supprimée");
    assert_eq!(resume(&r), attendu(&[(&ref_eth1, "instance")]));
    assert_eq!(partielle, complet(&b));
}

// exigence: RFC7950-8.3.3-MUST-2
#[test]
fn vc_partielle_modification_lue_par_un_must() {
    let mut a = base();
    txt(&mut a, "/ex-vc:conf/plafond", "100");
    txt(&mut a, &format!("{}/limite", i("eth0")), "50");
    assert_eq!(complet(&a), Ok(()), "arbre précédent valide");

    let mut b = a.clone();
    txt(&mut b, "/ex-vc:conf/plafond", "10");
    let d = difference(&a, &b);
    let limite = format!("{}/limite", i("eth0"));
    assert!(!d.chemins_touches().contains(&ch(&limite)));

    let partielle = valider_modifications(&b, &d, &options());
    let r = rapport_de(partielle.clone(), "plafond abaissé");
    assert_eq!(resume(&r), attendu(&[(&limite, "must")]));
    assert_eq!(partielle, complet(&b));
}

// exigence: RFC7950-8.3.3-MUST-2
#[test]
fn vc_partielle_changement_de_condition_when() {
    let mut a = base();
    txt(&mut a, &format!("{}/debit", i("eth0")), "100");
    assert_eq!(complet(&a), Ok(()), "arbre précédent valide");

    let mut b = a.clone();
    txt(&mut b, &format!("{}/mtu", i("eth0")), "900");
    let d = difference(&a, &b);
    let debit = format!("{}/debit", i("eth0"));
    assert!(!d.chemins_touches().contains(&ch(&debit)));

    let partielle = valider_modifications(&b, &d, &options());
    let r = rapport_de(partielle.clone(), "mtu abaissé");
    assert_eq!(resume(&r), attendu(&[(&debit, "when")]));
    assert_eq!(partielle, complet(&b));
}

// exigence: RFC7950-8.3.3-MUST-2
#[test]
fn vc_partielle_precondition_documentee() {
    // Précondition de WP201 : l'arbre précédent doit être valide. Ici il ne l'est pas : `eth9` viole
    // son `must` (mtu 100), hors de la différence. La validation partielle ne revalide que ce que la
    // différence touche ; elle ne rend donc pas cette ancienne violation, alors que `valider_complet`
    // la rend. Le test fixe cette différence (non vérifiée par l'API, documentée par le contrat).
    let mut a = base();
    ajouter_entree(&mut a, "eth9", None, None);
    txt(&mut a, &format!("{}/mtu", i("eth9")), "100");
    assert!(complet(&a).is_err(), "arbre précédent invalide");

    let mut b = a.clone();
    cree(&mut b, "/ex-vc:conf/tag[.='t']");
    let _d = difference(&a, &b);

    let r = rapport_de(complet(&b), "arbre complet");
    assert_eq!(resume(&r), attendu(&[(&i("eth9"), "must")]));
}

// exigence: RFC7950-15.4-MUST-1
#[test]
fn vc_etiquette_application_finale() {
    let mut a = base();
    txt(&mut a, &format!("{}/mtu", i("eth0")), "100");
    let r = rapport_de(complet(&a), "mtu 100");
    let e = &r.erreurs[0];
    assert_eq!(e.etiquette_application_finale(), Some("mtu-min"));
    assert_eq!(e.genre.etiquette_application_finale(), Some("mtu-min"));
    // L'ancienne méthode de l'erreur ignore le modèle ; celle de l'ensemble ne s'en sert plus.
    assert_eq!(e.etiquette_application(), Some("must-violation"));
    let globale = ErreurDonnees::Validation(r);
    assert_eq!(globale.etiquette_application(), Some("mtu-min"));
}

// exigence: RFC7950-8.3.3-MUST-2
#[test]
fn vc_partielle_schema_different() {
    // Arbre du schéma `ex-vc` qui porte une vraie violation de données (`eth9` : `must` sur `mtu`).
    let mut a = base();
    ajouter_entree(&mut a, "eth9", None, None);
    txt(&mut a, &format!("{}/mtu", i("eth9")), "100");
    assert!(
        complet(&a).is_err(),
        "l'arbre porte une violation de données"
    );

    // Différence réelle (non vide) faite sur un autre schéma que celui de l'arbre.
    let autre = ctx_cycle();
    let vide = ArbreDonnees::nouveau(Arc::clone(&autre));
    let mut rempli = ArbreDonnees::nouveau(Arc::clone(&autre));
    txt(&mut rempli, "/ex-vc-cycle:c/a", "x");
    let d = difference(&vide, &rempli);
    assert!(!d.chemins_touches().is_empty(), "différence non vide");

    // Le résultat est une seule erreur `SchemaDifferent` à la racine, sans panique, et ne se
    // confond avec aucune violation de données (la violation de `eth9` n'est pas rendue).
    let r = rapport_de(valider_modifications(&a, &d, &options()), "autre schéma");
    assert_eq!(r.erreurs.len(), 1);
    assert_eq!(
        r.erreurs[0].genre,
        GenreValidation::SchemaDifferent {
            attendu: a.empreinte_schema(),
            trouve: autre.empreinte(),
        }
    );
    assert!(r.erreurs[0].chemin.est_racine());
    assert!(
        r.erreurs
            .iter()
            .all(|e| !matches!(e.genre, GenreValidation::MustViolation { .. })),
        "aucune violation de données dans le rapport"
    );
}
