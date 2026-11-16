//! Tests d'acceptation (WP211T) : validation complète de `nos_data::validation` (J2, contrat WP201) :
//! `must`, `when`, `leafref`, `unique`, `min/max-elements`, choix, suppressions automatiques et
//! validation partielle. Les propriétés sont dans `prop_validation_complete.rs`.
//!
//! Écarts à la spec WP211T, tranchés en faveur du contrat WP201 (proposition et squelette) :
//! - la validation travaille sur `full_form` : les feuilles à défaut comptent pour `unique` et
//!   `leafref` (tests `vc_unique_defaut_compte`, `vc_leafref_cible_par_defaut`) ;
//! - le `must` de l'entrée de liste est `not(mtu) or mtu >= 576` : une entrée sans `mtu` ne viole rien,
//!   et les cas `when` (`mtu` à 900) ne déclenchent pas le `must` du modèle ;
//! - `vc_deletions_choice_other_case` passe par une édition qui introduit l'autre cas : un arbre
//!   n'a jamais deux cas d'un même `choice` (I3), l'arbre retire l'ancien cas lui-même ;
//!   `apply_deletions` n'a plus rien à retirer ; le retrait des nœuds d'un `case` dont le
//!   `when` est faux est vérifié par `vc_deletions_when_on_case` ;
//! - le `must` d'un conteneur sans `presence` absent n'est pas évalué (choix assumé du contrat, écart
//!   avec RFC 7950 §7.5.3 : `vc_must_conteneur_sans_presence`) ;
//! - `validate_modifications` rend `SchemaDifferent` pour une différence d'un autre schéma ;
//! - `final_application_label` rend le `error-app-tag` du modèle ;
//! - les tests de validation partielle comparent à `validate_complete` ; ils construisent la différence
//!   par `diff` (J1) entre l'arbre précédent et l'arbre final.
//!
//! Notation : `i(n)` est le chemin `/example-vc:conf/interface[name='n']`.

use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use nos_data::tree::DataTree;
use nos_data::path::DataPath;
use nos_data::diff::{Difference, diff};
use nos_data::errors::{DataError, ValidationError, ValidationKind, ValidationReport};
use nos_data::validation::{
    OptionsValidation, OptionsValidationComplete, Scope, apply_deletions, validate,
    validate_complete, validate_modifications,
};
use nos_data::xpath::XPathLimits;
use nos_yang::context::{ContextBuilder, YangContext, FormatSource};

const EXAMPLE_VC: &str = r#"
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
const EXAMPLE_VC_CYCLE: &str = r#"
module ex-vc-cycle {
  yang-version 1.1; namespace "urn:nos:test:vc-cycle"; prefix vcc;
  container c {
    leaf a { type string; when "../*[local-name()='b']"; }
    leaf b { type string; when "../*[local-name()='a']"; }
  }
}
"#;

const EXAMPLE_VC_FUNCTION: &str = r#"
module ex-vc-fonction {
  yang-version 1.1; namespace "urn:nos:test:vc-fonction"; prefix vcf;
  container c { leaf x { type string; must "count(1)"; } }
}
"#;

fn succeeded<T, E: std::fmt::Debug>(r: Result<T, E>, what: &str) -> T {
    match r {
        Ok(v) => v,
        Err(e) => panic!("{what} : {e:?}"),
    }
}

fn build(modules: &[&str]) -> Arc<YangContext> {
    let mut b = ContextBuilder::new();
    for m in modules {
        b = succeeded(
            b.add_module_text(m, FormatSource::Yang),
            "module de test",
        );
    }
    Arc::new(succeeded(b.compile(), "compilation du schéma de test"))
}

fn ctx() -> Arc<YangContext> {
    static C: OnceLock<Arc<YangContext>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| build(&[EXAMPLE_VC])))
}

fn ctx_cycle() -> Arc<YangContext> {
    static C: OnceLock<Arc<YangContext>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| build(&[EXAMPLE_VC_CYCLE])))
}

fn ctx_function() -> Arc<YangContext> {
    static C: OnceLock<Arc<YangContext>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| build(&[EXAMPLE_VC_FUNCTION])))
}

fn cur_path(text: &str) -> DataPath {
    succeeded(DataPath::parse(text), text)
}

fn i(name: &str) -> String {
    format!("/ex-vc:conf/interface[name='{name}']")
}

fn vlan(id: u16) -> String {
    format!("/ex-vc:conf/vlan[id='{id}']")
}

fn machine(id: &str) -> String {
    format!("/ex-vc:conf/machine[id='{id}']")
}

fn txt(a: &mut DataTree, path: &str, text: &str) {
    succeeded(a.define_text(&cur_path(path), text), path);
}

fn created(a: &mut DataTree, path: &str) {
    succeeded(a.create(&cur_path(path)), path);
}

fn removes(a: &mut DataTree, path: &str) {
    succeeded(a.delete(&cur_path(path)), path);
}

/// Arbre valide minimal : `eth0` (`mtu` 1500, cas `a`) et le `vlan` 1 exigé par `min-elements`.
fn base() -> DataTree {
    let mut a = DataTree::new(ctx());
    txt(&mut a, &format!("{}/mtu", i("eth0")), "1500");
    txt(&mut a, &format!("{}/a1", i("eth0")), "x");
    created(&mut a, &vlan(1));
    a
}

/// Ajoute à `a` une entrée `name` valide (`mtu` 1500, cas `a`), avec `serial` et `site` facultatifs.
fn add_entry(a: &mut DataTree, name: &str, serial: Option<&str>, site: Option<&str>) {
    txt(a, &format!("{}/mtu", i(name)), "1500");
    txt(a, &format!("{}/a1", i(name)), "x");
    if let Some(s) = serial {
        txt(a, &format!("{}/serial", i(name)), s);
    }
    if let Some(s) = site {
        txt(a, &format!("{}/site", i(name)), s);
    }
}

fn options() -> OptionsValidationComplete {
    OptionsValidationComplete::default()
}

fn options_all() -> OptionsValidationComplete {
    OptionsValidationComplete {
        scope: Scope::All,
        ..OptionsValidationComplete::default()
    }
}

fn complete(a: &DataTree) -> Result<(), ValidationReport> {
    validate_complete(a, &options())
}

fn report_of<T>(r: Result<T, ValidationReport>, what: &str) -> ValidationReport {
    match r {
        Err(r) => r,
        Ok(_) => panic!("{what} : validation acceptée à tort"),
    }
}

/// Nom court du genre, pour comparer des listes sans les textes que le contrat laisse libres.
fn kind_name(g: &ValidationKind) -> &'static str {
    match g {
        ValidationKind::MissingMandatory { .. } => "obligatoire",
        ValidationKind::MissingMandatoryChoice { .. } => "choix",
        ValidationKind::NodeNotConfig => "non-config",
        ValidationKind::NodeUnknown => "inconnu",
        ValidationKind::InvalidValue { .. } => "valeur-invalide",
        ValidationKind::MissingKey { .. } => "cle",
        ValidationKind::MustViolation { .. } => "must",
        ValidationKind::WhenFalse { .. } => "when",
        ValidationKind::InstanceRequired { .. } => "instance",
        ValidationKind::NonUniqueValue { .. } => "unique",
        ValidationKind::TooFewElements { .. } => "trop-peu",
        ValidationKind::TooManyElements { .. } => "trop",
        ValidationKind::InvalidExpression { .. } => "expression",
        ValidationKind::SchemaDifferent { .. } => "schema",
    }
}

/// Le rapport comme liste (chemin, nom court du genre), dans l'ordre du rapport.
fn summary(r: &ValidationReport) -> Vec<(DataPath, &'static str)> {
    r.errors
        .iter()
        .map(|e| (e.path.clone(), kind_name(&e.kind)))
        .collect()
}

fn expected(list: &[(&str, &'static str)]) -> Vec<(DataPath, &'static str)> {
    list.iter().map(|(c, g)| (cur_path(c), *g)).collect()
}

fn sorted_and_without_duplicate(r: &ValidationReport) -> bool {
    r.errors.windows(2).all(|w| w[0] < w[1])
}

fn error_in<'a>(r: &'a ValidationReport, path: &str) -> Option<&'a ValidationError> {
    let c = cur_path(path);
    r.errors.iter().find(|e| e.path == c)
}

// ---------------------------------------------------------------------------------------------
// must
// ---------------------------------------------------------------------------------------------

// exigence: RFC7950-7.5.3-MUST-1
#[test]
fn vc_must_true_no_violation() {
    let a = base();
    assert_eq!(complete(&a), Ok(()));
}

// exigence: RFC7950-15.4-MUST-1, RFC7950-8.1-MUST-11
#[test]
fn vc_must_false_message_and_model_app_tag() {
    let mut a = base();
    txt(&mut a, &format!("{}/mtu", i("eth0")), "100");
    let r = report_of(complete(&a), "mtu 100");
    assert_eq!(summary(&r), expected(&[(&i("eth0"), "must")]));
    let e = &r.errors[0];
    assert_eq!(e.netconf_label(), "operation-failed");
    assert_eq!(e.final_application_label(), Some("mtu-min"));
    assert_eq!(e.message, "mtu trop petit");
    assert_eq!(
        e.kind,
        ValidationKind::MustViolation {
            expression: "not(mtu) or mtu >= 576".to_owned(),
            model_message: Some("mtu trop petit".to_owned()),
            app_model_label: Some("mtu-min".to_owned()),
        }
    );
    // L'étiquette de l'erreur d'ensemble suit la première erreur, avec le tag du modèle.
    let global = DataError::Validation(r);
    assert_eq!(global.application_label(), Some("mtu-min"));
}

// exigence: RFC7950-7.5.3-MUST-1
#[test]
fn vc_must_on_list_context_by_entry() {
    let mut a = base();
    add_entry(&mut a, "eth1", None, None);
    txt(&mut a, &format!("{}/mtu", i("eth1")), "100");
    let r = report_of(complete(&a), "eth1 viole");
    assert_eq!(summary(&r), expected(&[(&i("eth1"), "must")]));
}

// exigence: RFC7950-7.5.3-MUST-1
#[test]
fn vc_must_on_empty_list() {
    // Aucune entrée d'interface : aucun `must` à évaluer, le `vlan` suffit à l'arbre.
    let mut a = DataTree::new(ctx());
    created(&mut a, &vlan(1));
    assert_eq!(complete(&a), Ok(()));
}

// exigence: RFC7950-8.1-MUST-11
#[test]
fn vc_must_read_elsewhere_in_tree() {
    let mut a = base();
    txt(&mut a, "/ex-vc:conf/plafond", "100");
    txt(&mut a, &format!("{}/limite", i("eth0")), "50");
    assert_eq!(complete(&a), Ok(()));

    // L'autre branche change : le `must` de `limit` lit `/conf/cap`.
    txt(&mut a, "/ex-vc:conf/plafond", "10");
    let r = report_of(complete(&a), "plafond 10");
    let path = format!("{}/limite", i("eth0"));
    assert_eq!(summary(&r), expected(&[(&path, "must")]));
    assert_eq!(r.errors[0].message, "limite au-dessus du plafond");
}

// exigence: RFC7950-7.5.3-MUST-1, RFC7950-15.4-MUST-1
#[test]
fn vc_must_container_without_presence_absent() {
    // Conteneur sans `presence` absent : son `must` (faux : `cap` manque) n'est pas évalué.
    let a = base();
    assert!(a.obtain(&cur_path("/ex-vc:conf/verif")).is_none());
    assert_eq!(complete(&a), Ok(()));

    // Présent (il a un enfant) : le `must` est évalué ; sans message ni tag du modèle.
    let mut b = base();
    txt(&mut b, "/ex-vc:conf/verif/v", "x");
    let r = report_of(complete(&b), "verif présent");
    assert_eq!(summary(&r), expected(&[("/ex-vc:conf/verif", "must")]));
    let e = &r.errors[0];
    assert!(!e.message.is_empty());
    assert_eq!(e.application_label(), Some("must-violation"));
    assert_eq!(e.final_application_label(), Some("must-violation"));
    assert!(matches!(
        &e.kind,
        ValidationKind::MustViolation {
            model_message: None,
            app_model_label: None,
            ..
        }
    ));
}

// ---------------------------------------------------------------------------------------------
// when
// ---------------------------------------------------------------------------------------------

// exigence: RFC7950-8.1-MUST-10
#[test]
fn vc_when_false_node_present() {
    let mut a = base();
    txt(&mut a, &format!("{}/mtu", i("eth0")), "900");
    txt(&mut a, &format!("{}/debit", i("eth0")), "100");
    let r = report_of(complete(&a), "debit sous when faux");
    let path = format!("{}/debit", i("eth0"));
    assert_eq!(summary(&r), expected(&[(&path, "when")]));
    assert_eq!(
        r.errors[0].kind,
        ValidationKind::WhenFalse {
            expression: "../mtu > 1000".to_owned()
        }
    );
}

// exigence: RFC7950-8.1-MUST-10
#[test]
fn vc_when_true_accepted() {
    let mut a = base();
    txt(&mut a, &format!("{}/debit", i("eth0")), "100");
    assert_eq!(complete(&a), Ok(()));
}

// exigence: RFC7950-8.1-MUST-10
#[test]
fn vc_when_case_true_accepted() {
    // Le `when` du `case` `tcp` (`mtu > 1000`) a l'entrée pour contexte : vrai avec `mtu` à 1500.
    let mut a = base();
    txt(&mut a, &format!("{}/tcp1", i("eth0")), "80");
    assert_eq!(complete(&a), Ok(()));
}

// exigence: RFC7950-7.21.5-MUST-3
#[test]
fn vc_when_dependency_order() {
    let expected_report = expected(&[
        (&format!("{}/debit", i("eth0")), "when"),
        (&format!("{}/opt", i("eth0")), "when"),
    ]);

    // `mtu` d'abord, puis `throughput`, puis `opt`.
    let mut a = base();
    txt(&mut a, &format!("{}/mtu", i("eth0")), "900");
    txt(&mut a, &format!("{}/debit", i("eth0")), "100");
    txt(&mut a, &format!("{}/opt/x", i("eth0")), "v");
    let r1 = report_of(complete(&a), "ordre 1");
    assert_eq!(summary(&r1), expected_report);

    // Ordre d'insertion inverse : `opt`, puis `throughput`, puis `mtu`.
    let mut b = DataTree::new(ctx());
    txt(&mut b, &format!("{}/opt/x", i("eth0")), "v");
    txt(&mut b, &format!("{}/debit", i("eth0")), "100");
    txt(&mut b, &format!("{}/mtu", i("eth0")), "900");
    txt(&mut b, &format!("{}/a1", i("eth0")), "x");
    created(&mut b, &vlan(1));
    let r2 = report_of(complete(&b), "ordre 2");
    assert_eq!(r1, r2);
}

// exigence: RFC7950-7.21.5-MUST-3
#[test]
fn vc_when_parent_context_and_dummy() {
    // `when` du `case` `tcp` (contexte = l'entrée, le plus proche ancêtre nœud de données) : faux
    // avec `mtu` à 900. Les nœuds du `case` sont signalés (`when`), sans autre violation sur eux.
    // `throughput` : `when` du nœud lui-même (contexte factice, `..` désigne l'entrée), aussi faux.
    let mut a = base();
    txt(&mut a, &format!("{}/mtu", i("eth0")), "900");
    txt(&mut a, &format!("{}/tcp1", i("eth0")), "80");
    txt(&mut a, &format!("{}/tcp2", i("eth0")), "81");
    txt(&mut a, &format!("{}/debit", i("eth0")), "100");
    let r = report_of(complete(&a), "when faux sur case et sur nœud");
    assert_eq!(
        summary(&r),
        expected(&[
            (&format!("{}/debit", i("eth0")), "when"),
            (&format!("{}/tcp1", i("eth0")), "when"),
            (&format!("{}/tcp2", i("eth0")), "when"),
        ])
    );
    assert!(sorted_and_without_duplicate(&r));

    // Même arbre avec `mtu` à 1500 : les deux `when` sont vrais.
    txt(&mut a, &format!("{}/mtu", i("eth0")), "1500");
    assert_eq!(complete(&a), Ok(()));
}

// exigence: RFC7950-7.21.5-MUST-4
#[test]
fn vc_when_circular_dependency_invalid_model() {
    let mut a = DataTree::new(ctx_cycle());
    txt(&mut a, "/ex-vc-cycle:c/a", "1");
    txt(&mut a, "/ex-vc-cycle:c/b", "2");

    let start = Instant::now();
    let r = report_of(validate_complete(&a, &options()), "cycle de when");
    assert!(start.elapsed() < Duration::from_secs(1), "pas de boucle");
    assert_eq!(
        summary(&r),
        expected(&[
            ("/ex-vc-cycle:c/a", "expression"),
            ("/ex-vc-cycle:c/b", "expression")
        ])
    );

    // Les suppressions refusent aussi le cycle, et l'arbre reste intact (atomique).
    let prior = a.clone();
    let start = Instant::now();
    let s = report_of(apply_deletions(&mut a, &options()), "suppressions");
    assert!(start.elapsed() < Duration::from_secs(1), "pas de boucle");
    assert!(
        s.errors
            .iter()
            .all(|e| kind_name(&e.kind) == "expression")
    );
    assert!(a == prior, "arbre inchangé après une erreur");
}

// exigence: RFC7950-8.1-MUST-10
#[test]
fn vc_mandatory_under_when_false_without_violation() {
    // `throughput` absent : le `when` de `opt` est faux ; `opt` est absent, `x` obligatoire non vérifié.
    let a = base();
    assert!(a.obtain(&cur_path(&format!("{}/opt", i("eth0")))).is_none());
    assert_eq!(complete(&a), Ok(()));
}

// exigence: RFC7950-8.1-MUST-10, RFC7950-7.9.4-MUST-1
#[test]
fn vc_when_true_mandatory_missing() {
    // `throughput` présent : le `when` de `opt` est vrai ; `opt` existe (par `y`) sans son `x` obligatoire.
    let mut a = base();
    txt(&mut a, &format!("{}/debit", i("eth0")), "100");
    txt(&mut a, &format!("{}/opt/y", i("eth0")), "v");
    let r = report_of(complete(&a), "x manquant");
    assert_eq!(
        summary(&r),
        expected(&[(&format!("{}/opt", i("eth0")), "obligatoire")])
    );
    assert_eq!(
        r.errors[0].kind,
        ValidationKind::MissingMandatory {
            name: "x".to_owned()
        }
    );
}

// ---------------------------------------------------------------------------------------------
// suppressions automatiques
// ---------------------------------------------------------------------------------------------

// exigence: RFC7950-8.1-MUST-10
#[test]
fn vc_deletions_when() {
    let mut a = base();
    txt(&mut a, &format!("{}/debit", i("eth0")), "100");
    txt(&mut a, &format!("{}/mtu", i("eth0")), "900");
    let throughput = format!("{}/debit", i("eth0"));
    assert!(complete(&a).is_err(), "when faux avant les suppressions");

    let removed_entries = succeeded(apply_deletions(&mut a, &options()), "suppressions");
    assert_eq!(removed_entries, vec![cur_path(&throughput)]);
    assert!(a.obtain(&cur_path(&throughput)).is_none());
    assert_eq!(complete(&a), Ok(()));
}

// exigence: RFC7950-8.1-MUST-10, RFC7950-7.21.5-MUST-3
#[test]
fn vc_deletions_cascade() {
    let mut a = base();
    txt(&mut a, &format!("{}/debit", i("eth0")), "100");
    txt(&mut a, &format!("{}/opt/x", i("eth0")), "v");
    txt(&mut a, &format!("{}/mtu", i("eth0")), "900");

    // `throughput` part, puis le `when` de `opt` (`../throughput`) devient faux : `opt` part avec son `x`.
    let removed_entries = succeeded(apply_deletions(&mut a, &options()), "suppressions");
    assert_eq!(
        removed_entries,
        vec![
            cur_path(&format!("{}/debit", i("eth0"))),
            cur_path(&format!("{}/opt", i("eth0")))
        ]
    );
    assert!(a.obtain(&cur_path(&format!("{}/opt/x", i("eth0")))).is_none());
    assert_eq!(complete(&a), Ok(()));
}

// exigence: RFC7950-8.1-MUST-10
#[test]
fn vc_deletions_empty_container_rendered() {
    // `g` est sous un `when` faux (`cap` à 3) : son retrait vide `grp`, que l'arbre retire aussi.
    let mut a = base();
    txt(&mut a, "/ex-vc:conf/plafond", "3");
    txt(&mut a, "/ex-vc:conf/grp/g", "v");
    let removed_entries = succeeded(apply_deletions(&mut a, &options()), "suppressions");
    assert_eq!(
        removed_entries,
        vec![cur_path("/ex-vc:conf/grp"), cur_path("/ex-vc:conf/grp/g")]
    );
    assert!(a.obtain(&cur_path("/ex-vc:conf/grp")).is_none());
    assert_eq!(complete(&a), Ok(()));
}

// exigence: RFC7950-8.1-MUST-10
#[test]
fn vc_deletions_choice_other_case() {
    // Le cas `a` est présent ; l'édition introduit le cas `b` : l'arbre n'a jamais deux cas d'un
    // même `choice`, l'ancien cas est retiré par l'édition.
    let mut a = base();
    let a1 = format!("{}/a1", i("eth0"));
    let b1 = format!("{}/b1", i("eth0"));
    assert!(a.obtain(&cur_path(&a1)).is_some());
    txt(&mut a, &b1, "y");
    assert!(a.obtain(&cur_path(&a1)).is_none(), "ancien cas retiré");
    assert!(a.obtain(&cur_path(&b1)).is_some());

    // L'arbre édité est valide ; les suppressions n'ont rien à retirer et ne changent rien.
    assert_eq!(complete(&a), Ok(()));
    let prior = a.clone();
    let removed_entries = succeeded(apply_deletions(&mut a, &options()), "suppressions");
    assert_eq!(removed_entries, Vec::<DataPath>::new());
    assert!(a == prior);
}

// exigence: RFC7950-8.1-MUST-10, RFC7950-7.21.5-MUST-3
#[test]
fn vc_deletions_when_on_case() {
    // Le `when` du `case` `tcp` (`mtu > 1000`) est faux : tous les nœuds du cas sont retirés.
    let mut a = base();
    txt(&mut a, &format!("{}/tcp1", i("eth0")), "80");
    txt(&mut a, &format!("{}/tcp2", i("eth0")), "81");
    txt(&mut a, &format!("{}/mtu", i("eth0")), "900");
    let r = report_of(complete(&a), "case sous when faux");
    assert_eq!(
        summary(&r),
        expected(&[
            (&format!("{}/tcp1", i("eth0")), "when"),
            (&format!("{}/tcp2", i("eth0")), "when")
        ])
    );
    let removed_entries = succeeded(apply_deletions(&mut a, &options()), "suppressions");
    assert_eq!(
        removed_entries,
        vec![
            cur_path(&format!("{}/tcp1", i("eth0"))),
            cur_path(&format!("{}/tcp2", i("eth0")))
        ]
    );
    assert_eq!(complete(&a), Ok(()));
}

// exigence: RFC7950-8.1-MUST-10
#[test]
fn vc_deletions_idempotent() {
    let mut a = base();
    txt(&mut a, &format!("{}/debit", i("eth0")), "100");
    txt(&mut a, &format!("{}/opt/x", i("eth0")), "v");
    txt(&mut a, &format!("{}/mtu", i("eth0")), "900");
    let first_one = succeeded(apply_deletions(&mut a, &options()), "premier appel");
    assert!(!first_one.is_empty());
    let after = a.clone();
    let second = succeeded(apply_deletions(&mut a, &options()), "second appel");
    assert_eq!(second, Vec::<DataPath>::new());
    assert!(a == after, "arbre identique");
}

// exigence: RFC7950-8.1-MUST-10
#[test]
fn vc_deletions_deactivated() {
    let mut a = base();
    txt(&mut a, &format!("{}/debit", i("eth0")), "100");
    txt(&mut a, &format!("{}/mtu", i("eth0")), "900");
    let prior = a.clone();
    let without = OptionsValidationComplete {
        automatic_deletions: false,
        ..OptionsValidationComplete::default()
    };
    let removed_entries = succeeded(apply_deletions(&mut a, &without), "désactivées");
    assert_eq!(removed_entries, Vec::<DataPath>::new());
    assert!(a == prior, "rien n'est retiré");
    // Le `when` faux reste une erreur de validation.
    let r = report_of(validate_complete(&a, &without), "when faux");
    assert_eq!(
        summary(&r),
        expected(&[(&format!("{}/debit", i("eth0")), "when")])
    );
}

// ---------------------------------------------------------------------------------------------
// choix obligatoire, leafref, unique, min/max-elements
// ---------------------------------------------------------------------------------------------

// exigence: RFC7950-7.9.4-MUST-1, RFC7950-15.6-MUST-1
#[test]
fn vc_mandatory_choice_without_case() {
    let mut a = base();
    txt(&mut a, &format!("{}/mtu", i("eth1")), "1500");
    let r = report_of(complete(&a), "eth1 sans cas");
    assert_eq!(summary(&r), expected(&[(&i("eth1"), "choix")]));
    let e = &r.errors[0];
    assert_eq!(
        e.kind,
        ValidationKind::MissingMandatoryChoice {
            name: "mode".to_owned()
        }
    );
    assert_eq!(e.final_application_label(), Some("missing-choice"));
    assert_eq!(e.netconf_label(), "data-missing");
}

// exigence: RFC7950-9.9-MUST-1
#[test]
fn vc_leafref_existing_value() {
    let mut a = base();
    txt(&mut a, &format!("{}/ref", i("eth0")), "eth0");
    assert_eq!(complete(&a), Ok(()));
}

// exigence: RFC7950-9.9.3-MUST-1, RFC7950-15.5-MUST-1, RFC7950-8.1-MUST-12
#[test]
fn vc_leafref_absent_required_instance() {
    let mut a = base();
    txt(&mut a, &format!("{}/ref", i("eth0")), "zz");
    let r = report_of(complete(&a), "ref sans cible");
    let path = format!("{}/ref", i("eth0"));
    assert_eq!(summary(&r), expected(&[(&path, "instance")]));
    let e = &r.errors[0];
    assert_eq!(
        e.kind,
        ValidationKind::InstanceRequired {
            value: "zz".to_owned()
        }
    );
    assert_eq!(e.netconf_label(), "data-missing");
    assert_eq!(e.final_application_label(), Some("instance-required"));
}

// exigence: RFC7950-9.9.3-MUST-1
#[test]
fn vc_leafref_without_require_instance() {
    let mut a = base();
    txt(&mut a, &format!("{}/ref-libre", i("eth0")), "zz");
    assert_eq!(complete(&a), Ok(()));
}

// exigence: RFC7950-9.9.2-MUST-3
#[test]
fn vc_leafref_to_leaf_list() {
    let mut a = base();
    created(&mut a, "/ex-vc:conf/tag[.='a']");
    created(&mut a, "/ex-vc:conf/ref-tag[.='a']");
    assert_eq!(complete(&a), Ok(()));

    let mut b = base();
    created(&mut b, "/ex-vc:conf/tag[.='b']");
    created(&mut b, "/ex-vc:conf/ref-tag[.='a']");
    let r = report_of(complete(&b), "tag a absent");
    assert_eq!(
        summary(&r),
        expected(&[("/ex-vc:conf/ref-tag[.='a']", "instance")])
    );
}

// exigence: RFC7950-9.9-MUST-1
#[test]
fn vc_leafref_default_leaf_count() {
    // `machine` m1 n'a pas de `zone` explicite : la valeur par défaut `z0` est une cible valide.
    let mut a = base();
    txt(&mut a, &format!("{}/serial", machine("m1")), "S1");
    txt(&mut a, "/ex-vc:conf/lien-zone", "z0");
    assert!(a.obtain(&cur_path(&format!("{}/zone", machine("m1")))).is_none());
    assert_eq!(complete(&a), Ok(()));

    // Une valeur qui n'est pas la valeur par défaut n'a pas de cible.
    txt(&mut a, "/ex-vc:conf/lien-zone", "z9");
    let r = report_of(complete(&a), "z9");
    assert_eq!(
        summary(&r),
        expected(&[("/ex-vc:conf/lien-zone", "instance")])
    );
}

// exigence: RFC7950-8.1-MUST-13
#[test]
fn vc_unique_respected() {
    let mut a = base();
    add_entry(&mut a, "eth1", Some("S1"), Some("paris"));
    add_entry(&mut a, "eth2", Some("S1"), Some("lyon"));
    assert_eq!(complete(&a), Ok(()));
}

// exigence: RFC7950-7.8.3-MUST-4, RFC7950-15.1-MUST-1
#[test]
fn vc_unique_violated_cites_both_entries() {
    let mut a = base();
    add_entry(&mut a, "eth1", Some("S1"), Some("paris"));
    add_entry(&mut a, "eth2", Some("S1"), Some("paris"));
    let r = report_of(complete(&a), "unique violé");
    assert_eq!(summary(&r), expected(&[(&i("eth2"), "unique")]));
    let e = &r.errors[0];
    assert_eq!(
        e.kind,
        ValidationKind::NonUniqueValue {
            other_entry: cur_path(&i("eth1")),
            leaves: vec![
                cur_path(&format!("{}/serial", i("eth2"))),
                cur_path(&format!("{}/site", i("eth2")))
            ],
        }
    );
    assert_eq!(
        e.message,
        format!(
            "unicité violée : les entrées {} et {} ont les mêmes valeurs pour serial, site",
            cur_path(&i("eth1")),
            cur_path(&i("eth2"))
        )
    );
    assert_eq!(e.netconf_label(), "operation-failed");
    assert_eq!(e.final_application_label(), Some("data-not-unique"));
}

// exigence: RFC7950-7.8.3-MUST-4
#[test]
fn vc_unique_three_entries_two_errors() {
    let mut a = base();
    add_entry(&mut a, "eth1", Some("S1"), Some("paris"));
    add_entry(&mut a, "eth2", Some("S1"), Some("paris"));
    add_entry(&mut a, "eth3", Some("S1"), Some("paris"));
    let r = report_of(complete(&a), "trois entrées égales");
    assert_eq!(
        summary(&r),
        expected(&[(&i("eth2"), "unique"), (&i("eth3"), "unique")])
    );
    // Chaque erreur désigne la première entrée du groupe.
    for e in &r.errors {
        assert!(matches!(
            &e.kind,
            ValidationKind::NonUniqueValue { other_entry, .. } if *other_entry == cur_path(&i("eth1"))
        ));
    }
}

// exigence: RFC7950-7.8.3-MUST-4
#[test]
fn vc_unique_absent_leaf_ignored() {
    let mut a = base();
    add_entry(&mut a, "eth1", Some("S1"), Some("paris"));
    add_entry(&mut a, "eth2", Some("S1"), None);
    assert_eq!(complete(&a), Ok(()));
}

// exigence: RFC7950-7.8.3-MUST-4
#[test]
fn vc_unique_default_leaf_count() {
    // `zone` vaut `z0` par défaut : deux machines de même `serial` sans `zone` explicite sont égales.
    let mut a = base();
    txt(&mut a, &format!("{}/serial", machine("m1")), "S1");
    txt(&mut a, &format!("{}/serial", machine("m2")), "S1");
    let r = report_of(complete(&a), "défauts égaux");
    assert_eq!(summary(&r), expected(&[(&machine("m2"), "unique")]));
    assert!(matches!(
        &r.errors[0].kind,
        ValidationKind::NonUniqueValue { other_entry, leaves }
            if *other_entry == cur_path(&machine("m1"))
                && *leaves == vec![
                    cur_path(&format!("{}/serial", machine("m2"))),
                    cur_path(&format!("{}/zone", machine("m2")))
                ]
    ));

    // Une `zone` explicite différente de la valeur par défaut rend les entrées distinctes.
    txt(&mut a, &format!("{}/zone", machine("m2")), "z1");
    assert_eq!(complete(&a), Ok(()));
}

// exigence: RFC7950-7.7.5-MUST-1, RFC7950-15.3-MUST-1
#[test]
fn vc_min_elements() {
    let mut a = DataTree::new(ctx());
    txt(&mut a, &format!("{}/mtu", i("eth0")), "1500");
    txt(&mut a, &format!("{}/a1", i("eth0")), "x");
    let r = report_of(complete(&a), "aucun vlan");
    assert_eq!(summary(&r), expected(&[("/ex-vc:conf", "trop-peu")]));
    let e = &r.errors[0];
    assert_eq!(
        e.kind,
        ValidationKind::TooFewElements {
            name: "vlan".to_owned(),
            minimum: 1,
            found: 0
        }
    );
    assert_eq!(e.netconf_label(), "operation-failed");
    assert_eq!(e.final_application_label(), Some("too-few-elements"));
}

// exigence: RFC7950-7.7.5-MUST-1
#[test]
fn vc_min_elements_absent_container() {
    // Arbre vide : `conf` (sans `presence`) est absent, mais le contrôle traverse quand même.
    let a = DataTree::new(ctx());
    let r = report_of(complete(&a), "arbre vide");
    assert_eq!(summary(&r), expected(&[("/ex-vc:conf", "trop-peu")]));
}

// exigence: RFC7950-15.2-MUST-1
#[test]
fn vc_max_elements() {
    let mut a = base();
    created(&mut a, &vlan(2));
    created(&mut a, &vlan(3));
    assert_eq!(complete(&a), Ok(()), "trois vlan : à la limite");
    created(&mut a, &vlan(4));
    let r = report_of(complete(&a), "quatre vlan");
    assert_eq!(summary(&r), expected(&[("/ex-vc:conf", "trop")]));
    let e = &r.errors[0];
    assert_eq!(
        e.kind,
        ValidationKind::TooManyElements {
            name: "vlan".to_owned(),
            maximum: 3,
            found: 4
        }
    );
    assert_eq!(e.netconf_label(), "operation-failed");
    assert_eq!(e.final_application_label(), Some("too-many-elements"));
}

// ---------------------------------------------------------------------------------------------
// rapport complet, erreurs du modèle, étiquettes, portée, J1
// ---------------------------------------------------------------------------------------------

// exigence: RFC7950-8.1-MUST-14
#[test]
fn vc_all_violations_sorted() {
    let mut a = base();
    // eth0 : `must` (mtu 100) et `leafref` sans cible.
    txt(&mut a, &format!("{}/mtu", i("eth0")), "100");
    txt(&mut a, &format!("{}/ref", i("eth0")), "zz");
    // eth1 et eth2 : mêmes `serial` et `site`.
    add_entry(&mut a, "eth1", Some("S1"), Some("paris"));
    add_entry(&mut a, "eth2", Some("S1"), Some("paris"));
    // eth3 : aucun cas du choix obligatoire.
    txt(&mut a, &format!("{}/mtu", i("eth3")), "1500");
    // Quatre `vlan` de trop.
    created(&mut a, &vlan(2));
    created(&mut a, &vlan(3));
    created(&mut a, &vlan(4));

    let r = report_of(complete(&a), "cinq violations");
    assert_eq!(r.errors.len(), 5, "{r:?}");
    assert!(sorted_and_without_duplicate(&r), "trié et sans doublon : {r:?}");
    let mut sorted_entries = r.errors.clone();
    sorted_entries.sort();
    assert_eq!(r.errors, sorted_entries);
    assert_eq!(
        summary(&r),
        expected(&[
            ("/ex-vc:conf", "trop"),
            (&i("eth0"), "must"),
            (&format!("{}/ref", i("eth0")), "instance"),
            (&i("eth2"), "unique"),
            (&i("eth3"), "choix"),
        ])
    );
    // Déterminisme : mêmes entrées, même rapport.
    assert_eq!(complete(&a), Err(r));
}

// exigence: RFC7950-6.4-MUST-3
// Une fonction inconnue est refusée dès la compilation du modèle par M1 ; `count(1)` (argument qui
// n est pas un ensemble de nœuds) compile et échoue à l évaluation : erreur de type XPath.
#[test]
fn vc_xpath_error_in_model() {
    let mut a = DataTree::new(ctx_function());
    txt(&mut a, "/ex-vc-fonction:c/x", "v");
    let r = report_of(validate_complete(&a, &options()), "count d un non-ensemble");
    assert_eq!(
        summary(&r),
        expected(&[("/ex-vc-fonction:c/x", "expression")])
    );
    assert!(matches!(
        &r.errors[0].kind,
        ValidationKind::InvalidExpression { reason } if !reason.is_empty()
    ));
}

// exigence: BRIEF-TEST-7
#[test]
fn vc_xpath_limit_in_model() {
    let mut a = base();
    txt(&mut a, "/ex-vc:conf/plafond", "100");
    txt(&mut a, &format!("{}/limite", i("eth0")), "50");
    assert_eq!(complete(&a), Ok(()), "limites par défaut : valide");

    let tight = OptionsValidationComplete {
        limits: XPathLimits {
            steps: 1,
            ..XPathLimits::default()
        },
        ..OptionsValidationComplete::default()
    };
    let r = report_of(validate_complete(&a, &tight), "limite dépassée");
    let path = format!("{}/limite", i("eth0"));
    let e = error_in(&r, &path);
    assert!(
        matches!(
            e.map(|e| &e.kind),
            Some(ValidationKind::InvalidExpression { .. })
        ),
        "{r:?}"
    );
}

// exigence: RFC7950-15.1-MUST-1, RFC7950-15.2-MUST-1, RFC7950-15.3-MUST-1, RFC7950-15.4-MUST-1, RFC7950-15.5-MUST-1, RFC7950-15.6-MUST-1
#[test]
fn vc_netconf_and_application_labels() {
    let a = base();
    let schema_a = a.fingerprint_schema();
    let schema_b = ctx_cycle().fingerprint();
    let c = cur_path(&i("eth0"));
    let without_model = ValidationKind::MustViolation {
        expression: "x".to_owned(),
        model_message: None,
        app_model_label: None,
    };
    let with_model = ValidationKind::MustViolation {
        expression: "x".to_owned(),
        model_message: Some("m".to_owned()),
        app_model_label: Some("mon-tag".to_owned()),
    };
    // (genre, error-tag, error-app-tag par défaut, error-app-tag final attendu)
    let table: Vec<(ValidationKind, &str, Option<&str>, Option<&str>)> = vec![
        (
            ValidationKind::NonUniqueValue {
                other_entry: c.clone(),
                leaves: vec![],
            },
            "operation-failed",
            Some("data-not-unique"),
            Some("data-not-unique"),
        ),
        (
            ValidationKind::TooManyElements {
                name: "vlan".to_owned(),
                maximum: 3,
                found: 4,
            },
            "operation-failed",
            Some("too-many-elements"),
            Some("too-many-elements"),
        ),
        (
            ValidationKind::TooFewElements {
                name: "vlan".to_owned(),
                minimum: 1,
                found: 0,
            },
            "operation-failed",
            Some("too-few-elements"),
            Some("too-few-elements"),
        ),
        (
            without_model.clone(),
            "operation-failed",
            Some("must-violation"),
            Some("must-violation"),
        ),
        (
            with_model.clone(),
            "operation-failed",
            Some("must-violation"),
            Some("mon-tag"),
        ),
        (
            ValidationKind::InstanceRequired {
                value: "zz".to_owned(),
            },
            "data-missing",
            Some("instance-required"),
            Some("instance-required"),
        ),
        (
            ValidationKind::MissingMandatoryChoice {
                name: "mode".to_owned(),
            },
            "data-missing",
            Some("missing-choice"),
            Some("missing-choice"),
        ),
        (
            ValidationKind::WhenFalse {
                expression: "x".to_owned(),
            },
            "operation-failed",
            None,
            None,
        ),
        (
            ValidationKind::InvalidExpression {
                reason: "x".to_owned(),
            },
            "operation-failed",
            None,
            None,
        ),
        (
            ValidationKind::SchemaDifferent {
                expected: schema_a,
                found: schema_b,
            },
            "operation-failed",
            None,
            None,
        ),
    ];
    for (kind, tag, app, ultimate) in &table {
        assert_eq!(kind.netconf_label(), *tag, "{kind:?}");
        assert_eq!(kind.application_label(), *app, "{kind:?}");
        assert_eq!(kind.final_application_label(), *ultimate, "{kind:?}");
        let e = ValidationError {
            path: c.clone(),
            kind: kind.clone(),
            message: "m".to_owned(),
        };
        assert_eq!(e.netconf_label(), *tag);
        assert_eq!(e.application_label(), *app);
        assert_eq!(e.final_application_label(), *ultimate);
    }
    // Le tag du modèle l'emporte pour `final_application_label`, pas pour l'ancienne méthode.
    assert_eq!(with_model.final_application_label(), Some("mon-tag"));
    assert_eq!(with_model.application_label(), Some("must-violation"));
    // Pas de tag du modèle : le tag par défaut.
    assert_eq!(
        without_model.final_application_label(),
        Some("must-violation")
    );
}

// exigence: RFC7950-8.1-MUST-14
#[test]
fn vc_scope_ignore_config_false() {
    let mut a = base();
    txt(&mut a, "/ex-vc:conf/etat/compteur", "50");

    // Portée Config : le nœud `config false` est signalé par J1 et ne subit aucun autre contrôle.
    let r = report_of(validate_complete(&a, &options()), "portée Config");
    assert_eq!(summary(&r), expected(&[("/ex-vc:conf/etat", "non-config")]));

    // Portée Tout : plus de signalement, et le `must` du nœud est évalué.
    let t = report_of(validate_complete(&a, &options_all()), "portée Tout");
    assert_eq!(summary(&t), expected(&[("/ex-vc:conf/etat", "must")]));

    // Valeur conforme : valide en portée Tout.
    txt(&mut a, "/ex-vc:conf/etat/compteur", "5");
    assert_eq!(validate_complete(&a, &options_all()), Ok(()));
}

// exigence: RFC7950-8.1-MUST-14
#[test]
fn vc_regression_validate_j1() {
    // Arbre valide : J1 et J2 sont d'accord.
    let a = base();
    assert_eq!(validate(&a, &OptionsValidation::default()), Ok(()));
    assert_eq!(complete(&a), Ok(()));

    // eth0 : `must` (J2) ; eth3 : choix obligatoire sans cas (J1).
    let mut b = base();
    txt(&mut b, &format!("{}/mtu", i("eth0")), "100");
    txt(&mut b, &format!("{}/mtu", i("eth3")), "1500");
    let j1 = report_of(validate(&b, &OptionsValidation::default()), "J1");
    assert_eq!(summary(&j1), expected(&[(&i("eth3"), "choix")]));
    let j2 = report_of(complete(&b), "J2");
    assert_eq!(
        summary(&j2),
        expected(&[(&i("eth0"), "must"), (&i("eth3"), "choix")])
    );
    for e in &j1.errors {
        assert!(j2.errors.contains(e), "J1 inclus : {e:?}");
    }
}

// exigence: RFC7950-8.3.3-MUST-2
#[test]
fn vc_schema_different() {
    let a = base();
    let other = ctx_cycle();
    let d = Difference::empty(Arc::clone(&other));
    let r = report_of(validate_modifications(&a, &d, &options()), "autre schéma");
    assert_eq!(r.errors.len(), 1);
    assert_eq!(
        r.errors[0].kind,
        ValidationKind::SchemaDifferent {
            expected: a.fingerprint_schema(),
            found: other.fingerprint(),
        }
    );
    assert!(r.errors[0].path.is_root());
}

// ---------------------------------------------------------------------------------------------
// validation partielle
// ---------------------------------------------------------------------------------------------

/// Différence entre l'arbre précédent et l'arbre final.
fn difference(prior: &DataTree, after: &DataTree) -> Difference {
    succeeded(diff(prior, after), "diff")
}

// exigence: RFC7950-8.3.3-MUST-2
#[test]
fn vc_partial_deletion_of_leafref_target() {
    let mut a = base();
    add_entry(&mut a, "eth1", None, None);
    txt(&mut a, &format!("{}/ref", i("eth1")), "eth0");
    assert_eq!(complete(&a), Ok(()), "arbre précédent valide");

    let mut b = a.clone();
    removes(&mut b, &i("eth0"));
    let d = difference(&a, &b);
    let ref_eth1 = format!("{}/ref", i("eth1"));
    assert!(
        !d.touched_paths().contains(&cur_path(&ref_eth1)),
        "la feuille `ref` n'est pas dans la différence"
    );

    let partial_value = validate_modifications(&b, &d, &options());
    let r = report_of(partial_value.clone(), "cible supprimée");
    assert_eq!(summary(&r), expected(&[(&ref_eth1, "instance")]));
    assert_eq!(partial_value, complete(&b));
}

// exigence: RFC7950-8.3.3-MUST-2
#[test]
fn vc_partial_modification_read_by_must() {
    let mut a = base();
    txt(&mut a, "/ex-vc:conf/plafond", "100");
    txt(&mut a, &format!("{}/limite", i("eth0")), "50");
    assert_eq!(complete(&a), Ok(()), "arbre précédent valide");

    let mut b = a.clone();
    txt(&mut b, "/ex-vc:conf/plafond", "10");
    let d = difference(&a, &b);
    let limit = format!("{}/limite", i("eth0"));
    assert!(!d.touched_paths().contains(&cur_path(&limit)));

    let partial_value = validate_modifications(&b, &d, &options());
    let r = report_of(partial_value.clone(), "plafond abaissé");
    assert_eq!(summary(&r), expected(&[(&limit, "must")]));
    assert_eq!(partial_value, complete(&b));
}

// exigence: RFC7950-8.3.3-MUST-2
#[test]
fn vc_partial_when_condition_change() {
    let mut a = base();
    txt(&mut a, &format!("{}/debit", i("eth0")), "100");
    assert_eq!(complete(&a), Ok(()), "arbre précédent valide");

    let mut b = a.clone();
    txt(&mut b, &format!("{}/mtu", i("eth0")), "900");
    let d = difference(&a, &b);
    let throughput = format!("{}/debit", i("eth0"));
    assert!(!d.touched_paths().contains(&cur_path(&throughput)));

    let partial_value = validate_modifications(&b, &d, &options());
    let r = report_of(partial_value.clone(), "mtu abaissé");
    assert_eq!(summary(&r), expected(&[(&throughput, "when")]));
    assert_eq!(partial_value, complete(&b));
}

// exigence: RFC7950-8.3.3-MUST-2
#[test]
fn vc_partial_documented_precondition() {
    // Précondition de WP201 : l'arbre précédent doit être valide. Ici il ne l'est pas : `eth9` viole
    // son `must` (mtu 100), hors de la différence. La validation partielle ne revalide que ce que la
    // différence touche ; elle ne rend donc pas cette ancienne violation, alors que `validate_complete`
    // la rend. Le test fixe cette différence (non vérifiée par l'API, documentée par le contrat).
    let mut a = base();
    add_entry(&mut a, "eth9", None, None);
    txt(&mut a, &format!("{}/mtu", i("eth9")), "100");
    assert!(complete(&a).is_err(), "arbre précédent invalide");

    let mut b = a.clone();
    created(&mut b, "/ex-vc:conf/tag[.='t']");
    let _x = difference(&a, &b);

    let r = report_of(complete(&b), "arbre complet");
    assert_eq!(summary(&r), expected(&[(&i("eth9"), "must")]));
}

// exigence: RFC7950-15.4-MUST-1
#[test]
fn vc_final_application_label() {
    let mut a = base();
    txt(&mut a, &format!("{}/mtu", i("eth0")), "100");
    let r = report_of(complete(&a), "mtu 100");
    let e = &r.errors[0];
    assert_eq!(e.final_application_label(), Some("mtu-min"));
    assert_eq!(e.kind.final_application_label(), Some("mtu-min"));
    // L'ancienne méthode de l'erreur ignore le modèle ; celle de l'ensemble ne s'en sert plus.
    assert_eq!(e.application_label(), Some("must-violation"));
    let global = DataError::Validation(r);
    assert_eq!(global.application_label(), Some("mtu-min"));
}

// exigence: RFC7950-8.3.3-MUST-2
#[test]
fn vc_partial_different_schema() {
    // Arbre du schéma `example-vc` qui porte une vraie violation de données (`eth9` : `must` sur `mtu`).
    let mut a = base();
    add_entry(&mut a, "eth9", None, None);
    txt(&mut a, &format!("{}/mtu", i("eth9")), "100");
    assert!(
        complete(&a).is_err(),
        "l'arbre porte une violation de données"
    );

    // Différence réelle (non vide) faite sur un autre schéma que celui de l'arbre.
    let other = ctx_cycle();
    let empty = DataTree::new(Arc::clone(&other));
    let mut filled = DataTree::new(Arc::clone(&other));
    txt(&mut filled, "/ex-vc-cycle:c/a", "x");
    let d = difference(&empty, &filled);
    assert!(!d.touched_paths().is_empty(), "différence non vide");

    // Le résultat est une seule erreur `SchemaDifferent` à la racine, sans panique, et ne se
    // confond avec aucune violation de données (la violation de `eth9` n'est pas rendue).
    let r = report_of(validate_modifications(&a, &d, &options()), "autre schéma");
    assert_eq!(r.errors.len(), 1);
    assert_eq!(
        r.errors[0].kind,
        ValidationKind::SchemaDifferent {
            expected: a.fingerprint_schema(),
            found: other.fingerprint(),
        }
    );
    assert!(r.errors[0].path.is_root());
    assert!(
        r.errors
            .iter()
            .all(|e| !matches!(e.kind, ValidationKind::MustViolation { .. })),
        "aucune violation de données dans le rapport"
    );
}
