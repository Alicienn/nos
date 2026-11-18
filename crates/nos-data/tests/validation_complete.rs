//! Acceptance tests (WP211T): complete validation of `nos_data::validation` (J2,
//! contract WP201): `must`, `when`, `leafref`, `unique`, `min/max-elements`, choice, automatic
//! removals and partial validation. The properties are in `prop_validation_complete.rs`.
//!
//! Spec deviations from WP211T, settled in favour of the WP201 contract (proposal and skeleton):
//! - the validation works on `full_form`: the leaves with a
//!   default count for `unique` and `leafref` (tests `vc_unique_defaut_compte`, `vc_leafref_cible_par_defaut`);
//! - the `must` of the list entry is `not(mtu) or mtu >= 576`: an entry without `mtu` violates nothing,
//!   and the cases `when` (`mtu` to 900) do not trigger the `must` of the model;
//! - `vc_deletions_choice_other_case` goes through an edit that introduces the other case: a tree
//!   never has two cases of the same `choice` (I3), the tree removes the old
//!   case itself; `apply_deletions` has nothing left to remove; the removal of the
//!   nodes of a `case` whose `when` is false is checked by `vc_deletions_when_on_case`;
//! - the `must` of a container without `presence` absent is not evaluated (deliberate
//!   choice of the contract, deviation from RFC 7950 §7.5.3: `vc_must_conteneur_sans_presence`);
//! - `validate_modifications` returns `SchemaDifferent` for a difference of another schema;
//! - `final_application_label` returns the `error-app-tag` of the model;
//! - the partial validation tests compare with `validate_complete`; they build the
//!   difference by `diff` (J1) between the previous tree and the final tree.
//!
//! Notation: `i(n)` is the path `/example-vc:conf/interface[name='n']`.

use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use nos_data::diff::{Difference, diff};
use nos_data::errors::{DataError, ValidationError, ValidationKind, ValidationReport};
use nos_data::path::DataPath;
use nos_data::tree::DataTree;
use nos_data::validation::{
    OptionsValidation, OptionsValidationComplete, Scope, apply_deletions, validate,
    validate_complete, validate_modifications,
};
use nos_data::xpath::XPathLimits;
use nos_yang::context::{ContextBuilder, FormatSource, YangContext};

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

/// M1 refuses a cycle of `when` written with direct paths (`../b` and `../a`); a test by
/// local name (`../*[local-name()='b']`) passes compilation and remains a true read cycle.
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
        b = succeeded(b.add_module_text(m, FormatSource::Yang), "module de test");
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

/// Minimal valid tree: `eth0` (`mtu` 1500, case `a`) and the `vlan` 1 required by `min-elements`.
fn base() -> DataTree {
    let mut a = DataTree::new(ctx());
    txt(&mut a, &format!("{}/mtu", i("eth0")), "1500");
    txt(&mut a, &format!("{}/a1", i("eth0")), "x");
    created(&mut a, &vlan(1));
    a
}

/// Adds to `a` a valid `name` entry (`mtu` 1500, case `a`), with `serial` and `site` optional.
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

/// Short name of the kind, to compare lists without the texts that the contract leaves free.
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

/// The report as a list (path, short kind name), in report order.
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
    // The label of the overall error follows the first error, with the model's tag.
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
    // No interface entry: no `must` to evaluate, the `vlan` is enough for the tree.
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

    // The other branch changes: the `must` of `limit` reads `/conf/cap`.
    txt(&mut a, "/ex-vc:conf/plafond", "10");
    let r = report_of(complete(&a), "plafond 10");
    let path = format!("{}/limite", i("eth0"));
    assert_eq!(summary(&r), expected(&[(&path, "must")]));
    assert_eq!(r.errors[0].message, "limite au-dessus du plafond");
}

// exigence: RFC7950-7.5.3-MUST-1, RFC7950-15.4-MUST-1
#[test]
fn vc_must_container_without_presence_absent() {
    // Container without `presence` absent: its `must` (false: `cap` missing) is not evaluated.
    let a = base();
    assert!(a.obtain(&cur_path("/ex-vc:conf/verif")).is_none());
    assert_eq!(complete(&a), Ok(()));

    // Present (it has a child): the `must` is evaluated; without message nor model tag.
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
    // The `when` of the `case` `tcp` (`mtu > 1000`) has the entry as context: true with `mtu` at 1500.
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

    // `mtu` first, then `throughput`, then `opt`.
    let mut a = base();
    txt(&mut a, &format!("{}/mtu", i("eth0")), "900");
    txt(&mut a, &format!("{}/debit", i("eth0")), "100");
    txt(&mut a, &format!("{}/opt/x", i("eth0")), "v");
    let r1 = report_of(complete(&a), "ordre 1");
    assert_eq!(summary(&r1), expected_report);

    // Reverse insertion order: `opt`, then `throughput`, then `mtu`.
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
    // `when` of the `case` `tcp` (context = the entry, the nearest data-node ancestor): false with `mtu`
    // at 900. The nodes of the `case` are reported (`when`), without other violation on them. `throughput`:
    // `when` of the node itself (dummy context, `..` designates the entry), also false.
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

    // Same tree with `mtu` at 1500: both `when` are true.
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

    // The removals also refuse the cycle, and the tree stays intact (atomic).
    let prior = a.clone();
    let start = Instant::now();
    let s = report_of(apply_deletions(&mut a, &options()), "suppressions");
    assert!(start.elapsed() < Duration::from_secs(1), "pas de boucle");
    assert!(s.errors.iter().all(|e| kind_name(&e.kind) == "expression"));
    assert!(a == prior, "arbre inchangé après une erreur");
}

// exigence: RFC7950-8.1-MUST-10
#[test]
fn vc_mandatory_under_when_false_without_violation() {
    // `throughput` absent: the `when` of `opt` is false; `opt` is absent, mandatory `x` not checked.
    let a = base();
    assert!(a.obtain(&cur_path(&format!("{}/opt", i("eth0")))).is_none());
    assert_eq!(complete(&a), Ok(()));
}

// exigence: RFC7950-8.1-MUST-10, RFC7950-7.9.4-MUST-1
#[test]
fn vc_when_true_mandatory_missing() {
    // `throughput` present: the `when` of `opt` is true; `opt` exists (by `y`) without its mandatory `x`.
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
// automatic removals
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

    // `throughput` leaves, then the `when` of `opt` (`../throughput`) becomes false: `opt` leaves with its `x`.
    let removed_entries = succeeded(apply_deletions(&mut a, &options()), "suppressions");
    assert_eq!(
        removed_entries,
        vec![
            cur_path(&format!("{}/debit", i("eth0"))),
            cur_path(&format!("{}/opt", i("eth0")))
        ]
    );
    assert!(
        a.obtain(&cur_path(&format!("{}/opt/x", i("eth0"))))
            .is_none()
    );
    assert_eq!(complete(&a), Ok(()));
}

// exigence: RFC7950-8.1-MUST-10
#[test]
fn vc_deletions_empty_container_rendered() {
    // `g` is under a false `when` (`cap` at 3): its removal empties `grp`, which the tree also removes.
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
    // The case `a` is present; the edit introduces the case `b`: the tree never
    // has two cases of the same `choice`, the old case is removed by the edit.
    let mut a = base();
    let a1 = format!("{}/a1", i("eth0"));
    let b1 = format!("{}/b1", i("eth0"));
    assert!(a.obtain(&cur_path(&a1)).is_some());
    txt(&mut a, &b1, "y");
    assert!(a.obtain(&cur_path(&a1)).is_none(), "ancien cas retiré");
    assert!(a.obtain(&cur_path(&b1)).is_some());

    // The edited tree is valid; the removals have nothing to remove and change nothing.
    assert_eq!(complete(&a), Ok(()));
    let prior = a.clone();
    let removed_entries = succeeded(apply_deletions(&mut a, &options()), "suppressions");
    assert_eq!(removed_entries, Vec::<DataPath>::new());
    assert!(a == prior);
}

// exigence: RFC7950-8.1-MUST-10, RFC7950-7.21.5-MUST-3
#[test]
fn vc_deletions_when_on_case() {
    // The `when` of the `case` `tcp` (`mtu > 1000`) is false: all the nodes of the case are removed.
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
    // The false `when` remains a validation error.
    let r = report_of(validate_complete(&a, &without), "when faux");
    assert_eq!(
        summary(&r),
        expected(&[(&format!("{}/debit", i("eth0")), "when")])
    );
}

// ---------------------------------------------------------------------------------------------
// mandatory choice, leafref, unique, min/max-elements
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
    // `machine` m1 has no explicit `zone`: the default value `z0` is a valid target.
    let mut a = base();
    txt(&mut a, &format!("{}/serial", machine("m1")), "S1");
    txt(&mut a, "/ex-vc:conf/lien-zone", "z0");
    assert!(
        a.obtain(&cur_path(&format!("{}/zone", machine("m1"))))
            .is_none()
    );
    assert_eq!(complete(&a), Ok(()));

    // A value that is not the default value has no target.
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
    // Each error designates the first entry of the group.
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
    // `zone` is `z0` by default: two machines of the same `serial` without explicit `zone` are equal.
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

    // An explicit `zone` different from the default value makes the entries distinct.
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
    // Empty tree: `conf` (without `presence`) is absent, but the check still traverses.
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
// complete report, model errors, labels, scope, J1
// ---------------------------------------------------------------------------------------------

// exigence: RFC7950-8.1-MUST-14
#[test]
fn vc_all_violations_sorted() {
    let mut a = base();
    // eth0: `must` (mtu 100) and `leafref` without target.
    txt(&mut a, &format!("{}/mtu", i("eth0")), "100");
    txt(&mut a, &format!("{}/ref", i("eth0")), "zz");
    // eth1 and eth2: same `serial` and `site`.
    add_entry(&mut a, "eth1", Some("S1"), Some("paris"));
    add_entry(&mut a, "eth2", Some("S1"), Some("paris"));
    // eth3: no case for the mandatory choice.
    txt(&mut a, &format!("{}/mtu", i("eth3")), "1500");
    // Four extra `vlan`.
    created(&mut a, &vlan(2));
    created(&mut a, &vlan(3));
    created(&mut a, &vlan(4));

    let r = report_of(complete(&a), "cinq violations");
    assert_eq!(r.errors.len(), 5, "{r:?}");
    assert!(
        sorted_and_without_duplicate(&r),
        "trié et sans doublon : {r:?}"
    );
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
    // Determinism: same inputs, same report.
    assert_eq!(complete(&a), Err(r));
}

// exigence: RFC7950-6.4-MUST-3 An unknown function is rejected as
// soon as M1 compiles the model; `count(1)` (an argument that is not a node
// set) compiles and fails at evaluation: XPath type error.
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
    // (kind, error-tag, default error-app-tag, expected final error-app-tag)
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
    // The model's tag takes precedence for `final_application_label`, not for the old method.
    assert_eq!(with_model.final_application_label(), Some("mon-tag"));
    assert_eq!(with_model.application_label(), Some("must-violation"));
    // No model tag: the default tag.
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

    // Config scope: node `config false` is reported by J1 and undergoes no other check.
    let r = report_of(validate_complete(&a, &options()), "portée Config");
    assert_eq!(summary(&r), expected(&[("/ex-vc:conf/etat", "non-config")]));

    // All scope: no report, and the node's `must` is evaluated.
    let t = report_of(validate_complete(&a, &options_all()), "portée Tout");
    assert_eq!(summary(&t), expected(&[("/ex-vc:conf/etat", "must")]));

    // Conforming value: valid in All scope.
    txt(&mut a, "/ex-vc:conf/etat/compteur", "5");
    assert_eq!(validate_complete(&a, &options_all()), Ok(()));
}

// exigence: RFC7950-8.1-MUST-14
#[test]
fn vc_regression_validate_j1() {
    // Valid tree: J1 and J2 agree.
    let a = base();
    assert_eq!(validate(&a, &OptionsValidation::default()), Ok(()));
    assert_eq!(complete(&a), Ok(()));

    // eth0: `must` (J2); eth3: mandatory choice with no case (J1).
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
// partial validation
// ---------------------------------------------------------------------------------------------

/// Difference between the previous tree and the final tree.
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
    // WP201 precondition: the previous tree must be valid. Here it is not: `eth9` violates its `must`
    // (mtu 100), outside the difference. Partial validation only revalidates what the
    // difference touches; it therefore does not report this old violation, whereas `validate_complete` does.
    // The test pins this difference (not checked by the API, documented by the contract).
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
    // The error's old method ignores the model; the set's method no longer uses it.
    assert_eq!(e.application_label(), Some("must-violation"));
    let global = DataError::Validation(r);
    assert_eq!(global.application_label(), Some("mtu-min"));
}

// exigence: RFC7950-8.3.3-MUST-2
#[test]
fn vc_partial_different_schema() {
    // Tree of schema `example-vc` that carries a real data violation (`eth9`: `must` on `mtu`).
    let mut a = base();
    add_entry(&mut a, "eth9", None, None);
    txt(&mut a, &format!("{}/mtu", i("eth9")), "100");
    assert!(
        complete(&a).is_err(),
        "l'arbre porte une violation de données"
    );

    // Real (non-empty) difference made on a schema other than the tree's.
    let other = ctx_cycle();
    let empty = DataTree::new(Arc::clone(&other));
    let mut filled = DataTree::new(Arc::clone(&other));
    txt(&mut filled, "/ex-vc-cycle:c/a", "x");
    let d = difference(&empty, &filled);
    assert!(!d.touched_paths().is_empty(), "différence non vide");

    // The result is a single `SchemaDifferent` error at the root, without panic, and is not confused with any data violation
    // (the violation of `eth9` is not reported).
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
