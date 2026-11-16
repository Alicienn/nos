//! Acceptance tests (WP115T): minimal validation (`validate`)
//! and revalidation in a new schema (`revalidate_in`) of `nos_data::validation`.
//!
//! The properties (L17, L18) are in `prop_validation.rs`. The YANG modules are invented.
//!
//! Spec deviations from WP115T, settled in favour of the
//! accepted contract (`contrats/nos-data/data.md` and documentation of `validation.rs`):
//! - the `path` of a "missing mandatory" error is that of the node **under which**
//!   the leaf should be (its parent, presence-less containers traversed), not that
//!   of the leaf; the name of the leaf is in the error kind;
//! - `revalidate_in` runs the checks of `validate` only if the reconstruction is
//!   error-free: the report of L11 to L14 therefore does **not** contain
//!   the error of `owner` (L15), and that of L16 contains 4 errors, not 5.
//!
//! Notation: `i(n)` is the path `/t-data:root/interface[name='n']`.

use std::sync::{Arc, OnceLock};

use nos_data::tree::DataTree;
use nos_data::path::DataPath;
use nos_data::errors::{DataError, ValidationKind, ValidationReport};
use nos_data::value::DataValue;
use nos_data::validation::{OptionsValidation, Scope, revalidate_in, validate};
use nos_yang::context::{ContextBuilder, YangContext, FormatSource};

const T_DATA: &str = r#"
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

const T_VALID: &str = r#"
module t-valid {
  yang-version 1.1; namespace "urn:nos:test:valid"; prefix tv;
  container systeme { leaf contact { type string; mandatory true; } leaf fuseau { type string; default "UTC"; } }
  container services { presence "services actifs";
    choice transport { mandatory true;
      case tcp { leaf port-tcp { type uint16; } }
      case udp { leaf port-udp { type uint16; } } } }
  container options {
    choice mode {
      case a { leaf a1 { type string; mandatory true; } leaf a2 { type string; } }
      case b { leaf b1 { type string; } } } }
}
"#;

/// `t-data` in revision 2: same name and same namespace, other revision. `@OBLIG@` is replaced
/// by `mandatory true;` or by nothing (variant that allows a revalidation without error).
const T_DATA_R2: &str = r#"
module t-donnees {
  yang-version 1.1; namespace "urn:nos:test:donnees"; prefix td;
  revision 2026-06-01 { description "revision 2 de test"; }
  identity type-if; identity ethernet { base type-if; } identity boucle { base type-if; }
  typedef etat { type enumeration { enum active; } default active; }
  container racine {
    leaf nom-hote { type string { length "1..32"; } }
    leaf actif { type boolean; default true; }
    leaf proprietaire { type string; @OBLIG@ }
    list interface {
      key nom;
      leaf nom { type string; }
      leaf description { type string { length "0..80"; } }
      leaf mtu { type uint16 { range "68..1500"; } default 1500; }
      leaf etat { type etat; }
      leaf genre { type identityref { base type-if; } }
      leaf vitesse { type union { type uint32; type enumeration { enum auto; } } }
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
    list voisin { key "adresse vrf instance"; leaf vrf { type string; } leaf adresse { type string; }
      leaf instance { type string; } leaf poids { type uint8; } }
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

/// Context V: `t-data` + `t-valid`.
fn ctx_v() -> Arc<YangContext> {
    static C: OnceLock<Arc<YangContext>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| build(&[T_DATA, T_VALID])))
}

/// `t-data` revision 1 only.
fn ctx_r1() -> Arc<YangContext> {
    static C: OnceLock<Arc<YangContext>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| build(&[T_DATA])))
}

/// `t-data` revision 2, with `owner` mandatory.
fn ctx_r2() -> Arc<YangContext> {
    static C: OnceLock<Arc<YangContext>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| build(&[&T_DATA_R2.replace("@OBLIG@", "mandatory true;")])))
}

/// `t-data` revision 2, `owner` optional.
fn ctx_r2_optional() -> Arc<YangContext> {
    static C: OnceLock<Arc<YangContext>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| build(&[&T_DATA_R2.replace("@OBLIG@", "")])))
}

fn cur_path(text: &str) -> DataPath {
    succeeded(DataPath::parse(text), text)
}

fn i(name: &str) -> String {
    format!("/t-donnees:racine/interface[nom='{name}']")
}

fn rule(seq: u32) -> String {
    format!("/t-donnees:racine/regle[seq='{seq}']")
}

fn txt(a: &mut DataTree, path: &str, text: &str) {
    succeeded(a.define_text(&cur_path(path), text), path);
}

fn created(a: &mut DataTree, path: &str) {
    succeeded(a.create(&cur_path(path)), path);
}

/// Empty tree in V.
fn tree_empty_v() -> DataTree {
    DataTree::new(ctx_v())
}

/// Minimal valid tree in V: `system/contact` only.
fn tree_v() -> DataTree {
    let mut a = tree_empty_v();
    txt(&mut a, "/t-valid:systeme/contact", "ops@example");
    a
}

fn tree_r1() -> DataTree {
    DataTree::new(ctx_r1())
}

fn validate_config(a: &DataTree) -> Result<(), ValidationReport> {
    validate(a, &OptionsValidation::default())
}

fn must_be_valid(a: &DataTree, what: &str) {
    if let Err(r) = validate_config(a) {
        panic!("{what} : validation refusée à tort : {r:?}");
    }
}

fn report_of<T>(r: Result<T, ValidationReport>, what: &str) -> ValidationReport {
    match r {
        Err(r) => r,
        Ok(_) => panic!("{what} : validation acceptée à tort"),
    }
}

/// Expected error kind, without the texts that the contract leaves free (`reason`, `message`).
#[derive(Debug, Clone, Copy)]
enum G {
    Mandatory(&'static str),
    Choice(&'static str),
    NotConfig,
    Unknown,
    DataValue(&'static str),
    Key(&'static str),
}

/// Comparable form of a kind: (discriminant and argument, `error-tag`, `error-app-tag`).
type Code = (String, &'static str, Option<&'static str>);

fn code_expected(g: G) -> Code {
    match g {
        G::Mandatory(n) => (format!("obl:{n}"), "missing-element", None),
        G::Choice(n) => (format!("choix:{n}"), "data-missing", Some("missing-choice")),
        G::NotConfig => ("nonconfig".to_owned(), "bad-element", None),
        G::Unknown => ("inconnu".to_owned(), "unknown-element", None),
        G::DataValue(v) => (format!("valeur:{v}"), "invalid-value", None),
        G::Key(n) => (format!("cle:{n}"), "missing-element", None),
    }
}

fn code_obtained(g: &ValidationKind) -> (String, Option<&'static str>) {
    let (code, app) = match g {
        ValidationKind::MissingMandatory { name } => (format!("obl:{name}"), None),
        ValidationKind::MissingMandatoryChoice { name } => {
            (format!("choix:{name}"), Some("missing-choice"))
        }
        ValidationKind::NodeNotConfig => ("nonconfig".to_owned(), None),
        ValidationKind::NodeUnknown => ("inconnu".to_owned(), None),
        ValidationKind::InvalidValue { value, .. } => (format!("valeur:{value}"), None),
        ValidationKind::MissingKey { name } => (format!("cle:{name}"), None),
        // Variants added in J2 (WP201): never expected by these tests; a distinct
        // code makes the comparison fail if one of them appears. Unreachable as
        // long as the J2 variants are not merged; allowed for this arm only.
        #[allow(unreachable_patterns)]
        other => (format!("autre:{other:?}"), None),
    };
    (code, app)
}

/// Checks that the report contains **exactly** `expected` (path, kind, labels), sorted by path,
/// without duplicates, with a non-empty message. The expected paths are all distinct.
fn verify(r: &ValidationReport, expected: Vec<(String, G)>, what: &str) {
    let mut expected: Vec<(DataPath, Code)> = expected
        .into_iter()
        .map(|(c, g)| (cur_path(&c), code_expected(g)))
        .collect();
    expected.sort_by(|x, y| x.0.cmp(&y.0));

    let obtained: Vec<(DataPath, Code)> = r
        .errors
        .iter()
        .map(|e| {
            let (code, app) = code_obtained(&e.kind);
            (
                e.path.clone(),
                (
                    code,
                    e.netconf_label(),
                    e.application_label().or(app),
                ),
            )
        })
        .collect();
    assert_eq!(obtained, expected, "{what} : erreurs du rapport");

    for e in &r.errors {
        assert!(
            !e.message.is_empty(),
            "{what} : message vide ({:?})",
            e.path
        );
    }
    for w in r.errors.windows(2) {
        assert!(
            w[0].path <= w[1].path,
            "{what} : rapport non trié par chemin : {:?} avant {:?}",
            w[0].path,
            w[1].path
        );
        assert!(w[0] < w[1], "{what} : rapport non trié ou doublon : {w:?}");
    }
}

// L01
// exigence: RFC7950-8.1-MUST-6, RFC7950-8.1-MUST-7
#[test]
fn l01_tree_valid() {
    let mut a = tree_v();
    txt(&mut a, "/t-valid:systeme/fuseau", "Europe/Paris");
    txt(&mut a, &format!("{}/description", i("a")), "lien amont");
    txt(&mut a, &format!("{}/mtu", i("a")), "1400");
    txt(&mut a, &format!("{}/etat", i("a")), "active");
    txt(&mut a, &format!("{}/surveillance/seuil", i("a")), "7");
    txt(&mut a, &format!("{}/action", rule(10)), "accepter");
    txt(&mut a, &format!("{}/commentaire", rule(10)), "autorise");
    txt(&mut a, "/t-valid:services/port-tcp", "830");
    txt(&mut a, "/t-valid:options/a1", "x");
    must_be_valid(&a, "arbre complet");
    // The Any scope also accepts a valid tree.
    assert!(
        validate(
            &a,
            &OptionsValidation {
                scope: Scope::All
            }
        )
        .is_ok(),
        "portée Tout"
    );
}

// L02
// exigence: RFC7950-7.6.5-MUST-1
#[test]
fn l02_mandatory_root() {
    let a = tree_empty_v();
    let r = report_of(validate_config(&a), "arbre vide");
    assert_eq!(r.errors.len(), 1);
    verify(
        &r,
        vec![("/t-valid:systeme".to_owned(), G::Mandatory("contact"))],
        "arbre vide",
    );

    // Same result when the container exists (another leaf present) but not `contact`.
    let mut b = tree_empty_v();
    txt(&mut b, "/t-valid:systeme/fuseau", "UTC");
    let r = report_of(validate_config(&b), "systeme sans contact");
    assert_eq!(r.errors.len(), 1);
    verify(
        &r,
        vec![("/t-valid:systeme".to_owned(), G::Mandatory("contact"))],
        "systeme sans contact",
    );
}

// L03
// exigence: RFC7950-7.6.5-MUST-3
#[test]
fn l03_mandatory_in_entry() {
    let mut a = tree_v();
    created(&mut a, &rule(10));
    let r = report_of(validate_config(&a), "règle sans action");
    assert_eq!(r.errors.len(), 1);
    verify(&r, vec![(rule(10), G::Mandatory("action"))], "règle sans action");

    txt(&mut a, &format!("{}/action", rule(10)), "refuser");
    must_be_valid(&a, "règle avec action");
}

// L04
// exigence: RFC7950-7.6.5-MUST-3
#[test]
fn l04_mandatory_under_presence() {
    // `watch` absent: `threshold` is not required.
    let mut a = tree_v();
    created(&mut a, &i("a"));
    must_be_valid(&a, "surveillance absent");

    // `watch` present without `threshold`: error under `watch`.
    let mut b = tree_v();
    created(&mut b, &format!("{}/surveillance", i("a")));
    let r = report_of(validate_config(&b), "surveillance vide");
    assert_eq!(r.errors.len(), 1);
    verify(
        &r,
        vec![(format!("{}/surveillance", i("a")), G::Mandatory("seuil"))],
        "surveillance vide",
    );

    // `watch` with another leaf but without `threshold`: same error.
    txt(&mut b, &format!("{}/surveillance/periode", i("a")), "60");
    let r = report_of(validate_config(&b), "surveillance sans seuil");
    assert_eq!(r.errors.len(), 1);
    verify(
        &r,
        vec![(format!("{}/surveillance", i("a")), G::Mandatory("seuil"))],
        "surveillance sans seuil",
    );

    // With `threshold`: valid.
    txt(&mut b, &format!("{}/surveillance/seuil", i("a")), "5");
    must_be_valid(&b, "surveillance complet");
}

// L05
// exigence: RFC7950-7.6.5-MUST-2
#[test]
fn l05_mandatory_in_case() {
    // No node of the choice `mode`: no error.
    must_be_valid(&tree_v(), "options absent");

    // `a2` (case `a`) without `a1`: error under `options`.
    let mut a = tree_v();
    txt(&mut a, "/t-valid:options/a2", "y");
    let r = report_of(validate_config(&a), "a2 sans a1");
    assert_eq!(r.errors.len(), 1);
    verify(
        &r,
        vec![("/t-valid:options".to_owned(), G::Mandatory("a1"))],
        "a2 sans a1",
    );

    // `a1` added: valid.
    txt(&mut a, "/t-valid:options/a1", "x");
    must_be_valid(&a, "cas a complet");

    // `b1` (case `b`): `a1` is not required.
    let mut b = tree_v();
    txt(&mut b, "/t-valid:options/b1", "z");
    must_be_valid(&b, "cas b");

    // `a1` alone: valid.
    let mut c = tree_v();
    txt(&mut c, "/t-valid:options/a1", "x");
    must_be_valid(&c, "a1 seul");
}

// L06
// exigence: RFC7950-7.9.4-MUST-1, RFC7950-15.6-MUST-1
#[test]
fn l06_mandatory_choice() {
    // `services` absent: no error.
    must_be_valid(&tree_v(), "services absent");

    // `services` present without any case: mandatory choice error.
    let mut a = tree_v();
    created(&mut a, "/t-valid:services");
    let r = report_of(validate_config(&a), "services vide");
    verify(
        &r,
        vec![("/t-valid:services".to_owned(), G::Choice("transport"))],
        "services vide",
    );
    assert_eq!(r.errors[0].netconf_label(), "data-missing");
    assert_eq!(r.errors[0].application_label(), Some("missing-choice"));

    // A node of either case is enough.
    let mut b = tree_v();
    txt(&mut b, "/t-valid:services/port-tcp", "830");
    must_be_valid(&b, "cas tcp");
    let mut c = tree_v();
    txt(&mut c, "/t-valid:services/port-udp", "514");
    must_be_valid(&c, "cas udp");
}

// L07
// exigence-na: RFC7950-8.1-MUST-6 config scope: rule specific to the nos-data contract, not a requirement of the RFC
#[test]
fn l07_scope_config() {
    let mut a = tree_v();
    txt(&mut a, &format!("{}/compteurs/entrees", i("a")), "12");

    let r = report_of(
        validate(
            &a,
            &OptionsValidation {
                scope: Scope::Config,
            },
        ),
        "portée Config",
    );
    verify(
        &r,
        vec![(format!("{}/compteurs", i("a")), G::NotConfig)],
        "portée Config",
    );

    // By default, the scope is Config.
    let r = report_of(validate_config(&a), "portée par défaut");
    verify(
        &r,
        vec![(format!("{}/compteurs", i("a")), G::NotConfig)],
        "portée par défaut",
    );

    // Any scope: config false nodes are allowed.
    assert!(
        validate(
            &a,
            &OptionsValidation {
                scope: Scope::All
            }
        )
        .is_ok(),
        "portée Tout"
    );
}

// L08
// exigence: RFC7950-7.6.5-MUST-1, RFC7950-7.6.5-MUST-3, RFC7950-7.9.4-MUST-1
#[test]
fn l08_all_errors_sorted() {
    let mut a = tree_empty_v();
    created(&mut a, &rule(10));
    created(&mut a, &format!("{}/surveillance", i("a")));
    created(&mut a, "/t-valid:services");

    let r = report_of(validate_config(&a), "quatre défauts");
    verify(
        &r,
        vec![
            ("/t-valid:systeme".to_owned(), G::Mandatory("contact")),
            (rule(10), G::Mandatory("action")),
            (format!("{}/surveillance", i("a")), G::Mandatory("seuil")),
            ("/t-valid:services".to_owned(), G::Choice("transport")),
        ],
        "quatre défauts",
    );

    // Determinism: same inputs, same report.
    let r2 = report_of(validate_config(&a), "quatre défauts, deuxième appel");
    assert_eq!(r, r2);
}

// L09
// exigence-na: RFC7950-15.6-MUST-1 label of ErreurDonnees::Validation: rule specific to the nos-data contract
#[test]
fn l09_report_in_error_data() {
    // Two errors with different labels: the first one in the report gives the label.
    let mut a = tree_empty_v();
    created(&mut a, "/t-valid:services");
    let r = report_of(validate_config(&a), "deux défauts");
    assert_eq!(r.errors.len(), 2);
    assert_ne!(
        r.errors[0].netconf_label(),
        r.errors[1].netconf_label(),
        "le test suppose deux étiquettes différentes"
    );
    let first_tag = r.errors[0].netconf_label();
    let first_app = r.errors[0].application_label();

    let e = DataError::Validation(r);
    assert_eq!(e.netconf_label(), first_tag);
    assert_eq!(e.application_label(), first_app);
}

// L10
// exigence: RFC7950-8.1-MUST-6
#[test]
fn l10_revalidate_same_schema() {
    let mut a = tree_v();
    let p = i("a");
    txt(&mut a, &format!("{p}/description"), "lien amont");
    txt(&mut a, &format!("{p}/mtu"), "9000");
    txt(&mut a, &format!("{p}/etat"), "inactive");
    txt(&mut a, &format!("{p}/genre"), "t-donnees:ethernet");
    txt(&mut a, &format!("{p}/vitesse"), "auto");
    txt(&mut a, &format!("{p}/poids"), "1.50");
    txt(&mut a, &format!("{p}/drapeaux"), "c a");
    created(&mut a, &format!("{p}/boucle-locale"));
    txt(&mut a, &format!("{p}/cle-publique"), "AAEC");
    created(&mut a, &format!("{p}/groupes[.='g2']"));
    created(&mut a, &format!("{p}/groupes[.='g1']"));
    txt(&mut a, &format!("{p}/vlan"), "10");
    txt(&mut a, &format!("{p}/surveillance/seuil"), "3");
    txt(&mut a, &format!("{}/action", rule(20)), "refuser");
    txt(&mut a, &format!("{}/action", rule(10)), "accepter");
    txt(&mut a, "/t-valid:services/port-udp", "514");
    txt(&mut a, "/t-valid:options/b1", "z");
    must_be_valid(&a, "arbre de départ");

    let target = Arc::clone(a.schema());
    let a2 = match revalidate_in(&a, &target) {
        Ok(a2) => a2,
        Err(r) => panic!("revalidation dans le même schéma refusée : {r:?}"),
    };
    assert!(a2 == a, "l'arbre revalidé doit être égal à l'original");
    assert_eq!(a2.size(), a.size());
}

// L10 (continued: nodes marked "default" are ignored, even in the same schema)
// exigence: RFC7950-8.1-MUST-6
#[test]
fn l10b_revalidate_ignores_marks() {
    let mut a = tree_v();
    created(&mut a, &i("a"));
    let original = a.clone();
    succeeded(
        a.define_default(&cur_path(&format!("{}/mtu", i("a"))), DataValue::Uint16(1500)),
        "défaut marqué",
    );
    assert!(a.size() > original.size());

    let target = Arc::clone(a.schema());
    let a2 = match revalidate_in(&a, &target) {
        Ok(a2) => a2,
        Err(r) => panic!("revalidation refusée : {r:?}"),
    };
    assert!(a2 == original, "le nœud marqué doit disparaître");
    assert!(a2.obtain(&cur_path(&format!("{}/mtu", i("a")))).is_none());
}

/// Tree of `t-data` revision 1 with an interface `a` acceptable in revision 2.
fn tree_r1_compatible() -> DataTree {
    let mut a = tree_r1();
    txt(&mut a, &format!("{}/mtu", i("a")), "1400");
    txt(&mut a, &format!("{}/etat", i("a")), "active");
    txt(&mut a, &format!("{}/description", i("a")), "lien amont");
    a
}

/// Faulty revalidation in revision 2: the report contains only the reconstruction errors
/// (the contract runs the checks of `validate` only after an error-free reconstruction).
fn revalidate_to_r2(a: &DataTree, what: &str) -> ValidationReport {
    report_of(revalidate_in(a, &ctx_r2()), what)
}

// L11
// exigence: RFC7950-8.1-MUST-6
#[test]
fn l11_revalidate_restricted_range() {
    let mut a = tree_r1_compatible();
    txt(&mut a, &format!("{}/mtu", i("a")), "9000");
    let r = revalidate_to_r2(&a, "mtu hors plage");
    assert_eq!(r.errors.len(), 1);
    verify(
        &r,
        vec![(format!("{}/mtu", i("a")), G::DataValue("9000"))],
        "mtu hors plage",
    );
}

// L12
// exigence-na: RFC7950-8.1-MUST-6 node removed from the model: case specific to the nos-data revalidation
#[test]
fn l12_revalidate_removed_node() {
    let mut a = tree_r1_compatible();
    txt(&mut a, &format!("{}/poids", i("a")), "1.50");
    let r = revalidate_to_r2(&a, "poids retiré");
    assert_eq!(r.errors.len(), 1);
    verify(
        &r,
        vec![(format!("{}/poids", i("a")), G::Unknown)],
        "poids retiré",
    );
}

// L13
// exigence: RFC7950-8.1-MUST-6
#[test]
fn l13_revalidate_removed_enum() {
    let mut a = tree_r1_compatible();
    txt(&mut a, &format!("{}/etat", i("a")), "inactive");
    let r = revalidate_to_r2(&a, "énumération retirée");
    assert_eq!(r.errors.len(), 1);
    verify(
        &r,
        vec![(format!("{}/etat", i("a")), G::DataValue("inactive"))],
        "énumération retirée",
    );
}

const NEIGHBOR: &str = "/t-donnees:racine/voisin[adresse='10.0.0.1'][vrf='rouge']";

// L14
// exigence: RFC7950-8.1-MUST-7
#[test]
fn l14_revalidate_added_key() {
    let mut a = tree_r1_compatible();
    created(&mut a, NEIGHBOR);
    let r = revalidate_to_r2(&a, "clé ajoutée");
    assert_eq!(r.errors.len(), 1);
    verify(
        &r,
        vec![(NEIGHBOR.to_owned(), G::Key("instance"))],
        "clé ajoutée",
    );
}

// L15
// exigence: RFC7950-7.6.5-MUST-1
#[test]
fn l15_revalidate_mandatory_new() {
    // Error-free reconstruction: the checks of `validate` run in the new schema.
    let a = tree_r1_compatible();
    let r = report_of(revalidate_in(&a, &ctx_r2()), "proprietaire absent");
    assert_eq!(r.errors.len(), 1);
    verify(
        &r,
        vec![("/t-donnees:racine".to_owned(), G::Mandatory("proprietaire"))],
        "proprietaire absent",
    );

    // An empty tree gives the same error: `root` is a presence-less container.
    let r = report_of(revalidate_in(&tree_r1(), &ctx_r2()), "arbre vide");
    assert_eq!(r.errors.len(), 1);
    verify(
        &r,
        vec![("/t-donnees:racine".to_owned(), G::Mandatory("proprietaire"))],
        "arbre vide",
    );
}

// L16
// exigence: RFC7950-8.1-MUST-6, RFC7950-8.1-MUST-7
#[test]
fn l16_revalidate_all_errors() {
    let mut a = tree_r1_compatible();
    txt(&mut a, &format!("{}/mtu", i("a")), "9000");
    txt(&mut a, &format!("{}/poids", i("a")), "1.50");
    txt(&mut a, &format!("{}/etat", i("a")), "inactive");
    created(&mut a, NEIGHBOR);

    let r = revalidate_to_r2(&a, "quatre erreurs de reconstruction");
    assert_eq!(r.errors.len(), 4);
    verify(
        &r,
        vec![
            (format!("{}/mtu", i("a")), G::DataValue("9000")),
            (format!("{}/poids", i("a")), G::Unknown),
            (format!("{}/etat", i("a")), G::DataValue("inactive")),
            (NEIGHBOR.to_owned(), G::Key("instance")),
        ],
        "quatre erreurs de reconstruction",
    );
}

// L19 (case added: successful revalidation in a new schema)
// exigence: RFC7950-8.1-MUST-6
#[test]
fn l19_revalidate_to_compatible_schema() {
    let a = tree_r1_compatible();
    let target = ctx_r2_optional();
    assert!(
        a.fingerprint_schema() != target.fingerprint(),
        "les deux révisions doivent avoir des empreintes différentes"
    );
    let a2 = match revalidate_in(&a, &target) {
        Ok(a2) => a2,
        Err(r) => panic!("revalidation refusée : {r:?}"),
    };
    assert!(a2.fingerprint_schema() == target.fingerprint());
    assert_eq!(a2.size(), a.size());
    let mtu = a2.obtain(&cur_path(&format!("{}/mtu", i("a"))));
    assert_eq!(
        mtu.and_then(|v| v.value().cloned()),
        Some(DataValue::Uint16(1400))
    );
}

// L19 (continued: defaults of the old model are ignored)
// exigence: RFC7950-8.1-MUST-6
#[test]
fn l19b_revalidate_ignores_old_model_defaults() {
    let mut a = tree_r1_compatible();
    succeeded(
        a.define_default(&cur_path(&format!("{}/vlan", i("a"))), DataValue::Uint16(1)),
        "défaut marqué",
    );
    let a2 = match revalidate_in(&a, &ctx_r2_optional()) {
        Ok(a2) => a2,
        Err(r) => panic!("revalidation refusée : {r:?}"),
    };
    assert!(a2.obtain(&cur_path(&format!("{}/vlan", i("a")))).is_none());
    assert_eq!(a2.size() + 1, a.size());
}
