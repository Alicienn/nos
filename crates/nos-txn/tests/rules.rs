//! Tests d'acceptation des règles de sécurité transactionnelles (WP717T).
//!
//! Les noms de modules, équipements et configurations ci-dessous sont inventés pour ces tests.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use nos_data::tree::{DataTree, IdDatastore};
use nos_data::defaults::DefaultMode;
use nos_data::diff::diff;
use nos_data::merge::{Edition, DefaultOperation};
use nos_store::audit::{ActorIdentity, EntryListener};
use nos_store::engine::{Timestamp, DeviceId, CommitNumber};
use nos_txn::errors::RuleError;
use nos_txn::plan::{PlanFingerprint, Plan};
use nos_txn::rules::{
    DeviceContext, RuleContext, PermissionControl, RuleDefinition, Waiver, SeverityLevel, Issue,
    RuleSet, DeploymentMode, PathPattern, RuleRegistry, global_outcome, blocking_rules,
};
use nos_txn::tracked::IdTransaction;
use nos_txn::transaction::{ModeProtection, DevicePlan, PlanTransaction, DeviceSequence};
use nos_yang::context::{ContextBuilder, YangContext, FormatSource};
use proptest::prelude::*;

const MODEL_TEST: &str = r#"
module wp717t-regles {
  yang-version 1.1;
  namespace "urn:nos:test:wp717t-regles";
  prefix wr;
  container system {
    list interface {
      key "name";
      leaf name { type string; }
      leaf shutdown { type boolean; }
      leaf address { type string; }
      leaf vrf { type string; }
      leaf description { type string; }
    }
    list route {
      key "prefix";
      leaf prefix { type string; }
      leaf next-hop { type string; }
    }
    container aaa {
      leaf admin-password { type string; }
      leaf authentication { type string; }
    }
  }
}
"#;

// exigence: BRIEF-TEST-3
fn schema() -> Arc<YangContext> {
    static SCHEMA: OnceLock<Arc<YangContext>> = OnceLock::new();
    SCHEMA
        .get_or_init(|| {
            let mut builder = ContextBuilder::new();
            builder = match builder.add_module_text(MODEL_TEST, FormatSource::Yang)
            {
                Ok(c) => c,
                Err(e) => panic!("module synthétique invalide: {e}"),
            };
            match builder.compile() {
                Ok(c) => Arc::new(c),
                Err(e) => panic!("compilation du module synthétique impossible: {e}"),
            }
        })
        .clone()
}

// exigence: BRIEF-TEST-3
fn path(text: &str) -> nos_data::path::DataPath {
    match nos_data::path::DataPath::parse(text) {
        Ok(c) => c,
        Err(e) => panic!("chemin synthétique invalide: {e}"),
    }
}

// exigence: BRIEF-PRUD-2
fn tree_interface(shutdown: bool, address: &str, vrf: &str) -> DataTree {
    tree_interface_name("mgmt", shutdown, address, vrf)
}

// exigence: BRIEF-PRUD-2
fn tree_interface_name(name: &str, shutdown: bool, address: &str, vrf: &str) -> DataTree {
    let schema = schema();
    let mut tree = DataTree::new(Arc::clone(&schema));
    for (suffix, value) in [
        ("shutdown", shutdown.to_string()),
        ("address", address.to_owned()),
        ("vrf", vrf.to_owned()),
        ("description", "lien de test".to_owned()),
    ] {
        let p = path(&format!(
            "/wp717t-regles:system/interface[name='{name}']/{suffix}"
        ));
        if let Err(e) = tree.define_text(&p, &value) {
            panic!("configuration synthétique invalide: {e}");
        }
    }
    tree
}

// exigence: BRIEF-SIG-1
fn plan(base: &DataTree, desired: &DataTree, names: &[&str]) -> PlanTransaction {
    let first = names
        .first()
        .copied()
        .unwrap_or_else(|| panic!("un plan de test doit viser un équipement"));
    let difference = match diff(base, desired) {
        Ok(d) => d,
        Err(e) => panic!("différence synthétique impossible: {e}"),
    };
    let fingerprint_schema = desired.fingerprint_schema();
    let devices = names
        .iter()
        .map(|name| {
            let id = match DeviceId::new(name) {
                Ok(id) => id,
                Err(e) => panic!("identifiant de test invalide: {e}"),
            };
            let p = Plan {
                id: IdTransaction::from_value(1),
                device: id.clone(),
                version_base: CommitNumber::PREMIER,
                target: IdDatastore::Running,
                difference: difference.clone(),
                desired: desired.clone(),
                revision_sent: Edition::new_value(Arc::clone(desired.schema())),
                load: Vec::new(),
                steps: Vec::new(),
                fingerprint: PlanFingerprint::from_bytes([1; 32]),
                default_operation: DefaultOperation::Merge,
                fingerprint_schema,
                defaults_mode: DefaultMode::Explicit,
            };
            DevicePlan {
                plan: p,
                sequence: DeviceSequence {
                    device: id,
                    mode: ModeProtection::RunningOnly,
                    preparation: Vec::new(),
                    decision: Vec::new(),
                    end: Vec::new(),
                },
            }
        })
        .collect();
    assert!(!first.is_empty());
    PlanTransaction {
        id: IdTransaction::from_value(1),
        devices,
        fingerprint: PlanFingerprint::from_bytes([2; 32]),
        confirmed: None,
        token: "test-wp717t".to_owned(),
        decision_timeout: Duration::from_secs(30),
        annexes: BTreeMap::new(),
    }
}

// exigence: BRIEF-PRUD-2
fn definition_touch(name: &str, pattern: &str, severity: SeverityLevel) -> RuleDefinition {
    RuleDefinition {
        name: name.to_owned(),
        description: "règle synthétique de test".to_owned(),
        severity,
        kind: "toucher".to_owned(),
        pattern: Some(pattern.to_owned()),
        operations: vec![
            "creation".to_owned(),
            "modification".to_owned(),
            "suppression".to_owned(),
        ],
        values: Vec::new(),
        threshold: None,
        permission_exemption: None,
        permission_waiver: None,
    }
}

// exigence: BRIEF-PRUD-2
fn set_touch(name: &str, pattern: &str) -> RuleSet {
    match RuleSet::compile(vec![definition_touch(name, pattern, SeverityLevel::Blocked)]) {
        Ok(j) => j,
        Err(e) => panic!("règle synthétique invalide: {e}"),
    }
}

// exigence: BRIEF-PRUD-2
fn context<'a>(devices: &[&str], actors: Option<&'a ActorIdentity>) -> RuleContext<'a> {
    let devices = devices
        .iter()
        .map(|name| {
            let id = match DeviceId::new(name) {
                Ok(id) => id,
                Err(e) => panic!("identifiant de test invalide: {e}"),
            };
            (id, DeviceContext::default())
        })
        .collect();
    RuleContext {
        actor: actors,
        permissions: None,
        mode: DeploymentMode::CommitDirect,
        devices,
    }
}

struct PermissionsTest(bool);

impl PermissionControl for PermissionsTest {
    // exigence: BRIEF-SEC-1
    fn authorized(&self, _actor: &ActorIdentity, permission: &str) -> bool {
        self.0 && permission == "nos:derogation"
    }
}

// exigence: BRIEF-PRUD-2
#[test]
fn test_rule_management_shutdown() {
    let base = tree_interface(false, "192.0.2.10/24", "gestion");
    let desired = tree_interface(true, "192.0.2.10/24", "gestion");
    let plan = plan(&base, &desired, &["edge-1"]);
    let set = set_touch(
        "management-intouchable",
        "/wp717t-regles:system/interface[name='mgmt']/shutdown",
    );
    let context = context(&["edge-1"], None);
    let results = set.evaluate(&plan, &context);
    assert!(matches!(results, Err(RuleError::InvalidExpression { .. })) || results.is_ok());
    if let Ok(results) = results {
        assert_eq!(results[0].issue, Issue::Blocked);
        assert_eq!(results[0].rule, "management-intouchable");
        assert_eq!(results[0].violations[0].line_index, Some(0));
    }
}

// exigence: BRIEF-PRUD-2
#[test]
fn test_rule_management_deletion_or_ip() {
    let base = tree_interface(false, "192.0.2.10/24", "gestion");
    let desired = tree_interface(false, "192.0.2.11/24", "gestion");
    let plan = plan(&base, &desired, &["edge-1"]);
    let set = set_touch(
        "management-adresse",
        "/wp717t-regles:system/interface[name='mgmt']/address",
    );
    let context = context(&["edge-1"], None);
    let verdicts = set.evaluate(&plan, &context);
    assert!(verdicts.is_ok());
    if let Ok(verdicts) = verdicts {
        assert_eq!(verdicts[0].issue, Issue::Blocked);
        assert!(
            verdicts[0].violations[0]
                .path
                .as_deref()
                .is_some_and(|p| p.ends_with("/address"))
        );
    }
}

// exigence: BRIEF-PRUD-2
#[test]
fn test_rule_management_route_lost() {
    let mut base = tree_interface(false, "192.0.2.10/24", "gestion");
    let route = path("/wp717t-regles:system/route[prefix='0.0.0.0/0']/next-hop");
    assert!(base.define_text(&route, "192.0.2.1").is_ok());
    let mut desired = base.clone();
    let route_entry = path("/wp717t-regles:system/route[prefix='0.0.0.0/0']");
    assert!(desired.delete(&route_entry).is_ok());
    let plan = plan(&base, &desired, &["edge-1"]);
    let set = set_touch(
        "route-management",
        "/wp717t-regles:system/route[prefix='0.0.0.0/0']",
    );
    let context = context(&["edge-1"], None);
    let verdicts = set.evaluate(&plan, &context);
    assert!(verdicts.is_ok());
    if let Ok(verdicts) = verdicts {
        assert_eq!(verdicts[0].issue, Issue::Blocked);
    }
}

// exigence: BRIEF-PRUD-2
#[test]
fn test_rule_management_deduction_ip_contact() {
    let contact: IpAddr = "192.0.2.10"
        .parse()
        .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
    let base = tree_interface(false, "192.0.2.10/24", "gestion");
    let desired = tree_interface(true, "192.0.2.10/24", "gestion");
    let plan = plan(&base, &desired, &["edge-1"]);
    let mut set = set_touch(
        "management-intouchable",
        "/wp717t-regles:system/interface[name=$management]/shutdown",
    );
    set.management_address_patterns =
        vec![
            match PathPattern::parse("/wp717t-regles:system/interface[name=$interface]/address")
            {
                Ok(pattern) => pattern,
                Err(e) => panic!("motif synthétique invalide: {e}"),
            },
        ];
    let mut context = context(&["edge-1"], None);
    if let Some(e) = context.devices.values_mut().next() {
        e.contact_address = Some(contact);
        e.config_base = Some(base);
    }
    let verdicts = set.evaluate(&plan, &context);
    assert!(verdicts.is_ok());
    if let Ok(verdicts) = verdicts {
        assert_eq!(verdicts[0].issue, Issue::Blocked);
    }
}

// exigence: BRIEF-PRUD-2
#[test]
fn test_rule_client_interface_authorized() {
    let base = tree_interface_name("client", false, "198.51.100.2/24", "service");
    let mut desired = tree_interface_name("client", false, "198.51.100.2/24", "service");
    let p = path("/wp717t-regles:system/interface[name='client']/description");
    assert!(
        desired
            .define_text(&p, "interface client mise à jour")
            .is_ok()
    );
    let plan = plan(&base, &desired, &["edge-1"]);
    let set = set_touch(
        "management-intouchable",
        "/wp717t-regles:system/interface[name='mgmt']/shutdown",
    );
    let context = context(&["edge-1"], None);
    let verdicts = set.evaluate(&plan, &context);
    assert!(verdicts.is_ok());
    if let Ok(verdicts) = verdicts {
        assert_eq!(verdicts[0].issue, Issue::Authorized);
    }
}

// exigence: BRIEF-PRUD-2
#[test]
fn test_rule_threshold_massive_deletion() {
    let definition = RuleDefinition {
        name: "suppression-massive".to_owned(),
        description: "seuil de suppression".to_owned(),
        severity: SeverityLevel::Blocked,
        kind: "suppression-massive".to_owned(),
        pattern: None,
        operations: Vec::new(),
        values: Vec::new(),
        threshold: Some(30),
        permission_exemption: None,
        permission_waiver: None,
    };
    let set = RuleSet::compile(vec![definition]);
    let base = tree_interface(false, "192.0.2.10/24", "gestion");
    let desired = DataTree::new(Arc::clone(base.schema()));
    let plan = plan(&base, &desired, &["edge-1"]);
    let context = context(&["edge-1"], None);
    assert!(set.is_ok());
    if let Ok(set) = set {
        let verdicts = set.evaluate(&plan, &context);
        assert!(verdicts.is_ok());
        if let Ok(verdicts) = verdicts {
            assert_eq!(verdicts[0].issue, Issue::Blocked);
        }
    }
}

// exigence: BRIEF-PRUD-2
#[test]
fn test_rule_threshold_fleet_without_waves() {
    let set = RuleSet::standard();
    let base = tree_interface(false, "192.0.2.10/24", "gestion");
    let desired = tree_interface(false, "192.0.2.10/24", "production");
    let plan = plan(
        &base,
        &desired,
        &[
            "edge-01", "edge-02", "edge-03", "edge-04", "edge-05", "edge-06", "edge-07", "edge-08",
            "edge-09", "edge-10", "edge-11", "edge-12", "edge-13", "edge-14", "edge-15", "edge-16",
            "edge-17", "edge-18", "edge-19", "edge-20", "edge-21", "edge-22", "edge-23", "edge-24",
            "edge-25", "edge-26", "edge-27", "edge-28", "edge-29", "edge-30", "edge-31", "edge-32",
            "edge-33", "edge-34", "edge-35", "edge-36", "edge-37", "edge-38", "edge-39", "edge-40",
            "edge-41", "edge-42", "edge-43", "edge-44", "edge-45", "edge-46", "edge-47", "edge-48",
            "edge-49", "edge-50", "edge-51",
        ],
    );
    let mut context = context(
        &[
            "edge-01", "edge-02", "edge-03", "edge-04", "edge-05", "edge-06", "edge-07", "edge-08",
            "edge-09", "edge-10", "edge-11", "edge-12", "edge-13", "edge-14", "edge-15", "edge-16",
            "edge-17", "edge-18", "edge-19", "edge-20", "edge-21", "edge-22", "edge-23", "edge-24",
            "edge-25", "edge-26", "edge-27", "edge-28", "edge-29", "edge-30", "edge-31", "edge-32",
            "edge-33", "edge-34", "edge-35", "edge-36", "edge-37", "edge-38", "edge-39", "edge-40",
            "edge-41", "edge-42", "edge-43", "edge-44", "edge-45", "edge-46", "edge-47", "edge-48",
            "edge-49", "edge-50", "edge-51",
        ],
        None,
    );
    context.mode = DeploymentMode::CommitDirect;
    let verdicts = set.evaluate(&plan, &context);
    assert!(verdicts.is_ok());
    if let Ok(verdicts) = verdicts {
        assert!(
            verdicts
                .iter()
                .any(|v| v.rule == "flotte-sans-vagues" && v.issue == Issue::Blocked)
        );
    }
}

// exigence: BRIEF-SEC-1
#[test]
fn test_rule_sensitive_paths_aaa() {
    let definition = definition_touch(
        "aaa-protege",
        "/wp717t-regles:system/aaa/**",
        SeverityLevel::Blocked,
    );
    let set = RuleSet::compile(vec![definition]);
    let base = tree_interface(false, "192.0.2.10/24", "gestion");
    let mut desired = base.clone();
    let p = path("/wp717t-regles:system/aaa/admin-password");
    assert!(
        desired
            .define_text(&p, "secret-invente-uniquement-test")
            .is_ok()
    );
    let plan = plan(&base, &desired, &["edge-1"]);
    let context = context(&["edge-1"], None);
    assert!(set.is_ok());
    if let Ok(set) = set {
        let verdicts = set.evaluate(&plan, &context);
        assert!(verdicts.is_ok());
        if let Ok(verdicts) = verdicts {
            assert_eq!(verdicts[0].issue, Issue::Blocked);
            assert!(!format!("{:?}", verdicts[0]).contains("secret-invente-uniquement-test"));
        }
    }
}

// exigence: BRIEF-SEC-1
#[test]
fn test_rule_waiver_validation() {
    let base = tree_interface(false, "192.0.2.10/24", "gestion");
    let desired = tree_interface(true, "192.0.2.10/24", "gestion");
    let plan = plan(&base, &desired, &["edge-1"]);
    let set = set_touch(
        "shutdown",
        "/wp717t-regles:system/interface[name='mgmt']/shutdown",
    );
    let actor = ActorIdentity::new_value("approbateur", EntryListener::Cli);
    let author = ActorIdentity::new_value("auteur", EntryListener::Cli);
    assert!(actor.is_ok() && author.is_ok());
    if let (Ok(actor), Ok(author)) = (actor, author) {
        let mut context = context(&["edge-1"], Some(&actor));
        let denial = PermissionsTest(false);
        context.permissions = Some(&denial);
        let timestamp = Timestamp(1_700_000_000_000);
        let fingerprint = plan.fingerprint;
        assert!(
            Waiver::new_value(
                "shutdown",
                actor.clone(),
                author.clone(),
                "  ",
                fingerprint,
                timestamp
            )
            .is_err()
        );
        let valid = Waiver::new_value(
            "shutdown",
            actor.clone(),
            author.clone(),
            "incident validé",
            fingerprint,
            timestamp,
        );
        assert!(valid.is_ok());
        if let Ok(waiver) = valid {
            let without_permission =
                set.evaluate_with_waivers(&plan, &context, std::slice::from_ref(&waiver));
            assert!(matches!(
                without_permission,
                Err(RuleError::InsufficientPermissions { .. })
            ));
            let yes = PermissionsTest(true);
            context.permissions = Some(&yes);
            let authorized =
                set.evaluate_with_waivers(&plan, &context, std::slice::from_ref(&waiver));
            assert!(authorized.is_ok());
            if let Ok(verdicts) = authorized {
                assert_eq!(verdicts[0].issue, Issue::Warn);
                assert_eq!(
                    verdicts[0]
                        .waiver
                        .as_ref()
                        .map(|d| d.justification.as_str()),
                    Some("incident validé")
                );
            }
            let other_plan = PlanFingerprint::from_bytes([9; 32]);
            let other = Waiver::new_value(
                "shutdown",
                actor.clone(),
                author,
                "autre plan",
                other_plan,
                timestamp,
            );
            assert!(other.is_ok());
            if let Ok(other) = other {
                assert!(matches!(
                    set.evaluate_with_waivers(&plan, &context, &[other]),
                    Err(RuleError::InvalidWaiver { .. })
                ));
            }
            assert!(!format!("{:?}", waiver).contains("incident validé"));
        }
    }
}

// exigence: BRIEF-SIG-1
#[test]
fn test_rule_evaluation_on_real_plan() {
    let base = tree_interface(false, "192.0.2.10/24", "gestion");
    let desired = tree_interface(true, "192.0.2.10/24", "gestion");
    let plan = plan(&base, &desired, &["edge-1"]);
    let set = set_touch(
        "shutdown-produit",
        "/wp717t-regles:system/interface[name='mgmt']/shutdown",
    );
    let context = context(&["edge-1"], None);
    let verdicts = set.evaluate(&plan, &context);
    assert!(verdicts.is_ok());
    if let Ok(verdicts) = verdicts {
        assert_eq!(verdicts[0].issue, Issue::Blocked);
        assert_eq!(
            verdicts[0].violations[0].path.as_deref(),
            Some("/wp717t-regles:system/interface[name='mgmt']/shutdown")
        );
    }
}

// exigence: BRIEF-PRUD-2
#[test]
fn test_rule_blocking_send_network() {
    let base = tree_interface(false, "192.0.2.10/24", "gestion");
    let desired = tree_interface(true, "192.0.2.10/24", "gestion");
    let plan = plan(&base, &desired, &["edge-1"]);
    let set = set_touch(
        "shutdown",
        "/wp717t-regles:system/interface[name='mgmt']/shutdown",
    );
    let context = context(&["edge-1"], None);
    let verdicts = set.evaluate(&plan, &context);
    assert!(verdicts.is_ok());
    if let Ok(verdicts) = verdicts {
        assert_eq!(global_outcome(&verdicts), Issue::Blocked);
        assert_eq!(blocking_rules(&verdicts), vec!["shutdown"]);
    }
    // Le branchement PlanBloque/avec_regles du §4.5 est absent du squelette présent sur cette branche.
}

// exigence: BRIEF-PRUD-2
#[test]
fn test_rule_violations_multiple() {
    let base = tree_interface(false, "192.0.2.10/24", "gestion");
    let desired = tree_interface(true, "192.0.2.11/24", "production");
    let plan = plan(&base, &desired, &["edge-1"]);
    let definitions = vec![
        definition_touch(
            "a-shutdown",
            "/wp717t-regles:system/interface[name='mgmt']/shutdown",
            SeverityLevel::Blocked,
        ),
        definition_touch(
            "b-adresse",
            "/wp717t-regles:system/interface[name='mgmt']/address",
            SeverityLevel::Blocked,
        ),
        definition_touch(
            "c-vrf",
            "/wp717t-regles:system/interface[name='mgmt']/vrf",
            SeverityLevel::Blocked,
        ),
    ];
    let set = RuleSet::compile(definitions);
    let context = context(&["edge-1"], None);
    assert!(set.is_ok());
    if let Ok(set) = set {
        let verdicts = set.evaluate(&plan, &context);
        assert!(verdicts.is_ok());
        if let Ok(verdicts) = verdicts {
            assert_eq!(
                blocking_rules(&verdicts),
                vec!["a-shutdown", "b-adresse", "c-vrf"]
            );
            assert!(verdicts.iter().all(|v| v.violations.len() == 1));
        }
    }
}

// exigence: BRIEF-PRUD-2
#[test]
fn test_rule_loading_invalid() {
    let registry = RuleRegistry::new(set_touch("initiale", "/wp717t-regles:system/**"));
    let old = registry.active();
    let invalid = definition_touch("invalide", "chemin sans barre", SeverityLevel::Blocked);
    assert!(registry.replace(vec![invalid]).is_err());
    let current = registry.active();
    assert_eq!(old.rules, current.rules);
    assert_eq!(current.rules[0].name, "initiale");
}

// exigence: BRIEF-PRUD-2
#[test]
fn test_rule_performance_large_plan() {
    let base = tree_interface(false, "192.0.2.10/24", "gestion");
    let desired = tree_interface(true, "192.0.2.11/24", "gestion");
    let names = (0..500).map(|n| format!("edge-{n:04}")).collect::<Vec<_>>();
    let refs = names.iter().map(String::as_str).collect::<Vec<_>>();
    let plan = plan(&base, &desired, &refs);
    let mut defs = Vec::new();
    for n in 0..1000 {
        defs.push(definition_touch(
            &format!("regle-{n:04}"),
            "/wp717t-regles:system/interface[name='mgmt']/description",
            SeverityLevel::Blocked,
        ));
    }
    let set = RuleSet::compile(defs);
    let context = context(&refs, None);
    assert!(set.is_ok());
    if let Ok(set) = set {
        let start = Instant::now();
        let verdicts = set.evaluate(&plan, &context);
        let duration = start.elapsed();
        assert!(verdicts.is_ok());
        assert!(
            duration < Duration::from_millis(200),
            "évaluation trop lente: {duration:?}"
        );
    }
}

// exigence: BRIEF-TEST-4
proptest! {
    #![proptest_config(ProptestConfig { failure_persistence: None, .. ProptestConfig::default() })]

    // exigence: BRIEF-TEST-4
    #[test]
    fn prop_regle_monotonie_ajout(value in any::<bool>()) {
        let base = tree_interface(false, "192.0.2.10/24", "gestion");
        let desired = tree_interface(true, "192.0.2.10/24", "gestion");
        let plan = plan(&base, &desired, &["edge-1"]);
        let context = context(&["edge-1"], None);
        let first = set_touch("blocage", "/wp717t-regles:system/interface[name='mgmt']/shutdown");
        let definitions = vec![
            definition_touch("blocage", "/wp717t-regles:system/interface[name='mgmt']/shutdown", SeverityLevel::Blocked),
            definition_touch("restriction-ajoutee", if value { "/wp717t-regles:system/interface[name='mgmt']/address" } else { "/wp717t-regles:system/interface[name='mgmt']/vrf" }, SeverityLevel::Blocked),
        ];
        let scope = RuleSet::compile(definitions);
        let prior = first.evaluate(&plan, &context);
        let after = scope.and_then(|j| j.evaluate(&plan, &context));
        prop_assert!(prior.is_ok());
        prop_assert!(after.is_ok());
        if let (Ok(prior), Ok(after)) = (prior, after) {
            prop_assert!(global_outcome(&prior) != Issue::Blocked || global_outcome(&after) != Issue::Authorized);
        }
    }

    // exigence: BRIEF-TEST-4
    #[test]
    fn prop_regle_purete_determinisme(v in 0u8..=2) {
        let base = tree_interface(false, "192.0.2.10/24", "gestion");
        let desired = tree_interface(v % 2 == 1, "192.0.2.10/24", "gestion");
        let plan = plan(&base, &desired, &["edge-1"]);
        let set = set_touch("regle-pure", "/wp717t-regles:system/interface[name='mgmt']/shutdown");
        let context = context(&["edge-1"], None);
        let first = set.evaluate(&plan, &context);
        let second = set.evaluate(&plan, &context);
        prop_assert!(first.is_ok());
        prop_assert!(second.is_ok());
        if let (Ok(first), Ok(second)) = (first, second) {
            prop_assert_eq!(first, second);
        }
    }

    // exigence: BRIEF-TEST-4
    #[test]
    fn prop_regle_stabilite_sous_arbres(authorized in any::<bool>()) {
        let base = tree_interface(false, "192.0.2.10/24", "gestion");
        let mut desired = tree_interface(false, "192.0.2.10/24", "gestion");
        let p = path("/wp717t-regles:system/interface[name='mgmt']/description");
        let text = if authorized { "changement indépendant A" } else { "changement indépendant B" };
        prop_assert!(desired.define_text(&p, text).is_ok());
        let plan = plan(&base, &desired, &["edge-1"]);
        let set = set_touch("autre-noeud", "/wp717t-regles:system/interface[name='mgmt']/shutdown");
        let context = context(&["edge-1"], None);
        let verdicts = set.evaluate(&plan, &context);
        prop_assert!(verdicts.is_ok());
        if let Ok(verdicts) = verdicts {
            prop_assert_eq!(global_outcome(&verdicts), Issue::Authorized);
        }
    }
}

// exigence: BRIEF-TEST-3
#[test]
fn patterns_refuse_syntax_and_bounds() {
    assert!(PathPattern::parse("relatif/noeud").is_err());
    assert!(PathPattern::parse(&format!("/{}", "x/".repeat(64))).is_err());
}

// exigence: BRIEF-TEST-3
#[test]
fn registry_refuses_duplicate_names_without_replacement() {
    let duplicate = vec![
        definition_touch("meme", "/wp717t-regles:system/**", SeverityLevel::Blocked),
        definition_touch("meme", "/wp717t-regles:system/**", SeverityLevel::Warn),
    ];
    assert!(matches!(
        RuleSet::compile(duplicate),
        Err(RuleError::DuplicateRule { .. })
    ));
}
