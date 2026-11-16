//! Tests et justifications de traçabilité du périmètre J7 de `nos-txn`.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use nos_data::tree::{DataTree, IdDatastore};
use nos_data::defaults::DefaultMode;
use nos_data::diff::diff;
use nos_data::merge::{Edition, DefaultOperation};
use nos_store::engine::{DeviceId, CommitNumber};
use nos_txn::plan::{PlanFingerprint, Plan};
use nos_txn::rules::{DeviceContext, RuleContext, Issue, RuleSet, DeploymentMode};
use nos_txn::tracked::IdTransaction;
use nos_txn::transaction::{ModeProtection, DevicePlan, PlanTransaction, DeviceSequence};
use nos_yang::context::{ContextBuilder, YangContext, FormatSource};

const MODULE_TEST: &str = r#"
module wp726-tracabilite {
  yang-version 1.1;
  namespace "urn:nos:test:wp726-tracabilite";
  prefix wt;
  container system {
    list interface {
      key "name";
      leaf name { type string; }
      leaf shutdown { type boolean; }
    }
  }
}
"#;

fn schema_test() -> Arc<YangContext> {
    let builder = ContextBuilder::new();
    let builder = match builder.add_module_text(MODULE_TEST, FormatSource::Yang) {
        Ok(builder) => builder,
        Err(error) => panic!("module YANG de test refusé: {error}"),
    };
    match builder.compile() {
        Ok(schema) => Arc::new(schema),
        Err(error) => panic!("compilation du module YANG de test refusée: {error}"),
    }
}

fn configuration(shutdown: bool) -> DataTree {
    let schema = schema_test();
    let mut tree = DataTree::new(Arc::clone(&schema));
    let path = match nos_data::path::DataPath::parse(
        "/wp726-tracabilite:system/interface[name='mgmt']/shutdown",
    ) {
        Ok(path) => path,
        Err(error) => panic!("chemin de management invalide: {error}"),
    };
    if let Err(error) = tree.define_text(&path, &shutdown.to_string()) {
        panic!("configuration de management invalide: {error}");
    }
    tree
}

// exigence: BRIEF-PRUD-3
#[test]
fn plan_standard_blocks_management_interface_outage() {
    let base = configuration(false);
    let desired = configuration(true);
    let difference = match diff(&base, &desired) {
        Ok(difference) => difference,
        Err(error) => panic!("différence de configuration impossible: {error}"),
    };
    assert_eq!(difference.changes().len(), 1);

    let device = match DeviceId::new("edge-wp726") {
        Ok(device) => device,
        Err(error) => panic!("identifiant d'équipement invalide: {error}"),
    };
    let plan = Plan {
        id: IdTransaction::from_value(1),
        device: device.clone(),
        version_base: CommitNumber::PREMIER,
        target: IdDatastore::Running,
        difference,
        desired: desired.clone(),
        revision_sent: Edition::new_value(Arc::clone(desired.schema())),
        load: Vec::new(),
        steps: Vec::new(),
        fingerprint: PlanFingerprint::from_bytes([1; 32]),
        default_operation: DefaultOperation::Merge,
        fingerprint_schema: desired.fingerprint_schema(),
        defaults_mode: DefaultMode::Explicit,
    };
    let plan = PlanTransaction {
        id: IdTransaction::from_value(1),
        devices: vec![DevicePlan {
            plan,
            sequence: DeviceSequence {
                device: device.clone(),
                mode: ModeProtection::RunningOnly,
                preparation: Vec::new(),
                decision: Vec::new(),
                end: Vec::new(),
            },
        }],
        fingerprint: PlanFingerprint::from_bytes([2; 32]),
        confirmed: None,
        token: "wp726-test".to_owned(),
        decision_timeout: Duration::from_secs(30),
        annexes: BTreeMap::new(),
    };
    let context = RuleContext {
        actor: None,
        permissions: None,
        mode: DeploymentMode::CommitDirect,
        devices: BTreeMap::from([(device, DeviceContext::default())]),
    };

    let verdicts = RuleSet::standard().evaluate(&plan, &context);
    assert!(matches!(
        verdicts,
        Ok(verdicts) if verdicts.iter().any(|verdict| {
            verdict.rule == "management-intouchable" && verdict.issue == Issue::Blocked
        })
    ));
}

// WP702 §6 spécifie les alarmes de source d'équipement, mais pas le raccordement de cette alarme
// à l'erreur de commit nommant simultanément l'équipement et la cause de connexion refusée.
// exigence-na: NSO-TXN-ATOMIQUE-04 WP702 §6 ne spécifie que le signalement d'alarme, pas l'erreur de commit nommée.
