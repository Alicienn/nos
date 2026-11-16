//! Tests et justifications de traçabilité du périmètre J7 de `nos-txn`.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use nos_data::arbre::{ArbreDonnees, IdDatastore};
use nos_data::defauts::ModeDefauts;
use nos_data::diff::diff;
use nos_data::fusion::{Edition, OperationParDefaut};
use nos_store::moteur::{IdEquipement, NumeroCommit};
use nos_txn::plan::{EmpreintePlan, Plan};
use nos_txn::regles::{ContexteEquipement, ContexteRegle, Issue, JeuRegles, ModeDeploiement};
use nos_txn::suivi::IdTransaction;
use nos_txn::transaction::{ModeProtection, PlanEquipement, PlanTransaction, SequenceEquipement};
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};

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

fn schema_test() -> Arc<ContexteYang> {
    let constructeur = ConstructeurContexte::nouveau();
    let constructeur = match constructeur.ajouter_module_texte(MODULE_TEST, FormatSource::Yang) {
        Ok(constructeur) => constructeur,
        Err(erreur) => panic!("module YANG de test refusé: {erreur}"),
    };
    match constructeur.compiler() {
        Ok(schema) => Arc::new(schema),
        Err(erreur) => panic!("compilation du module YANG de test refusée: {erreur}"),
    }
}

fn configuration(shutdown: bool) -> ArbreDonnees {
    let schema = schema_test();
    let mut arbre = ArbreDonnees::nouveau(Arc::clone(&schema));
    let chemin = match nos_data::chemin::CheminDonnees::analyser(
        "/wp726-tracabilite:system/interface[name='mgmt']/shutdown",
    ) {
        Ok(chemin) => chemin,
        Err(erreur) => panic!("chemin de management invalide: {erreur}"),
    };
    if let Err(erreur) = arbre.definir_texte(&chemin, &shutdown.to_string()) {
        panic!("configuration de management invalide: {erreur}");
    }
    arbre
}

// exigence: BRIEF-PRUD-3
#[test]
fn plan_standard_bloque_la_coupure_de_l_interface_management() {
    let base = configuration(false);
    let voulue = configuration(true);
    let difference = match diff(&base, &voulue) {
        Ok(difference) => difference,
        Err(erreur) => panic!("différence de configuration impossible: {erreur}"),
    };
    assert_eq!(difference.changements().len(), 1);

    let equipement = match IdEquipement::nouveau("edge-wp726") {
        Ok(equipement) => equipement,
        Err(erreur) => panic!("identifiant d'équipement invalide: {erreur}"),
    };
    let plan = Plan {
        id: IdTransaction::depuis_valeur(1),
        equipement: equipement.clone(),
        version_base: NumeroCommit::PREMIER,
        cible: IdDatastore::Running,
        difference,
        voulue: voulue.clone(),
        edition_envoyee: Edition::nouvelle(Arc::clone(voulue.schema())),
        charge: Vec::new(),
        etapes: Vec::new(),
        empreinte: EmpreintePlan::depuis_octets([1; 32]),
        operation_defaut: OperationParDefaut::Fusion,
        empreinte_schema: voulue.empreinte_schema(),
        mode_defauts: ModeDefauts::Explicite,
    };
    let plan = PlanTransaction {
        id: IdTransaction::depuis_valeur(1),
        equipements: vec![PlanEquipement {
            plan,
            sequence: SequenceEquipement {
                equipement: equipement.clone(),
                mode: ModeProtection::RunningSeul,
                preparation: Vec::new(),
                decision: Vec::new(),
                fin: Vec::new(),
            },
        }],
        empreinte: EmpreintePlan::depuis_octets([2; 32]),
        confirme: None,
        jeton: "wp726-test".to_owned(),
        delai_decision: Duration::from_secs(30),
        annexes: BTreeMap::new(),
    };
    let contexte = ContexteRegle {
        acteur: None,
        droits: None,
        mode: ModeDeploiement::CommitDirect,
        equipements: BTreeMap::from([(equipement, ContexteEquipement::default())]),
    };

    let verdicts = JeuRegles::standard().evaluer(&plan, &contexte);
    assert!(matches!(
        verdicts,
        Ok(verdicts) if verdicts.iter().any(|verdict| {
            verdict.regle == "management-intouchable" && verdict.issue == Issue::Bloque
        })
    ));
}

// WP702 §6 spécifie les alarmes de source d'équipement, mais pas le raccordement de cette alarme
// à l'erreur de commit nommant simultanément l'équipement et la cause de connexion refusée.
// exigence-na: NSO-TXN-ATOMIQUE-04 WP702 §6 ne spécifie que le signalement d'alarme, pas l'erreur de commit nommée.
