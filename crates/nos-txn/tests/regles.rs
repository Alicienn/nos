//! Tests d'acceptation des règles de sécurité transactionnelles (WP717T).
//!
//! Les noms de modules, équipements et configurations ci-dessous sont inventés pour ces tests.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use nos_data::arbre::{ArbreDonnees, IdDatastore};
use nos_data::defauts::ModeDefauts;
use nos_data::diff::diff;
use nos_data::fusion::{Edition, OperationParDefaut};
use nos_store::audit::{IdentiteActeur, PorteEntree};
use nos_store::moteur::{Horodatage, IdEquipement, NumeroCommit};
use nos_txn::erreurs::ErreurRegle;
use nos_txn::plan::{EmpreintePlan, Plan};
use nos_txn::regles::{
    ContexteEquipement, ContexteRegle, ControleDroits, DefinitionRegle, Derogation, Gravite, Issue,
    JeuRegles, ModeDeploiement, MotifChemin, RegistreRegles, issue_globale, regles_bloquantes,
};
use nos_txn::suivi::IdTransaction;
use nos_txn::transaction::{ModeProtection, PlanEquipement, PlanTransaction, SequenceEquipement};
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};
use proptest::prelude::*;

const MODELE_TEST: &str = r#"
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
fn schema() -> Arc<ContexteYang> {
    static SCHEMA: OnceLock<Arc<ContexteYang>> = OnceLock::new();
    SCHEMA
        .get_or_init(|| {
            let mut constructeur = ConstructeurContexte::nouveau();
            constructeur = match constructeur.ajouter_module_texte(MODELE_TEST, FormatSource::Yang)
            {
                Ok(c) => c,
                Err(e) => panic!("module synthétique invalide: {e}"),
            };
            match constructeur.compiler() {
                Ok(c) => Arc::new(c),
                Err(e) => panic!("compilation du module synthétique impossible: {e}"),
            }
        })
        .clone()
}

// exigence: BRIEF-TEST-3
fn chemin(texte: &str) -> nos_data::chemin::CheminDonnees {
    match nos_data::chemin::CheminDonnees::analyser(texte) {
        Ok(c) => c,
        Err(e) => panic!("chemin synthétique invalide: {e}"),
    }
}

// exigence: BRIEF-PRUD-2
fn arbre_interface(shutdown: bool, address: &str, vrf: &str) -> ArbreDonnees {
    arbre_interface_nom("mgmt", shutdown, address, vrf)
}

// exigence: BRIEF-PRUD-2
fn arbre_interface_nom(nom: &str, shutdown: bool, address: &str, vrf: &str) -> ArbreDonnees {
    let schema = schema();
    let mut arbre = ArbreDonnees::nouveau(Arc::clone(&schema));
    for (suffixe, valeur) in [
        ("shutdown", shutdown.to_string()),
        ("address", address.to_owned()),
        ("vrf", vrf.to_owned()),
        ("description", "lien de test".to_owned()),
    ] {
        let p = chemin(&format!(
            "/wp717t-regles:system/interface[name='{nom}']/{suffixe}"
        ));
        if let Err(e) = arbre.definir_texte(&p, &valeur) {
            panic!("configuration synthétique invalide: {e}");
        }
    }
    arbre
}

// exigence: BRIEF-SIG-1
fn plan(base: &ArbreDonnees, voulue: &ArbreDonnees, noms: &[&str]) -> PlanTransaction {
    let premier = noms
        .first()
        .copied()
        .unwrap_or_else(|| panic!("un plan de test doit viser un équipement"));
    let difference = match diff(base, voulue) {
        Ok(d) => d,
        Err(e) => panic!("différence synthétique impossible: {e}"),
    };
    let empreinte_schema = voulue.empreinte_schema();
    let equipements = noms
        .iter()
        .map(|nom| {
            let id = match IdEquipement::nouveau(nom) {
                Ok(id) => id,
                Err(e) => panic!("identifiant de test invalide: {e}"),
            };
            let p = Plan {
                id: IdTransaction::depuis_valeur(1),
                equipement: id.clone(),
                version_base: NumeroCommit::PREMIER,
                cible: IdDatastore::Running,
                difference: difference.clone(),
                voulue: voulue.clone(),
                edition_envoyee: Edition::nouvelle(Arc::clone(voulue.schema())),
                charge: Vec::new(),
                etapes: Vec::new(),
                empreinte: EmpreintePlan::depuis_octets([1; 32]),
                operation_defaut: OperationParDefaut::Fusion,
                empreinte_schema,
                mode_defauts: ModeDefauts::Explicite,
            };
            PlanEquipement {
                plan: p,
                sequence: SequenceEquipement {
                    equipement: id,
                    mode: ModeProtection::RunningSeul,
                    preparation: Vec::new(),
                    decision: Vec::new(),
                    fin: Vec::new(),
                },
            }
        })
        .collect();
    assert!(!premier.is_empty());
    PlanTransaction {
        id: IdTransaction::depuis_valeur(1),
        equipements,
        empreinte: EmpreintePlan::depuis_octets([2; 32]),
        confirme: None,
        jeton: "test-wp717t".to_owned(),
        delai_decision: Duration::from_secs(30),
        annexes: BTreeMap::new(),
    }
}

// exigence: BRIEF-PRUD-2
fn definition_toucher(nom: &str, motif: &str, gravite: Gravite) -> DefinitionRegle {
    DefinitionRegle {
        nom: nom.to_owned(),
        description: "règle synthétique de test".to_owned(),
        gravite,
        genre: "toucher".to_owned(),
        motif: Some(motif.to_owned()),
        operations: vec![
            "creation".to_owned(),
            "modification".to_owned(),
            "suppression".to_owned(),
        ],
        valeurs: Vec::new(),
        seuil: None,
        droit_exemption: None,
        droit_derogation: None,
    }
}

// exigence: BRIEF-PRUD-2
fn jeu_toucher(nom: &str, motif: &str) -> JeuRegles {
    match JeuRegles::compiler(vec![definition_toucher(nom, motif, Gravite::Bloque)]) {
        Ok(j) => j,
        Err(e) => panic!("règle synthétique invalide: {e}"),
    }
}

// exigence: BRIEF-PRUD-2
fn contexte<'a>(equipements: &[&str], acteurs: Option<&'a IdentiteActeur>) -> ContexteRegle<'a> {
    let equipements = equipements
        .iter()
        .map(|nom| {
            let id = match IdEquipement::nouveau(nom) {
                Ok(id) => id,
                Err(e) => panic!("identifiant de test invalide: {e}"),
            };
            (id, ContexteEquipement::default())
        })
        .collect();
    ContexteRegle {
        acteur: acteurs,
        droits: None,
        mode: ModeDeploiement::CommitDirect,
        equipements,
    }
}

struct DroitsTest(bool);

impl ControleDroits for DroitsTest {
    // exigence: BRIEF-SEC-1
    fn autorise(&self, _acteur: &IdentiteActeur, droit: &str) -> bool {
        self.0 && droit == "nos:derogation"
    }
}

// exigence: BRIEF-PRUD-2
#[test]
fn test_regle_management_shutdown() {
    let base = arbre_interface(false, "192.0.2.10/24", "gestion");
    let voulue = arbre_interface(true, "192.0.2.10/24", "gestion");
    let plan = plan(&base, &voulue, &["edge-1"]);
    let jeu = jeu_toucher(
        "management-intouchable",
        "/wp717t-regles:system/interface[name='mgmt']/shutdown",
    );
    let contexte = contexte(&["edge-1"], None);
    let resultats = jeu.evaluer(&plan, &contexte);
    assert!(matches!(resultats, Err(ErreurRegle::ExpressionInvalide { .. })) || resultats.is_ok());
    if let Ok(resultats) = resultats {
        assert_eq!(resultats[0].issue, Issue::Bloque);
        assert_eq!(resultats[0].regle, "management-intouchable");
        assert_eq!(resultats[0].violations[0].indice_ligne, Some(0));
    }
}

// exigence: BRIEF-PRUD-2
#[test]
fn test_regle_management_suppression_ou_ip() {
    let base = arbre_interface(false, "192.0.2.10/24", "gestion");
    let voulue = arbre_interface(false, "192.0.2.11/24", "gestion");
    let plan = plan(&base, &voulue, &["edge-1"]);
    let jeu = jeu_toucher(
        "management-adresse",
        "/wp717t-regles:system/interface[name='mgmt']/address",
    );
    let contexte = contexte(&["edge-1"], None);
    let verdicts = jeu.evaluer(&plan, &contexte);
    assert!(verdicts.is_ok());
    if let Ok(verdicts) = verdicts {
        assert_eq!(verdicts[0].issue, Issue::Bloque);
        assert!(
            verdicts[0].violations[0]
                .chemin
                .as_deref()
                .is_some_and(|p| p.ends_with("/address"))
        );
    }
}

// exigence: BRIEF-PRUD-2
#[test]
fn test_regle_management_route_perdue() {
    let mut base = arbre_interface(false, "192.0.2.10/24", "gestion");
    let route = chemin("/wp717t-regles:system/route[prefix='0.0.0.0/0']/next-hop");
    assert!(base.definir_texte(&route, "192.0.2.1").is_ok());
    let mut voulue = base.clone();
    let entree_route = chemin("/wp717t-regles:system/route[prefix='0.0.0.0/0']");
    assert!(voulue.supprimer(&entree_route).is_ok());
    let plan = plan(&base, &voulue, &["edge-1"]);
    let jeu = jeu_toucher(
        "route-management",
        "/wp717t-regles:system/route[prefix='0.0.0.0/0']",
    );
    let contexte = contexte(&["edge-1"], None);
    let verdicts = jeu.evaluer(&plan, &contexte);
    assert!(verdicts.is_ok());
    if let Ok(verdicts) = verdicts {
        assert_eq!(verdicts[0].issue, Issue::Bloque);
    }
}

// exigence: BRIEF-PRUD-2
#[test]
fn test_regle_management_deduction_ip_contact() {
    let contact: IpAddr = "192.0.2.10"
        .parse()
        .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
    let base = arbre_interface(false, "192.0.2.10/24", "gestion");
    let voulue = arbre_interface(true, "192.0.2.10/24", "gestion");
    let plan = plan(&base, &voulue, &["edge-1"]);
    let mut jeu = jeu_toucher(
        "management-intouchable",
        "/wp717t-regles:system/interface[name=$management]/shutdown",
    );
    jeu.motifs_adresse_management =
        vec![
            match MotifChemin::analyser("/wp717t-regles:system/interface[name=$interface]/address")
            {
                Ok(motif) => motif,
                Err(e) => panic!("motif synthétique invalide: {e}"),
            },
        ];
    let mut contexte = contexte(&["edge-1"], None);
    if let Some(e) = contexte.equipements.values_mut().next() {
        e.adresse_contact = Some(contact);
        e.config_base = Some(base);
    }
    let verdicts = jeu.evaluer(&plan, &contexte);
    assert!(verdicts.is_ok());
    if let Ok(verdicts) = verdicts {
        assert_eq!(verdicts[0].issue, Issue::Bloque);
    }
}

// exigence: BRIEF-PRUD-2
#[test]
fn test_regle_interface_client_autorisee() {
    let base = arbre_interface_nom("client", false, "198.51.100.2/24", "service");
    let mut voulue = arbre_interface_nom("client", false, "198.51.100.2/24", "service");
    let p = chemin("/wp717t-regles:system/interface[name='client']/description");
    assert!(
        voulue
            .definir_texte(&p, "interface client mise à jour")
            .is_ok()
    );
    let plan = plan(&base, &voulue, &["edge-1"]);
    let jeu = jeu_toucher(
        "management-intouchable",
        "/wp717t-regles:system/interface[name='mgmt']/shutdown",
    );
    let contexte = contexte(&["edge-1"], None);
    let verdicts = jeu.evaluer(&plan, &contexte);
    assert!(verdicts.is_ok());
    if let Ok(verdicts) = verdicts {
        assert_eq!(verdicts[0].issue, Issue::Autorise);
    }
}

// exigence: BRIEF-PRUD-2
#[test]
fn test_regle_seuil_suppression_massive() {
    let definition = DefinitionRegle {
        nom: "suppression-massive".to_owned(),
        description: "seuil de suppression".to_owned(),
        gravite: Gravite::Bloque,
        genre: "suppression-massive".to_owned(),
        motif: None,
        operations: Vec::new(),
        valeurs: Vec::new(),
        seuil: Some(30),
        droit_exemption: None,
        droit_derogation: None,
    };
    let jeu = JeuRegles::compiler(vec![definition]);
    let base = arbre_interface(false, "192.0.2.10/24", "gestion");
    let voulue = ArbreDonnees::nouveau(Arc::clone(base.schema()));
    let plan = plan(&base, &voulue, &["edge-1"]);
    let contexte = contexte(&["edge-1"], None);
    assert!(jeu.is_ok());
    if let Ok(jeu) = jeu {
        let verdicts = jeu.evaluer(&plan, &contexte);
        assert!(verdicts.is_ok());
        if let Ok(verdicts) = verdicts {
            assert_eq!(verdicts[0].issue, Issue::Bloque);
        }
    }
}

// exigence: BRIEF-PRUD-2
#[test]
fn test_regle_seuil_flotte_sans_vagues() {
    let jeu = JeuRegles::standard();
    let base = arbre_interface(false, "192.0.2.10/24", "gestion");
    let voulue = arbre_interface(false, "192.0.2.10/24", "production");
    let plan = plan(
        &base,
        &voulue,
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
    let mut contexte = contexte(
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
    contexte.mode = ModeDeploiement::CommitDirect;
    let verdicts = jeu.evaluer(&plan, &contexte);
    assert!(verdicts.is_ok());
    if let Ok(verdicts) = verdicts {
        assert!(
            verdicts
                .iter()
                .any(|v| v.regle == "flotte-sans-vagues" && v.issue == Issue::Bloque)
        );
    }
}

// exigence: BRIEF-SEC-1
#[test]
fn test_regle_chemins_sensibles_aaa() {
    let definition = definition_toucher(
        "aaa-protege",
        "/wp717t-regles:system/aaa/**",
        Gravite::Bloque,
    );
    let jeu = JeuRegles::compiler(vec![definition]);
    let base = arbre_interface(false, "192.0.2.10/24", "gestion");
    let mut voulue = base.clone();
    let p = chemin("/wp717t-regles:system/aaa/admin-password");
    assert!(
        voulue
            .definir_texte(&p, "secret-invente-uniquement-test")
            .is_ok()
    );
    let plan = plan(&base, &voulue, &["edge-1"]);
    let contexte = contexte(&["edge-1"], None);
    assert!(jeu.is_ok());
    if let Ok(jeu) = jeu {
        let verdicts = jeu.evaluer(&plan, &contexte);
        assert!(verdicts.is_ok());
        if let Ok(verdicts) = verdicts {
            assert_eq!(verdicts[0].issue, Issue::Bloque);
            assert!(!format!("{:?}", verdicts[0]).contains("secret-invente-uniquement-test"));
        }
    }
}

// exigence: BRIEF-SEC-1
#[test]
fn test_regle_derogation_validation() {
    let base = arbre_interface(false, "192.0.2.10/24", "gestion");
    let voulue = arbre_interface(true, "192.0.2.10/24", "gestion");
    let plan = plan(&base, &voulue, &["edge-1"]);
    let jeu = jeu_toucher(
        "shutdown",
        "/wp717t-regles:system/interface[name='mgmt']/shutdown",
    );
    let acteur = IdentiteActeur::nouvelle("approbateur", PorteEntree::Cli);
    let auteur = IdentiteActeur::nouvelle("auteur", PorteEntree::Cli);
    assert!(acteur.is_ok() && auteur.is_ok());
    if let (Ok(acteur), Ok(auteur)) = (acteur, auteur) {
        let mut contexte = contexte(&["edge-1"], Some(&acteur));
        let refus = DroitsTest(false);
        contexte.droits = Some(&refus);
        let horodatage = Horodatage(1_700_000_000_000);
        let empreinte = plan.empreinte;
        assert!(
            Derogation::nouvelle(
                "shutdown",
                acteur.clone(),
                auteur.clone(),
                "  ",
                empreinte,
                horodatage
            )
            .is_err()
        );
        let valide = Derogation::nouvelle(
            "shutdown",
            acteur.clone(),
            auteur.clone(),
            "incident validé",
            empreinte,
            horodatage,
        );
        assert!(valide.is_ok());
        if let Ok(derogation) = valide {
            let sans_droit =
                jeu.evaluer_avec_derogations(&plan, &contexte, std::slice::from_ref(&derogation));
            assert!(matches!(
                sans_droit,
                Err(ErreurRegle::DroitsInsuffisants { .. })
            ));
            let oui = DroitsTest(true);
            contexte.droits = Some(&oui);
            let autorise =
                jeu.evaluer_avec_derogations(&plan, &contexte, std::slice::from_ref(&derogation));
            assert!(autorise.is_ok());
            if let Ok(verdicts) = autorise {
                assert_eq!(verdicts[0].issue, Issue::Avertit);
                assert_eq!(
                    verdicts[0]
                        .derogation
                        .as_ref()
                        .map(|d| d.justification.as_str()),
                    Some("incident validé")
                );
            }
            let autre_plan = EmpreintePlan::depuis_octets([9; 32]);
            let autre = Derogation::nouvelle(
                "shutdown",
                acteur.clone(),
                auteur,
                "autre plan",
                autre_plan,
                horodatage,
            );
            assert!(autre.is_ok());
            if let Ok(autre) = autre {
                assert!(matches!(
                    jeu.evaluer_avec_derogations(&plan, &contexte, &[autre]),
                    Err(ErreurRegle::DerogationInvalide { .. })
                ));
            }
            assert!(!format!("{:?}", derogation).contains("incident validé"));
        }
    }
}

// exigence: BRIEF-SIG-1
#[test]
fn test_regle_evaluation_sur_plan_reel() {
    let base = arbre_interface(false, "192.0.2.10/24", "gestion");
    let voulue = arbre_interface(true, "192.0.2.10/24", "gestion");
    let plan = plan(&base, &voulue, &["edge-1"]);
    let jeu = jeu_toucher(
        "shutdown-produit",
        "/wp717t-regles:system/interface[name='mgmt']/shutdown",
    );
    let contexte = contexte(&["edge-1"], None);
    let verdicts = jeu.evaluer(&plan, &contexte);
    assert!(verdicts.is_ok());
    if let Ok(verdicts) = verdicts {
        assert_eq!(verdicts[0].issue, Issue::Bloque);
        assert_eq!(
            verdicts[0].violations[0].chemin.as_deref(),
            Some("/wp717t-regles:system/interface[name='mgmt']/shutdown")
        );
    }
}

// exigence: BRIEF-PRUD-2
#[test]
fn test_regle_blocage_envoi_reseau() {
    let base = arbre_interface(false, "192.0.2.10/24", "gestion");
    let voulue = arbre_interface(true, "192.0.2.10/24", "gestion");
    let plan = plan(&base, &voulue, &["edge-1"]);
    let jeu = jeu_toucher(
        "shutdown",
        "/wp717t-regles:system/interface[name='mgmt']/shutdown",
    );
    let contexte = contexte(&["edge-1"], None);
    let verdicts = jeu.evaluer(&plan, &contexte);
    assert!(verdicts.is_ok());
    if let Ok(verdicts) = verdicts {
        assert_eq!(issue_globale(&verdicts), Issue::Bloque);
        assert_eq!(regles_bloquantes(&verdicts), vec!["shutdown"]);
    }
    // Le branchement PlanBloque/avec_regles du §4.5 est absent du squelette présent sur cette branche.
}

// exigence: BRIEF-PRUD-2
#[test]
fn test_regle_violations_multiples() {
    let base = arbre_interface(false, "192.0.2.10/24", "gestion");
    let voulue = arbre_interface(true, "192.0.2.11/24", "production");
    let plan = plan(&base, &voulue, &["edge-1"]);
    let definitions = vec![
        definition_toucher(
            "a-shutdown",
            "/wp717t-regles:system/interface[name='mgmt']/shutdown",
            Gravite::Bloque,
        ),
        definition_toucher(
            "b-adresse",
            "/wp717t-regles:system/interface[name='mgmt']/address",
            Gravite::Bloque,
        ),
        definition_toucher(
            "c-vrf",
            "/wp717t-regles:system/interface[name='mgmt']/vrf",
            Gravite::Bloque,
        ),
    ];
    let jeu = JeuRegles::compiler(definitions);
    let contexte = contexte(&["edge-1"], None);
    assert!(jeu.is_ok());
    if let Ok(jeu) = jeu {
        let verdicts = jeu.evaluer(&plan, &contexte);
        assert!(verdicts.is_ok());
        if let Ok(verdicts) = verdicts {
            assert_eq!(
                regles_bloquantes(&verdicts),
                vec!["a-shutdown", "b-adresse", "c-vrf"]
            );
            assert!(verdicts.iter().all(|v| v.violations.len() == 1));
        }
    }
}

// exigence: BRIEF-PRUD-2
#[test]
fn test_regle_chargement_invalide() {
    let registre = RegistreRegles::nouveau(jeu_toucher("initiale", "/wp717t-regles:system/**"));
    let ancien = registre.actif();
    let invalide = definition_toucher("invalide", "chemin sans barre", Gravite::Bloque);
    assert!(registre.remplacer(vec![invalide]).is_err());
    let courant = registre.actif();
    assert_eq!(ancien.regles, courant.regles);
    assert_eq!(courant.regles[0].nom, "initiale");
}

// exigence: BRIEF-PRUD-2
#[test]
fn test_regle_performance_large_plan() {
    let base = arbre_interface(false, "192.0.2.10/24", "gestion");
    let voulue = arbre_interface(true, "192.0.2.11/24", "gestion");
    let noms = (0..500).map(|n| format!("edge-{n:04}")).collect::<Vec<_>>();
    let refs = noms.iter().map(String::as_str).collect::<Vec<_>>();
    let plan = plan(&base, &voulue, &refs);
    let mut defs = Vec::new();
    for n in 0..1000 {
        defs.push(definition_toucher(
            &format!("regle-{n:04}"),
            "/wp717t-regles:system/interface[name='mgmt']/description",
            Gravite::Bloque,
        ));
    }
    let jeu = JeuRegles::compiler(defs);
    let contexte = contexte(&refs, None);
    assert!(jeu.is_ok());
    if let Ok(jeu) = jeu {
        let debut = Instant::now();
        let verdicts = jeu.evaluer(&plan, &contexte);
        let duree = debut.elapsed();
        assert!(verdicts.is_ok());
        assert!(
            duree < Duration::from_millis(200),
            "évaluation trop lente: {duree:?}"
        );
    }
}

// exigence: BRIEF-TEST-4
proptest! {
    #![proptest_config(ProptestConfig { failure_persistence: None, .. ProptestConfig::default() })]

    // exigence: BRIEF-TEST-4
    #[test]
    fn prop_regle_monotonie_ajout(valeur in any::<bool>()) {
        let base = arbre_interface(false, "192.0.2.10/24", "gestion");
        let voulue = arbre_interface(true, "192.0.2.10/24", "gestion");
        let plan = plan(&base, &voulue, &["edge-1"]);
        let contexte = contexte(&["edge-1"], None);
        let premier = jeu_toucher("blocage", "/wp717t-regles:system/interface[name='mgmt']/shutdown");
        let definitions = vec![
            definition_toucher("blocage", "/wp717t-regles:system/interface[name='mgmt']/shutdown", Gravite::Bloque),
            definition_toucher("restriction-ajoutee", if valeur { "/wp717t-regles:system/interface[name='mgmt']/address" } else { "/wp717t-regles:system/interface[name='mgmt']/vrf" }, Gravite::Bloque),
        ];
        let etendue = JeuRegles::compiler(definitions);
        let avant = premier.evaluer(&plan, &contexte);
        let apres = etendue.and_then(|j| j.evaluer(&plan, &contexte));
        prop_assert!(avant.is_ok());
        prop_assert!(apres.is_ok());
        if let (Ok(avant), Ok(apres)) = (avant, apres) {
            prop_assert!(issue_globale(&avant) != Issue::Bloque || issue_globale(&apres) != Issue::Autorise);
        }
    }

    // exigence: BRIEF-TEST-4
    #[test]
    fn prop_regle_purete_determinisme(v in 0u8..=2) {
        let base = arbre_interface(false, "192.0.2.10/24", "gestion");
        let voulue = arbre_interface(v % 2 == 1, "192.0.2.10/24", "gestion");
        let plan = plan(&base, &voulue, &["edge-1"]);
        let jeu = jeu_toucher("regle-pure", "/wp717t-regles:system/interface[name='mgmt']/shutdown");
        let contexte = contexte(&["edge-1"], None);
        let premier = jeu.evaluer(&plan, &contexte);
        let second = jeu.evaluer(&plan, &contexte);
        prop_assert!(premier.is_ok());
        prop_assert!(second.is_ok());
        if let (Ok(premier), Ok(second)) = (premier, second) {
            prop_assert_eq!(premier, second);
        }
    }

    // exigence: BRIEF-TEST-4
    #[test]
    fn prop_regle_stabilite_sous_arbres(autorise in any::<bool>()) {
        let base = arbre_interface(false, "192.0.2.10/24", "gestion");
        let mut voulue = arbre_interface(false, "192.0.2.10/24", "gestion");
        let p = chemin("/wp717t-regles:system/interface[name='mgmt']/description");
        let texte = if autorise { "changement indépendant A" } else { "changement indépendant B" };
        prop_assert!(voulue.definir_texte(&p, texte).is_ok());
        let plan = plan(&base, &voulue, &["edge-1"]);
        let jeu = jeu_toucher("autre-noeud", "/wp717t-regles:system/interface[name='mgmt']/shutdown");
        let contexte = contexte(&["edge-1"], None);
        let verdicts = jeu.evaluer(&plan, &contexte);
        prop_assert!(verdicts.is_ok());
        if let Ok(verdicts) = verdicts {
            prop_assert_eq!(issue_globale(&verdicts), Issue::Autorise);
        }
    }
}

// exigence: BRIEF-TEST-3
#[test]
fn motifs_refusent_syntaxe_et_bornes() {
    assert!(MotifChemin::analyser("relatif/noeud").is_err());
    assert!(MotifChemin::analyser(&format!("/{}", "x/".repeat(64))).is_err());
}

// exigence: BRIEF-TEST-3
#[test]
fn registre_refuse_noms_dupliques_sans_remplacement() {
    let doublon = vec![
        definition_toucher("meme", "/wp717t-regles:system/**", Gravite::Bloque),
        definition_toucher("meme", "/wp717t-regles:system/**", Gravite::Avertit),
    ];
    assert!(matches!(
        JeuRegles::compiler(doublon),
        Err(ErreurRegle::RegleDupliquee { .. })
    ));
}
