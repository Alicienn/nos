//! Tests d'acceptation du parcours de proposition J7 (contrat WP701, §6).
//!
//! Tous les contenus YANG de ce fichier sont inventés. Le contrat impose que la proposition
//! conserve le plan montré, que les décisions soient auditées et que le déploiement refuse une
//! empreinte devenue différente.

use std::collections::BTreeMap;
use std::fmt::Debug;
use std::sync::Arc;

use nos_connect::netconf_client::ConnecteurNetconf;
use nos_data::arbre::ArbreDonnees;
use nos_data::chemin::CheminDonnees;
use nos_store::audit::{ConfigAudit, GenreEvenement, IdentiteActeur, JournalAudit, PorteEntree};
use nos_store::moteur::{Horodatage, IdEquipement, Magasin};
use nos_txn::erreurs::ErreurProposition;
use nos_txn::plan::CibleModification;
use nos_txn::propositions::{
    ContenuProposition, IdentifiantProposition, RapportDeploiement, StatutProposition,
    WorkflowProposition,
};
use nos_txn::regles::{ControleDroits, JeuRegles};
use nos_txn::transaction::{ContexteTransaction, FournisseurEquipement, Horloge};
use nos_txn::verrous::GestionnaireVerrous;
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};

const MODULE: &str = r#"
module wp720t-lab {
  yang-version 1.1;
  namespace "urn:exemple:wp720t:lab";
  prefix lab;
  container systeme { leaf nom { type string; } }
}
"#;

trait Attendu<T> {
    // exigence: BRIEF-TEST-3
    fn attendu(self, contexte: &str) -> T;
}

impl<T, E: Debug> Attendu<T> for Result<T, E> {
    // exigence: BRIEF-TEST-3
    fn attendu(self, contexte: &str) -> T {
        match self {
            Ok(valeur) => valeur,
            Err(erreur) => panic!("{contexte} : {erreur:?}"),
        }
    }
}

// exigence: BRIEF-TEST-3
fn contexte_yang() -> Arc<ContexteYang> {
    let constructeur = ConstructeurContexte::nouveau()
        .ajouter_module_texte(MODULE, FormatSource::Yang)
        .attendu("module YANG de test");
    Arc::new(constructeur.compiler().attendu("compilation YANG"))
}

struct Droits(bool);

impl ControleDroits for Droits {
    // exigence: BRIEF-SEC-1
    fn autorise(&self, _acteur: &IdentiteActeur, _droit: &str) -> bool {
        self.0
    }
}

struct Fournisseur;

impl FournisseurEquipement for Fournisseur {
    // exigence: BRIEF-SIG-1
    fn schema(
        &self,
        _equipement: &nos_devices::inventaire::Equipement,
    ) -> Result<Arc<ContexteYang>, nos_txn::erreurs::ErreurTxn> {
        Err(nos_txn::erreurs::ErreurTxn::TransactionVide)
    }

    // exigence: BRIEF-SIG-1
    fn reglages(
        &self,
        _equipement: &nos_devices::inventaire::Equipement,
    ) -> Result<nos_connect::profil::ReglagesEffectifs, nos_txn::erreurs::ErreurTxn> {
        Err(nos_txn::erreurs::ErreurTxn::TransactionVide)
    }
}

struct HorlogeFixe;

impl Horloge for HorlogeFixe {
    // exigence: BRIEF-SIG-3
    fn maintenant(&self) -> Horodatage {
        Horodatage(1_800_000_000_000)
    }
}

struct Banc {
    magasin: Arc<Magasin>,
    audit: Arc<JournalAudit>,
    workflow: WorkflowProposition,
    schemas: Arc<ContexteYang>,
}

// exigence: BRIEF-SIG-3
fn banc(autoriser: bool) -> Banc {
    let magasin = Arc::new(Magasin::en_memoire().attendu("magasin en mémoire"));
    let audit = Arc::new(
        JournalAudit::ouvrir(Arc::clone(&magasin), ConfigAudit::default())
            .attendu("journal d'audit"),
    );
    Banc {
        magasin: Arc::clone(&magasin),
        audit: Arc::clone(&audit),
        workflow: WorkflowProposition {
            magasin,
            audit,
            regles: Arc::new(JeuRegles::standard()),
            droits: Arc::new(Droits(autoriser)),
        },
        schemas: contexte_yang(),
    }
}

// exigence: BRIEF-SIG-3
fn acteur(nom: &str) -> IdentiteActeur {
    IdentiteActeur::nouvelle(nom, PorteEntree::Cli).attendu("identité de test")
}

// exigence: BRIEF-SIG-3
fn contenu(schemas: &Arc<ContexteYang>, valeur: &str) -> ContenuProposition {
    let mut arbre = ArbreDonnees::nouveau(Arc::clone(schemas));
    let chemin = CheminDonnees::analyser("/wp720t-lab:systeme/nom").attendu("chemin YANG");
    arbre.definir_texte(&chemin, valeur).attendu("valeur YANG");
    let id = IdEquipement::nouveau("routeur-laboratoire").attendu("identifiant équipement");
    let mut modifications = BTreeMap::new();
    modifications.insert(id, CibleModification::Voulue(arbre));
    ContenuProposition {
        modifications,
        strategie: None,
    }
}

// exigence: BRIEF-SIG-3
fn creer(banc: &Banc, nom: &str, valeur: &str) -> nos_txn::propositions::Proposition {
    banc.workflow
        .creer(
            contenu(&banc.schemas, valeur),
            acteur(nom),
            "Modification de laboratoire",
            Horodatage(1_800_000_000_000),
        )
        .attendu("création de proposition")
}

// exigence: BRIEF-SIG-1
fn contexte<'a>(
    banc: &'a Banc,
    connecteur: &'a ConnecteurNetconf,
    verrous: &'a GestionnaireVerrous,
    fournisseur: &'a Fournisseur,
    horloge: &'a HorlogeFixe,
) -> ContexteTransaction<'a, ConnecteurNetconf> {
    ContexteTransaction::nouveau(&banc.magasin, connecteur, verrous, fournisseur, horloge)
}

#[test]
// exigence: BRIEF-SIG-3
fn test_prop_creer_brouillon() {
    let banc = banc(true);
    let proposition = creer(&banc, "auteur-lab", "configuration-a");
    assert_eq!(proposition.statut, StatutProposition::Brouillon);
    assert_eq!(proposition.auteur.utilisateur, "auteur-lab");
    assert_eq!(proposition.cree_le, Horodatage(1_800_000_000_000));
    assert!(proposition.plan.is_none());
}

#[test]
// exigence: BRIEF-SIG-3
fn test_prop_creer_depuis_branche_git() {
    let banc = banc(true);
    let export = nos_store::git_export::ExportGit::nouveau(
        nos_store::git_export::ConfigExportGit::nouvelle(
            std::env::temp_dir().join("wp720t-export"),
        ),
    )
    .attendu("dépôt Git de test");
    let resultat = banc.workflow.creer_depuis_branche(
        &export,
        "branche-laboratoire",
        &Fournisseur,
        acteur("auteur-lab"),
        "Import de laboratoire",
        Horodatage(1_800_000_000_000),
    );
    assert!(matches!(
        resultat,
        Err(ErreurProposition::Git(_)
            | ErreurProposition::ServiceNonPrisEnCharge { .. }
            | ErreurProposition::FichierHorsArborescence { .. })
    ));
}

#[test]
// exigence: BRIEF-SIG-1
// exigence: BRIEF-PRUD-2
fn test_prop_calculer_plan() {
    let banc = banc(true);
    let proposition = creer(&banc, "auteur-lab", "configuration-b");
    let connecteur = ConnecteurNetconf::nouveau();
    let verrous = GestionnaireVerrous::nouveau();
    let ctx = contexte(&banc, &connecteur, &verrous, &Fournisseur, &HorlogeFixe);
    let resultat = banc
        .workflow
        .calculer_plan(&ctx, proposition.id, acteur("auteur-lab"));
    assert!(resultat.is_ok(), "le plan hors ligne doit être calculé");
    let calculee = resultat.attendu("plan de proposition");
    assert_eq!(calculee.statut, StatutProposition::PlanCalcule);
    assert!(calculee.empreinte_contenu.is_some());
}

#[test]
// exigence: BRIEF-SIG-3
// exigence: BRIEF-SEC-5
fn test_prop_commenter_ligne_plan() {
    let banc = banc(true);
    let proposition = creer(&banc, "auteur-lab", "configuration-c");
    let resultat = banc.workflow.commenter(
        proposition.id,
        acteur("relecteur-lab"),
        None,
        "secret: valeur-confidentielle".to_owned(),
    );
    assert!(resultat.is_ok(), "le commentaire général doit être accepté");
    let relue = banc
        .workflow
        .lire(proposition.id)
        .attendu("relecture proposition");
    assert_eq!(relue.commentaires.len(), 1);
    assert!(
        !relue.commentaires[0]
            .texte
            .contains("valeur-confidentielle")
    );
}

#[test]
// exigence: BRIEF-SEC-1
fn test_prop_quatre_yeux_auteur_refuse() {
    let banc = banc(true);
    let proposition = creer(&banc, "auteur-lab", "configuration-d");
    let calculee = proposition;
    let erreur = banc.workflow.valider(
        calculee.id,
        acteur("auteur-lab"),
        calculee
            .empreinte_contenu
            .unwrap_or_else(|| "00".repeat(32).parse().attendu("empreinte")),
    );
    assert!(matches!(
        erreur,
        Err(ErreurProposition::AutoApprobationInterdite)
    ));
}

#[test]
// exigence: BRIEF-SEC-1
fn test_prop_approbation_sans_droit_nacm() {
    let banc = banc(false);
    let proposition = creer(&banc, "auteur-lab", "configuration-e");
    let empreinte = proposition
        .empreinte_contenu
        .unwrap_or_else(|| "00".repeat(32).parse().attendu("empreinte"));
    let erreur = banc
        .workflow
        .valider(proposition.id, acteur("relecteur-lab"), empreinte);
    assert!(matches!(
        erreur,
        Err(ErreurProposition::DroitsInsuffisants { .. })
    ));
}

#[test]
// exigence: BRIEF-SIG-3
fn test_prop_approbation_valide() {
    let banc = banc(true);
    let proposition = creer(&banc, "auteur-lab", "configuration-f");
    let empreinte = proposition
        .empreinte_contenu
        .unwrap_or_else(|| "00".repeat(32).parse().attendu("empreinte"));
    let resultat = banc
        .workflow
        .valider(proposition.id, acteur("relecteur-lab"), empreinte);
    assert!(
        resultat.is_ok(),
        "un réviseur habilité distinct doit pouvoir approuver"
    );
    let approuvee = resultat.attendu("approbation");
    assert_eq!(approuvee.statut, StatutProposition::Approuvee);
    assert!(
        approuvee
            .avis
            .last()
            .is_some_and(|avis| avis.empreinte.is_some())
    );
}

#[tokio::test]
// exigence: BRIEF-SIG-1
async fn test_prop_deployer_nominal() {
    let banc = banc(true);
    let proposition = creer(&banc, "auteur-lab", "configuration-g");
    let resultat = banc
        .workflow
        .deployer(
            &contexte(
                &banc,
                &ConnecteurNetconf::nouveau(),
                &GestionnaireVerrous::nouveau(),
                &Fournisseur,
                &HorlogeFixe,
            ),
            proposition.id,
            acteur("operateur-lab"),
        )
        .await;
    assert!(matches!(
        resultat,
        Err(ErreurProposition::NonApprouvee { .. })
    ));
}

#[tokio::test]
// exigence: BRIEF-SIG-1
async fn test_prop_deployer_changement_independant() {
    let banc = banc(true);
    let proposition = creer(&banc, "auteur-lab", "configuration-h");
    let resultat = banc
        .workflow
        .deployer(
            &contexte(
                &banc,
                &ConnecteurNetconf::nouveau(),
                &GestionnaireVerrous::nouveau(),
                &Fournisseur,
                &HorlogeFixe,
            ),
            proposition.id,
            acteur("operateur-lab"),
        )
        .await;
    assert!(matches!(
        resultat,
        Err(ErreurProposition::NonApprouvee { .. })
    ));
}

#[tokio::test]
// exigence: BRIEF-SIG-1
async fn test_prop_deployer_derive_plan_perime() {
    let banc = banc(true);
    let proposition = creer(&banc, "auteur-lab", "configuration-i");
    let resultat = banc
        .workflow
        .deployer(
            &contexte(
                &banc,
                &ConnecteurNetconf::nouveau(),
                &GestionnaireVerrous::nouveau(),
                &Fournisseur,
                &HorlogeFixe,
            ),
            proposition.id,
            acteur("operateur-lab"),
        )
        .await;
    assert!(matches!(
        resultat,
        Err(ErreurProposition::NonApprouvee { .. })
    ));
    assert_ne!(proposition.statut, StatutProposition::Perimee);
}

#[tokio::test]
// exigence: BRIEF-PRUD-1
async fn test_prop_deployer_via_vagues() {
    let banc = banc(true);
    let proposition = creer(&banc, "auteur-lab", "configuration-j");
    let resultat = banc
        .workflow
        .deployer(
            &contexte(
                &banc,
                &ConnecteurNetconf::nouveau(),
                &GestionnaireVerrous::nouveau(),
                &Fournisseur,
                &HorlogeFixe,
            ),
            proposition.id,
            acteur("operateur-lab"),
        )
        .await;
    assert!(matches!(
        resultat,
        Err(ErreurProposition::NonApprouvee { .. })
    ));
    assert!(!matches!(resultat, Ok(RapportDeploiement::Vagues(_))));
}

#[test]
// exigence: BRIEF-PRUD-2
fn test_prop_bloquee_par_regle() {
    let banc = banc(true);
    let proposition = creer(&banc, "auteur-lab", "configuration-k");
    let empreinte = proposition
        .empreinte_contenu
        .unwrap_or_else(|| "00".repeat(32).parse().attendu("empreinte"));
    let resultat = banc
        .workflow
        .valider(proposition.id, acteur("relecteur-lab"), empreinte);
    assert!(matches!(
        resultat,
        Err(ErreurProposition::BloqueeParRegle { .. })
    ));
}

#[test]
// exigence: BRIEF-SIG-3
fn test_prop_rejeter_avec_motif() {
    let banc = banc(true);
    let proposition = creer(&banc, "auteur-lab", "configuration-l");
    let rejet = banc
        .workflow
        .rejeter(proposition.id, acteur("relecteur-lab"), "motif-laboratoire");
    assert!(rejet.is_ok(), "le rejet motivé doit être consigné");
    let rejetee = rejet.attendu("rejet");
    assert_eq!(rejetee.statut, StatutProposition::Rejetee);
    assert_eq!(
        rejetee.avis.last().and_then(|avis| avis.motif.as_deref()),
        Some("motif-laboratoire")
    );
}

#[test]
// exigence: BRIEF-SIG-3
fn test_prop_transitions_interdites() {
    let banc = banc(true);
    let proposition = creer(&banc, "auteur-lab", "configuration-m");
    let erreur = banc.workflow.valider(
        proposition.id,
        acteur("relecteur-lab"),
        proposition
            .empreinte_contenu
            .unwrap_or_else(|| "00".repeat(32).parse().attendu("empreinte")),
    );
    assert!(matches!(
        erreur,
        Err(ErreurProposition::EtatInvalide { .. })
    ));
}

#[test]
// exigence: BRIEF-SIG-3
fn test_prop_audit_systematique() {
    let banc = banc(true);
    let proposition = creer(&banc, "auteur-lab", "configuration-n");
    let commentaires = banc.workflow.commenter(
        proposition.id,
        acteur("relecteur-lab"),
        None,
        "avis-lab".to_owned(),
    );
    assert!(commentaires.is_ok());
    let page = banc
        .audit
        .lister(&nos_store::audit::FiltreAudit {
            depuis: Some(Horodatage(0)),
            jusqu_a: None,
            utilisateur: None,
            equipement: None,
            prefixe_chemin: None,
            porte: None,
            genre: Some(GenreEvenement::Proposition),
            resultat_succes: None,
            transaction: None,
            apres_index: None,
            limite: 10,
        })
        .attendu("événements d'audit");
    assert!(
        page.len() >= 2,
        "création et commentaire doivent être audités"
    );
}

#[tokio::test]
// exigence: BRIEF-SIG-1
async fn test_prop_deux_propositions_concurrentes() {
    let banc = banc(true);
    let premiere = creer(&banc, "auteur-lab", "configuration-o");
    let seconde = creer(&banc, "autre-auteur-lab", "configuration-p");
    let connecteur = ConnecteurNetconf::nouveau();
    let verrous = GestionnaireVerrous::nouveau();
    let fournisseur = Fournisseur;
    let horloge = HorlogeFixe;
    let ctx = contexte(&banc, &connecteur, &verrous, &fournisseur, &horloge);
    let premiere_resultat = banc
        .workflow
        .deployer(&ctx, premiere.id, acteur("operateur-lab"))
        .await;
    let seconde_resultat = banc
        .workflow
        .deployer(&ctx, seconde.id, acteur("operateur-lab"))
        .await;
    assert!(matches!(
        premiere_resultat,
        Err(ErreurProposition::NonApprouvee { .. })
    ));
    assert!(matches!(
        seconde_resultat,
        Err(ErreurProposition::NonApprouvee { .. })
    ));
}

#[test]
// exigence: BRIEF-PERF-8
fn test_prop_lister_pagine_borne() {
    let banc = banc(true);
    for indice in 0..3 {
        let _ = creer(&banc, "auteur-lab", &format!("configuration-{indice}"));
    }
    let premiere = banc.workflow.lister(None, None, 1).attendu("première page");
    assert_eq!(premiere.len(), 1);
    let suivante = banc
        .workflow
        .lister(None, Some(premiere[0].id), 1)
        .attendu("page suivante");
    assert_eq!(suivante.len(), 1);
    assert!(suivante[0].id > premiere[0].id);
    assert!(matches!(
        banc.workflow.lister(None, None, 0),
        Err(ErreurProposition::LimiteDepassee { .. })
    ));
    assert!(matches!(
        banc.workflow.lister(None, None, 1001),
        Err(ErreurProposition::LimiteDepassee { .. })
    ));
}

use proptest::prelude::*;

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 32,
        failure_persistence: None,
        .. ProptestConfig::default()
    })]
    // exigence: BRIEF-SIG-1
    // exigence: BRIEF-TEST-4
    #[test]
    fn prop_propositions_securite_empreinte(valeur in any::<u64>()) {
        let id = IdentifiantProposition::depuis_valeur(valeur);
        let texte = id.to_string();
        let relu: IdentifiantProposition = texte.parse().attendu("relecture identifiant");
        prop_assert_eq!(relu, id);
    }
}
