//! Assemblage des contrats de stockage et de commandes de J1.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;
use std::hash::{Hash, Hasher};
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use anyhow::{Context, Result};
use nos_compat::chargeur::charger_dossier_tolerant;
use nos_compat::modeles_ncs::SourceModelesNcs;
use nos_connect::netconf_client::{Connecteur, ConnecteurNetconf, SessionEquipement};
use nos_connect::profil::{ProfilEquipement, RegistreProfils, SourceModeles};
use nos_connect::schemas::CacheSchemas;
use nos_data::arbre::ArbreDonnees;
use nos_data::xpath::{ContexteXPath, Expression, Prefixes};
use nos_devices::ecarts::RapportEcarts;
use nos_devices::erreurs::ErreurEquipement;
use nos_devices::identifiants::CleMaitresse;
use nos_devices::inventaire::{Equipement, Inventaire};
use nos_devices::synchro::RapportSynchro;
use nos_north::commandes::{
    EtatPaquet, FiltreHistorique, LigneChemin, ListeServices, Moteur, MoteurServices,
    MoteurTransactions, NatureChangement,
};
use nos_north::erreurs::ErreurNord;
use nos_services::cycle::{CycleServices, EntreeCycle, ExecuteurTransaction, OperationService};
use nos_services::memoire::{
    AnnexesService, ChargementService, EtatEquipements, FraicheurService, StockageMemoire,
};
use nos_services::memoire::{
    IdInstance, MemoireService, PREFIXE_ANNEXE_DONNEES, PREFIXE_ANNEXE_MEMOIRE,
};
use nos_services::previsualisation::{
    OptionsPrevisualisation, previsualiser, rendre_modifications,
};
use nos_services::servicepoint::RegistreServicePoint;
use nos_services::servicepoint::{Implementation, RappelService};
use nos_services::template::Template;
use nos_services::template::evaluation::{
    ContexteTemplate, Effets, FournisseurSchemas as FournisseurSchemasService,
};
use nos_store::format::FournisseurSchemas;
use nos_store::historique::FiltreTemps;
use nos_store::historique::{DetailCommit, FiltreJournal, ResumeCommit};
use nos_store::moteur::{Horodatage, IdEquipement, Magasin, NumeroCommit, OptionsMagasin};
use nos_store::retour::PreparationRetour;
use nos_txn::application::{OptionsApplication, RapportApplication};
use nos_txn::confirme::{OptionsConfirmation, RapportConfirmation};
use nos_txn::plan::{CibleModification, EmpreintePlan, Plan};
use nos_txn::suivi::TransactionInachevee;
use nos_txn::transaction::{
    CibleRetour, ContexteTransaction, FournisseurEquipement, Horloge, HorlogeSysteme,
    OptionsTransaction, ReglagesTransaction, Transaction, VerificateurRetour,
};
use nos_txn::verrous::{GardeVerrous, GestionnaireVerrous};
use nos_yang::bibliotheque::{Conformite, EntreeModule, JeuDeModules};
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, EmpreinteSchema};
use serde::Deserialize;
use tracing::Instrument as _;

struct AdaptateurTraceRappel(Arc<dyn nos_services::servicepoint::RappelServiceExterne>);

impl nos_services::servicepoint::RappelServiceExterne for AdaptateurTraceRappel {
    fn creer(
        &self,
        mut contexte: nos_services::servicepoint::ContexteRappel,
    ) -> nos_services::servicepoint::FuturRappel<
        '_,
        Result<
            nos_services::servicepoint::ResultatRappel,
            nos_services::servicepoint::ErreurRappelExterne,
        >,
    > {
        if contexte.traceparent.is_none() {
            contexte.traceparent = traceparent_courant();
        }
        let point = contexte.point.clone();
        let rappel = Arc::clone(&self.0);
        Box::pin(async move {
            let debut = std::time::Instant::now();
            let span = tracing::info_span!("rappel_python", point = %point);
            let resultat = rappel.creer(contexte).instrument(span).await;
            crate::observabilite::observer_rappel_python(&point, debut.elapsed());
            resultat
        })
    }

    fn pre_modification(
        &self,
        mut contexte: nos_services::servicepoint::ContexteModification,
    ) -> nos_services::servicepoint::FuturRappel<
        '_,
        Result<(), nos_services::servicepoint::ErreurRappelExterne>,
    > {
        if contexte.traceparent.is_none() {
            contexte.traceparent = traceparent_courant();
        }
        let point = contexte.point.clone();
        let rappel = Arc::clone(&self.0);
        Box::pin(async move {
            let debut = std::time::Instant::now();
            let span = tracing::info_span!("rappel_python_pre_modification", point = %point);
            let resultat = rappel.pre_modification(contexte).instrument(span).await;
            crate::observabilite::observer_rappel_python(&point, debut.elapsed());
            resultat
        })
    }

    fn post_modification(
        &self,
        mut contexte: nos_services::servicepoint::ContexteModification,
    ) -> nos_services::servicepoint::FuturRappel<
        '_,
        Result<(), nos_services::servicepoint::ErreurRappelExterne>,
    > {
        if contexte.traceparent.is_none() {
            contexte.traceparent = traceparent_courant();
        }
        let point = contexte.point.clone();
        let rappel = Arc::clone(&self.0);
        Box::pin(async move {
            let debut = std::time::Instant::now();
            let span = tracing::info_span!("rappel_python_post_modification", point = %point);
            let resultat = rappel.post_modification(contexte).instrument(span).await;
            crate::observabilite::observer_rappel_python(&point, debut.elapsed());
            resultat
        })
    }

    fn capacites(&self) -> nos_services::servicepoint::CapacitesRappel {
        self.0.capacites()
    }

    fn dependances(&self) -> Vec<String> {
        self.0.dependances()
    }
}

fn traceparent_courant() -> Option<String> {
    use opentelemetry::trace::TraceContextExt as _;
    use tracing_opentelemetry::OpenTelemetrySpanExt as _;
    let contexte = tracing::Span::current().context();
    let span = contexte.span();
    let contexte_span = span.span_context();
    contexte_span.is_valid().then(|| {
        format!(
            "00-{}-{}-{:02x}",
            contexte_span.trace_id(),
            contexte_span.span_id(),
            contexte_span.trace_flags().to_u8()
        )
    })
}

use crate::config::Configuration;

/// Façade J4 vers l'assemblage J1-J3. Elle conserve le même magasin, inventaire, moteur de
/// transactions et registre de schémas que les commandes locales.
pub struct CoeurServeur {
    serveur: Arc<Serveur>,
    schema_serveur: Arc<ContexteYang>,
    nacm_equipements: Option<crate::nacm_equipements::NacmEquipements>,
    sources_yang: HashMap<(String, Option<String>), String>,
    verrous_nord: Mutex<HashMap<nos_north::tls::Datastore, nos_north::tls::VerrouNord>>,
    confirmations_session: Mutex<HashMap<u32, (nos_txn::suivi::IdTransaction, String)>>,
    arret_en_cours: std::sync::atomic::AtomicBool,
    candidate: Mutex<HashMap<IdEquipement, EtatCandidate>>,
    candidate_cycle: tokio::sync::Mutex<()>,
    plans_candidate: Mutex<HashMap<nos_txn::suivi::IdTransaction, Vec<IdEquipement>>>,
    textes_plans_candidate: Mutex<HashMap<nos_txn::suivi::IdTransaction, String>>,
    plans_candidate_perimes: Mutex<BTreeSet<nos_txn::suivi::IdTransaction>>,
    noeud_grappe: Mutex<Option<Arc<crate::cluster::NoeudGrappe>>>,
}

#[derive(Clone)]
struct EtatCandidate {
    base: Option<NumeroCommit>,
    arbre: ArbreDonnees,
}

impl CoeurServeur {
    /// Signale un arrêt ordonné afin que la fermeture des sessions conserve les commits confirmés.
    pub fn marquer_arret(&self) {
        self.arret_en_cours.store(true, Ordering::SeqCst);
    }

    /// Construit la façade des portes à partir du serveur déjà ouvert.
    pub fn nouveau(serveur: Arc<Serveur>, schema_serveur: Arc<ContexteYang>) -> Self {
        Self::avec_sources(serveur, schema_serveur, HashMap::new())
    }

    /// Construit le cœur avec les fichiers YANG connus du chargeur de démarrage.
    pub fn avec_sources(
        serveur: Arc<Serveur>,
        schema_serveur: Arc<ContexteYang>,
        sources_yang: HashMap<(String, Option<String>), String>,
    ) -> Self {
        Self {
            serveur,
            schema_serveur,
            nacm_equipements: None,
            sources_yang,
            verrous_nord: Mutex::new(HashMap::new()),
            confirmations_session: Mutex::new(HashMap::new()),
            arret_en_cours: std::sync::atomic::AtomicBool::new(false),
            candidate: Mutex::new(HashMap::new()),
            candidate_cycle: tokio::sync::Mutex::new(()),
            plans_candidate: Mutex::new(HashMap::new()),
            textes_plans_candidate: Mutex::new(HashMap::new()),
            plans_candidate_perimes: Mutex::new(BTreeSet::new()),
            noeud_grappe: Mutex::new(None),
        }
    }

    /// Attache la politique NACM des commandes d'équipement.
    pub fn avec_nacm_equipements(mut self, nacm: crate::nacm_equipements::NacmEquipements) -> Self {
        self.nacm_equipements = Some(nacm);
        self
    }

    /// Attache le nœud Raft avant l'ouverture des portes nord.
    pub fn attacher_grappe(&self, noeud: Arc<crate::cluster::NoeudGrappe>) {
        *self
            .noeud_grappe
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(noeud);
    }

    fn garder_ecriture_grappe(&self) -> Result<(), ErreurNord> {
        let noeud = self
            .noeud_grappe
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        refuser_si_suiveur(noeud.as_deref())
    }

    async fn lire_arbre_serveur(&self) -> Result<ArbreDonnees, ErreurNord> {
        let mut arbre = ArbreDonnees::nouveau(Arc::clone(&self.schema_serveur));
        for equipement in self.serveur.lister_equipements().await? {
            let schema = match self.serveur.modeles(&equipement.id).await {
                Ok(schema) => schema,
                Err(_) => continue,
            };
            let configuration = match self.serveur.lire_config(&equipement.id, None).await {
                Ok(Some(configuration)) => configuration,
                Ok(None) => continue,
                Err(erreur) => return Err(erreur),
            };
            for (chemin, noeud) in configuration.parcourir() {
                let Some(valeur) = noeud.valeur() else {
                    continue;
                };
                if self
                    .schema_serveur
                    .noeud(&chemin.to_string())
                    .is_ok_and(|n| n.est_config())
                    && schema
                        .noeud(&chemin.to_string())
                        .is_ok_and(|n| n.est_config())
                {
                    arbre
                        .definir_texte(&chemin, &valeur.canonique())
                        .map_err(|e| ErreurNord::Donnees(Box::new(e)))?;
                }
            }
        }
        Ok(arbre)
    }

    async fn charger_candidate(&self, id: &IdEquipement) -> Result<EtatCandidate, ErreurNord> {
        if let Some(etat) = self
            .candidate
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(id)
            .cloned()
        {
            return Ok(etat);
        }
        let schema = self.serveur.modeles(id).await?;
        let config = self
            .serveur
            .magasin
            .lire_config(id, &schema)
            .map_err(|e| ErreurNord::Stockage(Box::new(e)))?;
        let etat = EtatCandidate {
            base: config.as_ref().map(|c| c.version),
            arbre: config
                .map(|c| c.arbre)
                .unwrap_or_else(|| ArbreDonnees::nouveau(schema)),
        };
        let mut candidats = self
            .candidate
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        Ok(candidats.entry(id.clone()).or_insert(etat).clone())
    }

    fn verifier_verrou_candidate(
        &self,
        identite: &nos_north::tls::Identite,
    ) -> Result<(), ErreurNord> {
        if let Some(detenteur) = self
            .verrous_nord
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&nos_north::tls::Datastore::Candidate)
            .filter(|detenteur| Some(detenteur.session) != identite.session)
            .cloned()
        {
            return Err(ErreurNord::Protocole {
                type_erreur: nos_north::erreurs::TypeErreur::Protocol,
                etiquette: nos_north::erreurs::EtiquetteErreur::LockDenied,
                chemin: None,
                message: "le datastore candidate est verrouillé par une autre session".to_owned(),
                app_tag: None,
                info: vec![("session-id".to_owned(), detenteur.session.to_string())],
            });
        }
        Ok(())
    }

    fn invalider_plans_candidate(&self) {
        let mut plans = self
            .plans_candidate
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let ids = plans.keys().copied().collect::<Vec<_>>();
        plans.clear();
        self.textes_plans_candidate
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        self.plans_candidate_perimes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend(ids);
    }
}

fn erreur_operation_non_raccordee(nom: &'static str) -> ErreurNord {
    ErreurNord::Protocole {
        type_erreur: nos_north::erreurs::TypeErreur::Application,
        etiquette: nos_north::erreurs::EtiquetteErreur::OperationNotSupported,
        chemin: None,
        message: format!("l'opération {nom} n'a pas d'équivalent assemblé dans J1-J3"),
        app_tag: None,
        info: Vec::new(),
    }
}

fn erreur_candidate_perime() -> ErreurNord {
    ErreurNord::Protocole {
        type_erreur: nos_north::erreurs::TypeErreur::Application,
        etiquette: nos_north::erreurs::EtiquetteErreur::OperationFailed,
        chemin: None,
        message: "candidate est fondé sur un running périmé".to_owned(),
        app_tag: Some("candidate-perime".to_owned()),
        info: Vec::new(),
    }
}

fn resultat_action_sync(
    entree: &nos_data::codec_json::ArbreOperation,
    equipement: &IdEquipement,
    resultat: bool,
) -> Result<Option<nos_data::codec_json::ArbreOperation>, ErreurNord> {
    use nos_data::chemin::{CheminDonnees, Etape, Predicat};
    use nos_data::codec_json::{ArbreOperation, NoeudOperation, SensOperation};
    use nos_yang::schema::GenreNoeud;

    let chemin_schema = CheminDonnees::depuis_etapes(
        entree
            .operation
            .etapes()
            .iter()
            .map(|etape| Etape::nouvelle(etape.module.as_deref(), &etape.nom, Predicat::Aucun))
            .collect(),
    );
    let Ok(action) = entree.schema.noeud(&chemin_schema.to_string()) else {
        return Ok(None);
    };
    let Some(sortie) = action
        .enfants()
        .into_iter()
        .find(|noeud| noeud.genre() == GenreNoeud::Sortie)
    else {
        return Ok(None);
    };
    let Some(sync_resultat) = sortie
        .enfants()
        .into_iter()
        .find(|noeud| noeud.nom() == "sync-result" && noeud.genre() == GenreNoeud::Liste)
    else {
        return Ok(None);
    };
    let Some(device) = sync_resultat
        .enfants()
        .into_iter()
        .find(|noeud| noeud.nom() == "device" && noeud.genre() == GenreNoeud::Feuille)
    else {
        return Ok(None);
    };
    let Some(feuille_resultat) = sync_resultat
        .enfants()
        .into_iter()
        .find(|noeud| noeud.nom() == "result" && noeud.genre() == GenreNoeud::Feuille)
    else {
        return Ok(None);
    };
    Ok(Some(ArbreOperation {
        schema: Arc::clone(&entree.schema),
        operation: entree.operation.clone(),
        sens: SensOperation::Sortie,
        noeuds: vec![NoeudOperation::Liste {
            noeud: sync_resultat.id(),
            cles: vec![(
                device.id(),
                nos_data::valeur::Valeur::Chaine(equipement.as_str().to_owned()),
            )],
            enfants: vec![NoeudOperation::Feuille {
                noeud: feuille_resultat.id(),
                valeur: nos_data::valeur::Valeur::Booleen(resultat),
            }],
        }],
    }))
}

fn resultat_action_compare(
    entree: &nos_data::codec_json::ArbreOperation,
    texte: String,
) -> Option<nos_data::codec_json::ArbreOperation> {
    use nos_data::codec_json::{ArbreOperation, NoeudOperation, SensOperation};
    use nos_yang::schema::GenreNoeud;

    let chemin_schema = nos_data::chemin::CheminDonnees::depuis_etapes(
        entree
            .operation
            .etapes()
            .iter()
            .map(|etape| {
                nos_data::chemin::Etape::nouvelle(
                    etape.module.as_deref(),
                    &etape.nom,
                    nos_data::chemin::Predicat::Aucun,
                )
            })
            .collect(),
    );
    let action = entree.schema.noeud(&chemin_schema.to_string()).ok()?;
    let sortie = action
        .enfants()
        .into_iter()
        .find(|noeud| noeud.genre() == GenreNoeud::Sortie)?;
    let feuille = sortie.enfants().into_iter().find(|noeud| {
        noeud.genre() == GenreNoeud::Feuille
            && ["result", "diff", "difference", "text"]
                .iter()
                .any(|nom| noeud.nom().contains(nom))
    })?;
    Some(ArbreOperation {
        schema: Arc::clone(&entree.schema),
        operation: entree.operation.clone(),
        sens: SensOperation::Sortie,
        noeuds: vec![NoeudOperation::Feuille {
            noeud: feuille.id(),
            valeur: nos_data::valeur::Valeur::Chaine(texte),
        }],
    })
}

impl nos_north::tls::Coeur for CoeurServeur {
    fn schema_serveur(&self) -> Arc<ContexteYang> {
        Arc::clone(&self.schema_serveur)
    }

    fn schema_equipement(
        &self,
        id: &IdEquipement,
    ) -> nos_north::tls::FuturCoeur<'_, Arc<ContexteYang>> {
        let id = id.clone();
        let debut = std::time::Instant::now();
        Box::pin(async move {
            let resultat = self.serveur.modeles(&id).await;
            crate::observabilite::observer_requete_j4(
                "autre",
                resultat.is_ok(),
                None,
                debut.elapsed(),
            );
            resultat
        })
    }

    fn lister_equipements(&self) -> nos_north::tls::FuturCoeur<'_, Vec<IdEquipement>> {
        let debut = std::time::Instant::now();
        Box::pin(async move {
            let resultat = self
                .serveur
                .lister_equipements()
                .await
                .map(|liste| liste.into_iter().map(|equipement| equipement.id).collect());
            crate::observabilite::observer_requete_j4(
                "autre",
                resultat.is_ok(),
                None,
                debut.elapsed(),
            );
            resultat
        })
    }

    fn lire_config(
        &self,
        identite: &nos_north::tls::Identite,
        datastore: nos_north::tls::Datastore,
        cible: &nos_north::tls::CibleNord,
        version: nos_north::tls::VersionLue,
    ) -> nos_north::tls::FuturCoeur<'_, Option<ArbreDonnees>> {
        let debut = std::time::Instant::now();
        let auteur = identite.clone();
        let cible = cible.clone();
        Box::pin(async move {
            let resultat = async {
                if datastore == nos_north::tls::Datastore::Candidate {
                    match &cible {
                        nos_north::tls::CibleNord::Equipement { id, .. } => {
                            let etat = self.charger_candidate(id).await?;
                            return Ok(Some(etat.arbre));
                        }
                        nos_north::tls::CibleNord::Serveur(_) => {
                            let mut arbre = ArbreDonnees::nouveau(Arc::clone(&self.schema_serveur));
                            for equipement in self.serveur.lister_equipements().await? {
                                let etat = self.charger_candidate(&equipement.id).await?;
                                for (chemin, noeud) in etat.arbre.parcourir() {
                                    if let Some(valeur) = noeud.valeur()
                                        && self
                                            .schema_serveur
                                            .noeud(&chemin.to_string())
                                            .is_ok_and(|schema| schema.est_config())
                                    {
                                        arbre
                                            .definir_texte(&chemin, &valeur.canonique())
                                            .map_err(|e| ErreurNord::Donnees(Box::new(e)))?;
                                    }
                                }
                            }
                            return Ok(Some(arbre));
                        }
                    }
                }
                let nos_north::tls::CibleNord::Equipement { id, .. } = &cible else {
                    return self.lire_arbre_serveur().await.map(Some);
                };
                match version {
                    nos_north::tls::VersionLue::Courante => {
                        self.serveur.lire_config(id, None).await
                    }
                    nos_north::tls::VersionLue::Commit(numero) => {
                        self.serveur.lire_config(id, Some(numero)).await
                    }
                    nos_north::tls::VersionLue::Instant(instant) => {
                        let schema = self.serveur.modeles(id).await?;
                        self.serveur
                            .magasin
                            .lire_version_a(id, instant, &schema)
                            .map_err(|e| ErreurNord::Stockage(Box::new(e)))
                    }
                }
            }
            .await;
            observer_appel_porte(&auteur, &resultat, debut, None);
            resultat
        })
    }

    fn lire_etat(
        &self,
        identite: &nos_north::tls::Identite,
        cible: &nos_north::tls::CibleNord,
    ) -> nos_north::tls::FuturCoeur<'_, Option<ArbreDonnees>> {
        let identite = identite.clone();
        let cible = cible.clone();
        let debut = std::time::Instant::now();
        Box::pin(async move {
            let resultat = match cible {
                nos_north::tls::CibleNord::Serveur(_) => {
                    async {
                        let transactions = self.serveur.etat_transactions().await?;
                        let en_attente = transactions
                            .iter()
                            .filter(|t| {
                                matches!(t.etat, nos_txn::confirme::EtatConfirmation::EnAttente)
                            })
                            .count();
                        let mut arbre = ArbreDonnees::nouveau(Arc::clone(&self.schema_serveur));
                        for (chemin, valeur) in [
                            ("/nos-server:system-state/status", "running".to_owned()),
                            (
                                "/nos-server:system-state/pending-confirmed-commits",
                                en_attente.to_string(),
                            ),
                        ] {
                            let chemin = nos_data::chemin::CheminDonnees::analyser(chemin)
                                .map_err(|e| ErreurNord::Donnees(Box::new(e)))?;
                            arbre
                                .definir_texte(&chemin, &valeur)
                                .map_err(|e| ErreurNord::Donnees(Box::new(e)))?;
                        }
                        Ok(Some(arbre))
                    }
                    .await
                }
                // J1-J3 n'expose pas de lecture opérationnelle d'équipement via `Serveur`.
                nos_north::tls::CibleNord::Equipement { .. } => Ok(None),
            };
            observer_appel_porte(&identite, &resultat, debut, None);
            resultat
        })
    }

    fn preparer_plan(
        &self,
        identite: &nos_north::tls::Identite,
        modifications: Vec<nos_north::tls::ModificationNord>,
    ) -> nos_north::tls::FuturCoeur<'_, nos_north::tls::PlanNord> {
        let identite = identite.clone();
        let debut = std::time::Instant::now();
        Box::pin(async move {
            let resultat = async {
                self.garder_ecriture_grappe()?;
                if modifications.len() != 1 {
                    return Err(ErreurNord::Protocole {
                        type_erreur: nos_north::erreurs::TypeErreur::Application,
                        etiquette: nos_north::erreurs::EtiquetteErreur::OperationNotSupported,
                        chemin: None,
                        message: "J1-J3 ne fournit pas de plan multi-cible dans une seule opération de porte".to_owned(),
                        app_tag: None,
                        info: Vec::new(),
                    });
                }
                let modification = modifications.into_iter().next().ok_or_else(|| ErreurNord::Usage { message: "modification absente".to_owned() })?;
                let Some(id) = modification.equipement else {
                    return Err(ErreurNord::Protocole {
                        type_erreur: nos_north::erreurs::TypeErreur::Application,
                        etiquette: nos_north::erreurs::EtiquetteErreur::OperationNotSupported,
                        chemin: None,
                        message: "écriture de l'arbre de configuration serveur non raccordée à J1-J3".to_owned(),
                        app_tag: None,
                        info: Vec::new(),
                    });
                };
                let plan = self.serveur.calculer_plan(&id, modification.cible).await?;
                let empreinte = plan.empreinte;
                let vide = plan.est_vide();
                Ok(nos_north::tls::PlanNord { plan, empreinte, equipements: vec![id], vide })
            }.await;
            observer_appel_porte(&identite, &resultat, debut, None);
            resultat
        })
    }

    fn preparer_plan_candidate(
        &self,
        identite: &nos_north::tls::Identite,
    ) -> nos_north::tls::FuturCoeur<'_, nos_north::tls::PlanNord> {
        let identite = identite.clone();
        Box::pin(async move {
            self.garder_ecriture_grappe()?;
            let _cycle = self.candidate_cycle.lock().await;
            self.verifier_verrou_candidate(&identite)?;
            let candidats = self
                .candidate
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .iter()
                .map(|(id, etat)| (id.clone(), etat.clone()))
                .collect::<Vec<_>>();
            let mut candidats = candidats;
            candidats.sort_by(|a, b| a.0.as_str().cmp(b.0.as_str()));
            if candidats.is_empty() {
                return Err(ErreurNord::Protocole {
                    type_erreur: nos_north::erreurs::TypeErreur::Application,
                    etiquette: nos_north::erreurs::EtiquetteErreur::OperationFailed,
                    chemin: None,
                    message: "candidate ne contient aucune configuration d'équipement".to_owned(),
                    app_tag: None,
                    info: Vec::new(),
                });
            }
            let mut plans = Vec::with_capacity(candidats.len());
            for (id, etat) in &candidats {
                let schema = self.serveur.modeles(id).await?;
                let base_actuelle = self
                    .serveur
                    .magasin
                    .lire_config(id, &schema)
                    .map_err(|e| ErreurNord::Stockage(Box::new(e)))?
                    .map(|c| c.version);
                if base_actuelle != etat.base {
                    return Err(erreur_candidate_perime());
                }
                plans.push(
                    self.serveur
                        .calculer_plan(id, CibleModification::Voulue(etat.arbre.clone()))
                        .await?,
                );
            }
            let plan = plans
                .first()
                .cloned()
                .ok_or_else(|| erreur_operation_non_raccordee("plan candidate vide"))?;
            let id_plan = plan.id;
            let empreinte = plan.empreinte;
            let vide = plans.iter().all(Plan::est_vide);
            let texte = plans
                .iter()
                .map(Plan::afficher)
                .collect::<Vec<_>>()
                .join("\n");
            self.plans_candidate
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(
                    id_plan,
                    candidats.iter().map(|(id, _)| id.clone()).collect(),
                );
            self.textes_plans_candidate
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(id_plan, texte);
            Ok(nos_north::tls::PlanNord {
                plan,
                empreinte,
                equipements: candidats.into_iter().map(|(id, _)| id).collect(),
                vide,
            })
        })
    }

    fn appliquer_plan(
        &self,
        identite: &nos_north::tls::Identite,
        plan: &nos_north::tls::PlanNord,
        options: &nos_north::tls::OptionsCommitNord,
    ) -> nos_north::tls::FuturCoeur<'_, nos_north::tls::ResultatCommitNord> {
        let identite = identite.clone();
        let plan = plan.clone();
        let options = options.clone();
        let debut = std::time::Instant::now();
        Box::pin(async move {
            let resultat = async {
                self.garder_ecriture_grappe()?;
                let _cycle = if self
                    .plans_candidate
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .contains_key(&plan.plan.id)
                {
                    Some(self.candidate_cycle.lock().await)
                } else {
                    None
                };
                let candidate_ids = self
                    .plans_candidate
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(&plan.plan.id)
                    .cloned();
                if self
                    .plans_candidate_perimes
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .contains(&plan.plan.id)
                {
                    return Err(erreur_candidate_perime());
                }
                if let Some(ids) = &candidate_ids {
                    self.verifier_verrou_candidate(&identite)?;
                    for id in ids {
                        let base_attendue = self
                            .candidate
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .get(id)
                            .and_then(|etat| etat.base);
                        let schema = self.serveur.modeles(id).await?;
                        let base_actuelle = self
                            .serveur
                            .magasin
                            .lire_config(id, &schema)
                            .map_err(|e| ErreurNord::Stockage(Box::new(e)))?
                            .map(|c| c.version);
                        if base_actuelle != base_attendue {
                            return Err(ErreurNord::Protocole {
                                type_erreur: nos_north::erreurs::TypeErreur::Application,
                                etiquette: nos_north::erreurs::EtiquetteErreur::OperationFailed,
                                chemin: None,
                                message: "candidate est fondé sur un running périmé".to_owned(),
                                app_tag: Some("candidate-perime".to_owned()),
                                info: Vec::new(),
                            });
                        }
                    }
                }
                if let Some(detenteur) = self
                    .verrous_nord
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(&nos_north::tls::Datastore::Running)
                    .filter(|detenteur| Some(detenteur.session) != identite.session)
                    .cloned()
                {
                    return Err(ErreurNord::Protocole {
                        type_erreur: nos_north::erreurs::TypeErreur::Protocol,
                        etiquette: nos_north::erreurs::EtiquetteErreur::LockDenied,
                        chemin: None,
                        message: "le datastore running est verrouillé par une autre session"
                            .to_owned(),
                        app_tag: None,
                        info: vec![("session-id".to_owned(), detenteur.session.to_string())],
                    });
                }
                if options.sans_effet {
                    return Ok(nos_north::tls::ResultatCommitNord {
                        transaction: plan.plan.id,
                        version: None,
                        plan_texte: Some(
                            self.textes_plans_candidate
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .get(&plan.plan.id)
                                .cloned()
                                .unwrap_or_else(|| plan.plan.afficher()),
                        ),
                    });
                }
                let confirmation = options.confirme.as_ref();
                let cibles = candidate_ids
                    .as_ref()
                    .map(|ids| {
                        let candidats = self
                            .candidate
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner);
                        ids.iter()
                            .filter_map(|id| {
                                candidats.get(id).map(|etat| {
                                    (id.clone(), CibleModification::Voulue(etat.arbre.clone()))
                                })
                            })
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_else(|| {
                        vec![(
                            plan.plan.equipement.clone(),
                            CibleModification::Voulue(plan.plan.voulue.clone()),
                        )]
                    });
                let transaction = self
                    .serveur
                    .planifier_transaction(
                        cibles,
                        confirmation.map(|confirme| confirme.delai),
                        confirmation.and_then(|confirme| confirme.persist.clone()),
                    )
                    .await?;
                if let Some(ids) = &candidate_ids {
                    let candidats = self
                        .candidate
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    for equipement in &transaction.equipements {
                        let base_attendue = candidats
                            .get(&equipement.plan.equipement)
                            .and_then(|etat| etat.base);
                        if base_attendue.unwrap_or(NumeroCommit(0)) != equipement.plan.version_base
                        {
                            return Err(erreur_candidate_perime());
                        }
                    }
                    if transaction.equipements.len() != ids.len() {
                        return Err(erreur_candidate_perime());
                    }
                }
                let mut message = options.message.clone();
                if let Some(commentaire) = &options.commentaire {
                    message.push_str(&format!(" commentaire {commentaire}"));
                }
                if let Some(etiquette) = &options.etiquette {
                    message.push_str(&format!(" etiquette {etiquette}"));
                }
                let rapport = self
                    .serveur
                    .appliquer_transaction(
                        &transaction,
                        Some(transaction.empreinte),
                        &message,
                        &identite.nom,
                    )
                    .await?;
                if let Some(ids) = candidate_ids {
                    let mut candidats = self
                        .candidate
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    for id in ids {
                        candidats.remove(&id);
                    }
                    self.plans_candidate
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .remove(&plan.plan.id);
                    self.textes_plans_candidate
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .remove(&plan.plan.id);
                    self.plans_candidate_perimes
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .insert(plan.plan.id);
                }
                if matches!(
                    rapport.resultat,
                    nos_txn::transaction::ResultatTransaction::EnAttente { .. }
                ) && let Some(session) = identite.session
                    && confirmation.is_none_or(|c| c.persist.is_none())
                {
                    self.confirmations_session
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .insert(session, (rapport.id, identite.nom.clone()));
                }
                Ok(nos_north::tls::ResultatCommitNord {
                    transaction: rapport.id,
                    version: match rapport.resultat {
                        nos_txn::transaction::ResultatTransaction::Appliquee { version } => {
                            Some(version)
                        }
                        nos_txn::transaction::ResultatTransaction::RienAFaire
                        | nos_txn::transaction::ResultatTransaction::EnAttente { .. } => None,
                    },
                    plan_texte: None,
                })
            }
            .await;
            let transaction_id = resultat
                .as_ref()
                .ok()
                .map(|resultat| resultat.transaction.to_string());
            observer_appel_porte(&identite, &resultat, debut, transaction_id);
            resultat
        })
    }

    fn modifier_candidate(
        &self,
        identite: &nos_north::tls::Identite,
        modifications: Vec<nos_north::tls::ModificationNord>,
    ) -> nos_north::tls::FuturCoeur<'_, ()> {
        let identite = identite.clone();
        Box::pin(async move {
            self.garder_ecriture_grappe()?;
            let _cycle = self.candidate_cycle.lock().await;
            self.verifier_verrou_candidate(&identite)?;
            if modifications.is_empty() {
                return Ok(());
            }
            let mut candidats = self
                .candidate
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            for modification in modifications {
                let id = match modification.equipement {
                    Some(id) => id,
                    None => {
                        let presente = candidats
                            .keys()
                            .min_by(|a, b| a.as_str().cmp(b.as_str()))
                            .cloned();
                        match presente {
                            Some(id) => id,
                            None => self
                                .serveur
                                .lister_equipements()
                                .await?
                                .into_iter()
                                .map(|e| e.id)
                                .min_by(|a, b| a.as_str().cmp(b.as_str()))
                                .ok_or_else(|| {
                                    erreur_operation_non_raccordee("candidate sans équipement")
                                })?,
                        }
                    }
                };
                let mut etat = match candidats.get(&id).cloned() {
                    Some(etat) => etat,
                    None => self.charger_candidate(&id).await?,
                };
                match modification.cible {
                    CibleModification::Voulue(arbre) => {
                        if arbre.empreinte_schema() == etat.arbre.empreinte_schema() {
                            etat.arbre = arbre;
                        } else {
                            let mut converti =
                                ArbreDonnees::nouveau(Arc::clone(etat.arbre.schema()));
                            for (chemin, noeud) in arbre.parcourir() {
                                if let Some(valeur) = noeud.valeur()
                                    && converti
                                        .schema()
                                        .noeud(&chemin.to_string())
                                        .is_ok_and(|s| s.est_config())
                                {
                                    converti
                                        .definir_texte(&chemin, &valeur.canonique())
                                        .map_err(|e| ErreurNord::Donnees(Box::new(e)))?;
                                }
                            }
                            etat.arbre = converti;
                        }
                    }
                    CibleModification::Edition(edition) => {
                        let edition_convertie =
                            if edition.empreinte_schema() == etat.arbre.empreinte_schema() {
                                edition
                            } else {
                                nos_data::fusion::Edition {
                                    schema: Arc::clone(etat.arbre.schema()),
                                    racines: edition.racines,
                                }
                            };
                        nos_data::fusion::appliquer_edition(
                            &mut etat.arbre,
                            &edition_convertie,
                            nos_data::fusion::OperationParDefaut::Fusion,
                        )
                        .map_err(|e| ErreurNord::Donnees(Box::new(e)))?;
                    }
                }
                candidats.insert(id, etat);
            }
            *self
                .candidate
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = candidats;
            self.invalider_plans_candidate();
            Ok(())
        })
    }

    fn valider(
        &self,
        identite: &nos_north::tls::Identite,
        datastore: nos_north::tls::Datastore,
    ) -> nos_north::tls::FuturCoeur<'_, ()> {
        let identite = identite.clone();
        Box::pin(async move {
            if datastore != nos_north::tls::Datastore::Candidate {
                self.garder_ecriture_grappe()?;
            }
            let resultat = if datastore == nos_north::tls::Datastore::Candidate {
                let candidats = self
                    .candidate
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .values()
                    .map(|etat| etat.arbre.clone())
                    .collect::<Vec<_>>();
                let arbres = if candidats.is_empty() {
                    vec![self.lire_arbre_serveur().await?]
                } else {
                    candidats
                };
                let mut erreur = None;
                for arbre in arbres {
                    if let Err(rapport) = nos_data::validation::valider(
                        &arbre,
                        &nos_data::validation::OptionsValidation::default(),
                    ) {
                        erreur = Some(ErreurNord::Protocole {
                            type_erreur: nos_north::erreurs::TypeErreur::Application,
                            etiquette: nos_north::erreurs::EtiquetteErreur::OperationFailed,
                            chemin: None,
                            message: format!(
                                "validation refusée : {} erreur(s)",
                                rapport.erreurs.len()
                            ),
                            app_tag: None,
                            info: Vec::new(),
                        });
                        break;
                    }
                }
                erreur.map_or(Ok(()), Err)
            } else {
                let arbre = self.lire_arbre_serveur().await?;
                nos_data::validation::valider(
                    &arbre,
                    &nos_data::validation::OptionsValidation::default(),
                )
                .map_err(|rapport| ErreurNord::Protocole {
                    type_erreur: nos_north::erreurs::TypeErreur::Application,
                    etiquette: nos_north::erreurs::EtiquetteErreur::OperationFailed,
                    chemin: None,
                    message: format!("validation refusée : {} erreur(s)", rapport.erreurs.len()),
                    app_tag: None,
                    info: Vec::new(),
                })
            };
            observer_appel_porte(&identite, &resultat, std::time::Instant::now(), None);
            resultat
        })
    }

    fn annuler_candidate(
        &self,
        identite: &nos_north::tls::Identite,
    ) -> nos_north::tls::FuturCoeur<'_, ()> {
        let identite = identite.clone();
        Box::pin(async move {
            let _cycle = self.candidate_cycle.lock().await;
            self.verifier_verrou_candidate(&identite)?;
            self.candidate
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clear();
            self.invalider_plans_candidate();
            Ok(())
        })
    }

    fn poser_verrou(
        &self,
        identite: &nos_north::tls::Identite,
        datastore: nos_north::tls::Datastore,
    ) -> nos_north::tls::FuturCoeur<'_, ()> {
        let identite = identite.clone();
        Box::pin(async move {
            let Some(session) = identite.session else {
                return Err(ErreurNord::Protocole {
                    type_erreur: nos_north::erreurs::TypeErreur::Protocol,
                    etiquette: nos_north::erreurs::EtiquetteErreur::OperationFailed,
                    chemin: None,
                    message: "un verrou de datastore exige une session".to_owned(),
                    app_tag: None,
                    info: Vec::new(),
                });
            };
            let mut verrous = self
                .verrous_nord
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(detenteur) = verrous.get(&datastore) {
                return Err(ErreurNord::Protocole {
                    type_erreur: nos_north::erreurs::TypeErreur::Protocol,
                    etiquette: nos_north::erreurs::EtiquetteErreur::LockDenied,
                    chemin: None,
                    message: "le datastore est déjà verrouillé".to_owned(),
                    app_tag: None,
                    info: vec![("session-id".to_owned(), detenteur.session.to_string())],
                });
            }
            verrous.insert(
                datastore,
                nos_north::tls::VerrouNord {
                    datastore,
                    session,
                    utilisateur: identite.nom,
                },
            );
            Ok(())
        })
    }

    fn liberer_verrou(
        &self,
        identite: &nos_north::tls::Identite,
        datastore: nos_north::tls::Datastore,
    ) -> nos_north::tls::FuturCoeur<'_, ()> {
        let identite = identite.clone();
        Box::pin(async move {
            let Some(session) = identite.session else {
                return Err(erreur_operation_non_raccordee(
                    "libération de verrou sans session",
                ));
            };
            let mut verrous = self
                .verrous_nord
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            match verrous.get(&datastore) {
                Some(detenteur) if detenteur.session == session => {
                    verrous.remove(&datastore);
                    Ok(())
                }
                Some(detenteur) => Err(ErreurNord::Protocole {
                    type_erreur: nos_north::erreurs::TypeErreur::Protocol,
                    etiquette: nos_north::erreurs::EtiquetteErreur::LockDenied,
                    chemin: None,
                    message: "la session ne détient pas le verrou".to_owned(),
                    app_tag: None,
                    info: vec![("session-id".to_owned(), detenteur.session.to_string())],
                }),
                None => Err(ErreurNord::Protocole {
                    type_erreur: nos_north::erreurs::TypeErreur::Protocol,
                    etiquette: nos_north::erreurs::EtiquetteErreur::LockDenied,
                    chemin: None,
                    message: "le datastore n'est pas verrouillé".to_owned(),
                    app_tag: None,
                    info: Vec::new(),
                }),
            }
        })
    }

    fn session_terminee(&self, session: u32) -> nos_north::tls::FuturCoeur<'_, ()> {
        Box::pin(async move {
            self.verrous_nord
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .retain(|_, verrou| verrou.session != session);
            let transaction = self
                .confirmations_session
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&session);
            if let Some((id, auteur)) =
                transaction.filter(|_| !self.arret_en_cours.load(Ordering::SeqCst))
            {
                self.serveur
                    .annuler_transaction_avec_message(
                        Some(id),
                        None,
                        "netconf session_terminee",
                        &auteur,
                    )
                    .await?;
            }
            Ok(())
        })
    }

    fn tenant_verrou(
        &self,
        datastore: nos_north::tls::Datastore,
    ) -> nos_north::tls::FuturCoeur<'_, Option<nos_north::tls::VerrouNord>> {
        Box::pin(async move {
            Ok(self
                .verrous_nord
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&datastore)
                .cloned())
        })
    }

    fn etat_confirmation(
        &self,
    ) -> nos_north::tls::FuturCoeur<'_, Option<nos_north::tls::EtatConfirmationNord>> {
        Box::pin(async move {
            let etats = self.serveur.etat_transactions().await?;
            let maintenant = maintenant().0;
            Ok(etats.into_iter().find_map(|etat| {
                if !matches!(etat.etat, nos_txn::confirme::EtatConfirmation::EnAttente) {
                    return None;
                }
                let restant_ms = etat.marque.jusqu_a.0.saturating_sub(maintenant);
                Some(nos_north::tls::EtatConfirmationNord {
                    persist: Some(etat.marque.jeton),
                    secondes_restantes: restant_ms.saturating_add(999) / 1000,
                    utilisateur: etat.auteur,
                })
            }))
        })
    }

    fn confirmer(
        &self,
        identite: &nos_north::tls::Identite,
        persist_id: Option<&str>,
    ) -> nos_north::tls::FuturCoeur<'_, ()> {
        let identite = identite.clone();
        let persist_id = persist_id.map(str::to_owned);
        Box::pin(async move {
            self.garder_ecriture_grappe()?;
            self.serveur
                .confirmer_transaction(
                    None,
                    persist_id.as_deref(),
                    Some(&format!("{} confirmer", identite.porte.nom())),
                    &identite.nom,
                )
                .await?;
            if let Some(session) = identite.session {
                self.confirmations_session
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(&session);
            }
            Ok(())
        })
    }

    fn annuler_confirmation(
        &self,
        identite: &nos_north::tls::Identite,
        persist_id: Option<&str>,
    ) -> nos_north::tls::FuturCoeur<'_, ()> {
        let identite = identite.clone();
        let persist_id = persist_id.map(str::to_owned);
        Box::pin(async move {
            self.garder_ecriture_grappe()?;
            self.serveur
                .annuler_transaction_avec_message(
                    None,
                    persist_id.as_deref(),
                    &format!("{} annuler_confirmation", identite.porte.nom()),
                    &identite.nom,
                )
                .await?;
            if let Some(session) = identite.session {
                self.confirmations_session
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(&session);
            }
            Ok(())
        })
    }

    fn executer_operation(
        &self,
        identite: &nos_north::tls::Identite,
        equipement: Option<&IdEquipement>,
        entree: nos_data::codec_json::ArbreOperation,
    ) -> nos_north::tls::FuturCoeur<'_, Option<nos_data::codec_json::ArbreOperation>> {
        let identite = identite.clone();
        let equipement = equipement.cloned();
        let nom = entree.operation.etapes().last().map(|e| e.nom.clone());
        let id_chemin = entree
            .operation
            .etapes()
            .iter()
            .find_map(|e| match &e.predicat {
                nos_data::chemin::Predicat::Cles(cles) => cles
                    .iter()
                    .find(|(nom, _)| nom == "name")
                    .and_then(|(_, valeur)| IdEquipement::nouveau(valeur).ok()),
                _ => None,
            });
        Box::pin(async move {
            let Some(nom) = nom else {
                return Err(erreur_operation_non_raccordee("RPC/action sans nom"));
            };
            let id = equipement.or(id_chemin);
            match nom.as_str() {
                "sync-from" => {
                    self.garder_ecriture_grappe()?;
                    let id = id.ok_or_else(|| {
                        erreur_operation_non_raccordee("sync-from sans équipement")
                    })?;
                    self.serveur.synchroniser_depuis(&id, &identite.nom).await?;
                    resultat_action_sync(&entree, &id, true)
                }
                "check-sync" | "compare-config" => {
                    let id =
                        id.ok_or_else(|| erreur_operation_non_raccordee("action sans équipement"))?;
                    let rapport = self.serveur.verifier_ecarts(&id).await?;
                    if nom == "check-sync" {
                        resultat_action_sync(&entree, &id, rapport.en_phase())
                    } else {
                        resultat_action_compare(&entree, rapport.texte())
                            .ok_or_else(|| erreur_operation_non_raccordee("compare-config : la sortie YANG ne contient pas de feuille textuelle reconnue"))
                            .map(Some)
                    }
                }
                "sync-to" => Err(erreur_operation_non_raccordee(
                    "sync-to : aucune commande de J1-J3",
                )),
                _ => Err(erreur_operation_non_raccordee("RPC/action non raccordée")),
            }
        })
    }

    fn source_module(
        &self,
        nom: &str,
        revision: Option<&str>,
    ) -> nos_north::tls::FuturCoeur<'_, String> {
        let nom = nom.to_owned();
        let revision = revision.map(str::to_owned);
        Box::pin(async move {
            let module = self.schema_serveur.module_ref(&nom);
            let Some(module) = module.filter(|module| {
                module.implemente
                    && revision
                        .as_ref()
                        .is_none_or(|r| module.revision.as_ref() == Some(r))
            }) else {
                return Err(erreur_operation_non_raccordee(
                    "get-schema : module/révision absent du schéma chargé",
                ));
            };
            let Some(texte) = self
                .sources_yang
                .get(&(nom.clone(), module.revision.clone()))
                .or_else(|| self.sources_yang.get(&(nom.clone(), None)))
            else {
                return Err(erreur_operation_non_raccordee(
                    "get-schema : le chargeur J1-J3 ne conserve pas le texte source de ce module",
                ));
            };
            Ok(texte.clone())
        })
    }

    fn historique(
        &self,
        identite: &nos_north::tls::Identite,
        limite: usize,
    ) -> nos_north::tls::FuturCoeur<'_, Vec<ResumeCommit>> {
        let identite = identite.clone();
        let debut = std::time::Instant::now();
        Box::pin(async move {
            let resultat = self.serveur.journal(None).await.map(|mut journal| {
                journal.truncate(limite);
                journal
            });
            observer_appel_porte(&identite, &resultat, debut, None);
            resultat
        })
    }

    fn autoriser(
        &self,
        _identite: &nos_north::tls::Identite,
        _action: nos_north::tls::ActionAcces,
        _cible: &nos_north::tls::CibleNord,
    ) -> Result<(), ErreurNord> {
        // J4 suit le contrat WP402 : tout compte authentifié est autorisé jusqu'à NACM en J7.
        Ok(())
    }

    fn gerer_equipement(
        &self,
        identite: &nos_north::tls::Identite,
        demande: nos_north::tls::DemandeEquipement,
    ) -> nos_north::tls::FuturCoeur<'_, nos_north::tls::ResultatEquipement> {
        let identite = identite.clone();
        let debut = std::time::Instant::now();
        Box::pin(async move {
            let resultat = self.gerer_equipement_interne(&identite, demande).await;
            observer_appel_porte(&identite, &resultat, debut, None);
            resultat
        })
    }
}

/// Empreinte de clé d'hôte posée à la création d'un équipement par la CLI : bien formée, mais elle ne
/// correspond à aucune clé. La connexion est refusée tant que `ssh fetch-host-keys` n'a pas enregistré
/// la vraie empreinte.
const EMPREINTE_A_RECUPERER: &str = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

fn erreur_equipement_cli(message: String) -> ErreurNord {
    ErreurNord::Protocole {
        type_erreur: nos_north::erreurs::TypeErreur::Application,
        etiquette: nos_north::erreurs::EtiquetteErreur::MissingElement,
        chemin: None,
        message,
        app_tag: None,
        info: Vec::new(),
    }
}

/// Le serveur, avec l'utilisateur de la CLI pour auteur des commits (au lieu de `USER`).
struct MoteurAuteur<'a> {
    serveur: &'a Serveur,
    auteur: String,
}

impl Moteur for MoteurAuteur<'_> {
    fn auteur_par_defaut(&self) -> String {
        self.auteur.clone()
    }

    fn lister_equipements(
        &self,
    ) -> impl std::future::Future<Output = Result<Vec<Equipement>, ErreurNord>> + Send {
        Moteur::lister_equipements(self.serveur)
    }

    fn ajouter_equipement(
        &self,
        equipement: Equipement,
        auteur: &str,
    ) -> impl std::future::Future<Output = Result<NumeroCommit, ErreurNord>> + Send {
        Moteur::ajouter_equipement(self.serveur, equipement, auteur)
    }

    fn retirer_equipement(
        &self,
        id: &IdEquipement,
        auteur: &str,
    ) -> impl std::future::Future<Output = Result<NumeroCommit, ErreurNord>> + Send {
        Moteur::retirer_equipement(self.serveur, id, auteur)
    }

    fn charger_modeles(
        &self,
        id: &IdEquipement,
        auteur: &str,
    ) -> impl std::future::Future<Output = Result<Arc<ContexteYang>, ErreurNord>> + Send {
        Moteur::charger_modeles(self.serveur, id, auteur)
    }

    fn modeles(
        &self,
        id: &IdEquipement,
    ) -> impl std::future::Future<Output = Result<Arc<ContexteYang>, ErreurNord>> + Send {
        Moteur::modeles(self.serveur, id)
    }

    fn synchroniser_depuis(
        &self,
        id: &IdEquipement,
        auteur: &str,
    ) -> impl std::future::Future<Output = Result<RapportSynchro, ErreurNord>> + Send {
        Moteur::synchroniser_depuis(self.serveur, id, auteur)
    }

    fn cloturer_transactions(
        &self,
        id: &IdEquipement,
        auteur: &str,
        raison: &str,
    ) -> impl std::future::Future<Output = Result<Vec<NumeroCommit>, ErreurNord>> + Send {
        Moteur::cloturer_transactions(self.serveur, id, auteur, raison)
    }

    fn transactions_a_resoudre(
        &self,
        id: &IdEquipement,
    ) -> impl std::future::Future<Output = Result<Vec<TransactionInachevee>, ErreurNord>> + Send
    {
        Moteur::transactions_a_resoudre(self.serveur, id)
    }

    fn verifier_ecarts(
        &self,
        id: &IdEquipement,
    ) -> impl std::future::Future<Output = Result<RapportEcarts, ErreurNord>> + Send {
        Moteur::verifier_ecarts(self.serveur, id)
    }

    fn lire_config(
        &self,
        id: &IdEquipement,
        version: Option<NumeroCommit>,
    ) -> impl std::future::Future<Output = Result<Option<ArbreDonnees>, ErreurNord>> + Send {
        Moteur::lire_config(self.serveur, id, version)
    }

    fn calculer_plan(
        &self,
        id: &IdEquipement,
        cible: CibleModification,
    ) -> impl std::future::Future<Output = Result<Plan, ErreurNord>> + Send {
        Moteur::calculer_plan(self.serveur, id, cible)
    }

    fn appliquer_plan(
        &self,
        plan: &Plan,
        empreinte: Option<EmpreintePlan>,
        message: &str,
        auteur: &str,
    ) -> impl std::future::Future<Output = Result<RapportApplication, ErreurNord>> + Send {
        Moteur::appliquer_plan(self.serveur, plan, empreinte, message, auteur)
    }

    fn journal(
        &self,
        equipement: Option<&IdEquipement>,
    ) -> impl std::future::Future<Output = Result<Vec<ResumeCommit>, ErreurNord>> + Send {
        Moteur::journal(self.serveur, equipement)
    }

    fn detail_commit(
        &self,
        numero: NumeroCommit,
    ) -> impl std::future::Future<Output = Result<Option<DetailCommit>, ErreurNord>> + Send {
        Moteur::detail_commit(self.serveur, numero)
    }
}

impl CoeurServeur {
    /// Gestion des équipements demandée par la CLI : même magasin et même processus que les portes
    /// RESTCONF et NETCONF ; droit demandé avant tout, écritures refusées sur un suiveur de grappe.
    async fn gerer_equipement_interne(
        &self,
        identite: &nos_north::tls::Identite,
        demande: nos_north::tls::DemandeEquipement,
    ) -> Result<nos_north::tls::ResultatEquipement, ErreurNord> {
        use nos_north::tls::{ActionAcces, DemandeEquipement, ResultatEquipement};
        let cible = nos_north::tls::CibleNord::Equipement {
            id: demande.equipement().clone(),
            chemin: nos_data::chemin::CheminDonnees::racine(),
        };
        if let Some(nacm) = &self.nacm_equipements
            && let Err(erreur) = nacm.autoriser(identite, &demande)
        {
            crate::observabilite::observer_refus_nacm("cli");
            return Err(erreur);
        }
        nos_north::tls::Coeur::autoriser(self, identite, demande.action(), &cible)?;
        if demande.action() == ActionAcces::Ecriture {
            self.garder_ecriture_grappe()?;
        }
        let auteur = identite.nom.clone();
        let moteur = MoteurAuteur {
            serveur: &self.serveur,
            auteur: auteur.clone(),
        };
        let simple = |texte: String| ResultatEquipement {
            texte,
            reussi: true,
        };
        match demande {
            DemandeEquipement::Declarer(fiche) => self
                .serveur
                .declarer_equipement_cli(fiche, &auteur)
                .map(simple),
            DemandeEquipement::Retirer(id) => {
                let numero = Moteur::retirer_equipement(&moteur, &id, &auteur).await?;
                Ok(simple(format!("{id} : retiré (commit {numero})\n")))
            }
            DemandeEquipement::RecupererClesHote(id) => self
                .serveur
                .recuperer_cles_hote_cli(&id, &auteur)
                .await
                .map(simple),
            DemandeEquipement::SyncFrom(id) => executer_texte(&moteur, &id, "sync-from").await,
            DemandeEquipement::CheckSync(id) => executer_texte(&moteur, &id, "check-sync").await,
            DemandeEquipement::CompareConfig(id) => {
                executer_texte(&moteur, &id, "compare-config").await
            }
        }
    }
}

/// Lance la commande hors ligne `equipement <id> <action>` sur le serveur en marche et rend son texte
/// (erreurs puis résultat) ; « réussi » = code de sortie 0.
async fn executer_texte(
    moteur: &MoteurAuteur<'_>,
    id: &IdEquipement,
    action: &str,
) -> Result<nos_north::tls::ResultatEquipement, ErreurNord> {
    let args = vec!["equipement".to_owned(), id.to_string(), action.to_owned()];
    let (mut sortie, mut erreurs) = (Vec::<u8>::new(), Vec::<u8>::new());
    let code = nos_north::commandes::executer(&args, moteur, &mut sortie, &mut erreurs).await;
    let mut texte = String::from_utf8_lossy(&erreurs).into_owned();
    texte.push_str(&String::from_utf8_lossy(&sortie));
    Ok(nos_north::tls::ResultatEquipement {
        texte,
        reussi: code == nos_north::commandes::CodeSortie::Succes,
    })
}

impl Serveur {
    fn noms_profils(&self) -> Vec<String> {
        self.profils.noms().into_iter().map(str::to_owned).collect()
    }

    /// Ajoute l'équipement (adresse, profil et identifiants exigés ; clé d'hôte à récupérer ensuite) ou
    /// modifie les seuls champs saisis d'un équipement connu.
    fn declarer_equipement_cli(
        &self,
        fiche: nos_north::tls::FicheEquipementNord,
        auteur: &str,
    ) -> Result<String, ErreurNord> {
        use nos_devices::inventaire::{ModificationEquipement, SourceIdentifiants};
        let erreur = |e: ErreurEquipement| ErreurNord::Equipement(Box::new(e));
        let inventaire = Inventaire::sur(&self.magasin);
        let profils = self.noms_profils();
        let source =
            |(utilisateur, mot_de_passe): (String, String)| SourceIdentifiants::Environnement {
                utilisateur,
                mot_de_passe,
            };
        let id = fiche.id.clone();
        if inventaire.obtenir(&id).map_err(erreur)?.is_none() {
            let (Some(adresse), Some(profil), Some(identifiants)) =
                (fiche.adresse, fiche.profil, fiche.identifiants)
            else {
                return Err(erreur_equipement_cli(format!(
                    "{id} : adresse, profil et identifiants sont obligatoires pour un nouvel équipement"
                )));
            };
            let mut equipement = Equipement::nouveau(
                id.as_str(),
                &adresse,
                &profil,
                source(identifiants),
                EMPREINTE_A_RECUPERER,
            )
            .map_err(erreur)?;
            if let Some(port) = fiche.port {
                equipement = equipement.avec_port(port);
            }
            let numero = inventaire
                .ajouter(equipement, &profils, auteur, maintenant())
                .map_err(erreur)?;
            return Ok(format!(
                "{id} : ajouté (commit {numero}) ; étape suivante : devices device {id} ssh fetch-host-keys\n"
            ));
        }
        let modification = ModificationEquipement {
            hote: fiche.adresse,
            port: fiche.port,
            profil: fiche.profil,
            empreinte_hote: None,
            identifiants: fiche.identifiants.map(source),
        };
        match inventaire
            .modifier(&id, modification, &profils, auteur, maintenant())
            .map_err(erreur)?
        {
            Some(numero) => Ok(format!("{id} : modifié (commit {numero})\n")),
            None => Ok(format!("{id} : inchangé\n")),
        }
    }

    /// `ssh fetch-host-keys` : lit la clé d'hôte (la vérification a lieu **avant** toute authentification
    /// et refuse l'empreinte factice : la clé reçue est dans l'erreur), puis enregistre son empreinte.
    async fn recuperer_cles_hote_cli(
        &self,
        id: &IdEquipement,
        auteur: &str,
    ) -> Result<String, ErreurNord> {
        use nos_connect::erreurs::ErreurConnexion;
        use nos_connect::netconf_transport::{
            Authentification, CibleSsh, DelaisTransport, Secret, TransportNetconf, VerificationHote,
        };
        use nos_devices::inventaire::ModificationEquipement;
        let erreur = |e: ErreurEquipement| ErreurNord::Equipement(Box::new(e));
        let inventaire = Inventaire::sur(&self.magasin);
        let equipement = inventaire
            .obtenir(id)
            .map_err(erreur)?
            .ok_or_else(|| erreur(ErreurEquipement::EquipementInconnu { id: id.clone() }))?;
        let mut cible = CibleSsh::nouvelle(
            &equipement.hote,
            "nos-empreinte",
            Authentification::MotDePasse(Secret::nouveau(String::new())),
            VerificationHote::Empreinte(EMPREINTE_A_RECUPERER.to_owned()),
        );
        cible.port = equipement.port;
        let recue = match TransportNetconf::connecter_ssh(&cible, DelaisTransport::default()).await
        {
            Err(e) => match e.cause() {
                ErreurConnexion::CleHoteRefusee {
                    empreinte_recue, ..
                } => empreinte_recue.clone(),
                _ => return Err(erreur(ErreurEquipement::depuis_connexion(id.clone(), e))),
            },
            Ok(_) => {
                return Err(erreur_equipement_cli(format!(
                    "{id} : la clé d'hôte n'a pas pu être lue"
                )));
            }
        };
        if recue == equipement.empreinte_hote {
            return Ok(format!("{id} : clé d'hôte inchangée {recue}\n"));
        }
        let modification = ModificationEquipement {
            empreinte_hote: Some(recue.clone()),
            ..ModificationEquipement::default()
        };
        inventaire
            .modifier(id, modification, &self.noms_profils(), auteur, maintenant())
            .map_err(erreur)?;
        Ok(format!("{id} : clé d'hôte enregistrée {recue}\n"))
    }
}

fn observer_appel_porte<T>(
    identite: &nos_north::tls::Identite,
    resultat: &Result<T, ErreurNord>,
    debut: std::time::Instant,
    transaction_id: Option<String>,
) {
    let porte = identite.porte.nom();
    let span = crate::observabilite::span_requete_j4(
        porte,
        &identite.nom,
        &identite.adresse.to_string(),
        None,
    );
    if let Some(transaction_id) = transaction_id.as_deref() {
        span.record("transaction_id", transaction_id);
    }
    let _garde = span.enter();
    tracing::info!(
        resultat = if resultat.is_ok() { "succes" } else { "erreur" },
        duree_ms = debut.elapsed().as_millis().min(u64::MAX as u128) as u64,
        "requête traitée par le cœur"
    );
    let error_tag = resultat.as_ref().err().and_then(|erreur| match erreur {
        ErreurNord::Protocole { etiquette, .. } => Some(etiquette.texte()),
        _ => None,
    });
    crate::observabilite::observer_requete_j4(porte, resultat.is_ok(), error_tag, debut.elapsed());
}

#[derive(Default)]
struct EtatSchemas {
    par_empreinte: HashMap<EmpreinteSchema, Arc<ContexteYang>>,
    par_equipement: HashMap<IdEquipement, (Vec<String>, Arc<ContexteYang>)>,
    clotures_recentes: HashMap<IdEquipement, Vec<NumeroCommit>>,
}

/// Moteur J1 tenant ouvert le magasin et les chemins configurés.
pub struct Serveur {
    donnees: PathBuf,
    magasin: Arc<Magasin>,
    journal_audit: nos_store::audit::JournalAudit,
    table_alarmes: nos_devices::alarmes::TableAlarmes,
    profils: RegistreProfils,
    cache: CacheSchemas,
    schemas: Mutex<EtatSchemas>,
    verrous: GestionnaireVerrous,
    reglages: ReglagesTransaction,
    transactions: Mutex<HashMap<nos_txn::suivi::IdTransaction, Transaction>>,
    retour_prepare: Mutex<Option<PreparationRetour>>,
    registre_services: Arc<RegistreServicePoint>,
    paquets: Vec<EtatPaquet>,
    schemas_services: Arc<SchemaServices>,
    memoire_services: Mutex<Option<MemoireService>>,
    chargeur_j6: Mutex<Option<Arc<nos_compat::chargeur::Chargeur>>>,
    pont_j6: Mutex<Option<Arc<nos_compat::python_pont::PontPython>>>,
}

#[derive(Default)]
struct SchemaServices {
    par_equipement: Mutex<BTreeMap<String, Arc<ContexteYang>>>,
    par_paquet: Mutex<BTreeMap<String, Arc<ContexteYang>>>,
    profils: Mutex<HashMap<String, String>>,
}

#[derive(Clone, Copy)]
enum GenreOperationService {
    Creer,
    Modifier,
    Supprimer,
    Redeployer,
}

/// Garde des verrous fins d'instances service conservée pendant l'application.
pub struct GardeVerrousService {
    _garde: GardeVerrous,
}

impl FournisseurSchemasService for SchemaServices {
    fn schema(&self, equipement: &str) -> Option<Arc<ContexteYang>> {
        self.par_equipement
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(equipement)
            .cloned()
    }
    fn profil(&self, equipement: &str) -> Option<String> {
        self.profils
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(equipement)
            .cloned()
    }
    fn equipements(&self) -> Vec<String> {
        self.par_equipement
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .keys()
            .cloned()
            .collect()
    }
}

impl Serveur {
    /// Rend une référence comptée au magasin pour le démarrage du transport Raft.
    pub fn magasin_partage(&self) -> Arc<Magasin> {
        Arc::clone(&self.magasin)
    }

    /// Attache un chargeur de paquets pour les commandes exécutées hors démon.
    pub fn attacher_chargeur_j6(&self, chargeur: Arc<nos_compat::chargeur::Chargeur>) {
        *self
            .chargeur_j6
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(chargeur);
    }

    /// Enregistre un rappel externe fourni par le pont Python J6 dans le registre de services.
    pub fn enregistrer_rappel_externe(
        &self,
        point: &str,
        rappel: Arc<dyn nos_services::servicepoint::RappelServiceExterne>,
    ) -> Result<()> {
        let rappel: Arc<dyn nos_services::servicepoint::RappelServiceExterne> =
            Arc::new(AdaptateurTraceRappel(rappel));
        self.registre_services
            .enregistrer_rappel_externe(point, rappel)
            .map_err(|erreur| {
                anyhow::anyhow!("enregistrement du point de service {point}: {erreur}")
            })
    }

    /// Ouvre le magasin NOS dans le répertoire de données configuré.
    ///
    /// Entrée : `configuration`, les chemins résolus du serveur.
    /// Sortie : l'instance de [`Serveur`] prête à exécuter les commandes.
    /// Erreurs : création du dossier de données, ouverture du magasin redb, lecture des profils
    /// ou initialisation du cache de schémas impossible.
    ///
    /// ```no_run
    /// use std::path::PathBuf;
    /// use nos_server::assemblage::Serveur;
    /// use nos_server::config::Configuration;
    ///
    /// let config = Configuration {
    ///     donnees: PathBuf::from("/tmp/nos-donnees"),
    ///     cache_schemas: PathBuf::from("/tmp/nos-schemas"),
    ///     profils: PathBuf::from("./profils"),
    ///     ..Configuration::default()
    /// };
    /// let Ok(_serveur) = Serveur::ouvrir(&config) else { return; };
    /// ```
    pub fn ouvrir(configuration: &Configuration) -> Result<Self> {
        Self::ouvrir_avec_admission(configuration, true)
    }

    /// Ouvre le serveur en appliquant la politique d'admission des profils communautaires.
    pub fn ouvrir_avec_admission(
        configuration: &Configuration,
        admettre_profils_communautaires: bool,
    ) -> Result<Self> {
        let chemin_registre = configuration.profils.join("registre.yaml");
        let niveaux_support = if chemin_registre.is_file() {
            crate::config::charger_niveaux_registre_profils(&chemin_registre)?
        } else {
            std::collections::BTreeMap::new()
        };
        Self::ouvrir_avec_registre(
            configuration,
            admettre_profils_communautaires,
            &niveaux_support,
        )
    }

    /// Ouvre le serveur avec la politique d'admission et les niveaux lus depuis un registre J5.
    pub fn ouvrir_avec_registre(
        configuration: &Configuration,
        admettre_profils_communautaires: bool,
        niveaux_support: &std::collections::BTreeMap<String, String>,
    ) -> Result<Self> {
        std::fs::create_dir_all(&configuration.donnees).with_context(|| {
            format!(
                "création du répertoire de données {}",
                configuration.donnees.display()
            )
        })?;
        let magasin = Arc::new(
            Magasin::ouvrir(
                &configuration.donnees.join("store.redb"),
                OptionsMagasin::default(),
            )
            .with_context(|| {
                format!(
                    "ouverture du magasin dans {}",
                    configuration.donnees.display()
                )
            })?,
        );
        let journal_audit = nos_store::audit::JournalAudit::ouvrir(
            Arc::clone(&magasin),
            nos_store::audit::ConfigAudit::default(),
        )
        .context("ouverture du journal d'audit J7")?;
        let table_alarmes = nos_devices::alarmes::TableAlarmes::ouvrir(
            Arc::clone(&magasin),
            nos_devices::alarmes::ReglagesAlarmes::par_defaut(),
        )
        .map_err(|_| anyhow::anyhow!("ouverture de la table d'alarmes J7 impossible"))?;
        let profils = charger_profils_serveur_avec_niveaux(
            &configuration.profils,
            admettre_profils_communautaires,
            niveaux_support,
        )?;
        let cache = CacheSchemas::nouveau(configuration.cache_schemas.clone())
            .context("initialisation du cache des modèles")?;
        let registre_services = Arc::new(RegistreServicePoint::nouveau());
        let schemas_services = Arc::new(SchemaServices::default());
        let equipements = Inventaire::sur(&magasin)
            .lister()
            .context("lecture de l'inventaire au démarrage")?;
        let mut profils_services = schemas_services
            .profils
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for equipement in equipements {
            profils_services.insert(equipement.id.to_string(), equipement.profil);
        }
        drop(profils_services);
        let paquets = if configuration.paquets.is_some() || configuration.substitut.is_some() {
            charger_services(configuration, &registre_services, &schemas_services)?
        } else {
            Vec::new()
        };
        Ok(Self {
            donnees: configuration.donnees.clone(),
            magasin,
            journal_audit,
            table_alarmes,
            profils,
            cache,
            schemas: Mutex::new(EtatSchemas::default()),
            verrous: GestionnaireVerrous::nouveau(),
            reglages: ReglagesTransaction {
                delai_preparation: configuration.transactions.delai_preparation,
                delai_decision: configuration.transactions.delai_decision,
                delai_confirmation: configuration.transactions.delai_confirmation,
                parallelisme: configuration.transactions.parallelisme,
                delai_verrou: Some(configuration.transactions.delai_verrou),
                ..ReglagesTransaction::default()
            },
            transactions: Mutex::new(HashMap::new()),
            retour_prepare: Mutex::new(None),
            registre_services,
            paquets,
            schemas_services,
            memoire_services: Mutex::new(None),
            chargeur_j6: Mutex::new(None),
            pont_j6: Mutex::new(None),
        })
    }

    /// Résout les transactions inachevées avant l'ouverture des portes J4.
    pub async fn reprendre_au_demarrage(&self) -> Result<nos_txn::transaction::RapportReprise> {
        self.reprendre_transactions("systeme", false)
            .await
            .map_err(|e| anyhow::anyhow!("reprise des transactions inachevées au démarrage : {e}"))
    }

    /// Persiste les changements en attente de la table d'alarmes J7.
    pub fn persister_alarmes_j7(&self) -> Result<usize> {
        self.table_alarmes
            .persister()
            .map_err(|_| anyhow::anyhow!("persistance de la table d'alarmes impossible"))
    }

    fn verrou_schemas(&self) -> MutexGuard<'_, EtatSchemas> {
        self.schemas.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn dossier_bibliotheques(&self) -> PathBuf {
        self.donnees.join("schemas")
    }

    fn chemin_schema_equipement(&self, id: &IdEquipement) -> PathBuf {
        self.dossier_bibliotheques().join(format!("{id}.xml"))
    }

    fn chemin_schema_empreinte(&self, empreinte: &EmpreinteSchema) -> PathBuf {
        self.dossier_bibliotheques()
            .join(format!("{empreinte}.xml"))
    }

    fn enregistrer_schema(
        &self,
        id: &IdEquipement,
        capacites: Vec<String>,
        schema: Arc<ContexteYang>,
    ) -> Arc<ContexteYang> {
        let empreinte = schema.empreinte();
        let canonique = {
            let mut etat = self.verrou_schemas();
            let ctx = Arc::clone(
                etat.par_empreinte
                    .entry(empreinte)
                    .or_insert_with(|| Arc::clone(&schema)),
            );
            etat.par_equipement
                .insert(id.clone(), (capacites.clone(), Arc::clone(&ctx)));
            ctx
        };
        self.publier_schema_service(id, &canonique);

        let dossier = self.dossier_bibliotheques();
        match std::fs::create_dir_all(&dossier) {
            Ok(()) => {
                let xml = canonique.bibliotheque_xml();
                let contenu_eq = encoder_schema_equipement(&capacites, &xml);
                ecrire_atomique(&self.chemin_schema_equipement(id), contenu_eq.as_bytes());
                ecrire_atomique(&self.chemin_schema_empreinte(&empreinte), xml.as_bytes());
            }
            Err(e) => {
                tracing::warn!(
                    dossier = %dossier.display(),
                    erreur = %e,
                    "échec de la création du répertoire de bibliothèques de schémas"
                );
            }
        }

        canonique
    }

    fn publier_schema_service(&self, id: &IdEquipement, schema: &Arc<ContexteYang>) {
        self.schemas_services
            .par_equipement
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id.to_string(), Arc::clone(schema));
        match Inventaire::sur(&self.magasin).obtenir(id) {
            Ok(Some(equipement)) => {
                self.schemas_services
                    .profils
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(id.to_string(), equipement.profil);
            }
            Ok(None) => {
                tracing::error!(equipement = %id, "équipement absent lors de l'inscription du schéma service")
            }
            Err(erreur) => {
                tracing::error!(equipement = %id, erreur = %erreur, "lecture de l'équipement lors de l'inscription du schéma service impossible")
            }
        }
    }

    fn equipement_et_profil(
        &self,
        id: &IdEquipement,
    ) -> Result<(Equipement, &ProfilEquipement), Box<ErreurEquipement>> {
        let eq = Inventaire::sur(&self.magasin)
            .obtenir(id)
            .map_err(Box::new)?
            .ok_or_else(|| Box::new(ErreurEquipement::EquipementInconnu { id: id.clone() }))?;
        let profil = self.profils.obtenir(&eq.profil).ok_or_else(|| {
            Box::new(ErreurEquipement::ProfilInconnu {
                profil: eq.profil.clone(),
                connus: self.profils.noms().into_iter().map(str::to_owned).collect(),
            })
        })?;
        Ok((eq, profil))
    }

    fn obtenir_ou_reconstruire_schema(
        &self,
        eq: &Equipement,
        profil: &ProfilEquipement,
    ) -> Result<Arc<ContexteYang>, Box<ErreurEquipement>> {
        if eq.capacites.is_empty() {
            self.verrou_schemas().par_equipement.remove(&eq.id);
            return Err(Box::new(ErreurEquipement::CapacitesInconnues {
                equipement: eq.id.clone(),
            }));
        }

        {
            let mut etat = self.verrou_schemas();
            if let Some((caps_mem, ctx)) = etat.par_equipement.get(&eq.id) {
                if *caps_mem == eq.capacites {
                    self.publier_schema_service(&eq.id, ctx);
                    return Ok(Arc::clone(ctx));
                }
                etat.par_equipement.remove(&eq.id);
            }
        }

        let chemin_eq = self.chemin_schema_equipement(&eq.id);
        if let Ok(octets) = std::fs::read(&chemin_eq)
            && let Some((caps_fichier, xml)) = decoder_schema_equipement(&octets)
            && caps_fichier == eq.capacites
            && let Ok(jeu) = JeuDeModules::depuis_bibliotheque_xml(xml, "ietf-datastores:running")
        {
            let emp = jeu.empreinte();
            let trouve = self.verrou_schemas().par_empreinte.get(&emp).cloned();
            if let Some(ctx) = trouve {
                self.verrou_schemas()
                    .par_equipement
                    .insert(eq.id.clone(), (eq.capacites.clone(), Arc::clone(&ctx)));
                self.publier_schema_service(&eq.id, &ctx);
                return Ok(ctx);
            }
            if let Ok(constructeur) = ConstructeurContexte::depuis_jeu(&jeu, &self.cache)
                && let Ok(compile) = constructeur.compiler()
            {
                let ctx = Arc::new(compile);
                return Ok(self.enregistrer_schema(&eq.id, eq.capacites.clone(), ctx));
            }
        }

        let mut jeu = JeuDeModules::depuis_capacites(&eq.capacites).map_err(|source| {
            Box::new(ErreurEquipement::Modeles {
                equipement: eq.id.clone(),
                source,
            })
        })?;

        if profil.modules.source == SourceModeles::GetSchema {
            let mut ajouts = Vec::new();
            for nom in &profil.modules.depart {
                let deja_present = jeu
                    .entrees()
                    .iter()
                    .any(|e| e.nom == *nom && e.conformite == Conformite::Implemente);
                if !deja_present {
                    ajouts.push(EntreeModule::nouvelle(nom, None, Conformite::Implemente));
                }
            }
            if !ajouts.is_empty() {
                let complement = JeuDeModules::depuis_entrees(ajouts).map_err(|source| {
                    Box::new(ErreurEquipement::Modeles {
                        equipement: eq.id.clone(),
                        source,
                    })
                })?;
                jeu.completer_avec(&complement).map_err(|source| {
                    Box::new(ErreurEquipement::Modeles {
                        equipement: eq.id.clone(),
                        source,
                    })
                })?;
            }
        }

        profil
            .appliquer_selection(&mut jeu)
            .map_err(|e| Box::new(ErreurEquipement::depuis_connexion(eq.id.clone(), e)))?;

        let emp = jeu.empreinte();
        let trouve = self.verrou_schemas().par_empreinte.get(&emp).cloned();
        if let Some(ctx) = trouve {
            return Ok(self.enregistrer_schema(&eq.id, eq.capacites.clone(), ctx));
        }

        let constructeur =
            ConstructeurContexte::depuis_jeu(&jeu, &self.cache).map_err(|source| {
                Box::new(ErreurEquipement::Modeles {
                    equipement: eq.id.clone(),
                    source,
                })
            })?;
        let compile = constructeur.compiler().map_err(|source| {
            Box::new(ErreurEquipement::Modeles {
                equipement: eq.id.clone(),
                source,
            })
        })?;
        let ctx = Arc::new(compile);
        Ok(self.enregistrer_schema(&eq.id, eq.capacites.clone(), ctx))
    }

    async fn charger_modeles_interne(
        &self,
        id: &IdEquipement,
        auteur: &str,
    ) -> Result<Arc<ContexteYang>, ErreurNord> {
        let (eq, profil) = self
            .equipement_et_profil(id)
            .map_err(ErreurNord::Equipement)?;
        let cible = Inventaire::cible_ssh(&eq).map_err(|e| ErreurNord::Equipement(Box::new(e)))?;
        let connecteur = ConnecteurNetconf::pour_profil(profil.clone());
        let mut session = connecteur.ouvrir(&cible, None).await.map_err(|e| {
            ErreurNord::Equipement(Box::new(ErreurEquipement::depuis_connexion(
                eq.id.clone(),
                e,
            )))
        })?;

        let caps = session.capacites().toutes.clone();
        let schema_existant = {
            let etat = self.verrou_schemas();
            etat.par_equipement.get(&eq.id).and_then(|(caps_mem, ctx)| {
                (!caps_mem.is_empty() && *caps_mem == caps).then(|| Arc::clone(ctx))
            })
        };

        let res_schema = if let Some(ctx) = schema_existant {
            Ok(ctx)
        } else {
            let mut cache = self.cache.clone();
            nos_devices::synchro::charger_modeles(&eq.id, &mut session, profil, &mut cache).await
        };

        if let Err(e) = session.fermer().await {
            tracing::warn!(
                equipement = %eq.id,
                erreur = %e,
                "échec de la fermeture de session NETCONF"
            );
        }

        let schema = res_schema.map_err(|e| ErreurNord::Equipement(Box::new(e)))?;
        Inventaire::sur(&self.magasin)
            .memoriser_capacites(&eq.id, &caps, auteur, maintenant())
            .map_err(|e| ErreurNord::Equipement(Box::new(e)))?;

        Ok(self.enregistrer_schema(&eq.id, caps, schema))
    }

    async fn synchroniser_depuis_interne(
        &self,
        id: &IdEquipement,
        auteur: &str,
    ) -> Result<RapportSynchro, ErreurNord> {
        let (eq, profil) = self
            .equipement_et_profil(id)
            .map_err(ErreurNord::Equipement)?;
        let cible = Inventaire::cible_ssh(&eq).map_err(|e| ErreurNord::Equipement(Box::new(e)))?;
        let connecteur = ConnecteurNetconf::pour_profil(profil.clone());
        let mut session = connecteur.ouvrir(&cible, None).await.map_err(|e| {
            ErreurNord::Equipement(Box::new(ErreurEquipement::depuis_connexion(
                eq.id.clone(),
                e,
            )))
        })?;

        let caps_session = session.capacites().toutes.clone();
        let schema_deja_pret = if !eq.capacites.is_empty() && eq.capacites == caps_session {
            self.obtenir_ou_reconstruire_schema(&eq, profil).ok()
        } else {
            None
        };

        let schema = match schema_deja_pret {
            Some(ctx) => ctx,
            None => {
                let mut cache = self.cache.clone();
                match nos_devices::synchro::charger_modeles(
                    &eq.id,
                    &mut session,
                    profil,
                    &mut cache,
                )
                .await
                {
                    Ok(ctx) => ctx,
                    Err(e) => {
                        if let Err(err_ferm) = session.fermer().await {
                            tracing::warn!(
                                equipement = %eq.id,
                                erreur = %err_ferm,
                                "échec de la fermeture de session NETCONF"
                            );
                        }
                        return Err(ErreurNord::Equipement(Box::new(e)));
                    }
                }
            }
        };

        let reglages = session.reglages().cloned();
        let resultat = nos_devices::synchro::synchroniser_sur_session(
            &mut session,
            &eq,
            reglages.as_ref(),
            &schema,
            &self.magasin,
            auteur,
            maintenant(),
        )
        .await;

        if let Err(e) = session.fermer().await {
            tracing::warn!(
                equipement = %eq.id,
                erreur = %e,
                "échec de la fermeture de session NETCONF"
            );
        }

        let rapport = resultat.map_err(|e| ErreurNord::Equipement(Box::new(e)))?;
        tracing::info!(
            equipement = %eq.id,
            version = ?rapport.version,
            taille = rapport.taille,
            duree_ms = rapport.duree.as_millis() as u64,
            "sync-from terminé"
        );

        self.enregistrer_schema(&eq.id, rapport.capacites.clone(), schema);

        // Tout appel à `synchroniser_depuis` hors de `Commande::SyncFrom` doit clore
        // les transactions inachevées (spec WP127). Si la clôture échoue ici, on
        // journalise l'erreur et on rend quand même le rapport de synchronisation
        // (contrat `commandes.rs` : `Commande::SyncFrom` affiche le rapport puis
        // rappelle `cloturer_transactions`, opération idempotente).
        match nos_txn::suivi::cloturer_transactions_inachevees(
            &self.magasin,
            &eq.id,
            auteur,
            maintenant(),
            &format!("sync-from {}", eq.id),
        ) {
            Ok(commits_clos) => {
                if !commits_clos.is_empty() {
                    self.verrou_schemas()
                        .clotures_recentes
                        .insert(eq.id.clone(), commits_clos);
                }
            }
            Err(e) => {
                tracing::error!(
                    equipement = %eq.id,
                    erreur = %e,
                    "échec de la clôture des transactions inachevées après sync-from"
                );
            }
        }

        Ok(rapport)
    }

    async fn verifier_ecarts_interne(
        &self,
        id: &IdEquipement,
    ) -> Result<RapportEcarts, ErreurNord> {
        let (eq, profil) = self
            .equipement_et_profil(id)
            .map_err(ErreurNord::Equipement)?;

        let schema = match self.obtenir_ou_reconstruire_schema(&eq, profil) {
            Ok(s) => s,
            Err(e) if matches!(*e, ErreurEquipement::CapacitesInconnues { .. }) => {
                let vide = ConstructeurContexte::nouveau()
                    .compiler()
                    .map_err(|source| {
                        ErreurNord::Equipement(Box::new(ErreurEquipement::Modeles {
                            equipement: eq.id.clone(),
                            source,
                        }))
                    })?;
                Arc::new(vide)
            }
            Err(e) => return Err(ErreurNord::Equipement(e)),
        };

        let connecteur = ConnecteurNetconf::pour_profil(profil.clone());
        nos_devices::ecarts::verifier_ecarts(&connecteur, &eq, None, &schema, &self.magasin)
            .await
            .map_err(|e| ErreurNord::Equipement(Box::new(e)))
    }

    fn lire_config_interne(
        &self,
        id: &IdEquipement,
        version: Option<NumeroCommit>,
    ) -> Result<Option<ArbreDonnees>, ErreurNord> {
        let (eq, profil) = self
            .equipement_et_profil(id)
            .map_err(ErreurNord::Equipement)?;

        let schema = match self.obtenir_ou_reconstruire_schema(&eq, profil) {
            Ok(s) => s,
            Err(e)
                if version.is_none()
                    && matches!(*e, ErreurEquipement::CapacitesInconnues { .. }) =>
            {
                return Ok(None);
            }
            Err(e) => return Err(ErreurNord::Equipement(e)),
        };

        match version {
            None => self
                .magasin
                .lire_config(id, &schema)
                .map(|opt| opt.map(|c| c.arbre))
                .map_err(|e| ErreurNord::Stockage(Box::new(e))),
            Some(numero) => self
                .magasin
                .lire_version(id, numero, &schema)
                .map_err(|e| ErreurNord::Stockage(Box::new(e))),
        }
    }

    fn calculer_plan_interne(
        &self,
        id: &IdEquipement,
        cible: CibleModification,
    ) -> Result<Plan, ErreurNord> {
        let (eq, profil) = self
            .equipement_et_profil(id)
            .map_err(ErreurNord::Equipement)?;
        let reglages = eq
            .reglages_hors_ligne(profil)
            .map_err(|e| ErreurNord::Equipement(Box::new(e)))?;
        let schema = self
            .obtenir_ou_reconstruire_schema(&eq, profil)
            .map_err(ErreurNord::Equipement)?;
        let inventaire = Inventaire::sur(&self.magasin);
        nos_txn::plan::preparer_plan(id, cible, &inventaire, &self.magasin, &schema, &reglages)
            .map_err(|e| ErreurNord::Transaction(Box::new(e)))
    }

    async fn appliquer_plan_interne(
        &self,
        plan: &Plan,
        empreinte: Option<EmpreintePlan>,
        message: &str,
        auteur: &str,
    ) -> Result<RapportApplication, ErreurNord> {
        let (eq, profil) = self
            .equipement_et_profil(&plan.equipement)
            .map_err(ErreurNord::Equipement)?;
        let reglages = eq
            .reglages_hors_ligne(profil)
            .map_err(|e| ErreurNord::Equipement(Box::new(e)))?;
        let schema = self
            .obtenir_ou_reconstruire_schema(&eq, profil)
            .map_err(ErreurNord::Equipement)?;
        let connecteur = ConnecteurNetconf::pour_profil(profil.clone());
        let options = OptionsApplication {
            empreinte_attendue: empreinte,
            horodatage: maintenant(),
            auteur: auteur.to_owned(),
            message: message.to_owned(),
            schema,
            reglages,
        };
        // Ce chemin appelle explicitement `ConnecteurNetconf`; les autres transports sont
        // raccordés par les paquets ultérieurs, même si le profil en déclare plusieurs.
        let transport = "netconf";
        let transaction_id = plan.id.to_string();
        let span =
            crate::observabilite::span_transaction_j5(&transaction_id, &profil.nom, transport);
        let debut = std::time::Instant::now();
        let resultat =
            nos_txn::application::appliquer_plan(plan, &connecteur, &eq, &self.magasin, &options)
                .instrument(span)
                .await
                .map_err(|e| ErreurNord::Transaction(Box::new(e)));
        let erreur_reseau = matches!(
            &resultat,
            Err(ErreurNord::Transaction(erreur))
                if matches!(erreur.as_ref(), nos_txn::erreurs::ErreurTxn::EchecEquipement { source, .. }
                    if matches!(source.cause(),
                        nos_connect::erreurs::ErreurConnexion::Reseau { .. }
                            | nos_connect::erreurs::ErreurConnexion::Ssh { .. }
                            | nos_connect::erreurs::ErreurConnexion::DelaiDepasse { .. }
                            | nos_connect::erreurs::ErreurConnexion::SessionFermee
                            | nos_connect::erreurs::ErreurConnexion::TrameInvalide { .. }))
        );
        crate::observabilite::observer_transaction_j5(
            &profil.nom,
            transport,
            resultat.is_ok(),
            erreur_reseau,
            debut.elapsed(),
        );
        resultat
    }

    fn schema_pour_commit(&self, empreinte: &EmpreinteSchema) -> Option<Arc<ContexteYang>> {
        let trouve = self.verrou_schemas().par_empreinte.get(empreinte).cloned();
        if let Some(ctx) = trouve {
            return Some(ctx);
        }

        let chemin_emp = self.chemin_schema_empreinte(empreinte);
        if let Ok(octets) = std::fs::read(&chemin_emp)
            && let Ok(jeu) =
                JeuDeModules::depuis_bibliotheque_xml(&octets, "ietf-datastores:running")
            && let Ok(constructeur) = ConstructeurContexte::depuis_jeu(&jeu, &self.cache)
            && let Ok(compile) = constructeur.compiler()
        {
            let ctx = Arc::new(compile);
            let mut etat = self.verrou_schemas();
            let canonique = Arc::clone(
                etat.par_empreinte
                    .entry(ctx.empreinte())
                    .or_insert_with(|| Arc::clone(&ctx)),
            );
            return Some(canonique);
        }

        let equipements = match Inventaire::sur(&self.magasin).lister() {
            Ok(equipements) => equipements,
            Err(erreur) => {
                tracing::error!(erreur = %erreur, "lecture de l'inventaire pour retrouver un schéma impossible");
                return None;
            }
        };
        for eq in equipements {
            if let Some(profil) = self.profils.obtenir(&eq.profil)
                && let Ok(ctx) = self.obtenir_ou_reconstruire_schema(&eq, profil)
                && ctx.empreinte() == *empreinte
            {
                return Some(ctx);
            }
        }
        None
    }

    fn memoire_service(&self) -> Result<MemoireService, nos_services::erreurs::ErreurService> {
        let mut memoire = self
            .memoire_services
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if memoire.is_none() {
            *memoire = Some(charger_memoire_magasin(&self.magasin).map_err(|erreur| {
                nos_services::erreurs::ErreurService::StockageMemoire {
                    raison: erreur.to_string(),
                }
            })?);
        }
        memoire
            .clone()
            .ok_or_else(|| nos_services::erreurs::ErreurService::StockageMemoire {
                raison: "mémoire de service indisponible".to_owned(),
            })
    }

    fn schema_service(&self, point: &str) -> Option<Arc<ContexteYang>> {
        let schemas = self
            .schemas_services
            .par_equipement
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let paquets = self
            .schemas_services
            .par_paquet
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        schemas.values().chain(paquets.values()).find_map(|schema| {
            fn chercher(noeud: nos_yang::schema::NoeudSchema<'_>, point: &str) -> bool {
                if noeud.point_de_service().as_deref() == Some(point) {
                    return true;
                }
                noeud
                    .enfants_donnees()
                    .into_iter()
                    .any(|enfant| chercher(enfant, point))
            }
            schema
                .racines()
                .into_iter()
                .any(|racine| chercher(racine, point))
                .then(|| Arc::clone(schema))
        })
    }

    fn point_instance(&self, instance: &IdInstance) -> Option<String> {
        let chemin = instance.chemin().ok()?;
        let etape = chemin.etapes().first()?;
        let module = etape.module.as_deref()?;
        let equipements = self
            .schemas_services
            .par_equipement
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let paquets = self
            .schemas_services
            .par_paquet
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        equipements
            .values()
            .chain(paquets.values())
            .find_map(|schema| {
                schema
                    .noeud(&format!("/{module}:{}", etape.nom))
                    .ok()
                    .and_then(|noeud| noeud.point_de_service())
            })
    }

    /// Compte les instances persistées dont le schéma résout le point de service.
    pub fn instances_services_actives(&self) -> Result<BTreeMap<String, f64>> {
        let mut comptes = BTreeMap::new();
        for cle in self.magasin.cles_annexes(PREFIXE_ANNEXE_MEMOIRE)? {
            let Some(texte) = cle.strip_prefix(PREFIXE_ANNEXE_MEMOIRE) else {
                continue;
            };
            let chemin = nos_data::chemin::CheminDonnees::analyser(texte)
                .with_context(|| format!("chemin d'instance invalide dans l'annexe {cle}"))?;
            let instance = IdInstance::depuis_chemin(&chemin);
            if let Some(point) = self.point_instance(&instance) {
                *comptes.entry(point).or_insert(0.0) += 1.0;
            }
        }
        Ok(comptes)
    }

    fn instances_par_paquet(
        &self,
    ) -> Result<std::collections::BTreeMap<String, Vec<String>>, nos_services::erreurs::ErreurService>
    {
        let proprietaires: BTreeMap<(String, String), String> = self
            .schemas_services
            .par_paquet
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .flat_map(|(paquet, schema)| {
                schema
                    .points_de_service()
                    .into_iter()
                    .map(|(_, noeud)| {
                        (
                            (noeud.module().to_owned(), noeud.nom().to_owned()),
                            paquet.clone(),
                        )
                    })
                    .collect::<Vec<_>>()
            })
            .collect();
        let memoire = self.memoire_service()?;
        let mut resultats = BTreeMap::<String, Vec<String>>::new();
        for instance in memoire.instances() {
            let Ok(chemin) = instance.chemin() else {
                continue;
            };
            let Some(etape) = chemin.etapes().first() else {
                continue;
            };
            let Some(module) = etape.module.as_deref() else {
                continue;
            };
            if let Some(paquet) = proprietaires.get(&(module.to_owned(), etape.nom.clone())) {
                resultats
                    .entry(paquet.clone())
                    .or_default()
                    .push(instance.texte().to_owned());
            }
        }
        Ok(resultats)
    }

    fn charger_donnees_service(
        &self,
        xml: &str,
        schema: &Arc<ContexteYang>,
    ) -> Result<ArbreDonnees, nos_services::erreurs::ErreurService> {
        let xml_nettoye = xml.trim_start();
        let enveloppe = if xml_nettoye.starts_with("<data") || xml_nettoye.starts_with("<config") {
            xml.to_owned()
        } else {
            format!("<data xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\">{xml}</data>")
        };
        nos_data::codec_xml::decoder_xml(
            schema,
            enveloppe.as_bytes(),
            &nos_data::codec_xml::OptionsDecodage::default(),
        )
        .map_err(|e| nos_services::erreurs::ErreurService::Donnees(Box::new(e)))
    }

    async fn calculer_plan_service(
        &self,
        demande: &nos_north::commandes::DemandeService,
    ) -> Result<
        (
            nos_services::cycle::PlanService,
            Option<nos_txn::transaction::PlanTransaction>,
            Arc<ContexteYang>,
            FraicheurService,
            GardeVerrousService,
        ),
        ErreurNord,
    > {
        let (point, donnees_xml, cle, genre) = match demande {
            nos_north::commandes::DemandeService::Creer { point, donnees_xml } => (
                point.as_str(),
                Some(donnees_xml.as_str()),
                None,
                GenreOperationService::Creer,
            ),
            nos_north::commandes::DemandeService::Modifier {
                point,
                cle,
                donnees_xml,
            } => (
                point.as_str(),
                Some(donnees_xml.as_str()),
                Some(cle.as_str()),
                GenreOperationService::Modifier,
            ),
            nos_north::commandes::DemandeService::Supprimer { point, cle } => (
                point.as_str(),
                None,
                Some(cle.as_str()),
                GenreOperationService::Supprimer,
            ),
            nos_north::commandes::DemandeService::Redeployer { point, cle } => (
                point.as_str(),
                None,
                Some(cle.as_str()),
                GenreOperationService::Redeployer,
            ),
        };
        let schema = self
            .schema_service(point)
            .ok_or_else(|| ErreurNord::Usage {
                message: format!("aucun schéma chargé pour le point de service {point}"),
            })?;
        let donnees = if let Some(xml) = donnees_xml {
            self.charger_donnees_service(xml, &schema)
                .map_err(|e| ErreurNord::Service(Box::new(e)))?
        } else {
            let suffixe = cle.unwrap_or_default();
            let annexes = self
                .magasin
                .cles_annexes("service_donnees/")
                .map_err(|e| ErreurNord::Stockage(Box::new(e)))?;
            let mut trouve = None;
            for annexe in annexes {
                let Some(texte_id) = annexe.strip_prefix("service_donnees/") else {
                    continue;
                };
                let Ok(chemin_id) = nos_data::chemin::CheminDonnees::analyser(texte_id) else {
                    continue;
                };
                let id = IdInstance::depuis_chemin(&chemin_id);
                if self.point_instance(&id).as_deref() != Some(point)
                    || !cle_instance_correspond(&chemin_id, suffixe)
                {
                    continue;
                }
                let octets = self
                    .magasin
                    .lire_annexe(&annexe)
                    .map_err(|e| ErreurNord::Stockage(Box::new(e)))?
                    .ok_or_else(|| ErreurNord::Usage {
                        message: "annexe de données de service absente".to_owned(),
                    })?;
                trouve = Some(String::from_utf8(octets).map_err(|e| ErreurNord::Usage {
                    message: e.to_string(),
                })?);
                break;
            }
            let xml = trouve.ok_or_else(|| ErreurNord::Usage {
                message: "instance de service inconnue".to_owned(),
            })?;
            self.charger_donnees_service(&xml, &schema)
                .map_err(|e| ErreurNord::Service(Box::new(e)))?
        };
        let chemin = donnees
            .racines()
            .first()
            .map(|v| v.chemin())
            .ok_or_else(|| ErreurNord::Usage {
                message: "le XML ne contient aucune instance de service".to_owned(),
            })?;
        let instance_xml = IdInstance::depuis_chemin(&chemin);
        if let Some(cle) = cle
            && !cle_instance_correspond(&chemin, cle)
        {
            return Err(ErreurNord::Usage {
                message: "la clé XML ne correspond pas à la clé demandée".to_owned(),
            });
        }
        // L'identifiant de l'instance vient du XML validé. Le verrou est pris avant
        // toute lecture de la mémoire ou des versions annexes/configurations.
        let instance = instance_xml;
        let operation = match genre {
            GenreOperationService::Creer => OperationService::Creer {
                instance: instance.clone(),
                point: point.to_owned(),
            },
            GenreOperationService::Modifier | GenreOperationService::Redeployer => {
                OperationService::Modifier {
                    instance: instance.clone(),
                    point: point.to_owned(),
                }
            }
            GenreOperationService::Supprimer => OperationService::Supprimer {
                instance: instance.clone(),
            },
        };
        let cycle = CycleServices::nouveau(
            Arc::clone(&self.registre_services),
            Arc::clone(&self.schemas_services) as Arc<dyn FournisseurSchemasService>,
        );
        let operations = [operation];
        let cles = cycle
            .cles_verrou(&donnees, &operations)
            .map_err(|e| ErreurNord::Service(Box::new(e)))?;
        let garde = self
            .verrouiller_instances(&cles)
            .await
            .map_err(|e| ErreurNord::Service(Box::new(e)))?;
        let memoire = self
            .memoire_service()
            .map_err(|e| ErreurNord::Service(Box::new(e)))?;
        if cle.is_some() && !memoire.instances().contains(&instance) {
            return Err(ErreurNord::Service(Box::new(
                nos_services::erreurs::ErreurService::InstanceInconnue {
                    instance: instance.clone(),
                },
            )));
        }
        let mut configs = EtatEquipements::new();
        let noms_equipements = if matches!(genre, GenreOperationService::Creer) {
            BTreeSet::new()
        } else {
            memoire
                .equipements_instance(&instance)
                .map_err(|e| ErreurNord::Service(Box::new(e)))?
        };
        let mut fraicheur = FraicheurService::default();
        for nom in noms_equipements {
            let id = IdEquipement::nouveau(&nom).map_err(|e| ErreurNord::Usage {
                message: e.to_string(),
            })?;
            let (fiche, profil) = self
                .equipement_et_profil(&id)
                .map_err(ErreurNord::Equipement)?;
            let schema_equipement = self
                .obtenir_ou_reconstruire_schema(&fiche, profil)
                .map_err(ErreurNord::Equipement)?;
            let stockee = self
                .magasin
                .lire_config(&id, &schema_equipement)
                .map_err(|e| ErreurNord::Stockage(Box::new(e)))?;
            if let Some(config) = stockee {
                fraicheur.copies.insert(nom.clone(), config.version);
                configs.insert(nom, config.arbre);
            } else {
                configs.insert(nom, ArbreDonnees::nouveau(schema_equipement));
            }
        }
        let cle_memoire = format!("{PREFIXE_ANNEXE_MEMOIRE}{}", instance.texte());
        fraicheur.annexes.insert(
            cle_memoire.clone(),
            self.magasin
                .numero_commit_annexe(&cle_memoire)
                .map_err(|e| ErreurNord::Stockage(Box::new(e)))?,
        );
        let cle_donnees = format!("{PREFIXE_ANNEXE_DONNEES}{}", instance.texte());
        fraicheur.annexes.insert(
            cle_donnees.clone(),
            self.magasin
                .numero_commit_annexe(&cle_donnees)
                .map_err(|e| ErreurNord::Stockage(Box::new(e)))?,
        );
        let entree = EntreeCycle {
            donnees: &donnees,
            configs: &configs,
            memoire: &memoire,
            operations: &operations,
        };
        let plan = cycle
            .calculer(&entree)
            .map_err(|e| ErreurNord::Service(Box::new(e)))?;
        Ok((plan, None, schema, fraicheur, garde))
    }

    async fn appliquer_plan_service(
        &self,
        demande: &nos_north::commandes::DemandeService,
        empreinte: Option<EmpreintePlan>,
        message: &str,
        auteur: &str,
    ) -> Result<nos_north::commandes::RapportService, ErreurNord> {
        let (plan_service, _, _, fraicheur, _garde) = self.calculer_plan_service(demande).await?;
        if plan_service.est_vide() && !plan_service.memoire_modifiee() {
            return Ok(nos_north::commandes::RapportService {
                version: None,
                equipements: Vec::new(),
            });
        }
        let options = OptionsTransaction {
            empreinte_attendue: empreinte,
            ..OptionsTransaction::nouvelles(auteur, message)
        };
        let cycle = CycleServices::nouveau(
            Arc::clone(&self.registre_services),
            Arc::clone(&self.schemas_services) as Arc<dyn FournisseurSchemasService>,
        );
        let resultat = match cycle
            .appliquer(&plan_service, self, options, self, &fraicheur)
            .await
        {
            Ok(resultat) => resultat,
            Err(erreur) => {
                *self
                    .memoire_services
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = None;
                return Err(ErreurNord::Service(Box::new(erreur)));
            }
        };
        *self
            .memoire_services
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(plan_service.memoire_apres().clone());
        let rapport = resultat.rapport;
        let version = match rapport.as_ref().map(|rapport| &rapport.resultat) {
            Some(nos_txn::transaction::ResultatTransaction::Appliquee { version }) => {
                Some(*version)
            }
            _ => None,
        };
        Ok(nos_north::commandes::RapportService {
            version,
            equipements: rapport
                .map(|rapport| rapport.equipements)
                .unwrap_or_default(),
        })
    }

    async fn verifier_synchro_service_interne(
        &self,
        point: &str,
        cle: &str,
    ) -> Result<nos_services::redeploiement::EtatSynchroService, ErreurNord> {
        let _implementation = self
            .registre_services
            .obtenir(point)
            .map_err(|e| ErreurNord::Service(Box::new(e)))?;
        let memoire = self
            .memoire_service()
            .map_err(|e| ErreurNord::Service(Box::new(e)))?;
        let instance = memoire
            .instances()
            .into_iter()
            .find(|id| {
                self.point_instance(id).as_deref() == Some(point)
                    && id
                        .chemin()
                        .ok()
                        .is_some_and(|chemin| cle_instance_correspond(&chemin, cle))
            })
            .ok_or_else(|| ErreurNord::Usage {
                message: "instance de service inconnue".to_owned(),
            })?;
        let point_schema = self.point_instance(&instance);
        if point_schema.as_deref() != Some(point) {
            return Err(ErreurNord::Usage {
                message: format!("le point de service de l'instance ne correspond pas à {point}"),
            });
        }
        let schema = self
            .schema_service(point)
            .ok_or_else(|| ErreurNord::Usage {
                message: format!("aucun schéma chargé pour le point de service {point}"),
            })?;
        let cle_donnees = format!("service_donnees/{}", instance.texte());
        let xml = self
            .magasin
            .lire_annexe(&cle_donnees)
            .map_err(|e| ErreurNord::Stockage(Box::new(e)))?
            .ok_or_else(|| ErreurNord::Usage {
                message: "données de l'instance absentes".to_owned(),
            })?;
        let xml = String::from_utf8(xml).map_err(|e| ErreurNord::Usage {
            message: e.to_string(),
        })?;
        let donnees = self
            .charger_donnees_service(&xml, &schema)
            .map_err(|e| ErreurNord::Service(Box::new(e)))?;
        let mut reelles = EtatEquipements::new();
        for equipement in memoire
            .equipements_instance(&instance)
            .map_err(|e| ErreurNord::Service(Box::new(e)))?
        {
            let id = IdEquipement::nouveau(&equipement).map_err(|e| ErreurNord::Usage {
                message: e.to_string(),
            })?;
            let (fiche, profil) = self
                .equipement_et_profil(&id)
                .map_err(ErreurNord::Equipement)?;
            let schema_equipement = self
                .obtenir_ou_reconstruire_schema(&fiche, profil)
                .map_err(ErreurNord::Equipement)?;
            let cible =
                Inventaire::cible_ssh(&fiche).map_err(|e| ErreurNord::Equipement(Box::new(e)))?;
            let connecteur = ConnecteurNetconf::pour_profil(profil.clone());
            let duree_connexion = profil.delais.connexion;
            let mut session =
                tokio::time::timeout(duree_connexion, connecteur.ouvrir(&cible, None))
                    .await
                    .map_err(|_| {
                        ErreurNord::Equipement(Box::new(ErreurEquipement::depuis_connexion(
                            id.clone(),
                            nos_connect::erreurs::ErreurConnexion::DelaiDepasse {
                                operation: "connexion".to_owned(),
                                duree: duree_connexion,
                            },
                        )))
                    })?
                    .map_err(|e| {
                        ErreurNord::Equipement(Box::new(ErreurEquipement::depuis_connexion(
                            id.clone(),
                            e,
                        )))
                    })?;
            let reglages = match session.reglages() {
                Some(reglages) => reglages.clone(),
                None => fiche
                    .reglages_hors_ligne(profil)
                    .map_err(|e| ErreurNord::Equipement(Box::new(e)))?,
            };
            let delai_lecture = profil.delais.reponse;
            let resultat = tokio::time::timeout(
                delai_lecture,
                nos_devices::synchro::lire_config_equipement(
                    &id,
                    &mut session,
                    &reglages,
                    &schema_equipement,
                ),
            )
            .await
            .map_err(|_| {
                ErreurNord::Equipement(Box::new(ErreurEquipement::depuis_connexion(
                    id.clone(),
                    nos_connect::erreurs::ErreurConnexion::DelaiDepasse {
                        operation: "get-config".to_owned(),
                        duree: delai_lecture,
                    },
                )))
            })?
            .map_err(|e| ErreurNord::Equipement(Box::new(e)));
            let delai_fermeture = profil.delais.reponse;
            let fermeture = tokio::time::timeout(delai_fermeture, session.fermer()).await;
            if resultat.is_ok() {
                match fermeture {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => {
                        return Err(ErreurNord::Equipement(Box::new(
                            ErreurEquipement::depuis_connexion(id, e),
                        )));
                    }
                    Err(_) => {
                        return Err(ErreurNord::Equipement(Box::new(
                            ErreurEquipement::depuis_connexion(
                                id,
                                nos_connect::erreurs::ErreurConnexion::DelaiDepasse {
                                    operation: "close-session".to_owned(),
                                    duree: delai_fermeture,
                                },
                            ),
                        )));
                    }
                }
            }
            reelles.insert(equipement, resultat?);
        }
        let configs = reelles.clone();
        let operations = [];
        let entree = EntreeCycle {
            donnees: &donnees,
            configs: &configs,
            memoire: &memoire,
            operations: &operations,
        };
        let cycle = CycleServices::nouveau(
            Arc::clone(&self.registre_services),
            Arc::clone(&self.schemas_services) as Arc<dyn FournisseurSchemasService>,
        );
        nos_services::redeploiement::verifier_synchro(&cycle, &entree, &reelles, &instance)
            .map_err(|e| ErreurNord::Service(Box::new(e)))
    }
}

fn charger_profils_serveur_avec_niveaux(
    repertoire: &std::path::Path,
    admettre_profils_communautaires: bool,
    niveaux_support: &std::collections::BTreeMap<String, String>,
) -> Result<RegistreProfils> {
    let entrees = std::fs::read_dir(repertoire)
        .with_context(|| format!("lecture du répertoire des profils {}", repertoire.display()))?;
    let mut chemins = Vec::new();
    for entree in entrees {
        let entree = entree.with_context(|| {
            format!(
                "lecture d'une entrée de profils dans {}",
                repertoire.display()
            )
        })?;
        let chemin = entree.path();
        if chemin.is_dir() && chemin.join("profil.yaml").is_file() {
            chemins.push(chemin);
        }
    }
    chemins.sort();
    let mut registre = RegistreProfils::nouveau();
    for chemin in chemins {
        let resultat = nos_connect::profil::ProfilEquipement::charger(&chemin).and_then(|profil| {
            if chemin.file_name().and_then(|nom| nom.to_str()) != Some(profil.nom.as_str()) {
                return Err(nos_connect::erreurs::ErreurConnexion::ProfilInvalide {
                    chemin_ou_nom: chemin.display().to_string(),
                    ligne: None,
                    champ: Some("nom".to_owned()),
                    raison: "le dossier doit porter le nom du profil".to_owned(),
                });
            }
            let nom = profil.nom.clone();
            let niveau_registre = niveaux_support.get(&nom).map(String::as_str);
            let communautaire = niveau_registre
                .map(|niveau| niveau == "communautaire")
                .unwrap_or(
                    profil.niveau_support
                        == nos_connect::profil::NiveauSupport::Communautaire,
                );
            let niveau = match niveau_registre {
                Some("certifie") => "validé sur matériel",
                Some("simulateur") => "testé sur simulateur",
                Some("communautaire") => "communautaire non vérifié",
                _ => profil.niveau_support.etiquette(),
            };
            if !admettre_profils_communautaires && communautaire {
                tracing::warn!(profil = %nom, niveau_support = niveau, "profil communautaire ignoré selon la politique configurée");
                return Ok(());
            }
            registre.ajouter(profil)?;
            tracing::info!(profil = %nom, niveau_support = niveau, "profil d'équipement chargé");
            Ok(())
        });
        if let Err(erreur) = resultat {
            tracing::error!(chemin = %chemin.display(), erreur = %erreur, "profil d'équipement ignoré");
        }
    }
    Ok(registre)
}

fn charger_memoire_magasin(magasin: &Magasin) -> Result<MemoireService> {
    let cles = magasin.cles_annexes(PREFIXE_ANNEXE_MEMOIRE)?;
    let mut annexes = Vec::with_capacity(cles.len());
    for cle in cles {
        let Some(texte) = cle.strip_prefix(PREFIXE_ANNEXE_MEMOIRE) else {
            continue;
        };
        let chemin = nos_data::chemin::CheminDonnees::analyser(texte)
            .with_context(|| format!("identifiant d'annexe invalide {cle}"))?;
        let id = IdInstance::depuis_chemin(&chemin);
        let octets = lire_annexe_obligatoire(magasin, &cle)?;
        annexes.push((id, octets));
    }
    MemoireService::depuis_annexes(&annexes).map_err(anyhow::Error::msg)
}

impl StockageMemoire for Serveur {
    async fn charger(&self) -> Result<ChargementService, nos_services::erreurs::ErreurService> {
        let cles_memoire = self
            .magasin
            .cles_annexes(PREFIXE_ANNEXE_MEMOIRE)
            .map_err(|e| erreur_stockage_memoire(e.to_string()))?;
        let mut memoires = Vec::with_capacity(cles_memoire.len());
        let mut fraicheur = FraicheurService::default();
        for cle in cles_memoire {
            let suffixe = cle
                .strip_prefix(PREFIXE_ANNEXE_MEMOIRE)
                .ok_or_else(|| erreur_stockage_memoire(format!("préfixe absent de {cle}")))?;
            let chemin = nos_data::chemin::CheminDonnees::analyser(suffixe)
                .map_err(|e| erreur_stockage_memoire(e.to_string()))?;
            let id = IdInstance::depuis_chemin(&chemin);
            let octets = self
                .magasin
                .lire_annexe(&cle)
                .map_err(|e| erreur_stockage_memoire(e.to_string()))?
                .ok_or_else(|| erreur_stockage_memoire(format!("annexe absente : {cle}")))?;
            let version = self
                .magasin
                .numero_commit_annexe(&cle)
                .map_err(|e| erreur_stockage_memoire(e.to_string()))?;
            fraicheur.annexes.insert(cle, version);
            memoires.push((id, octets));
        }
        let cles_donnees = self
            .magasin
            .cles_annexes(PREFIXE_ANNEXE_DONNEES)
            .map_err(|e| erreur_stockage_memoire(e.to_string()))?;
        let mut donnees = BTreeMap::new();
        for cle in cles_donnees {
            let suffixe = cle
                .strip_prefix(PREFIXE_ANNEXE_DONNEES)
                .ok_or_else(|| erreur_stockage_memoire(format!("préfixe absent de {cle}")))?;
            let chemin = nos_data::chemin::CheminDonnees::analyser(suffixe)
                .map_err(|e| erreur_stockage_memoire(e.to_string()))?;
            let id = IdInstance::depuis_chemin(&chemin);
            let octets = self
                .magasin
                .lire_annexe(&cle)
                .map_err(|e| erreur_stockage_memoire(e.to_string()))?
                .ok_or_else(|| erreur_stockage_memoire(format!("annexe absente : {cle}")))?;
            let texte =
                String::from_utf8(octets).map_err(|e| erreur_stockage_memoire(e.to_string()))?;
            donnees.insert(id, texte);
        }
        let memoire = MemoireService::depuis_annexes(&memoires)?;
        Ok(ChargementService {
            memoire,
            donnees,
            fraicheur,
        })
    }

    async fn enregistrer(
        &self,
        plan: &nos_services::cycle::PlanService,
        _transaction: &nos_txn::suivi::IdTransaction,
    ) -> Result<AnnexesService, nos_services::erreurs::ErreurService> {
        nos_services::memoire::annexes_du_plan(plan)
    }
}

fn erreur_stockage_memoire(raison: String) -> nos_services::erreurs::ErreurService {
    nos_services::erreurs::ErreurService::StockageMemoire { raison }
}

fn lire_annexe_obligatoire(magasin: &Magasin, cle: &str) -> Result<Vec<u8>> {
    magasin
        .lire_annexe(cle)?
        .ok_or_else(|| anyhow::anyhow!("annexe de mémoire listée mais absente : {cle}"))
}

fn cle_maitresse_optionnelle() -> Result<Option<CleMaitresse>, ErreurNord> {
    let configuree = std::env::var_os(nos_devices::identifiants::VARIABLE_CLE_MAITRESSE).is_some()
        || std::env::var_os(nos_devices::identifiants::VARIABLE_CLE_MAITRESSE_FICHIER).is_some();
    if !configuree {
        return Ok(None);
    }
    CleMaitresse::depuis_environnement()
        .map(Some)
        .map_err(|erreur| ErreurNord::Usage {
            message: format!("configuration de la clé maîtresse invalide : {erreur}"),
        })
}

impl ExecuteurTransaction for Serveur {
    type Garde = GardeVerrousService;

    async fn verrouiller_instances(
        &self,
        cles: &[String],
    ) -> Result<Self::Garde, nos_services::erreurs::ErreurService> {
        let debut_attente = std::time::Instant::now();
        let mut identifiants = BTreeSet::new();
        for cle in cles {
            let mut hacheur = std::collections::hash_map::DefaultHasher::new();
            cle.hash(&mut hacheur);
            let id = IdEquipement::nouveau(&format!("svc-{:016x}", hacheur.finish()))
                .map_err(|e| erreur_stockage_memoire(e.to_string()))?;
            identifiants.insert(id);
        }
        let garde = self
            .verrous
            .acquerir(
                &identifiants,
                nos_txn::suivi::IdTransaction::nouveau(),
                self.reglages.delai_verrou,
            )
            .await
            .map_err(|e| nos_services::erreurs::ErreurService::Transaction(Box::new(e)))?;
        crate::observabilite::observer_attente_verrou(debut_attente.elapsed());
        Ok(GardeVerrousService { _garde: garde })
    }

    fn planifier(
        &self,
        transaction: &Transaction,
        options: &OptionsTransaction,
        _annexes: &AnnexesService,
    ) -> Result<nos_txn::transaction::PlanTransaction, nos_txn::erreurs::ErreurTxn> {
        let connecteur = ConnecteurNetconf::nouveau();
        let horloge = HorlogeSysteme;
        let contexte =
            ContexteTransaction::nouveau(&self.magasin, &connecteur, &self.verrous, self, &horloge)
                .avec_audit(&self.journal_audit)
                .avec_reglages(self.reglages.clone());
        transaction.planifier(&contexte, options).inspect(|plan| {
            tracing::Span::current().record("transaction_id", plan.id.to_string());
        })
    }

    async fn appliquer(
        &self,
        transaction: &Transaction,
        plan: &nos_txn::transaction::PlanTransaction,
        options: &OptionsTransaction,
        _annexes: &AnnexesService,
        fraicheur: &FraicheurService,
    ) -> Result<nos_txn::transaction::RapportTransaction, nos_services::erreurs::ErreurService>
    {
        for (nom, attendu) in &fraicheur.copies {
            let id =
                IdEquipement::nouveau(nom).map_err(|e| erreur_stockage_memoire(e.to_string()))?;
            let fiche = Inventaire::sur(&self.magasin)
                .obtenir(&id)
                .map_err(|e| erreur_stockage_memoire(e.to_string()))?
                .ok_or_else(|| erreur_stockage_memoire(format!("équipement absent : {nom}")))?;
            let profil = self
                .profils
                .obtenir(&fiche.profil)
                .ok_or_else(|| erreur_stockage_memoire(format!("profil absent pour {nom}")))?;
            let schema = self
                .obtenir_ou_reconstruire_schema(&fiche, profil)
                .map_err(|e| erreur_stockage_memoire(e.to_string()))?;
            let actuelle = self
                .magasin
                .lire_config(&id, &schema)
                .map_err(|e| erreur_stockage_memoire(e.to_string()))?
                .map(|config| config.version);
            if actuelle != Some(*attendu) {
                return Err(nos_services::erreurs::ErreurService::ConflitService {
                    element: format!("equipement {nom}"),
                });
            }
        }
        for (cle, attendu) in &fraicheur.annexes {
            let actuelle = self
                .magasin
                .numero_commit_annexe(cle)
                .map_err(|e| erreur_stockage_memoire(e.to_string()))?;
            if actuelle != *attendu {
                return Err(nos_services::erreurs::ErreurService::ConflitService {
                    element: format!("annexe {cle}"),
                });
            }
        }
        let connecteur = ConnecteurNetconf::nouveau();
        let horloge = HorlogeSysteme;
        let mut contexte =
            ContexteTransaction::nouveau(&self.magasin, &connecteur, &self.verrous, self, &horloge)
                .avec_audit(&self.journal_audit)
                .avec_reglages(self.reglages.clone());
        let cle = if std::env::var_os(nos_devices::identifiants::VARIABLE_CLE_MAITRESSE).is_some()
            || std::env::var_os(nos_devices::identifiants::VARIABLE_CLE_MAITRESSE_FICHIER).is_some()
        {
            Some(
                CleMaitresse::depuis_environnement()
                    .map_err(|e| erreur_stockage_memoire(e.to_string()))?,
            )
        } else {
            None
        };
        if let Some(cle) = cle.as_ref() {
            contexte = contexte.avec_cle_maitresse(cle);
        }
        let options = OptionsTransaction {
            persist: Some(plan.jeton.clone()),
            confirme: plan.confirme,
            ..options.clone()
        };
        transaction
            .appliquer(&contexte, plan, &options)
            .await
            .map_err(|e| nos_services::erreurs::ErreurService::Transaction(Box::new(e)))
    }

    async fn ecrire_annexe_seule(
        &self,
        id: nos_txn::suivi::IdTransaction,
        options: &OptionsTransaction,
        annexes: &AnnexesService,
        fraicheur: &FraicheurService,
    ) -> Result<nos_txn::transaction::RapportTransaction, nos_services::erreurs::ErreurService>
    {
        for (cle, attendu) in &fraicheur.annexes {
            let actuelle = self
                .magasin
                .numero_commit_annexe(cle)
                .map_err(|e| erreur_stockage_memoire(e.to_string()))?;
            if actuelle != *attendu {
                return Err(nos_services::erreurs::ErreurService::ConflitService {
                    element: format!("annexe {cle}"),
                });
            }
        }
        let mut transaction = Transaction::nouvelle();
        for annexe in &annexes.ecritures {
            transaction.ecrire_annexe(&annexe.cle, annexe.octets.clone());
        }
        for cle in &annexes.retraits {
            transaction.retirer_annexe(cle);
        }
        let _identifiant_demande = id;
        let plan = self
            .planifier(&transaction, options, annexes)
            .map_err(|e| nos_services::erreurs::ErreurService::Transaction(Box::new(e)))?;
        self.appliquer(&transaction, &plan, options, annexes, fraicheur)
            .await
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Substitut {
    version: u32,
    point_de_service: String,
    regles: Vec<RegleSubstitut>,
}

const LIMITE_FICHIER_SERVICE: u64 = 4 * 1024 * 1024;

fn lire_fichier_service(fichier: &Path, refuser_lien: bool) -> Result<String, String> {
    let metadata = if refuser_lien {
        std::fs::symlink_metadata(fichier)
    } else {
        std::fs::metadata(fichier)
    }
    .map_err(|erreur| format!("{} : lecture impossible : {erreur}", fichier.display()))?;
    if !metadata.file_type().is_file() {
        return Err(format!(
            "{} : un fichier régulier est attendu",
            fichier.display()
        ));
    }
    if refuser_lien && metadata.file_type().is_symlink() {
        return Err(format!(
            "{} : les liens symboliques sont refusés",
            fichier.display()
        ));
    }
    let mut fichier_ouvert = std::fs::File::open(fichier)
        .map_err(|erreur| format!("{} : ouverture impossible : {erreur}", fichier.display()))?;
    let mut octets = Vec::new();
    fichier_ouvert
        .by_ref()
        .take(LIMITE_FICHIER_SERVICE + 1)
        .read_to_end(&mut octets)
        .map_err(|erreur| format!("{} : lecture impossible : {erreur}", fichier.display()))?;
    if octets.len() as u64 > LIMITE_FICHIER_SERVICE {
        return Err(format!(
            "{} : dépasse la limite de lecture",
            fichier.display()
        ));
    }
    String::from_utf8(octets)
        .map_err(|erreur| format!("{} : UTF-8 invalide : {erreur}", fichier.display()))
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RegleSubstitut {
    profil: String,
    template: String,
    equipements: String,
    #[serde(default)]
    variables: HashMap<String, String>,
}

fn charger_services(
    configuration: &Configuration,
    registre: &Arc<RegistreServicePoint>,
    schemas: &Arc<SchemaServices>,
) -> Result<Vec<EtatPaquet>> {
    let mut etats = Vec::new();
    let mut substitut_traite = false;
    if let Some(dossier) = configuration.paquets.as_deref() {
        let metadata = std::fs::metadata(dossier)
            .with_context(|| format!("lecture du dossier de paquets {}", dossier.display()))?;
        if !metadata.is_dir() {
            anyhow::bail!("--paquets doit désigner un dossier : {}", dossier.display());
        }
        std::fs::read_dir(dossier)
            .with_context(|| format!("dossier de paquets illisible : {}", dossier.display()))?;
        match charger_dossier_tolerant(dossier) {
            Ok(resultat) => {
                let source_ncs = SourceModelesNcs::depuis_environnement();
                let mut templates_valides = HashMap::<(String, String), Arc<Template>>::new();
                for paquet in resultat.paquets {
                    let nom = paquet.nom().to_owned();
                    let mut constructeur = ConstructeurContexte::nouveau();
                    if let Ok(Some(source)) = &source_ncs {
                        match source.clone().ajouter_au_constructeur(constructeur) {
                            Ok(avec_ncs) => constructeur = avec_ncs,
                            Err(erreur) => {
                                signaler_paquet(&nom, &erreur.to_string());
                                etats.push(EtatPaquet {
                                    nom,
                                    erreur: Some(erreur.to_string()),
                                });
                                continue;
                            }
                        }
                    }
                    if let Err(erreur) = &source_ncs {
                        signaler_paquet(&nom, &erreur.to_string());
                        etats.push(EtatPaquet {
                            nom,
                            erreur: Some(erreur.to_string()),
                        });
                        continue;
                    }
                    let mut echec = None;
                    for fichier in paquet.modeles_yang() {
                        if let Some(parent) = fichier.parent() {
                            constructeur = constructeur.chemin_recherche(parent);
                        }
                        let contenu = match lire_fichier_service(fichier, true) {
                            Ok(contenu) => contenu,
                            Err(erreur) => {
                                echec = Some(erreur);
                                break;
                            }
                        };
                        let format = match fichier
                            .extension()
                            .and_then(|extension| extension.to_str())
                            .map(str::to_ascii_lowercase)
                            .as_deref()
                        {
                            Some("yang") => nos_yang::contexte::FormatSource::Yang,
                            Some("yin") => nos_yang::contexte::FormatSource::Yin,
                            _ => {
                                echec = Some(format!(
                                    "extension YANG invalide : {}",
                                    fichier.display()
                                ));
                                break;
                            }
                        };
                        let courant =
                            std::mem::replace(&mut constructeur, ConstructeurContexte::nouveau());
                        match courant.ajouter_module_texte(&contenu, format) {
                            Ok(suivant) => constructeur = suivant,
                            Err(erreur) => {
                                echec = Some(erreur.to_string());
                                break;
                            }
                        }
                    }
                    let mut schema_paquet = None;
                    if echec.is_none() && !paquet.modeles_yang().is_empty() {
                        match constructeur.compiler() {
                            Ok(schema) => schema_paquet = Some(Arc::new(schema)),
                            Err(erreur) => echec = Some(erreur.to_string()),
                        }
                    }
                    let mut templates = Vec::new();
                    if echec.is_none() {
                        for entree in paquet.templates() {
                            let contenu = match lire_fichier_service(entree.fichier(), true) {
                                Ok(contenu) => contenu,
                                Err(erreur) => {
                                    echec = Some(format!(
                                        "lecture de {} impossible : {erreur}",
                                        entree.fichier().display()
                                    ));
                                    break;
                                }
                            };
                            match Template::analyser(entree.nom(), &contenu) {
                                Ok(template) => templates.push(template),
                                Err(erreur) => {
                                    echec = Some(erreur.to_string());
                                    break;
                                }
                            }
                        }
                    }
                    if let Some(raison) = echec {
                        signaler_paquet(&nom, &raison);
                        etats.push(EtatPaquet {
                            nom,
                            erreur: Some(raison),
                        });
                        continue;
                    }
                    let temporaire = RegistreServicePoint::nouveau();
                    for template in &templates {
                        if template.servicepoint().is_some()
                            && let Err(erreur) = temporaire.enregistrer_template(template.clone())
                        {
                            echec = Some(erreur.to_string());
                            break;
                        }
                        if let Some(point) = template.servicepoint()
                            && registre.obtenir(point).is_ok()
                        {
                            echec = Some(format!("point de service déjà enregistré : {point}"));
                            break;
                        }
                    }
                    if let Some(raison) = echec {
                        signaler_paquet(&nom, &raison);
                        etats.push(EtatPaquet {
                            nom,
                            erreur: Some(raison),
                        });
                        continue;
                    }
                    for template in templates {
                        let template = Arc::new(template);
                        let template_nom = template.nom().to_owned();
                        templates_valides
                            .insert((nom.clone(), template_nom), Arc::clone(&template));
                        if template.servicepoint().is_none() {
                            continue;
                        }
                        if let Err(erreur) = registre.enregistrer_template((*template).clone()) {
                            let raison = erreur.to_string();
                            echec = Some(raison);
                            break;
                        }
                    }
                    if let Some(raison) = echec {
                        signaler_paquet(&nom, &raison);
                        etats.push(EtatPaquet {
                            nom,
                            erreur: Some(raison),
                        });
                        continue;
                    }
                    if let Some(schema) = schema_paquet {
                        schemas
                            .par_paquet
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .insert(nom.clone(), schema);
                    }
                    etats.push(EtatPaquet { nom, erreur: None });
                }
                for (nom, erreur) in resultat.ecartes {
                    let raison = erreur.to_string();
                    signaler_paquet(&nom, &raison);
                    etats.push(EtatPaquet {
                        nom,
                        erreur: Some(raison),
                    });
                }
                if let Some(fichier) = configuration.substitut.as_deref() {
                    substitut_traite = true;
                    match valider_substitut(fichier) {
                        Ok(substitut) => {
                            let references = substitut
                                .regles
                                .iter()
                                .map(|r| {
                                    let matches = templates_valides
                                        .iter()
                                        .filter(|((_, nom), _)| nom == &r.template)
                                        .map(|((paquet, nom), template)| {
                                            ((paquet.clone(), nom.clone()), Arc::clone(template))
                                        })
                                        .collect::<Vec<_>>();
                                    (r.template.clone(), matches)
                                })
                                .collect::<Vec<_>>();
                            if let Some((nom, _)) = references
                                .iter()
                                .find(|(_, templates)| templates.len() != 1)
                            {
                                let raison = format!("template {nom} absent ou ambigu");
                                eprintln!(
                                    "avertissement : substitut {} : {raison}",
                                    fichier.display()
                                );
                                tracing::warn!(erreur = %raison, "rappel de substitut non enregistré");
                            } else {
                                let templates =
                                    references.into_iter().flat_map(|(_, refs)| refs).collect();
                                let rappel = Arc::new(RappelDepuisSubstitut {
                                    substitut: substitut.clone(),
                                    templates,
                                    schemas: Arc::clone(schemas),
                                });
                                if let Err(erreur) = registre.enregistrer(
                                    &substitut.point_de_service,
                                    Implementation::Rappel(rappel),
                                ) {
                                    let raison = erreur.to_string();
                                    eprintln!(
                                        "avertissement : substitut {} : {raison}",
                                        fichier.display()
                                    );
                                    tracing::warn!(erreur = %raison, "rappel de substitut non enregistré");
                                }
                            }
                        }
                        Err(raison) => {
                            eprintln!("avertissement : substitut {raison}");
                            tracing::warn!(erreur = %raison, "substitut de service ignoré");
                        }
                    }
                }
            }
            Err(erreur) => {
                return Err(anyhow::anyhow!(
                    "dossier de paquets invalide {} : {erreur}",
                    dossier.display()
                ));
            }
        }
    }
    if !substitut_traite && let Some(fichier) = configuration.substitut.as_deref() {
        match valider_substitut(fichier) {
            Err(raison) => {
                eprintln!("avertissement : substitut {raison}");
                tracing::warn!(erreur = %raison, "substitut de service ignoré");
            }
            Ok(substitut) => {
                let raison = format!(
                    "template {} introuvable car aucun paquet n'a été chargé",
                    substitut.regles[0].template
                );
                eprintln!("avertissement : substitut {} : {raison}", fichier.display());
                tracing::warn!(erreur = %raison, "rappel de substitut non enregistré");
            }
        }
    }
    Ok(etats)
}

struct RappelDepuisSubstitut {
    substitut: Substitut,
    templates: HashMap<(String, String), Arc<Template>>,
    schemas: Arc<SchemaServices>,
}

impl RappelService for RappelDepuisSubstitut {
    fn creer(
        &self,
        contexte: &ContexteTemplate<'_>,
    ) -> Result<Effets, nos_services::erreurs::ErreurService> {
        let prefixes = Prefixes::nouveau();
        let chemin = contexte.instance().clone();
        let arbre = contexte.donnees();
        let xpath = ContexteXPath::nouveau(arbre, &chemin);
        let mut effets = Vec::new();
        let fournisseur: Arc<dyn FournisseurSchemasService> = self.schemas.clone();
        let mut equipements_vus = std::collections::BTreeSet::new();
        let mut equipements_correspondants = std::collections::BTreeSet::new();
        for regle in &self.substitut.regles {
            let expression = Expression::analyser(&regle.equipements, &prefixes).map_err(|e| {
                nos_services::erreurs::ErreurService::RappelEchoue {
                    point: self.substitut.point_de_service.clone(),
                    raison: e.to_string(),
                }
            })?;
            let candidats = expression.evaluer_noeuds(&xpath).map_err(|e| {
                nos_services::erreurs::ErreurService::RappelEchoue {
                    point: self.substitut.point_de_service.clone(),
                    raison: e.to_string(),
                }
            })?;
            for candidat in candidats {
                let vue = arbre.obtenir(&candidat);
                let equipement = vue
                    .and_then(|v| v.valeur())
                    .map(|v| v.canonique())
                    .unwrap_or_else(|| {
                        candidat
                            .derniere_etape()
                            .map(|e| e.nom.clone())
                            .unwrap_or_default()
                    });
                equipements_vus.insert(equipement.clone());
                if self.schemas.profil(&equipement).as_deref() == Some(regle.profil.as_str()) {
                    equipements_correspondants.insert(equipement.clone());
                } else {
                    continue;
                }
                let mut contexte_template =
                    ContexteTemplate::nouveau(arbre, chemin.clone(), Arc::clone(&fournisseur))
                        .avec_variable("DEVICE", &equipement);
                for (nom, valeur) in &regle.variables {
                    let expr = Expression::analyser(valeur, &prefixes).map_err(|e| {
                        nos_services::erreurs::ErreurService::RappelEchoue {
                            point: self.substitut.point_de_service.clone(),
                            raison: e.to_string(),
                        }
                    })?;
                    let valeur = expr
                        .evaluer(&xpath)
                        .and_then(|v| v.en_chaine(&xpath))
                        .map_err(|e| nos_services::erreurs::ErreurService::RappelEchoue {
                            point: self.substitut.point_de_service.clone(),
                            raison: e.to_string(),
                        })?;
                    contexte_template = contexte_template.avec_variable(nom, &valeur);
                }
                let template = self
                    .templates
                    .iter()
                    .find(|((_, nom), _)| nom == &regle.template)
                    .map(|(_, template)| template)
                    .ok_or_else(|| nos_services::erreurs::ErreurService::RappelEchoue {
                        point: self.substitut.point_de_service.clone(),
                        raison: format!("template {} introuvable", regle.template),
                    })?;
                let sortie = template.appliquer(&contexte_template).map_err(|e| {
                    nos_services::erreurs::ErreurService::RappelEchoue {
                        point: self.substitut.point_de_service.clone(),
                        raison: e.to_string(),
                    }
                })?;
                effets.extend_from_slice(sortie.effets());
            }
        }
        if let Some(equipement) = equipements_vus
            .difference(&equipements_correspondants)
            .next()
        {
            return Err(nos_services::erreurs::ErreurService::RappelEchoue {
                point: self.substitut.point_de_service.clone(),
                raison: format!("l'équipement {equipement} ne correspond à aucun profil de règle"),
            });
        }
        if effets.is_empty() {
            return Err(nos_services::erreurs::ErreurService::RappelEchoue {
                point: self.substitut.point_de_service.clone(),
                raison: format!(
                    "aucun équipement de profil correspondant ({})",
                    self.substitut
                        .regles
                        .iter()
                        .map(|r| r.profil.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            });
        }
        Ok(Effets::nouveau(effets))
    }
    fn dependances(&self) -> Vec<String> {
        self.substitut
            .regles
            .iter()
            .flat_map(|r| {
                let mut dependances = vec![r.equipements.clone()];
                dependances.extend(r.variables.values().cloned());
                if let Some((_, template)) = self
                    .templates
                    .iter()
                    .find(|((_, nom), _)| nom == &r.template)
                {
                    dependances.extend(template.dependances());
                }
                dependances.into_iter()
            })
            .collect()
    }
}

fn signaler_paquet(nom: &str, raison: &str) {
    let nom_sur = nom
        .chars()
        .flat_map(char::escape_default)
        .collect::<String>();
    eprintln!("avertissement : paquet {nom_sur} : {raison}");
    tracing::warn!(paquet = %nom_sur, erreur = %raison, "paquet écarté au démarrage");
}

fn valider_substitut(fichier: &Path) -> Result<Substitut, String> {
    let contenu = lire_fichier_service(fichier, true)?;
    let substitut: Substitut = yaml_serde::from_str(&contenu)
        .map_err(|erreur| format!("{} : YAML invalide : {erreur}", fichier.display()))?;
    if substitut.version != 1 {
        return Err(format!(
            "{} : version {} refusée (1 attendue)",
            fichier.display(),
            substitut.version
        ));
    }
    if substitut.regles.is_empty() {
        return Err(format!("{} : la liste regles est vide", fichier.display()));
    }
    let prefixes = Prefixes::nouveau();
    for regle in &substitut.regles {
        Expression::analyser(&regle.equipements, &prefixes)
            .map_err(|e| format!("{} : XPath equipements invalide : {e}", fichier.display()))?;
        for expression in regle.variables.values() {
            Expression::analyser(expression, &prefixes)
                .map_err(|e| format!("{} : XPath de variable invalide : {e}", fichier.display()))?;
        }
    }
    let _references = (
        &substitut.point_de_service,
        substitut
            .regles
            .iter()
            .map(|regle| {
                (
                    &regle.profil,
                    &regle.template,
                    &regle.equipements,
                    &regle.variables,
                )
            })
            .collect::<Vec<_>>(),
    );
    Ok(substitut)
}

impl MoteurServices for Serveur {
    fn lister_services(
        &self,
    ) -> impl std::future::Future<Output = Result<ListeServices, ErreurNord>> + Send {
        let resultat = (|| {
            let mut points: Vec<_> = self
                .registre_services
                .points()
                .into_iter()
                .map(|point| nos_north::commandes::PointServiceListe {
                    point,
                    instances: Vec::new(),
                })
                .collect();
            let cles = self
                .magasin
                .cles_annexes("service_donnees/")
                .map_err(|e| ErreurNord::Stockage(Box::new(e)))?;
            for cle in cles {
                if let Some(instance) = cle.strip_prefix("service_donnees/") {
                    let chemin =
                        nos_data::chemin::CheminDonnees::analyser(instance).map_err(|e| {
                            ErreurNord::Usage {
                                message: e.to_string(),
                            }
                        })?;
                    let valeur_cle = cle_instance(&chemin).unwrap_or_else(|| instance.to_owned());
                    let instance_id = IdInstance::depuis_chemin(&chemin);
                    let servicepoint = self.point_instance(&instance_id);
                    if let Some(point) = servicepoint {
                        if let Some(entree) = points.iter_mut().find(|p| p.point == point) {
                            entree.instances.push(valeur_cle.clone());
                        }
                    } else {
                        tracing::warn!(instance = %instance, "point de service non résolu pour une instance persistée");
                    }
                }
            }
            for point in &mut points {
                point.instances.sort();
                point.instances.dedup();
            }
            Ok(ListeServices {
                points,
                paquets: self.paquets.clone(),
            })
        })();
        std::future::ready(resultat)
    }

    async fn calculer_service(
        &self,
        demande: &nos_north::commandes::DemandeService,
        format: nos_services::previsualisation::FormatPrevisualisation,
        meta_donnees: bool,
    ) -> Result<nos_north::commandes::ProjetService, ErreurNord> {
        let (plan, transaction, _schema, _fraicheur, _garde) =
            self.calculer_plan_service(demande).await?;
        let texte = previsualiser(
            &plan,
            transaction.as_ref(),
            format,
            &OptionsPrevisualisation {
                avec_meta_donnees: meta_donnees,
            },
        )
        .map_err(|e| ErreurNord::Service(Box::new(e)))?;
        Ok(nos_north::commandes::ProjetService {
            texte,
            empreinte: transaction.map(|t| t.empreinte),
            vide: plan.est_vide(),
            memoire_modifiee: plan.memoire_modifiee(),
        })
    }

    fn appliquer_service(
        &self,
        demande: &nos_north::commandes::DemandeService,
        empreinte: Option<EmpreintePlan>,
        message: &str,
        auteur: &str,
    ) -> impl std::future::Future<Output = Result<nos_north::commandes::RapportService, ErreurNord>> + Send
    {
        self.appliquer_plan_service(demande, empreinte, message, auteur)
    }

    fn verifier_synchro_service(
        &self,
        point: &str,
        cle: &str,
    ) -> impl std::future::Future<
        Output = Result<nos_services::redeploiement::EtatSynchroService, ErreurNord>,
    > + Send {
        self.verifier_synchro_service_interne(point, cle)
    }

    fn modifications_service(
        &self,
        point: &str,
        cle: &str,
        inverse: bool,
        format: nos_services::previsualisation::FormatModifications,
    ) -> impl std::future::Future<Output = Result<String, ErreurNord>> + Send {
        let resultat = (|| {
            let implementation = self
                .registre_services
                .obtenir(point)
                .map_err(|e| ErreurNord::Service(Box::new(e)))?;
            let _ = implementation;
            let memoire = self
                .memoire_service()
                .map_err(|e| ErreurNord::Service(Box::new(e)))?;
            let instance = trouver_instance_par_cle(&memoire, point, cle, &self.schemas_services)
                .ok_or_else(|| ErreurNord::Usage {
                message: "instance de service inconnue".to_owned(),
            })?;
            let modifications = if inverse {
                memoire.modifications_inverses(&instance)
            } else {
                memoire.modifications(&instance)
            }
            .map_err(|e| ErreurNord::Service(Box::new(e)))?;
            let schemas = SchemasDepuisServeur { serveur: self };
            rendre_modifications(&modifications, format, &schemas)
                .map_err(|e| ErreurNord::Service(Box::new(e)))
        })();
        std::future::ready(resultat)
    }
}

struct SchemasDepuisServeur<'a> {
    serveur: &'a Serveur,
}

fn cle_instance(chemin: &nos_data::chemin::CheminDonnees) -> Option<String> {
    match &chemin.etapes().last()?.predicat {
        nos_data::chemin::Predicat::Cles(cles) => Some(
            cles.iter()
                .map(|(_, valeur)| valeur.as_str())
                .collect::<Vec<_>>()
                .join(","),
        ),
        nos_data::chemin::Predicat::Valeur(valeur) => Some(valeur.clone()),
        nos_data::chemin::Predicat::Aucun => None,
    }
}

fn cle_instance_correspond(chemin: &nos_data::chemin::CheminDonnees, cle: &str) -> bool {
    use nos_data::chemin::Predicat;
    let Some(etape) = chemin.etapes().last() else {
        return false;
    };
    match &etape.predicat {
        Predicat::Cles(cles) => {
            let valeurs: Vec<_> = cle.split(',').collect();
            cles.len() == valeurs.len()
                && cles
                    .iter()
                    .zip(valeurs)
                    .all(|((_, valeur), demandee)| valeur == demandee)
        }
        Predicat::Valeur(valeur) => valeur == cle,
        Predicat::Aucun => false,
    }
}

fn trouver_instance_par_cle(
    memoire: &MemoireService,
    point: &str,
    cle: &str,
    schemas: &SchemaServices,
) -> Option<IdInstance> {
    memoire.instances().into_iter().find(|instance| {
        let Ok(chemin) = instance.chemin() else {
            return false;
        };
        let Some(etape) = chemin.etapes().first() else {
            return false;
        };
        let Some(module) = etape.module.as_deref() else {
            return false;
        };
        let equipements = schemas
            .par_equipement
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let paquets = schemas
            .par_paquet
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let bon_point = equipements.values().chain(paquets.values()).any(|schema| {
            schema
                .noeud(&format!("/{module}:{}", etape.nom))
                .ok()
                .and_then(|noeud| noeud.point_de_service())
                .as_deref()
                == Some(point)
        });
        bon_point && cle_instance_correspond(&chemin, cle)
    })
}

impl FournisseurSchemasService for SchemasDepuisServeur<'_> {
    fn schema(&self, equipement: &str) -> Option<Arc<ContexteYang>> {
        let id = match IdEquipement::nouveau(equipement) {
            Ok(id) => id,
            Err(erreur) => {
                tracing::error!(equipement, erreur = %erreur, "identifiant équipement invalide pour le service");
                return None;
            }
        };
        let (eq, profil) = match self.serveur.equipement_et_profil(&id) {
            Ok(equipement) => equipement,
            Err(erreur) => {
                tracing::error!(equipement, erreur = %erreur, "équipement ou profil absent pour le service");
                return None;
            }
        };
        match self.serveur.obtenir_ou_reconstruire_schema(&eq, profil) {
            Ok(schema) => Some(schema),
            Err(erreur) => {
                tracing::error!(equipement, erreur = %erreur, "construction du schéma équipement impossible");
                None
            }
        }
    }
    fn profil(&self, equipement: &str) -> Option<String> {
        let id = match IdEquipement::nouveau(equipement) {
            Ok(id) => id,
            Err(erreur) => {
                tracing::error!(equipement, erreur = %erreur, "identifiant équipement invalide pour le profil service");
                return None;
            }
        };
        match self.serveur.equipement_et_profil(&id) {
            Ok((eq, _)) => Some(eq.profil),
            Err(erreur) => {
                tracing::error!(equipement, erreur = %erreur, "lecture du profil équipement impossible");
                None
            }
        }
    }
    fn equipements(&self) -> Vec<String> {
        match Inventaire::sur(&self.serveur.magasin).lister() {
            Ok(equipements) => equipements
                .into_iter()
                .map(|eq| eq.id.to_string())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect(),
            Err(erreur) => {
                tracing::error!(erreur = %erreur, "lecture de l'inventaire pour les services impossible");
                Vec::new()
            }
        }
    }
}

impl nos_north::commandes::MoteurUtilisateurs for Serveur {
    fn lister_utilisateurs(
        &self,
    ) -> impl std::future::Future<Output = Result<Vec<String>, ErreurNord>> + Send {
        std::future::ready(
            nos_north::utilisateurs::BaseUtilisateurs::ouvrir(
                &self.donnees.join("utilisateurs.json"),
            )
            .map(|base| base.lister()),
        )
    }

    fn ajouter_utilisateur(
        &self,
        nom: &str,
        mot_de_passe: &str,
    ) -> impl std::future::Future<Output = Result<(), ErreurNord>> + Send {
        let resultat = nos_north::utilisateurs::BaseUtilisateurs::ouvrir(
            &self.donnees.join("utilisateurs.json"),
        )
        .and_then(|mut base| base.creer(nom, mot_de_passe));
        std::future::ready(resultat)
    }

    fn supprimer_utilisateur(
        &self,
        nom: &str,
    ) -> impl std::future::Future<Output = Result<(), ErreurNord>> + Send {
        let resultat = nos_north::utilisateurs::BaseUtilisateurs::ouvrir(
            &self.donnees.join("utilisateurs.json"),
        )
        .and_then(|mut base| base.supprimer(nom));
        std::future::ready(resultat)
    }

    fn changer_mot_de_passe_utilisateur(
        &self,
        nom: &str,
        mot_de_passe: &str,
    ) -> impl std::future::Future<Output = Result<(), ErreurNord>> + Send {
        let resultat = nos_north::utilisateurs::BaseUtilisateurs::ouvrir(
            &self.donnees.join("utilisateurs.json"),
        )
        .and_then(|mut base| base.changer_mot_de_passe(nom, mot_de_passe));
        std::future::ready(resultat)
    }

    fn ajouter_cle_utilisateur(
        &self,
        nom: &str,
        cle_openssh: &str,
    ) -> impl std::future::Future<Output = Result<(), ErreurNord>> + Send {
        let resultat = nos_north::utilisateurs::BaseUtilisateurs::ouvrir(
            &self.donnees.join("utilisateurs.json"),
        )
        .and_then(|mut base| base.ajouter_cle_publique(nom, cle_openssh));
        std::future::ready(resultat)
    }

    fn supprimer_cle_utilisateur(
        &self,
        nom: &str,
        empreinte: &str,
    ) -> impl std::future::Future<Output = Result<(), ErreurNord>> + Send {
        let resultat = nos_north::utilisateurs::BaseUtilisateurs::ouvrir(
            &self.donnees.join("utilisateurs.json"),
        )
        .and_then(|mut base| base.supprimer_cle_publique(nom, empreinte));
        std::future::ready(resultat)
    }

    fn lister_cles_utilisateur(
        &self,
        nom: &str,
    ) -> impl std::future::Future<Output = Result<Vec<String>, ErreurNord>> + Send {
        std::future::ready(
            nos_north::utilisateurs::BaseUtilisateurs::ouvrir(
                &self.donnees.join("utilisateurs.json"),
            )
            .and_then(|base| base.cles_publiques(nom)),
        )
    }
}

impl nos_north::commandes::MoteurPaquets for Serveur {
    fn lister_paquets(
        &self,
    ) -> impl std::future::Future<
        Output = Result<Vec<nos_north::commandes::ResumePaquet>, ErreurNord>,
    > + Send {
        let chargeur = self
            .chargeur_j6
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        std::future::ready(
            chargeur
                .map(|chargeur| {
                    chargeur
                        .etat()
                        .into_iter()
                        .map(|paquet| nos_north::commandes::ResumePaquet {
                            nom: paquet.nom,
                            version: paquet.version,
                            actif: paquet.statut == nos_compat::chargeur::StatutPaquet::Actif,
                            erreur: paquet.erreur.map(|erreur| erreur.to_string()),
                            avertissements: paquet.avertissements,
                            composants: paquet
                                .composants
                                .into_iter()
                                .map(|composant| nos_north::commandes::ResumeComposant {
                                    nom: composant.nom,
                                    genre: composant.genre.etiquette().to_owned(),
                                    classe: composant.classe,
                                    statut: composant.statut.texte().to_owned(),
                                })
                                .collect(),
                        })
                        .collect()
                })
                .ok_or_else(|| ErreurNord::Paquets {
                    raison: "serveur non démarré".to_owned(),
                }),
        )
    }

    fn recharger_paquets(
        &self,
        forcer: bool,
    ) -> impl std::future::Future<Output = Result<nos_north::commandes::RapportPaquets, ErreurNord>> + Send
    {
        let chargeur = self
            .chargeur_j6
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let demon_actif = self
            .pont_j6
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some();
        let instances_par_paquet = if demon_actif {
            self.instances_par_paquet()
                .map_err(|erreur| ErreurNord::Paquets {
                    raison: format!(
                        "lecture des instances de service avant rechargement : {erreur}"
                    ),
                })
        } else {
            Ok(BTreeMap::new())
        };
        async move {
            if !demon_actif {
                return Err(ErreurNord::Paquets {
                    raison: "serveur non démarré".to_owned(),
                });
            }
            let chargeur = chargeur.ok_or_else(|| ErreurNord::Paquets {
                raison: "serveur non démarré".to_owned(),
            })?;
            let instances_par_paquet = instances_par_paquet?;
            let rapport = chargeur
                .recharger(&nos_compat::chargeur::OptionsRechargement {
                    forcer,
                    instances_par_paquet,
                })
                .await
                .map_err(|erreur| ErreurNord::Paquets {
                    raison: erreur.to_string(),
                })?;
            let pont = self
                .pont_j6
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
                .ok_or_else(|| ErreurNord::Paquets {
                    raison: "serveur non démarré".to_owned(),
                })?;
            let vm_modifiees: BTreeSet<String> = rapport
                .vm_a_arreter
                .iter()
                .chain(&rapport.vm_a_relancer)
                .cloned()
                .collect();
            for point in pont
                .points_enregistres()
                .into_iter()
                .filter(|p| vm_modifiees.contains(p.vm.nom()))
            {
                let _ = self.registre_services.retirer_rappel_externe(&point.point);
            }
            for vm in rapport.vm_a_arreter.iter().chain(&rapport.vm_a_relancer) {
                let id = nos_compat::python_pont::IdVm::nouveau(vm);
                pont.arreter_vm(&id)
                    .await
                    .map_err(|erreur| ErreurNord::Paquets {
                        raison: erreur.to_string(),
                    })?;
            }
            let vms_a_lancer: BTreeSet<String> = rapport
                .vm_a_lancer
                .iter()
                .chain(&rapport.vm_a_relancer)
                .cloned()
                .collect();
            for definition in chargeur
                .definitions_vm()
                .into_iter()
                .filter(|d| vms_a_lancer.contains(&d.nom))
            {
                pont.lancer_vm(definition)
                    .await
                    .map_err(|erreur| ErreurNord::Paquets {
                        raison: erreur.to_string(),
                    })?;
            }
            for point in pont.points_enregistres() {
                if vms_a_lancer.contains(point.vm.nom()) {
                    let rappel: Arc<dyn nos_services::servicepoint::RappelServiceExterne> =
                        Arc::new(AdaptateurTraceRappel(pont.rappel_pour(&point.point)));
                    self.registre_services
                        .remplacer_rappel_externe(&point.point, rappel)
                        .map_err(|erreur| ErreurNord::Paquets {
                            raison: erreur.to_string(),
                        })?;
                }
            }
            Ok(nos_north::commandes::RapportPaquets {
                resultats: rapport
                    .resultats
                    .into_iter()
                    .map(|r| nos_north::commandes::ResultatRechargementPaquet {
                        nom: r.nom,
                        ok: r.ok,
                        erreur: r.erreur.map(|erreur| erreur.to_string()),
                    })
                    .collect(),
                ajoutes: u32::try_from(rapport.ajoutes.len()).unwrap_or(u32::MAX),
                retires: u32::try_from(rapport.retires.len()).unwrap_or(u32::MAX),
                modifies: u32::try_from(rapport.modifies.len()).unwrap_or(u32::MAX),
                avertissements: rapport.avertissements,
            })
        }
    }

    fn etat_vms(
        &self,
    ) -> impl std::future::Future<Output = Result<Vec<nos_north::commandes::ResumeVm>, ErreurNord>> + Send
    {
        let pont = self
            .pont_j6
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        std::future::ready(
            pont.map(|pont| {
                pont.etat_vms()
                    .into_iter()
                    .map(|vm| nos_north::commandes::ResumeVm {
                        nom: vm.id.nom().to_owned(),
                        statut: vm.statut.texte().to_owned(),
                        relances: vm.relances,
                        paquets: vm.paquets,
                        derniere_erreur: vm
                            .derniere_erreur
                            .map(|e| format!("{} ({})", e.classe, e.message)),
                        composants: vm
                            .composants
                            .into_iter()
                            .map(|c| nos_north::commandes::ResumeComposantVm {
                                paquet: c.paquet,
                                classe: c.classe,
                                statut: c.statut.texte().to_owned(),
                            })
                            .collect(),
                    })
                    .collect()
            })
            .ok_or_else(|| ErreurNord::Paquets {
                raison: "serveur non démarré".to_owned(),
            }),
        )
    }
}

fn ecrire_atomique(chemin: &Path, octets: &[u8]) {
    static COMPTEUR_TMP: AtomicU64 = AtomicU64::new(0);
    let n = COMPTEUR_TMP.fetch_add(1, Ordering::Relaxed);
    let nom_tmp = match chemin.file_name().and_then(|s| s.to_str()) {
        Some(nom) => format!(".{nom}.{}.{n}.tmp", std::process::id()),
        None => format!(".schema.{}.{n}.tmp", std::process::id()),
    };
    let chemin_tmp = chemin.with_file_name(nom_tmp);
    if let Err(e) = std::fs::write(&chemin_tmp, octets) {
        tracing::warn!(
            chemin = %chemin_tmp.display(),
            erreur = %e,
            "échec de l'écriture temporaire de la bibliothèque de schémas"
        );
        return;
    }
    if let Err(e) = std::fs::rename(&chemin_tmp, chemin) {
        tracing::warn!(
            source = %chemin_tmp.display(),
            cible = %chemin.display(),
            erreur = %e,
            "échec du renommage atomique de la bibliothèque de schémas"
        );
        if let Err(err_suppr) = std::fs::remove_file(&chemin_tmp) {
            tracing::warn!(
                chemin = %chemin_tmp.display(),
                erreur = %err_suppr,
                "échec du nettoyage du fichier temporaire de schéma"
            );
        }
    }
}

fn encoder_schema_equipement(capacites: &[String], xml: &str) -> String {
    let mut out = String::from("<!--nos-capacites-v1\n");
    for cap in capacites {
        for octet in cap.as_bytes() {
            if write!(&mut out, "{octet:02x}").is_err() {
                break;
            }
        }
        out.push('\n');
    }
    out.push_str("-->\n");
    out.push_str(xml);
    out
}

fn decoder_schema_equipement(octets: &[u8]) -> Option<(Vec<String>, &[u8])> {
    let texte = std::str::from_utf8(octets).ok()?;
    let reste = texte.strip_prefix("<!--nos-capacites-v1\n")?;
    let (entete, xml) = reste.split_once("-->\n")?;
    let mut capacites = Vec::new();
    for ligne in entete.lines() {
        if !ligne.len().is_multiple_of(2) {
            return None;
        }
        let mut octets_cap = Vec::with_capacity(ligne.len() / 2);
        for i in (0..ligne.len()).step_by(2) {
            let b = u8::from_str_radix(&ligne[i..i + 2], 16).ok()?;
            octets_cap.push(b);
        }
        let cap = String::from_utf8(octets_cap).ok()?;
        capacites.push(cap);
    }
    Some((capacites, xml.as_bytes()))
}

impl FournisseurSchemas for Serveur {
    fn schema(&self, empreinte: EmpreinteSchema) -> Option<Arc<ContexteYang>> {
        self.schema_pour_commit(&empreinte)
    }
}

impl Moteur for Serveur {
    fn auteur_par_defaut(&self) -> String {
        std::env::var("USER")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "inconnu".to_owned())
    }

    fn lister_equipements(
        &self,
    ) -> impl std::future::Future<Output = Result<Vec<Equipement>, ErreurNord>> + Send {
        std::future::ready(
            Inventaire::sur(&self.magasin)
                .lister()
                .map_err(|e| ErreurNord::Equipement(Box::new(e))),
        )
    }

    fn ajouter_equipement(
        &self,
        equipement: Equipement,
        auteur: &str,
    ) -> impl std::future::Future<Output = Result<NumeroCommit, ErreurNord>> + Send {
        let profils: Vec<String> = self.profils.noms().into_iter().map(str::to_owned).collect();
        std::future::ready(
            Inventaire::sur(&self.magasin)
                .ajouter(equipement, &profils, auteur, maintenant())
                .map_err(|e| ErreurNord::Equipement(Box::new(e))),
        )
    }

    fn retirer_equipement(
        &self,
        id: &IdEquipement,
        auteur: &str,
    ) -> impl std::future::Future<Output = Result<NumeroCommit, ErreurNord>> + Send {
        let resultat = Inventaire::sur(&self.magasin)
            .retirer(id, auteur, maintenant())
            .map_err(|e| ErreurNord::Equipement(Box::new(e)));
        if resultat.is_ok() {
            self.verrou_schemas().par_equipement.remove(id);
            let chemin = self.chemin_schema_equipement(id);
            if let Err(e) = std::fs::remove_file(&chemin)
                && e.kind() != std::io::ErrorKind::NotFound
            {
                tracing::warn!(
                    equipement = %id,
                    chemin = %chemin.display(),
                    erreur = %e,
                    "échec de la suppression de la bibliothèque de schémas de l'équipement retiré"
                );
            }
        }
        std::future::ready(resultat)
    }

    fn charger_modeles(
        &self,
        id: &IdEquipement,
        auteur: &str,
    ) -> impl std::future::Future<Output = Result<Arc<ContexteYang>, ErreurNord>> + Send {
        self.charger_modeles_interne(id, auteur)
    }

    fn modeles(
        &self,
        id: &IdEquipement,
    ) -> impl std::future::Future<Output = Result<Arc<ContexteYang>, ErreurNord>> + Send {
        let res = self
            .equipement_et_profil(id)
            .and_then(|(eq, profil)| self.obtenir_ou_reconstruire_schema(&eq, profil))
            .map_err(ErreurNord::Equipement);
        std::future::ready(res)
    }

    fn synchroniser_depuis(
        &self,
        id: &IdEquipement,
        auteur: &str,
    ) -> impl std::future::Future<Output = Result<RapportSynchro, ErreurNord>> + Send {
        self.synchroniser_depuis_interne(id, auteur)
    }

    fn cloturer_transactions(
        &self,
        id: &IdEquipement,
        auteur: &str,
        raison: &str,
    ) -> impl std::future::Future<Output = Result<Vec<NumeroCommit>, ErreurNord>> + Send {
        let res = nos_txn::suivi::cloturer_transactions_inachevees(
            &self.magasin,
            id,
            auteur,
            maintenant(),
            raison,
        )
        .map(|commits| {
            // `synchroniser_depuis` a déjà appelé `cloturer_transactions_inachevees` (opération
            // idempotente) et enregistré les commits clos dans `clotures_recentes`. Lorsque
            // `Commande::SyncFrom` rappelle `cloturer_transactions` avec la raison `"sync-from <id>"`,
            // ce second appel ne trouve plus rien à clore (`commits.is_empty()`) et on lui restitue
            // `clotures_recentes` afin que la sortie CLI annonce les transactions closes.
            let recentes = self.verrou_schemas().clotures_recentes.remove(id);
            if commits.is_empty() && raison.starts_with("sync-from ") {
                recentes.unwrap_or_default()
            } else {
                commits
            }
        })
        .map_err(|e| ErreurNord::Transaction(Box::new(e)));
        std::future::ready(res)
    }

    fn transactions_a_resoudre(
        &self,
        id: &IdEquipement,
    ) -> impl std::future::Future<Output = Result<Vec<TransactionInachevee>, ErreurNord>> + Send
    {
        std::future::ready(
            nos_txn::suivi::transactions_inachevees(&self.magasin, Some(id))
                .map_err(|e| ErreurNord::Transaction(Box::new(e))),
        )
    }

    fn verifier_ecarts(
        &self,
        id: &IdEquipement,
    ) -> impl std::future::Future<Output = Result<RapportEcarts, ErreurNord>> + Send {
        self.verifier_ecarts_interne(id)
    }

    fn lire_config(
        &self,
        id: &IdEquipement,
        version: Option<NumeroCommit>,
    ) -> impl std::future::Future<Output = Result<Option<ArbreDonnees>, ErreurNord>> + Send {
        std::future::ready(self.lire_config_interne(id, version))
    }

    fn calculer_plan(
        &self,
        id: &IdEquipement,
        cible: CibleModification,
    ) -> impl std::future::Future<Output = Result<Plan, ErreurNord>> + Send {
        std::future::ready(self.calculer_plan_interne(id, cible))
    }

    fn appliquer_plan(
        &self,
        plan: &Plan,
        empreinte: Option<EmpreintePlan>,
        message: &str,
        auteur: &str,
    ) -> impl std::future::Future<Output = Result<RapportApplication, ErreurNord>> + Send {
        self.appliquer_plan_interne(plan, empreinte, message, auteur)
    }

    fn journal(
        &self,
        equipement: Option<&IdEquipement>,
    ) -> impl std::future::Future<Output = Result<Vec<ResumeCommit>, ErreurNord>> + Send {
        std::future::ready(
            self.magasin
                .journal(&FiltreJournal {
                    equipement: equipement.cloned(),
                    ..FiltreJournal::default()
                })
                .map_err(|e| ErreurNord::Stockage(Box::new(e))),
        )
    }

    fn detail_commit(
        &self,
        numero: NumeroCommit,
    ) -> impl std::future::Future<Output = Result<Option<DetailCommit>, ErreurNord>> + Send {
        std::future::ready(
            self.magasin
                .detail_commit(numero, self)
                .map_err(|e| ErreurNord::Stockage(Box::new(e))),
        )
    }
}

impl FournisseurEquipement for Serveur {
    fn schema(
        &self,
        equipement: &Equipement,
    ) -> Result<Arc<ContexteYang>, nos_txn::erreurs::ErreurTxn> {
        let profil = self.profils.obtenir(&equipement.profil).ok_or_else(|| {
            nos_txn::erreurs::ErreurTxn::Equipement(Box::new(ErreurEquipement::ProfilInconnu {
                profil: equipement.profil.clone(),
                connus: self.profils.noms().into_iter().map(str::to_owned).collect(),
            }))
        })?;
        self.obtenir_ou_reconstruire_schema(equipement, profil)
            .map_err(nos_txn::erreurs::ErreurTxn::Equipement)
    }

    fn reglages(
        &self,
        equipement: &Equipement,
    ) -> Result<nos_connect::profil::ReglagesEffectifs, nos_txn::erreurs::ErreurTxn> {
        let profil = self.profils.obtenir(&equipement.profil).ok_or_else(|| {
            nos_txn::erreurs::ErreurTxn::Equipement(Box::new(ErreurEquipement::ProfilInconnu {
                profil: equipement.profil.clone(),
                connus: self.profils.noms().into_iter().map(str::to_owned).collect(),
            }))
        })?;
        equipement
            .reglages_hors_ligne(profil)
            .map_err(|e| nos_txn::erreurs::ErreurTxn::Equipement(Box::new(e)))
    }
}

impl VerificateurRetour for Serveur {
    fn verifier_fraicheur(
        &self,
        retours: &[CibleRetour],
    ) -> Result<Vec<CibleRetour>, nos_txn::erreurs::ErreurTxn> {
        if retours.is_empty() {
            return Ok(Vec::new());
        }
        let preparation = self
            .retour_prepare
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let Some(preparation) = preparation else {
            let Some(retour) = retours.first() else {
                return Ok(Vec::new());
            };
            return Err(nos_txn::erreurs::ErreurTxn::ConflitTransaction {
                equipement: retour.equipement.clone(),
                base: retour.base,
                actuelle: None,
                branches: Vec::new(),
            });
        };
        preparation
            .verifier_fraicheur(&self.magasin, self)
            .map(|cibles| {
                cibles
                    .into_iter()
                    .map(|c| CibleRetour {
                        equipement: c.equipement,
                        base: c.base,
                        cible: c.cible,
                    })
                    .collect()
            })
            .map_err(nos_txn::erreurs::ErreurTxn::Stockage)
    }
}

impl MoteurTransactions for Serveur {
    async fn planifier_transaction(
        &self,
        cibles: Vec<(IdEquipement, CibleModification)>,
        confirme: Option<std::time::Duration>,
        persist: Option<String>,
    ) -> Result<nos_txn::transaction::PlanTransaction, ErreurNord> {
        let debut = std::time::Instant::now();
        let connecteur = ConnecteurNetconf::nouveau();
        let horloge = HorlogeSysteme;
        let mut contexte =
            ContexteTransaction::nouveau(&self.magasin, &connecteur, &self.verrous, self, &horloge)
                .avec_audit(&self.journal_audit)
                .avec_reglages(self.reglages.clone());
        let cle = cle_maitresse_optionnelle()?;
        if let Some(cle) = cle.as_ref() {
            contexte = contexte.avec_cle_maitresse(cle);
        }
        let mut transaction = Transaction::nouvelle();
        for (id, cible) in cibles {
            transaction
                .modifier(id, cible)
                .map_err(|e| ErreurNord::Transaction(Box::new(e)))?;
        }
        let options = OptionsTransaction {
            confirme,
            persist,
            ..OptionsTransaction::nouvelles("nos-server", "")
        };
        let resultat_plan = transaction.planifier(&contexte, &options);
        crate::observabilite::observer_etape_j2(debut.elapsed());
        let plan = resultat_plan.map_err(|e| ErreurNord::Transaction(Box::new(e)))?;
        self.transactions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(plan.id, transaction);
        Ok(plan)
    }

    async fn appliquer_transaction(
        &self,
        plan: &nos_txn::transaction::PlanTransaction,
        empreinte: Option<EmpreintePlan>,
        message: &str,
        auteur: &str,
    ) -> Result<nos_txn::transaction::RapportTransaction, ErreurNord> {
        let debut = std::time::Instant::now();
        let connecteur = ConnecteurNetconf::nouveau();
        let horloge = HorlogeSysteme;
        let mut contexte =
            ContexteTransaction::nouveau(&self.magasin, &connecteur, &self.verrous, self, &horloge)
                .avec_audit(&self.journal_audit)
                .avec_reglages(self.reglages.clone())
                .avec_verificateur_retour(self);
        let cle = cle_maitresse_optionnelle()?;
        if let Some(cle) = cle.as_ref() {
            contexte = contexte.avec_cle_maitresse(cle);
        }
        let options = OptionsTransaction {
            auteur: auteur.to_owned(),
            message: message.to_owned(),
            empreinte_attendue: empreinte,
            confirme: plan.confirme,
            persist: Some(plan.jeton.clone()),
        };
        let transaction = self
            .transactions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&plan.id)
            .ok_or_else(|| ErreurNord::Usage {
                message: "le plan de transaction n'appartient pas à cette invocation du serveur"
                    .to_owned(),
            })?;
        let resultat = transaction
            .appliquer(&contexte, plan, &options)
            .await
            .map_err(|e| ErreurNord::Transaction(Box::new(e)));
        crate::observabilite::observer_etape_j2(debut.elapsed());
        resultat
    }

    async fn confirmer_transaction(
        &self,
        id: Option<nos_txn::suivi::IdTransaction>,
        persist_id: Option<&str>,
        message: Option<&str>,
        auteur: &str,
    ) -> Result<RapportConfirmation, ErreurNord> {
        let connecteur = ConnecteurNetconf::nouveau();
        let horloge = HorlogeSysteme;
        let mut ctx =
            ContexteTransaction::nouveau(&self.magasin, &connecteur, &self.verrous, self, &horloge)
                .avec_audit(&self.journal_audit)
                .avec_reglages(self.reglages.clone());
        let cle = cle_maitresse_optionnelle()?;
        if let Some(cle) = cle.as_ref() {
            ctx = ctx.avec_cle_maitresse(cle);
        }
        let identifiant = self
            .etat_transactions()
            .await?
            .into_iter()
            .find(|etat| persist_id.is_none_or(|jeton| etat.marque.jeton == jeton))
            .map(|etat| etat.marque.id);
        let texte_message =
            identifiant.map(|id| format!("{} [transaction {id}]", message.unwrap_or("confirmer")));
        let mut options = OptionsConfirmation::nouvelles(auteur);
        options.persist_id = persist_id.map(str::to_owned);
        options.message = texte_message;
        nos_txn::confirme::confirmer(&ctx, id, &options)
            .await
            .map_err(|e| ErreurNord::Transaction(Box::new(e)))
    }

    async fn annuler_transaction(
        &self,
        id: Option<nos_txn::suivi::IdTransaction>,
        persist_id: Option<&str>,
        auteur: &str,
    ) -> Result<RapportConfirmation, ErreurNord> {
        self.annuler_transaction_avec_message(id, persist_id, "annuler confirmation", auteur)
            .await
    }
    fn etat_transactions(
        &self,
    ) -> impl std::future::Future<
        Output = Result<Vec<nos_txn::confirme::ConfirmationEnCours>, ErreurNord>,
    > + Send {
        std::future::ready(
            nos_txn::confirme::etat_confirmations(
                &self.magasin,
                Horodatage(HorlogeSysteme.maintenant().0),
            )
            .map_err(|e| ErreurNord::Transaction(Box::new(e))),
        )
    }

    async fn reprendre_transactions(
        &self,
        auteur: &str,
        ecraser: bool,
    ) -> Result<nos_txn::transaction::RapportReprise, ErreurNord> {
        let connecteur = ConnecteurNetconf::nouveau();
        let horloge = HorlogeSysteme;
        let mut ctx =
            ContexteTransaction::nouveau(&self.magasin, &connecteur, &self.verrous, self, &horloge)
                .avec_audit(&self.journal_audit)
                .avec_reglages(self.reglages.clone())
                .avec_verificateur_retour(self);
        let cle = cle_maitresse_optionnelle()?;
        if let Some(cle) = cle.as_ref() {
            ctx = ctx.avec_cle_maitresse(cle);
        }
        nos_txn::transaction::reprendre_transactions(&ctx, auteur, ecraser)
            .await
            .map_err(|e| ErreurNord::Transaction(Box::new(e)))
    }

    fn modifier_equipement(
        &self,
        id: &IdEquipement,
        modification: nos_devices::inventaire::ModificationEquipement,
        auteur: &str,
    ) -> impl std::future::Future<Output = Result<Option<NumeroCommit>, ErreurNord>> + Send {
        let profils = self
            .profils
            .noms()
            .into_iter()
            .map(str::to_owned)
            .collect::<Vec<_>>();
        std::future::ready(
            Inventaire::sur(&self.magasin)
                .modifier(id, modification, &profils, auteur, maintenant())
                .map_err(|e| ErreurNord::Equipement(Box::new(e))),
        )
    }

    async fn enregistrer_identifiants(
        &self,
        id: &IdEquipement,
        var_utilisateur: &str,
        var_mot_de_passe: &str,
        auteur: &str,
    ) -> Result<NumeroCommit, ErreurNord> {
        let utilisateur = std::env::var(var_utilisateur)
            .ok()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ErreurNord::Equipement(Box::new(ErreurEquipement::IdentifiantsAbsents {
                    equipement: id.clone(),
                    variable: var_utilisateur.to_owned(),
                }))
            })?;
        let mot_de_passe = std::env::var(var_mot_de_passe)
            .ok()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ErreurNord::Equipement(Box::new(ErreurEquipement::IdentifiantsAbsents {
                    equipement: id.clone(),
                    variable: var_mot_de_passe.to_owned(),
                }))
            })?;
        let cle = CleMaitresse::depuis_environnement()
            .map_err(|e| ErreurNord::Equipement(Box::new(e)))?;
        let chiffres = nos_devices::identifiants::chiffrer(&utilisateur, &mot_de_passe, &cle, id)
            .map_err(|e| ErreurNord::Equipement(Box::new(e)))?;
        let modif = nos_devices::inventaire::ModificationEquipement {
            identifiants: Some(nos_devices::inventaire::SourceIdentifiants::Chiffres(
                chiffres,
            )),
            ..Default::default()
        };
        Inventaire::sur(&self.magasin)
            .modifier(
                id,
                modif,
                &self
                    .profils
                    .noms()
                    .into_iter()
                    .map(str::to_owned)
                    .collect::<Vec<_>>(),
                auteur,
                maintenant(),
            )
            .map_err(|e| ErreurNord::Equipement(Box::new(e)))?
            .ok_or_else(|| ErreurNord::Usage {
                message: "l'enregistrement des identifiants n'a créé aucun commit".to_owned(),
            })
    }

    fn lire_config_a(
        &self,
        id: &IdEquipement,
        instant: Horodatage,
    ) -> impl std::future::Future<Output = Result<Option<ArbreDonnees>, ErreurNord>> + Send {
        let res = self
            .equipement_et_profil(id)
            .map_err(ErreurNord::Equipement)
            .and_then(|(eq, profil)| {
                self.obtenir_ou_reconstruire_schema(&eq, profil)
                    .map_err(ErreurNord::Equipement)
                    .and_then(|schema| {
                        self.magasin
                            .lire_version_a(id, instant, &schema)
                            .map_err(|e| ErreurNord::Stockage(Box::new(e)))
                    })
            });
        std::future::ready(res)
    }

    fn journal_filtre(
        &self,
        filtre: &FiltreHistorique,
    ) -> impl std::future::Future<Output = Result<Vec<ResumeCommit>, ErreurNord>> + Send {
        let f = FiltreTemps {
            depuis: filtre.depuis,
            jusqu_a: filtre.jusqu_a,
            equipement: filtre.equipement.clone(),
            auteur: filtre.auteur.clone(),
            limite: filtre.limite,
            ..Default::default()
        };
        std::future::ready(
            self.magasin
                .versions_entre(&f)
                .map_err(|e| ErreurNord::Stockage(Box::new(e))),
        )
    }

    fn historique_du_chemin(
        &self,
        filtre: &FiltreHistorique,
    ) -> impl std::future::Future<
        Output = Result<Vec<nos_north::commandes::LigneChemin>, ErreurNord>,
    > + Send {
        let resultat = match (filtre.equipement.as_ref(), filtre.chemin.as_ref()) {
            (Some(id), Some(chemin)) => self
                .magasin
                .historique_chemin(
                    id,
                    chemin,
                    &FiltreTemps {
                        depuis: filtre.depuis,
                        jusqu_a: filtre.jusqu_a,
                        auteur: filtre.auteur.clone(),
                        limite: filtre.limite,
                        ..Default::default()
                    },
                    self,
                )
                .map(|lignes| {
                    lignes
                        .into_iter()
                        .map(|l| LigneChemin {
                            commit: l.commit,
                            nature: match l.nature {
                                nos_store::historique::NatureChangement::Creation => {
                                    NatureChangement::Creation
                                }
                                nos_store::historique::NatureChangement::Modification => {
                                    NatureChangement::Modification
                                }
                                nos_store::historique::NatureChangement::Suppression => {
                                    NatureChangement::Suppression
                                }
                            },
                        })
                        .collect()
                })
                .map_err(|e| ErreurNord::Stockage(Box::new(e))),
            _ => Err(ErreurNord::Usage {
                message: "historique --chemin exige --equipement et --chemin".to_owned(),
            }),
        };
        std::future::ready(resultat)
    }

    fn preparer_retour(
        &self,
        cible: NumeroCommit,
        equipements: &[IdEquipement],
    ) -> impl std::future::Future<Output = Result<nos_north::commandes::RetourPrepare, ErreurNord>> + Send
    {
        let portee = if equipements.is_empty() {
            nos_store::retour::PorteeRetour::Tout
        } else {
            nos_store::retour::PorteeRetour::Equipements(equipements.to_vec())
        };
        let resultat = self
            .magasin
            .preparer_retour(cible, &portee, self)
            .map(|p| {
                *self
                    .retour_prepare
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = Some(p.clone());
                nos_north::commandes::RetourPrepare {
                    cible: p.commit_cible,
                    blocs: p
                        .equipements
                        .into_iter()
                        .map(|e| CibleRetour {
                            equipement: e.equipement,
                            base: e.version_actuelle,
                            cible: e.cible,
                        })
                        .collect(),
                    ignores: p
                        .ignores
                        .into_iter()
                        .map(|i| {
                            (
                                i.equipement,
                                match i.raison {
                                    nos_store::retour::RaisonIgnore::SansConfigALaCible => {
                                        "aucune configuration à la version visée".to_owned()
                                    }
                                    nos_store::retour::RaisonIgnore::RetireDepuis => {
                                        "équipement retiré depuis".to_owned()
                                    }
                                },
                            )
                        })
                        .collect(),
                }
            })
            .map_err(|e| ErreurNord::Stockage(Box::new(e)));
        std::future::ready(resultat)
    }
}

/// Horodatage Unix en millisecondes pour les écritures du magasin.
///
/// Entrée : aucune (lit l'horloge système).
/// Sortie : [`Horodatage`] en millisecondes depuis l'époque Unix.
///
/// ```
/// use nos_server::assemblage::maintenant;
///
/// assert!(maintenant().0 > 0);
/// ```
pub fn maintenant() -> Horodatage {
    let millis = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis().min(u64::MAX as u128) as u64)
        .unwrap_or(0);
    Horodatage(millis)
}

impl Serveur {
    /// Attache le chargeur J6 et son superviseur Python à ce serveur.
    pub fn attacher_j6(
        &self,
        chargeur: Arc<nos_compat::chargeur::Chargeur>,
        pont: Arc<nos_compat::python_pont::PontPython>,
    ) {
        *self
            .chargeur_j6
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(chargeur);
        *self.pont_j6.lock().unwrap_or_else(PoisonError::into_inner) = Some(pont);
    }

    async fn annuler_transaction_avec_message(
        &self,
        id: Option<nos_txn::suivi::IdTransaction>,
        persist_id: Option<&str>,
        message: &str,
        auteur: &str,
    ) -> Result<RapportConfirmation, ErreurNord> {
        let connecteur = ConnecteurNetconf::nouveau();
        let horloge = HorlogeSysteme;
        let mut ctx =
            ContexteTransaction::nouveau(&self.magasin, &connecteur, &self.verrous, self, &horloge)
                .avec_audit(&self.journal_audit)
                .avec_reglages(self.reglages.clone());
        let cle = cle_maitresse_optionnelle()?;
        if let Some(cle) = cle.as_ref() {
            ctx = ctx.avec_cle_maitresse(cle);
        }
        let identifiant = self
            .etat_transactions()
            .await?
            .into_iter()
            .find(|etat| {
                id.is_some_and(|id| etat.marque.id == id)
                    || persist_id.is_some_and(|jeton| etat.marque.jeton == jeton)
            })
            .map(|etat| etat.marque.id);
        let texte_message = identifiant.map(|id| format!("{message} [transaction {id}]"));
        let mut options = OptionsConfirmation::nouvelles(auteur);
        options.persist_id = persist_id.map(str::to_owned);
        options.message = texte_message;
        nos_txn::confirme::annuler(&ctx, id, &options)
            .await
            .map_err(|e| ErreurNord::Transaction(Box::new(e)))
    }
}

/// Vérifie que la première partie d'une requête de contrôle appartient aux familles J8 permises.
pub fn famille_controle_permise(arguments: &[String]) -> bool {
    matches!(
        arguments.first().map(String::as_str),
        Some("grappe" | "mise-a-jour" | "file" | "aide")
    )
}

/// Refuse une écriture si le nœud Raft local n'est pas meneur.
pub fn refuser_si_suiveur(noeud: Option<&crate::cluster::NoeudGrappe>) -> Result<(), ErreurNord> {
    let Some(noeud) = noeud else {
        return Ok(());
    };
    adapter_resultat_garde_grappe(noeud.refuser_si_suiveur())
}

fn adapter_resultat_garde_grappe(
    resultat: Result<(), crate::cluster::ErreurCluster>,
) -> Result<(), ErreurNord> {
    match resultat {
        Ok(()) => Ok(()),
        Err(crate::cluster::ErreurCluster::PasMeneur { meneur_connu }) => {
            let meneur = meneur_connu.unwrap_or_else(|| "inconnu".to_owned());
            Err(ErreurNord::Protocole {
                type_erreur: nos_north::erreurs::TypeErreur::Application,
                etiquette: nos_north::erreurs::EtiquetteErreur::OperationFailed,
                chemin: None,
                message: format!("opération impossible, ressource indisponible; meneur : {meneur}"),
                app_tag: Some("pas-meneur".to_owned()),
                info: vec![("meneur".to_owned(), meneur)],
            })
        }
        Err(crate::cluster::ErreurCluster::Stockage(erreur)) => {
            Err(ErreurNord::Stockage(Box::new(erreur)))
        }
        Err(_) => Err(ErreurNord::Protocole {
            type_erreur: nos_north::erreurs::TypeErreur::Application,
            etiquette: nos_north::erreurs::EtiquetteErreur::OperationFailed,
            chemin: None,
            message: "opération impossible, quorum de grappe indisponible".to_owned(),
            app_tag: Some("pas-meneur".to_owned()),
            info: Vec::new(),
        }),
    }
}

/// Lie une socket Unix de contrôle avec un dossier privé et des droits limités à l'utilisateur.
#[cfg(unix)]
pub fn ouvrir_socket_controle(chemin: &Path) -> Result<tokio::net::UnixListener> {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    let parent = chemin
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    std::fs::create_dir_all(parent)
        .with_context(|| format!("création du dossier de contrôle {}", parent.display()))?;
    std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))
        .with_context(|| format!("protection du dossier de contrôle {}", parent.display()))?;
    match std::fs::symlink_metadata(chemin) {
        Ok(meta) if meta.file_type().is_socket() => std::fs::remove_file(chemin)
            .with_context(|| format!("retrait de l'ancienne socket {}", chemin.display()))?,
        Ok(_) => anyhow::bail!("le chemin de contrôle existe et n'est pas une socket"),
        Err(erreur) if erreur.kind() == std::io::ErrorKind::NotFound => {}
        Err(erreur) => {
            return Err(erreur).with_context(|| format!("inspection de {}", chemin.display()));
        }
    }
    let listener = tokio::net::UnixListener::bind(chemin)
        .with_context(|| format!("création de la socket de contrôle {}", chemin.display()))?;
    std::fs::set_permissions(chemin, std::fs::Permissions::from_mode(0o600))
        .with_context(|| format!("protection de la socket de contrôle {}", chemin.display()))?;
    Ok(listener)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assemblage_points_d_ecriture_gardes_par_le_noeud() {
        let resultat =
            adapter_resultat_garde_grappe(Err(crate::cluster::ErreurCluster::PasMeneur {
                meneur_connu: Some("127.0.0.1:4571".to_owned()),
            }));
        assert!(
            matches!(resultat, Err(ErreurNord::Protocole { ref app_tag, ref info, .. })
            if app_tag.as_deref() == Some("pas-meneur") && info.iter().any(|(cle, valeur)| cle == "meneur" && valeur == "127.0.0.1:4571"))
        );
    }

    #[tokio::test]
    async fn assemblage_demarrage_sans_connexion_equipement() {
        let dossier = dossier_test("demarrage-paresseux-j8");
        let configuration = Configuration {
            donnees: dossier.join("data"),
            cache_schemas: dossier.join("cache"),
            profils: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../profils"),
            ..Configuration::default()
        };
        let serveur = Serveur::ouvrir(&configuration).expect("serveur initialisé sans connecteur");
        let equipements = serveur
            .lister_equipements()
            .await
            .expect("inventaire local lu");
        assert!(equipements.is_empty());
        drop(serveur);
        let _ = std::fs::remove_dir_all(dossier);
    }

    #[tokio::test]
    async fn socket_controle_droits_0600_et_familles_permises() {
        use std::os::unix::fs::PermissionsExt;
        let dossier = std::env::temp_dir().join(format!("nos-controle-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dossier);
        let chemin = dossier.join("controle.sock");
        let listener = ouvrir_socket_controle(&chemin).expect("socket privée ouverte");
        assert_eq!(
            std::fs::metadata(&chemin)
                .expect("métadonnées")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(&dossier)
                .expect("dossier")
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert!(famille_controle_permise(&[
            "grappe".to_owned(),
            "statut".to_owned()
        ]));
        assert!(famille_controle_permise(&["file".to_owned()]));
        assert!(!famille_controle_permise(&["transaction".to_owned()]));
        drop(listener);
        let _ = std::fs::remove_dir_all(dossier);
    }
    use nos_north::commandes::{CodeSortie, executer, executer_j2};
    use nos_store::moteur::NouveauCommit;
    use nos_testkit::sim_netconf::{Authentification, ConfigSimulateur, ModuleYang, Simulateur};
    use nos_testkit::sim_store::{Datastore, NoeudXml};
    use nos_txn::plan::EmpreintePlan;
    use nos_txn::suivi::{IdTransaction, message_debut};
    use std::path::PathBuf;

    const MODULE_NOKIA_CONF: &str = r#"module nokia-conf {
        yang-version 1.1;
        namespace "urn:nokia.com:sros:ns:yang:sr:conf";
        prefix conf;
        revision 2025-10-01;
        container configure {
            container system {
                leaf name {
                    type string;
                }
            }
        }
    }"#;

    const MODULE_NCS_ACTIONS: &str = r#"module ncs {
        yang-version 1.1;
        namespace "urn:ncs";
        prefix ncs;
        container devices {
            list device {
                key name;
                leaf name { type string; }
                action sync-from {
                    input { }
                    output {
                        list sync-result {
                            key device;
                            leaf device { type string; }
                            leaf result { type boolean; }
                        }
                    }
                }
            }
        }
    }"#;

    fn args_vec(tranche: &[&str]) -> Vec<String> {
        tranche.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn configuration_j4_active_restconf_uniquement_si_sa_section_est_presente() {
        let dossier = dossier_test("j4-restconf-configure");
        let avec_restconf = dossier.join("avec-restconf.yaml");
        let sans_restconf = dossier.join("sans-restconf.yaml");
        std::fs::write(
            &avec_restconf,
            "version: 1\nportes:\n  restconf:\n    adresse: 127.0.0.1\n    port: 18443\n    certificat: serveur.pem\n    cle: serveur.cle\n",
        )
        .expect("configuration RESTCONF écrite");
        std::fs::write(&sans_restconf, "version: 1\nportes: {}\n")
            .expect("configuration sans RESTCONF écrite");

        let active =
            crate::config::charger_j4(&avec_restconf).expect("configuration RESTCONF chargée");
        let inactive =
            crate::config::charger_j4(&sans_restconf).expect("configuration sans RESTCONF chargée");

        assert!(active.restconf.is_some());
        assert!(inactive.restconf.is_none());
        let _ = std::fs::remove_dir_all(dossier);
    }

    #[test]
    fn configuration_j4_conserve_le_transport_propre_a_restconf() {
        let dossier = dossier_test("j4-restconf-transport-configure");
        let chemin = dossier.join("serveur.yaml");
        std::fs::write(
            &chemin,
            "version: 1\nportes:\n  restconf:\n    adresse: 127.0.0.2\n    port: 18443\n    certificat: serveur.pem\n    cle: serveur.cle\n",
        )
        .expect("configuration RESTCONF écrite");

        let configuration =
            crate::config::charger_j4(&chemin).expect("configuration RESTCONF chargée");
        let restconf = configuration.restconf.expect("section RESTCONF présente");

        assert_eq!(
            restconf.adresse,
            "127.0.0.2:18443".parse().expect("adresse valide")
        );
        assert_eq!(restconf.port, 18443);
        let _ = std::fs::remove_dir_all(dossier);
    }

    fn dossier_test(nom: &str) -> PathBuf {
        let chemin = std::env::temp_dir().join(format!("nos-wp323-{nom}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&chemin);
        std::fs::create_dir_all(&chemin).expect("dossier de test créé");
        chemin
    }

    // exigence: BRIEF-PROD-4
    #[test]
    fn politique_refuse_un_profil_communautaire_sans_interrompre_le_chargement() {
        let racine = dossier_test("profil-communautaire");
        let dossier = racine.join("profil-test");
        std::fs::create_dir_all(&dossier).expect("dossier de profil créé");
        let yaml = include_str!("../../../profils/nokia-sros/profil.yaml")
            .replace("nom: nokia-sros", "nom: profil-test");
        std::fs::write(dossier.join("profil.yaml"), yaml).expect("profil écrit");

        let niveaux = std::collections::BTreeMap::from([(
            "profil-test".to_owned(),
            "communautaire".to_owned(),
        )]);
        let admis = charger_profils_serveur_avec_niveaux(&racine, true, &niveaux)
            .expect("profil chargé avec admission");
        let refuse = charger_profils_serveur_avec_niveaux(&racine, false, &niveaux)
            .expect("chargement poursuivi");

        assert!(admis.obtenir("profil-test").is_some());
        assert!(refuse.obtenir("profil-test").is_none());
        let _ = std::fs::remove_dir_all(racine);
    }

    // exigence: NSO-PKG-STRUCTURE-02
    #[test]
    fn accepte_le_substitut_exemple_et_refuse_schema_invalide() {
        let racine = dossier_test("substitut");
        let valide = racine.join("valide.yaml");
        std::fs::write(
            &valide,
            "version: 1\npoint_de_service: vpn-service\nregles: [{profil: nokia-sros, template: vpn-template, equipements: \"/device\"}]\n",
        )
        .expect("substitut valide écrit");
        let substitut = valider_substitut(&valide).expect("substitut local valide");
        assert_eq!(substitut.version, 1);

        let inconnu = racine.join("inconnu.yaml");
        std::fs::write(&inconnu, "version: 1\ncle_inconnue: x\n").expect("fichier écrit");
        assert!(valider_substitut(&inconnu).is_err());
        let version = racine.join("version.yaml");
        std::fs::write(
            &version,
            "version: 2\npoint_de_service: p\nregles: [{profil: p, template: t, equipements: /}]\n",
        )
        .expect("fichier écrit");
        assert!(valider_substitut(&version).is_err());
        let vide = racine.join("vide.yaml");
        std::fs::write(&vide, "version: 1\npoint_de_service: p\nregles: []\n")
            .expect("fichier écrit");
        assert!(valider_substitut(&vide).is_err());
        let _ = std::fs::remove_dir_all(racine);
    }

    // référence de spec non reconnue (pas une citation active): NSO-PKG-CHARGEMENT-01
    #[test]
    fn un_paquet_casse_est_ecarte_sans_bloquer_les_autres() {
        let racine = dossier_test("paquets");
        for nom in ["bon-a", "casse", "bon-b"] {
            let dossier = racine.join(nom);
            std::fs::create_dir_all(&dossier).expect("paquet créé");
            let contenu = if nom == "casse" {
                "<ncs-package>"
            } else {
                "<ncs-package><name>nom</name></ncs-package>"
            };
            std::fs::write(dossier.join("package-meta-data.xml"), contenu)
                .expect("descripteur écrit");
        }
        let configuration = Configuration {
            paquets: Some(racine.clone()),
            substitut: None,
            ..Configuration::default()
        };
        let registre = Arc::new(RegistreServicePoint::nouveau());
        let etats = charger_services(
            &configuration,
            &registre,
            &Arc::new(SchemaServices::default()),
        )
        .expect("dossier de paquets lisible");
        assert_eq!(etats.len(), 3);
        assert!(
            etats
                .iter()
                .any(|etat| etat.nom == "casse" && etat.erreur.is_some())
        );
        assert!(
            etats
                .iter()
                .any(|etat| etat.nom == "bon-a" && etat.erreur.is_none())
        );
        assert!(
            etats
                .iter()
                .any(|etat| etat.nom == "bon-b" && etat.erreur.is_none())
        );
        let _ = std::fs::remove_dir_all(racine);
    }

    #[test]
    fn charge_schemas_templates_et_isole_les_erreurs_de_paquet() {
        let racine = dossier_test("chargement-complet");
        let paquets = racine.join("paquets");
        let xml_template = "<config-template xmlns=\"http://tail-f.com/ns/config/1.0\" servicepoint=\"paquet-point\"><configure/></config-template>";
        for nom in [
            "a-yang-ok",
            "yang-invalide",
            "template-invalide",
            "z-doublon",
        ] {
            let paquet = paquets.join(nom);
            std::fs::create_dir_all(&paquet).expect("paquet créé");
            std::fs::write(
                paquet.join("package-meta-data.xml"),
                format!("<ncs-package><name>{nom}</name></ncs-package>"),
            )
            .expect("descripteur écrit");
            if nom == "a-yang-ok" {
                let yang = paquet.join("src/yang");
                std::fs::create_dir_all(&yang).expect("dossier YANG créé");
                std::fs::write(
                    yang.join("paquet-test.yang"),
                    r#"module paquet-test { yang-version 1.1; namespace "urn:paquet:test"; prefix pt; revision 2025-01-01; container configure { leaf name { type string; } } }"#,
                )
                .expect("modèle YANG écrit");
                let templates = paquet.join("templates");
                std::fs::create_dir_all(&templates).expect("dossier templates créé");
                std::fs::write(templates.join("service.xml"), xml_template)
                    .expect("template de service écrit");
                std::fs::write(
                    templates.join("commun.xml"),
                    "<config-template xmlns=\"http://tail-f.com/ns/config/1.0\"><configure/></config-template>",
                )
                .expect("template sans point écrit");
            } else if nom == "yang-invalide" {
                let yang = paquet.join("src/yang");
                std::fs::create_dir_all(&yang).expect("dossier YANG créé");
                std::fs::write(
                    yang.join("casse.yang"),
                    "module casse { ceci n'est pas du YANG",
                )
                .expect("modèle invalide écrit");
            } else {
                let templates = paquet.join("templates");
                std::fs::create_dir_all(&templates).expect("dossier templates créé");
                let contenu = if nom == "z-doublon" {
                    xml_template
                } else {
                    "<config-template"
                };
                std::fs::write(templates.join("service.xml"), contenu).expect("template écrit");
            }
        }
        let substitut = racine.join("substitut.yaml");
        std::fs::write(
            &substitut,
            "version: 1\npoint_de_service: paquet-point\nregles: [{profil: p, template: absent, equipements: '/device'}]\n",
        )
        .expect("substitut écrit");
        let registre = Arc::new(RegistreServicePoint::nouveau());
        let schemas = Arc::new(SchemaServices::default());
        let etats = charger_services(
            &Configuration {
                paquets: Some(paquets),
                substitut: Some(substitut),
                ..Configuration::default()
            },
            &registre,
            &schemas,
        )
        .expect("les erreurs individuelles restent isolées");
        assert!(
            etats
                .iter()
                .any(|etat| etat.nom == "a-yang-ok" && etat.erreur.is_none())
        );
        assert!(
            etats
                .iter()
                .any(|etat| etat.nom == "yang-invalide" && etat.erreur.is_some())
        );
        assert!(
            etats
                .iter()
                .any(|etat| etat.nom == "template-invalide" && etat.erreur.is_some())
        );
        assert!(
            etats
                .iter()
                .any(|etat| etat.nom == "z-doublon" && etat.erreur.is_some())
        );
        assert!(
            schemas
                .par_paquet
                .lock()
                .expect("schémas accessibles")
                .contains_key("a-yang-ok")
        );
        assert!(matches!(
            registre.obtenir("paquet-point"),
            Ok(Implementation::TemplateSeul(_))
        ));

        let _ = std::fs::remove_dir_all(racine);
    }

    #[test]
    fn substitut_en_conflit_garde_le_template_deja_enregistre() {
        let racine = dossier_test("substitut-conflit");
        let paquet = racine.join("paquets").join("vpn");
        std::fs::create_dir_all(paquet.join("templates")).expect("dossier templates créé");
        std::fs::write(
            paquet.join("package-meta-data.xml"),
            "<ncs-package><name>vpn</name></ncs-package>",
        )
        .expect("descripteur écrit");
        std::fs::write(
            paquet.join("templates/t.xml"),
            "<config-template xmlns=\"http://tail-f.com/ns/config/1.0\" servicepoint=\"vpn-service\"><configure/></config-template>",
        )
        .expect("template écrit");
        let substitut = racine.join("substitut.yaml");
        std::fs::write(
            &substitut,
            "version: 1\npoint_de_service: vpn-service\nregles: [{profil: p, template: t, equipements: '/device'}]\n",
        )
        .expect("substitut écrit");
        let registre = Arc::new(RegistreServicePoint::nouveau());
        let etats = charger_services(
            &Configuration {
                paquets: Some(racine.join("paquets")),
                substitut: Some(substitut),
                ..Configuration::default()
            },
            &registre,
            &Arc::new(SchemaServices::default()),
        )
        .expect("le conflit de rappel reste un avertissement");
        assert_eq!(etats.len(), 1);
        assert_eq!(etats[0].erreur, None);
        assert!(matches!(
            registre.obtenir("vpn-service"),
            Ok(Implementation::TemplateSeul(_))
        ));
        let _ = std::fs::remove_dir_all(racine);
    }

    // référence de spec non reconnue (pas une citation active): NSO-PKG-CHARGEMENT-01
    #[test]
    fn echec_du_second_template_ne_publie_pas_le_premier() {
        let racine = dossier_test("paquet-atomique-templates");
        let paquet = racine.join("vpn");
        std::fs::create_dir_all(paquet.join("templates")).expect("dossier templates créé");
        std::fs::write(
            paquet.join("package-meta-data.xml"),
            "<ncs-package><name>vpn</name></ncs-package>",
        )
        .expect("descripteur écrit");
        let template = "<config-template xmlns=\"http://tail-f.com/ns/config/1.0\" servicepoint=\"vpn-service\"/>";
        std::fs::write(paquet.join("templates/a.xml"), template).expect("premier template écrit");
        std::fs::write(paquet.join("templates/b.xml"), template).expect("second template écrit");
        let registre = Arc::new(RegistreServicePoint::nouveau());
        let etats = charger_services(
            &Configuration {
                paquets: Some(racine.clone()),
                substitut: None,
                ..Configuration::default()
            },
            &registre,
            &Arc::new(SchemaServices::default()),
        )
        .expect("échec isolé au niveau paquet");
        assert!(
            etats
                .iter()
                .any(|etat| etat.nom == "vpn" && etat.erreur.is_some())
        );
        assert!(matches!(
            registre.obtenir("vpn-service"),
            Err(nos_services::erreurs::ErreurService::PointServiceInconnu { .. })
        ));
        let _ = std::fs::remove_dir_all(racine);
    }

    #[test]
    fn substitut_enregistre_un_rappel_seulement_sur_son_point() {
        let racine = dossier_test("substitut-rappel");
        let paquet = racine.join("paquets").join("vpn");
        std::fs::create_dir_all(paquet.join("templates")).expect("dossier créé");
        std::fs::write(
            paquet.join("package-meta-data.xml"),
            "<ncs-package><name>vpn</name></ncs-package>",
        )
        .expect("descripteur écrit");
        std::fs::write(paquet.join("templates/t.xml"), "<config-template xmlns=\"http://tail-f.com/ns/config/1.0\"><configure/></config-template>").expect("template écrit");
        let substitut = racine.join("substitut.yaml");
        std::fs::write(&substitut, "version: 1\npoint_de_service: vpn-service\nregles: [{profil: p, template: t, equipements: '/device'}]\n").expect("substitut écrit");
        let configuration = Configuration {
            paquets: Some(racine.join("paquets")),
            substitut: Some(substitut),
            ..Configuration::default()
        };
        let registre = Arc::new(RegistreServicePoint::nouveau());
        let schemas = Arc::new(SchemaServices::default());
        let paquets = charger_services(&configuration, &registre, &schemas)
            .expect("dossier de paquets valide");
        assert_eq!(paquets.len(), 1);
        assert_eq!(paquets[0].erreur, None);
        assert_eq!(registre.points(), vec!["vpn-service"]);
        assert!(matches!(
            registre.obtenir("vpn-service"),
            Ok(Implementation::Rappel(_))
        ));
        assert!(matches!(
            registre.obtenir("autre"),
            Err(nos_services::erreurs::ErreurService::PointServiceInconnu { .. })
        ));
        let _ = std::fs::remove_dir_all(racine);
    }

    #[test]
    fn rappel_substitut_signale_lequipement_dont_le_profil_est_sans_regle() {
        let yang = r#"module rappel-test { yang-version 1.1; namespace "urn:rappel:test"; prefix rt;
            list service { key name; leaf name { type string; } leaf device { type string; } }
        }"#;
        let schema = Arc::new(
            ConstructeurContexte::nouveau()
                .ajouter_module_texte(yang, nos_yang::contexte::FormatSource::Yang)
                .and_then(ConstructeurContexte::compiler)
                .expect("schéma compilé"),
        );
        let donnees = nos_data::codec_xml::decoder_xml(
            &schema,
            b"<data xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><service xmlns=\"urn:rappel:test\"><name>x</name><device>r1</device></service></data>",
            &nos_data::codec_xml::OptionsDecodage::default(),
        ).expect("données décodées");
        let instance = donnees.racines()[0].chemin();
        let fournisseur = Arc::new(SchemaServices::default());
        fournisseur
            .profils
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert("r1".to_owned(), "autre".to_owned());
        let template = Arc::new(
            Template::analyser(
                "vide",
                "<config-template xmlns=\"http://tail-f.com/ns/config/1.0\"/>",
            )
            .expect("template analysé"),
        );
        let rappel = RappelDepuisSubstitut {
            substitut: Substitut {
                version: 1,
                point_de_service: "vpn-service".to_owned(),
                regles: vec![RegleSubstitut {
                    profil: "nokia".to_owned(),
                    template: "vide".to_owned(),
                    equipements: "device".to_owned(),
                    variables: HashMap::new(),
                }],
            },
            templates: HashMap::from([(("fixture".to_owned(), "vide".to_owned()), template)]),
            schemas: fournisseur,
        };
        let schema_fournisseur: Arc<dyn FournisseurSchemasService> = rappel.schemas.clone();
        let contexte = ContexteTemplate::nouveau(&donnees, instance, schema_fournisseur);
        let erreur = rappel
            .creer(&contexte)
            .expect_err("profil sans règle refusé");
        assert!(
            matches!(erreur, nos_services::erreurs::ErreurService::RappelEchoue { raison, .. } if raison.contains("r1"))
        );
        rappel
            .schemas
            .profils
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert("r1".to_owned(), "nokia".to_owned());
        let erreur = rappel
            .creer(&contexte)
            .expect_err("template sans effet signalé");
        assert!(
            matches!(erreur, nos_services::erreurs::ErreurService::RappelEchoue { raison, .. } if raison.contains("aucun équipement"))
        );
    }

    async fn demarrer_simulateur_nokia(
        utilisateur: &str,
        mot_de_passe: &str,
    ) -> nos_testkit::sim_netconf::PoigneeSimulateur {
        demarrer_simulateur_nokia_avec_commit(utilisateur, mot_de_passe, false).await
    }

    async fn demarrer_simulateur_nokia_j2(
        utilisateur: &str,
        mot_de_passe: &str,
    ) -> nos_testkit::sim_netconf::PoigneeSimulateur {
        demarrer_simulateur_nokia_avec_commit(utilisateur, mot_de_passe, true).await
    }

    async fn demarrer_simulateur_nokia_avec_commit(
        utilisateur: &str,
        mot_de_passe: &str,
        avec_commit_confirme: bool,
    ) -> nos_testkit::sim_netconf::PoigneeSimulateur {
        let mut config_sim = if avec_commit_confirme {
            ConfigSimulateur::nouvelle_j2(
                "sim-wp127-j2",
                Authentification::MotDePasse {
                    utilisateur: utilisateur.to_owned(),
                    mot_de_passe: mot_de_passe.to_owned(),
                },
            )
        } else {
            ConfigSimulateur::nouvelle(
                "sim-wp127",
                Authentification::MotDePasse {
                    utilisateur: utilisateur.to_owned(),
                    mot_de_passe: mot_de_passe.to_owned(),
                },
            )
        };
        config_sim.capacites_supplementaires = vec![
            "urn:nokia.com:sros:ns:yang:sr:conf?module=nokia-conf&revision=2025-10-01".to_owned(),
        ];
        config_sim.modules = vec![ModuleYang {
            nom: "nokia-conf".to_owned(),
            revision: "2025-10-01".to_owned(),
            espace_noms: "urn:nokia.com:sros:ns:yang:sr:conf".to_owned(),
            texte: MODULE_NOKIA_CONF.to_owned(),
        }];
        let xml_init = r#"<data xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><configure xmlns="urn:nokia.com:sros:ns:yang:sr:conf"><system><name>sr-initial</name></system></configure></data>"#;
        config_sim.config_initiale = Some(Arc::new(
            NoeudXml::analyser(xml_init).expect("xml initial valide"),
        ));
        Simulateur::demarrer(config_sim)
            .await
            .expect("simulateur démarré")
    }

    // exigence: RFC8040-4.2-MUST-1, BRIEF-SIG-4
    // exigence-na: RFC6241-7-SHOULD-2 Ce test vérifie le chemin de succès RESTCONF/NETCONF, pas le contrôle des rpc-error dans les réponses RPC.
    #[tokio::test]
    async fn assemblage_j4_relies_https_netconf_historique_et_metriques_au_meme_moteur() {
        let var_utilisateur = "CARGO_PKG_NAME";
        let var_mot_de_passe = "CARGO_MANIFEST_DIR";
        let utilisateur_equipement =
            std::env::var(var_utilisateur).expect("variable de test définie");
        let secret_equipement = std::env::var(var_mot_de_passe).expect("secret de test défini");
        let simulateur =
            demarrer_simulateur_nokia_j2(&utilisateur_equipement, &secret_equipement).await;
        let port_simulateur = simulateur.adresse().port().to_string();
        let empreinte_hote = simulateur.empreinte_cle_hote();
        let dossier = dossier_test("j4-coeur-restconf-netconf");
        let configuration = Configuration {
            donnees: dossier.join("donnees"),
            cache_schemas: dossier.join("cache-schemas"),
            profils: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../profils"),
            ..Configuration::default()
        };
        let serveur = Arc::new(Serveur::ouvrir(&configuration).expect("serveur de test ouvert"));
        let (code, _, erreur) = executer_sans_secret(
            &[
                "equipement",
                "r1",
                "ajouter",
                "--hote",
                "127.0.0.1",
                "--port",
                &port_simulateur,
                "--profil",
                "nokia-sros",
                "--empreinte-hote",
                &empreinte_hote,
                "--var-utilisateur",
                var_utilisateur,
                "--var-mot-de-passe",
                var_mot_de_passe,
            ],
            &serveur,
            &secret_equipement,
        )
        .await;
        assert_eq!(code, CodeSortie::Succes, "{erreur}");
        let (code, _, erreur) = executer_sans_secret(
            &["equipement", "r1", "sync-from"],
            &serveur,
            &secret_equipement,
        )
        .await;
        assert_eq!(code, CodeSortie::Succes, "{erreur}");

        let mut utilisateurs = nos_north::utilisateurs::BaseUtilisateurs::vide();
        utilisateurs
            .creer("porte-test", "mot-de-passe-test-j4-423")
            .expect("compte de porte créé");
        let authentificateur = nos_north::utilisateurs::AuthentificateurLocal::try_nouveau(
            Arc::new(std::sync::RwLock::new(utilisateurs)),
            Vec::new(),
            std::time::Duration::from_secs(30),
            1,
        )
        .expect("authentificateur créé");
        let certificat = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("certificat généré");
        let chemin_certificat = dossier.join("serveur.pem");
        let chemin_cle = dossier.join("serveur.cle");
        std::fs::write(&chemin_certificat, certificat.cert.pem()).expect("certificat écrit");
        std::fs::write(&chemin_cle, certificat.signing_key.serialize_pem()).expect("clé écrite");
        #[cfg(unix)]
        std::fs::set_permissions(
            &chemin_cle,
            std::os::unix::fs::PermissionsExt::from_mode(0o600),
        )
        .expect("permissions de clé restreintes");
        let schema_serveur = Arc::new(
            ConstructeurContexte::nouveau()
                .ajouter_module_texte(MODULE_NOKIA_CONF, nos_yang::contexte::FormatSource::Yang)
                .expect("module de configuration ajouté")
                .ajouter_module_texte(MODULE_NCS_ACTIONS, nos_yang::contexte::FormatSource::Yang)
                .expect("module d'action NCS ajouté")
                .compiler()
                .expect("schéma de configuration serveur compilé"),
        );
        let coeur = Arc::new(CoeurServeur::avec_sources(
            Arc::clone(&serveur),
            Arc::clone(&schema_serveur),
            HashMap::from([(
                ("nokia-conf".to_owned(), Some("2025-10-01".to_owned())),
                MODULE_NOKIA_CONF.to_owned(),
            )]),
        ));
        let source_module =
            nos_north::tls::Coeur::source_module(&*coeur, "nokia-conf", Some("2025-10-01"))
                .await
                .expect("texte YANG connu rendu");
        assert_eq!(source_module, MODULE_NOKIA_CONF);
        let coeur_contrat: Arc<dyn nos_north::tls::Coeur> = coeur.clone();
        let authentificateur: Arc<dyn nos_north::tls::Authentificateur> =
            Arc::new(authentificateur);
        let contexte = Arc::new(nos_north::tls::ContextePortes::nouveau(
            Arc::clone(&coeur_contrat),
            authentificateur,
            nos_north::tls::LimitesPortes::default(),
        ));
        let port_libre = std::net::TcpListener::bind("127.0.0.1:0")
            .expect("port RESTCONF disponible")
            .local_addr()
            .expect("adresse du port disponible")
            .port();
        let chemin_configuration = dossier.join("serveur-j4.yaml");
        std::fs::write(
            &chemin_configuration,
            format!(
                "version: 1\nportes:\n  restconf:\n    adresse: 127.0.0.1\n    port: {port_libre}\n    certificat: {}\n    cle: {}\n",
                chemin_certificat.display(),
                chemin_cle.display()
            ),
        )
        .expect("configuration RESTCONF écrite");
        let configuration_j4 = crate::config::charger_j4(&chemin_configuration)
            .expect("configuration RESTCONF chargée");
        let restconf = configuration_j4
            .restconf
            .expect("porte RESTCONF activée par sa configuration");
        let tls = nos_north::tls::ConfigTls::nouvelle(restconf.certificat, restconf.cle);
        let https =
            nos_north::restconf::demarrer_https(restconf.adresse, &tls, Arc::clone(&contexte))
                .await
                .expect("porte HTTPS démarrée");
        assert_eq!(https.adresse_locale(), restconf.adresse);
        let url = format!(
            "https://127.0.0.1:{}/restconf/data/ncs:devices/device=r1/config/nokia-conf:configure/system",
            https.adresse_locale().port()
        );
        let corps = dossier.join("modification.json");
        let sortie_put = dossier.join("sortie-put.txt");
        std::fs::write(&corps, r#"{"nokia-conf:system":{"name":"valeur-j4-423"}}"#)
            .expect("corps écrit");
        let reponse_put = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            tokio::process::Command::new("curl")
                .args([
                    "--silent",
                    "--show-error",
                    "--insecure",
                    "--http1.1",
                    "--noproxy",
                    "*",
                    "--user",
                    "porte-test:mot-de-passe-test-j4-423",
                    "-X",
                    "PUT",
                    "-H",
                    "Content-Type: application/yang-data+json",
                    "--data-binary",
                ])
                .arg(format!("@{}", corps.display()))
                .args([
                    "-o",
                    sortie_put.to_str().expect("chemin UTF-8"),
                    "-w",
                    "%{http_code}",
                    &url,
                ])
                .output(),
        )
        .await
        .expect("requête RESTCONF bornée")
        .expect("curl lancé");
        let statut_put = String::from_utf8_lossy(&reponse_put.stdout)
            .trim()
            .to_owned();
        let corps_erreur = std::fs::read_to_string(&sortie_put).unwrap_or_default();
        assert!(
            reponse_put.status.success() && ["201", "204"].contains(&statut_put.as_str()),
            "PUT RESTCONF : {statut_put}, {corps_erreur}, {}",
            String::from_utf8_lossy(&reponse_put.stderr)
        );
        let reponse_get = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            tokio::process::Command::new("curl")
                .args([
                    "--silent",
                    "--show-error",
                    "--insecure",
                    "--http1.1",
                    "--noproxy",
                    "*",
                    "--user",
                    "porte-test:mot-de-passe-test-j4-423",
                    &url,
                ])
                .output(),
        )
        .await
        .expect("lecture RESTCONF bornée")
        .expect("curl lancé");
        let corps_get = String::from_utf8_lossy(&reponse_get.stdout);
        assert!(
            reponse_get.status.success() && corps_get.contains("valeur-j4-423"),
            "GET RESTCONF : {corps_get}"
        );

        let id = IdEquipement::nouveau("r1").expect("identifiant valide");
        let historique = serveur.journal(Some(&id)).await.expect("historique lu");
        assert!(
            historique
                .iter()
                .any(|commit| commit.auteur == "porte-test"),
            "l'auteur RESTCONF doit apparaître dans l'historique"
        );
        let entree_restconf = historique
            .iter()
            .find(|commit| commit.auteur == "porte-test")
            .expect("entrée RESTCONF présente dans l'historique");
        assert!(
            entree_restconf.message.starts_with("restconf PUT "),
            "le message d'historique commence par la porte et l'opération : {}",
            entree_restconf.message
        );
        let marqueur_transaction = entree_restconf
            .message
            .lines()
            .last()
            .and_then(|ligne| ligne.strip_prefix("transaction "))
            .expect("marqueur de transaction en fin de message");
        assert_eq!(
            entree_restconf
                .message
                .matches(marqueur_transaction)
                .count(),
            1,
            "une seule occurrence de l'identifiant final doit figurer dans le message : {}",
            entree_restconf.message
        );
        let mut configuration_confirmee = serveur
            .lire_config(&id, None)
            .await
            .expect("configuration courante lue")
            .expect("configuration initialisée");
        let chemin_nom =
            nos_data::chemin::CheminDonnees::analyser("/nokia-conf:configure/system/name")
                .expect("chemin de feuille valide");
        configuration_confirmee
            .definir_texte(&chemin_nom, "valeur-confirmee-j4-423")
            .expect("valeur confirmée valide");
        let modification = nos_north::tls::ModificationNord {
            equipement: Some(id.clone()),
            cible: CibleModification::Voulue(configuration_confirmee),
        };
        let identite_porte = nos_north::tls::Identite::nouvelle(
            "porte-test",
            nos_north::tls::Methode::MotDePasse,
            "127.0.0.1".parse().expect("IP valide"),
            nos_north::tls::Porte::Restconf,
        );
        let identite = nos_north::tls::Identite::nouvelle(
            "porte-test",
            nos_north::tls::Methode::MotDePasse,
            "127.0.0.1".parse().expect("IP valide"),
            nos_north::tls::Porte::Netconf,
        )
        .avec_session(7);
        let session = nos_north::tls::InfoSession {
            id: 7,
            identite,
            ouverte_le: maintenant(),
            rpc_recus: 1,
            rpc_en_erreur: 0,
        };
        let operations = nos_north::netconf_serveur::operations::OperationsNetconf::nouvelles(
            Arc::clone(&contexte),
        );
        let edit_candidate = br#"<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="2"><edit-config><target><candidate/></target><config><configure xmlns="urn:nokia.com:sros:ns:yang:sr:conf"><system><name>candidate-j4-423</name></system></configure></config></edit-config></rpc>"#;
        let reponse_edit_candidate = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            nos_north::netconf_serveur::session::TraitementRpc::traiter_rpc(
                &operations,
                edit_candidate,
                &session,
            ),
        )
        .await
        .expect("edit-config candidate borné");
        assert!(
            String::from_utf8_lossy(&reponse_edit_candidate.xml).contains("<ok"),
            "edit-config candidate : {}",
            String::from_utf8_lossy(&reponse_edit_candidate.xml)
        );
        let running_avant_commit = serveur
            .lire_config(&id, None)
            .await
            .expect("running lu avant commit")
            .expect("running initialisé");
        assert_eq!(
            running_avant_commit
                .obtenir(&chemin_nom)
                .and_then(|n| n.valeur())
                .map(|v| v.canonique()),
            Some("valeur-j4-423".to_owned()),
            "edit-config candidate ne modifie pas running"
        );
        nos_north::tls::Coeur::poser_verrou(
            &*coeur,
            &session.identite,
            nos_north::tls::Datastore::Candidate,
        )
        .await
        .expect("verrou candidate posé");
        let identite_autre_session = nos_north::tls::Identite::nouvelle(
            "autre-session",
            nos_north::tls::Methode::MotDePasse,
            "127.0.0.1".parse().expect("IP valide"),
            nos_north::tls::Porte::Netconf,
        )
        .avec_session(8);
        let edit_verrouille = br#"<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="20"><edit-config><target><candidate/></target><config><configure xmlns="urn:nokia.com:sros:ns:yang:sr:conf"><system><name>refuse-sous-verrou-j4-423</name></system></configure></config></edit-config></rpc>"#;
        let session_autre = nos_north::tls::InfoSession {
            id: 8,
            identite: identite_autre_session.clone(),
            ouverte_le: maintenant(),
            rpc_recus: 1,
            rpc_en_erreur: 0,
        };
        let refus_modification = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            nos_north::netconf_serveur::session::TraitementRpc::traiter_rpc(
                &operations,
                edit_verrouille,
                &session_autre,
            ),
        )
        .await
        .expect("édition candidate concurrente bornée");
        assert!(
            String::from_utf8_lossy(&refus_modification.xml).contains("lock-denied"),
            "verrou NETCONF candidate : {}",
            String::from_utf8_lossy(&refus_modification.xml)
        );
        let plan_verrouille =
            nos_north::tls::Coeur::preparer_plan_candidate(&*coeur, &session.identite)
                .await
                .expect("plan candidate préparé sous verrou");
        let refus_publication = nos_north::tls::Coeur::appliquer_plan(
            &*coeur,
            &identite_autre_session,
            &plan_verrouille,
            &nos_north::tls::OptionsCommitNord::nouvelles("publication refusée"),
        )
        .await;
        assert!(matches!(
            refus_publication,
            Err(ErreurNord::Protocole {
                etiquette: nos_north::erreurs::EtiquetteErreur::LockDenied,
                ..
            })
        ));
        nos_north::tls::Coeur::liberer_verrou(
            &*coeur,
            &session.identite,
            nos_north::tls::Datastore::Candidate,
        )
        .await
        .expect("verrou candidate libéré");
        let commit_candidate = br#"<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="3"><commit/></rpc>"#;
        let reponse_commit_candidate = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            nos_north::netconf_serveur::session::TraitementRpc::traiter_rpc(
                &operations,
                commit_candidate,
                &session,
            ),
        )
        .await
        .expect("commit candidate borné");
        let corps_commit_candidate = String::from_utf8_lossy(&reponse_commit_candidate.xml);
        assert!(
            corps_commit_candidate.contains("<ok"),
            "commit candidate : {corps_commit_candidate}"
        );
        let running_apres_commit = serveur
            .lire_config(&id, None)
            .await
            .expect("running lu après commit")
            .expect("running initialisé après commit");
        assert_eq!(
            running_apres_commit
                .obtenir(&chemin_nom)
                .and_then(|n| n.valeur())
                .map(|v| v.canonique()),
            Some("candidate-j4-423".to_owned()),
            "commit candidate publie la modification"
        );
        let historique_candidate = serveur
            .journal(Some(&id))
            .await
            .expect("historique candidate lu");
        assert!(
            historique_candidate
                .iter()
                .any(|commit| commit.auteur == "porte-test"),
            "commit candidate écrit une entrée dans l'historique"
        );
        let edit_a_abandonner = br#"<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="4"><edit-config><target><candidate/></target><config><configure xmlns="urn:nokia.com:sros:ns:yang:sr:conf"><system><name>discard-j4-423</name></system></configure></config></edit-config></rpc>"#;
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            nos_north::netconf_serveur::session::TraitementRpc::traiter_rpc(
                &operations,
                edit_a_abandonner,
                &session,
            ),
        )
        .await
        .expect("édition candidate à abandonner bornée");
        let abandon = br#"<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="5"><discard-changes/></rpc>"#;
        let reponse_abandon = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            nos_north::netconf_serveur::session::TraitementRpc::traiter_rpc(
                &operations,
                abandon,
                &session,
            ),
        )
        .await
        .expect("discard-changes borné");
        assert!(
            String::from_utf8_lossy(&reponse_abandon.xml).contains("<ok"),
            "discard-changes : {}",
            String::from_utf8_lossy(&reponse_abandon.xml)
        );
        let lecture_candidate = br#"<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="6"><get-config><source><candidate/></source></get-config></rpc>"#;
        let reponse_candidate = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            nos_north::netconf_serveur::session::TraitementRpc::traiter_rpc(
                &operations,
                lecture_candidate,
                &session,
            ),
        )
        .await
        .expect("get-config candidate borné");
        assert!(
            String::from_utf8_lossy(&reponse_candidate.xml).contains("candidate-j4-423"),
            "discard-changes remet candidate au niveau de running : {}",
            String::from_utf8_lossy(&reponse_candidate.xml)
        );
        let edit_perime = br#"<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="7"><edit-config><target><candidate/></target><config><configure xmlns="urn:nokia.com:sros:ns:yang:sr:conf"><system><name>candidate-perime-j4-423</name></system></configure></config></edit-config></rpc>"#;
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            nos_north::netconf_serveur::session::TraitementRpc::traiter_rpc(
                &operations,
                edit_perime,
                &session,
            ),
        )
        .await
        .expect("édition candidate périmée bornée");
        let mut running_externe = serveur
            .lire_config(&id, None)
            .await
            .expect("running relu avant écriture externe")
            .expect("running présent");
        running_externe
            .definir_texte(&chemin_nom, "running-externe-j4-423")
            .expect("valeur externe valide");
        let plan_externe = nos_north::tls::Coeur::preparer_plan(
            &*coeur,
            &identite_porte,
            vec![nos_north::tls::ModificationNord {
                equipement: Some(id.clone()),
                cible: CibleModification::Voulue(running_externe),
            }],
        )
        .await
        .expect("plan running concurrent préparé");
        nos_north::tls::Coeur::appliquer_plan(
            &*coeur,
            &identite_porte,
            &plan_externe,
            &nos_north::tls::OptionsCommitNord::nouvelles("écriture concurrente"),
        )
        .await
        .expect("running concurrent publié");
        let commit_perime = br#"<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="8"><commit/></rpc>"#;
        let reponse_perime = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            nos_north::netconf_serveur::session::TraitementRpc::traiter_rpc(
                &operations,
                commit_perime,
                &session,
            ),
        )
        .await
        .expect("commit candidate périmé borné");
        assert!(
            String::from_utf8_lossy(&reponse_perime.xml).contains("candidate-perime"),
            "commit sur running périmé : {}",
            String::from_utf8_lossy(&reponse_perime.xml)
        );
        nos_north::tls::Coeur::annuler_candidate(&*coeur, &session.identite)
            .await
            .expect("candidate périmé abandonné");
        let plan_confirme =
            nos_north::tls::Coeur::preparer_plan(&*coeur, &identite_porte, vec![modification])
                .await
                .expect("plan de commit confirmé préparé");
        let mut options_confirme =
            nos_north::tls::OptionsCommitNord::nouvelles("restconf commit confirmé");
        options_confirme.confirme = Some(nos_north::tls::ConfirmeNord {
            delai: std::time::Duration::from_secs(30),
            persist: None,
        });
        let resultat_confirme = nos_north::tls::Coeur::appliquer_plan(
            &*coeur,
            &identite_porte,
            &plan_confirme,
            &options_confirme,
        )
        .await
        .expect("commit confirmé appliqué");
        assert!(resultat_confirme.version.is_none());
        let etat_confirme = nos_north::tls::Coeur::etat_confirmation(&*coeur)
            .await
            .expect("état du commit confirmé lu")
            .expect("confirmation active");
        let attente_expiree = nos_txn::confirme::MarqueAttente {
            id: resultat_confirme.transaction,
            jusqu_a: Horodatage(1),
            jeton: etat_confirme.persist.expect("persist-id présent"),
            equipements: vec![id.clone()],
            message: "commit confirmé de porte".to_owned(),
        };
        serveur
            .magasin
            .valider_commit(NouveauCommit {
                auteur: "porte-test".to_owned(),
                message: nos_txn::confirme::message_attente(&attente_expiree),
                horodatage: maintenant(),
                changements: Vec::new(),
            })
            .expect("échéance expirée persistée");
        let rpc = br#"<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="1"><get-config><source><running/></source></get-config></rpc>"#;
        let reponse_netconf = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            nos_north::netconf_serveur::session::TraitementRpc::traiter_rpc(
                &operations,
                rpc,
                &session,
            ),
        )
        .await
        .expect("get-config borné");
        let corps_netconf = String::from_utf8_lossy(&reponse_netconf.xml);
        assert!(
            corps_netconf.contains("running-externe-j4-423"),
            "get-config NETCONF : {corps_netconf}"
        );
        let metriques = dossier.join("metriques.prom");
        crate::observabilite::ecrire_metriques_services(&metriques, &BTreeMap::new())
            .expect("métriques exposées");
        let exposition = std::fs::read_to_string(metriques).expect("exposition relue");
        assert!(
            exposition.contains("nos_requetes_total{porte=\"restconf\",resultat=\"succes\"}"),
            "compteur RESTCONF absent: {exposition}"
        );
        https.arreter().await;
        drop(operations);
        drop(contexte);
        drop(coeur_contrat);
        drop(coeur);
        drop(serveur);
        let serveur_repris = Arc::new(Serveur::ouvrir(&configuration).expect("serveur redémarré"));
        let rapport_reprise = serveur_repris
            .reprendre_au_demarrage()
            .await
            .expect("confirmation expirée reprise avant les portes");
        assert!(
            rapport_reprise.transactions.iter().any(|transaction| {
                transaction.id == resultat_confirme.transaction
                    && transaction.equipements.iter().any(|(equipement, issue)| {
                        equipement == &id
                            && matches!(
                                issue,
                                nos_txn::transaction::IssueReprise::Annulee
                                    | nos_txn::transaction::IssueReprise::Restauree
                                    | nos_txn::transaction::IssueReprise::DejaALaCopie
                            )
                    })
            }),
            "la confirmation expirée doit être résolue avant de démarrer HTTPS"
        );
        let configuration_reprise = serveur_repris
            .lire_config(&id, None)
            .await
            .expect("copie relue après reprise")
            .expect("copie restaurée");
        assert_eq!(
            configuration_reprise
                .obtenir(&chemin_nom)
                .and_then(|noeud| noeud.valeur())
                .map(nos_data::valeur::Valeur::canonique)
                .as_deref(),
            Some("running-externe-j4-423")
        );
        let coeur_repris =
            CoeurServeur::nouveau(Arc::clone(&serveur_repris), Arc::clone(&schema_serveur));
        let coeur_repris: Arc<dyn nos_north::tls::Coeur> = Arc::new(coeur_repris);
        let mut utilisateurs_repris = nos_north::utilisateurs::BaseUtilisateurs::vide();
        utilisateurs_repris
            .creer("porte-test", "mot-de-passe-test-j4-423")
            .expect("compte de porte repris créé");
        let authentificateur_repris = nos_north::utilisateurs::AuthentificateurLocal::try_nouveau(
            Arc::new(std::sync::RwLock::new(utilisateurs_repris)),
            Vec::new(),
            std::time::Duration::from_secs(30),
            1,
        )
        .expect("authentificateur recréé");
        let contexte_repris = Arc::new(nos_north::tls::ContextePortes::nouveau(
            Arc::clone(&coeur_repris),
            Arc::new(authentificateur_repris),
            nos_north::tls::LimitesPortes::default(),
        ));
        let chemin_action =
            nos_data::chemin::CheminDonnees::analyser("/ncs:devices/device[name='r1']/sync-from")
                .expect("chemin d'action valide");
        let requete_action = nos_north::restconf::donnees::RequeteRestconf {
            methode: nos_north::restconf::requete::MethodeHttp::Post,
            uri: "/restconf/data/ncs:devices/device=r1/sync-from".to_owned(),
            en_tetes: Vec::new(),
            corps: Vec::new(),
            identite: session.identite.clone(),
        };
        let reponse_action = nos_north::restconf::operations::executer_action(
            &contexte_repris,
            &requete_action,
            &nos_north::tls::CibleNord::Serveur(chemin_action),
        )
        .await;
        assert_eq!(
            reponse_action.statut,
            200,
            "action RESTCONF sync-from : {}",
            String::from_utf8_lossy(&reponse_action.corps)
        );
        let corps_action = String::from_utf8_lossy(&reponse_action.corps);
        assert!(
            corps_action.contains("sync-result")
                && corps_action.contains("device")
                && corps_action.contains("r1")
                && corps_action.contains("result")
                && corps_action.contains("true"),
            "résultat sync-from selon le modèle tailf-ncs : {corps_action}"
        );
        let configuration_sync = serveur_repris
            .lire_config(&id, None)
            .await
            .expect("configuration relue après sync-from")
            .expect("configuration synchronisée présente");
        assert_eq!(
            configuration_sync
                .obtenir(&chemin_nom)
                .and_then(|noeud| noeud.valeur())
                .map(nos_data::valeur::Valeur::canonique)
                .as_deref(),
            Some("running-externe-j4-423"),
            "sync-from aligne la copie locale sur le simulateur"
        );
        drop(simulateur);
        let _ = std::fs::remove_dir_all(dossier);
    }

    struct RappelEquipementFixture {
        effet: nos_services::template::evaluation::EffetEquipement,
    }

    impl RappelService for RappelEquipementFixture {
        fn creer(
            &self,
            _: &ContexteTemplate<'_>,
        ) -> Result<Effets, nos_services::erreurs::ErreurService> {
            Ok(Effets::nouveau(vec![self.effet.clone()]))
        }

        fn dependances(&self) -> Vec<String> {
            vec!["/".to_owned()]
        }
    }

    #[tokio::test]
    async fn check_sync_service_relit_la_configuration_reelle_par_netconf() {
        let var_u = "CARGO_PKG_NAME";
        let var_p = "CARGO_MANIFEST_DIR";
        let utilisateur = std::env::var(var_u).expect("variable utilisateur définie");
        let secret = std::env::var(var_p).expect("variable du secret définie");
        let sim = demarrer_simulateur_nokia(&utilisateur, &secret).await;
        let port = sim.adresse().port().to_string();
        let empreinte_hote = sim.empreinte_cle_hote();
        let dossier = dossier_test("check-sync-netconf-service");
        let config = Configuration {
            donnees: dossier.join("donnees"),
            cache_schemas: dossier.join("cache"),
            profils: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../profils"),
            ..Configuration::default()
        };
        let serveur = Serveur::ouvrir(&config).expect("serveur ouvert");
        let (code, _, erreurs) = executer_sans_secret(
            &[
                "equipement",
                "r1",
                "ajouter",
                "--hote",
                "127.0.0.1",
                "--port",
                &port,
                "--profil",
                "nokia-sros",
                "--empreinte-hote",
                &empreinte_hote,
                "--var-utilisateur",
                var_u,
                "--var-mot-de-passe",
                var_p,
            ],
            &serveur,
            &secret,
        )
        .await;
        assert_eq!(code, CodeSortie::Succes, "{erreurs}");
        let (code, _, erreurs) =
            executer_sans_secret(&["equipement", "r1", "sync-from"], &serveur, &secret).await;
        assert_eq!(code, CodeSortie::Succes, "{erreurs}");

        let yang_ncs = r#"module tailf-ncs { yang-version 1.1; namespace "http://tail-f.com/yang/ncs"; prefix ncs; extension servicepoint { argument name; } }"#;
        let yang_service = r#"module service-fixture { yang-version 1.1; namespace "urn:service:fixture"; prefix sf;
            import tailf-ncs { prefix ncs; }
            list service { key name; ncs:servicepoint "vpn-service"; leaf name { type string; } }
        }"#;
        let schema = Arc::new(
            ConstructeurContexte::nouveau()
                .ajouter_module_texte(yang_ncs, nos_yang::contexte::FormatSource::Yang)
                .and_then(|c| {
                    c.ajouter_module_texte(yang_service, nos_yang::contexte::FormatSource::Yang)
                })
                .and_then(ConstructeurContexte::compiler)
                .expect("schéma de service compilé"),
        );
        serveur
            .schemas_services
            .par_paquet
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert("service-fixture".to_owned(), schema);
        let effet = nos_services::template::evaluation::EffetEquipement {
            equipement: "r1".to_owned(),
            chemin: nos_data::chemin::CheminDonnees::analyser(
                "/nokia-conf:configure/nokia-conf:system/nokia-conf:name",
            )
            .expect("chemin de configuration valide"),
            operation: nos_services::template::OperationTemplate::Remplacement,
            valeur: Some(nos_data::valeur::Valeur::Chaine("sr-service".to_owned())),
            insertion: None,
        };
        serveur
            .registre_services
            .enregistrer(
                "vpn-service",
                Implementation::Rappel(Arc::new(RappelEquipementFixture { effet })),
            )
            .expect("rappel enregistré");
        let demande = nos_north::commandes::DemandeService::Creer {
            point: "vpn-service".to_owned(),
            donnees_xml: "<service xmlns=\"urn:service:fixture\"><name>x</name></service>"
                .to_owned(),
        };
        let projet = serveur
            .calculer_service(
                &demande,
                nos_services::previsualisation::FormatPrevisualisation::Diff,
                false,
            )
            .await
            .expect("service planifié");
        assert!(!projet.vide);
        let (premiere, seconde) = tokio::join!(
            serveur.appliquer_service(&demande, projet.empreinte, "création concurrente", "alice"),
            serveur.appliquer_service(&demande, projet.empreinte, "création concurrente", "alice"),
        );
        assert!(
            premiere.is_ok() || seconde.is_ok(),
            "une application concurrente doit aboutir ou signaler un conflit"
        );
        if let (Ok(a), Ok(b)) = (&premiere, &seconde) {
            assert_ne!(
                a.equipements.is_empty(),
                b.equipements.is_empty(),
                "la seconde application doit recalculer sous verrou et devenir sans effet"
            );
        }
        assert!(matches!(
            serveur
                .verifier_synchro_service("vpn-service", "x")
                .await
                .expect("check-sync relit l'équipement"),
            nos_services::redeploiement::EtatSynchroService::Synchronise
        ));
        sim.arreter().await;
        let _ = std::fs::remove_dir_all(dossier);
    }

    // exigence: BRIEF-TEST-1
    #[tokio::test]
    async fn assemblage_magasin_neuf_et_liste_vide() {
        let dossier = std::env::temp_dir().join(format!("nos-server-neuf-{}", std::process::id()));
        let cache = std::env::temp_dir().join(format!("nos-cache-neuf-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dossier);
        let _ = std::fs::remove_dir_all(&cache);
        let config = Configuration {
            donnees: dossier.clone(),
            cache_schemas: cache.clone(),
            profils: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../profils"),
            ..Configuration::default()
        };
        let serveur = Serveur::ouvrir(&config).expect("magasin neuf ouvert");
        let liste = serveur
            .lister_equipements()
            .await
            .expect("inventaire listé");
        assert!(liste.is_empty());

        let mut sortie = Vec::new();
        let mut erreurs = Vec::new();
        let code = executer(
            &args_vec(&["equipement", "lister"]),
            &serveur,
            &mut sortie,
            &mut erreurs,
        )
        .await;
        assert_eq!(code, CodeSortie::Succes);
        assert!(sortie.is_empty());
        assert!(erreurs.is_empty());

        let _ = std::fs::remove_dir_all(dossier);
        let _ = std::fs::remove_dir_all(cache);
    }

    #[tokio::test]
    async fn raccordement_services_lit_le_magasin_et_rend_les_erreurs_de_point() {
        let dossier = dossier_test("services-moteur");
        let cache = dossier.join("cache");
        let config = Configuration {
            donnees: dossier.join("donnees"),
            cache_schemas: cache,
            profils: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../profils"),
            paquets: None,
            substitut: None,
            ..Configuration::default()
        };
        let serveur = Serveur::ouvrir(&config).expect("magasin neuf ouvert");
        assert!(
            serveur
                .memoire_service()
                .expect("mémoire vide")
                .instances()
                .is_empty()
        );
        let liste = serveur
            .lister_services()
            .await
            .expect("liste lue depuis le magasin");
        assert!(liste.points.is_empty());
        assert!(liste.paquets.is_empty());
        let demande = nos_north::commandes::DemandeService::Creer {
            point: "absent".to_owned(),
            donnees_xml: "<objet/>".to_owned(),
        };
        assert!(
            serveur
                .calculer_service(
                    &demande,
                    nos_services::previsualisation::FormatPrevisualisation::Diff,
                    false
                )
                .await
                .is_err()
        );
        assert!(
            serveur
                .appliquer_service(&demande, None, "", "alice")
                .await
                .is_err()
        );
        assert!(
            serveur
                .verifier_synchro_service("absent", "x")
                .await
                .is_err()
        );
        assert!(
            serveur
                .modifications_service(
                    "absent",
                    "x",
                    false,
                    nos_services::previsualisation::FormatModifications::Cli
                )
                .await
                .is_err()
        );
        let _ = std::fs::remove_dir_all(dossier);
    }

    #[test]
    fn decode_service_accepte_un_xml_enveloppe_et_refuse_un_xml_invalide() {
        let yang = r#"module service-fixture { yang-version 1.1; namespace "urn:service:fixture"; prefix sf;
            list service { key name; leaf name { type string; } leaf value { type string; } }
        }"#;
        let schema = Arc::new(
            ConstructeurContexte::nouveau()
                .ajouter_module_texte(yang, nos_yang::contexte::FormatSource::Yang)
                .and_then(ConstructeurContexte::compiler)
                .expect("schéma compilé"),
        );
        let dossier = dossier_test("decode-service");
        let serveur = Serveur::ouvrir(&Configuration {
            donnees: dossier.join("data"),
            cache_schemas: dossier.join("cache"),
            profils: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../profils"),
            paquets: None,
            substitut: None,
            ..Configuration::default()
        })
        .expect("serveur ouvert");
        let arbre = serveur
            .charger_donnees_service(
                "<service xmlns=\"urn:service:fixture\"><name>x</name><value>y</value></service>",
                &schema,
            )
            .expect("instance décodée");
        assert_eq!(arbre.racines().len(), 1);
        assert!(
            serveur
                .charger_donnees_service("<service", &schema)
                .is_err()
        );
        let _ = std::fs::remove_dir_all(dossier);
    }

    #[tokio::test]
    async fn creation_service_persistante_sans_equipement_passe_par_les_annexes_j2() {
        let yang_tailf = r#"module tailf-ncs { yang-version 1.1; namespace "http://tail-f.com/yang/ncs"; prefix ncs; extension servicepoint { argument name; } }"#;
        let yang_service = r#"module service-fixture { yang-version 1.1; namespace "urn:service:fixture"; prefix sf;
            import tailf-ncs { prefix ncs; }
            list service { key name; ncs:servicepoint "vpn-service"; leaf name { type string; } }
        }"#;
        let schema = Arc::new(
            ConstructeurContexte::nouveau()
                .ajouter_module_texte(yang_tailf, nos_yang::contexte::FormatSource::Yang)
                .and_then(|c| {
                    c.ajouter_module_texte(yang_service, nos_yang::contexte::FormatSource::Yang)
                })
                .and_then(ConstructeurContexte::compiler)
                .expect("schéma de service compilé"),
        );
        let dossier = dossier_test("service-persistant");
        let config = Configuration {
            donnees: dossier.join("data"),
            cache_schemas: dossier.join("cache"),
            profils: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../profils"),
            paquets: None,
            substitut: None,
            ..Configuration::default()
        };
        let serveur = Serveur::ouvrir(&config).expect("serveur ouvert");
        serveur
            .schemas_services
            .par_equipement
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert("service-fixture".to_owned(), Arc::clone(&schema));
        let template = Template::analyser("empty", "<config-template xmlns=\"http://tail-f.com/ns/config/1.0\" servicepoint=\"vpn-service\"/>").expect("template analysé");
        serveur
            .registre_services
            .enregistrer_template(template)
            .expect("template enregistré");
        let demande = nos_north::commandes::DemandeService::Creer {
            point: "vpn-service".to_owned(),
            donnees_xml: "<service xmlns=\"urn:service:fixture\"><name>x</name></service>"
                .to_owned(),
        };
        let projet = serveur
            .calculer_service(
                &demande,
                nos_services::previsualisation::FormatPrevisualisation::Xml,
                false,
            )
            .await
            .expect("dry-run calculé");
        assert!(projet.vide);
        assert!(projet.memoire_modifiee);
        let rapport = serveur
            .appliquer_service(&demande, projet.empreinte, "creation de service", "alice")
            .await
            .expect("application annexe seule");
        assert!(rapport.version.is_some());
        assert_eq!(
            serveur
                .magasin
                .cles_annexes("service_memoire/")
                .expect("annexe créée")
                .len(),
            1
        );
        let liste = serveur.lister_services().await.expect("instances listées");
        assert_eq!(liste.points[0].instances, vec!["x"]);
        assert!(
            serveur
                .modifications_service(
                    "vpn-service",
                    "x",
                    false,
                    nos_services::previsualisation::FormatModifications::Cli
                )
                .await
                .expect("modifications lues")
                .is_empty()
        );
        assert!(matches!(
            serveur
                .verifier_synchro_service("vpn-service", "x")
                .await
                .expect("synchro vérifiée"),
            nos_services::redeploiement::EtatSynchroService::Synchronise
        ));
        let modification = nos_north::commandes::DemandeService::Modifier {
            point: "vpn-service".to_owned(),
            cle: "x".to_owned(),
            donnees_xml: "<service xmlns=\"urn:service:fixture\"><name>x</name></service>"
                .to_owned(),
        };
        let projet_modif = serveur
            .calculer_service(
                &modification,
                nos_services::previsualisation::FormatPrevisualisation::Diff,
                false,
            )
            .await
            .expect("modification calculée");
        assert!(projet_modif.vide);
        let redeploiement = nos_north::commandes::DemandeService::Redeployer {
            point: "vpn-service".to_owned(),
            cle: "x".to_owned(),
        };
        assert!(
            serveur
                .calculer_service(
                    &redeploiement,
                    nos_services::previsualisation::FormatPrevisualisation::Diff,
                    false
                )
                .await
                .expect("re-deploy calculé")
                .vide
        );
        let suppression = nos_north::commandes::DemandeService::Supprimer {
            point: "vpn-service".to_owned(),
            cle: "x".to_owned(),
        };
        let rapport_suppr = serveur
            .appliquer_service(&suppression, None, "suppression de service", "alice")
            .await
            .expect("suppression appliquée");
        assert!(rapport_suppr.version.is_some());
        let cles = serveur
            .magasin
            .cles_annexes("service_memoire/")
            .expect("annexe mémoire écrite");
        assert!(cles.is_empty());
        drop(serveur);
        let service = Serveur::ouvrir(&config).expect("redémarrage réussi");
        assert_eq!(
            service
                .memoire_service()
                .expect("mémoire rechargée")
                .instances()
                .len(),
            0
        );
        let _ = std::fs::remove_dir_all(dossier);
    }

    // exigence: BRIEF-SEC-2, BRIEF-SEC-5
    #[tokio::test]
    async fn etat_transaction_neuf_ne_reclame_pas_la_cle_maitresse() {
        let dossier =
            std::env::temp_dir().join(format!("nos-server-j2-etat-{}", std::process::id()));
        let cache = std::env::temp_dir().join(format!("nos-cache-j2-etat-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dossier);
        let _ = std::fs::remove_dir_all(&cache);
        let config = Configuration {
            donnees: dossier.clone(),
            cache_schemas: cache.clone(),
            profils: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../profils"),
            ..Configuration::default()
        };
        let serveur = Serveur::ouvrir(&config).expect("magasin neuf ouvert");
        let mut sortie = Vec::new();
        let mut erreurs = Vec::new();
        let code = executer_j2(
            &args_vec(&["transaction", "etat"]),
            &serveur,
            &mut sortie,
            &mut erreurs,
        )
        .await;
        assert_eq!(code, CodeSortie::Succes);
        assert!(erreurs.is_empty());
        let _ = std::fs::remove_dir_all(dossier);
        let _ = std::fs::remove_dir_all(cache);
    }

    // exigence: BRIEF-TEST-1
    #[test]
    fn horloge_ne_retourne_pas_zero_en_execution_normale() {
        assert!(maintenant().0 > 0);
    }

    async fn executer_sans_secret(
        args: &[&str],
        serveur: &Serveur,
        secret: &str,
    ) -> (CodeSortie, String, String) {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = executer(&args_vec(args), serveur, &mut out, &mut err).await;
        let texte_out = String::from_utf8_lossy(&out).into_owned();
        let texte_err = String::from_utf8_lossy(&err).into_owned();
        assert!(
            !texte_out.contains(secret),
            "fuite du secret sur la sortie standard pour {args:?}"
        );
        assert!(
            !texte_err.contains(secret),
            "fuite du secret sur la sortie d'erreur pour {args:?}"
        );
        (code, texte_out, texte_err)
    }

    // exigence: BRIEF-TEST-1, BRIEF-SEC-1
    #[tokio::test]
    async fn parcours_bout_en_bout_avec_simulateur_netconf() {
        let var_u = "CARGO_PKG_NAME";
        let var_p = "CARGO_MANIFEST_DIR";
        let utilisateur = std::env::var(var_u).expect("CARGO_PKG_NAME défini par cargo");
        let secret = std::env::var(var_p).expect("CARGO_MANIFEST_DIR défini par cargo");

        let sim = demarrer_simulateur_nokia(&utilisateur, &secret).await;
        let port = sim.adresse().port().to_string();
        let empreinte_hote = sim.empreinte_cle_hote();

        let racine_tmp =
            std::env::temp_dir().join(format!("nos-server-e2e-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&racine_tmp);
        let config = Configuration {
            donnees: racine_tmp.join("donnees"),
            cache_schemas: racine_tmp.join("cache-schemas"),
            profils: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../profils"),
            ..Configuration::default()
        };

        let serveur = Serveur::ouvrir(&config).expect("ouverture serveur");
        let id_r1 = IdEquipement::nouveau("r1").expect("id r1 valide");

        // 1. Ajout de l'équipement r1
        let (code, out, _err) = executer_sans_secret(
            &[
                "equipement",
                "r1",
                "ajouter",
                "--hote",
                "127.0.0.1",
                "--port",
                &port,
                "--profil",
                "nokia-sros",
                "--empreinte-hote",
                &empreinte_hote,
                "--var-utilisateur",
                var_u,
                "--var-mot-de-passe",
                var_p,
            ],
            &serveur,
            &secret,
        )
        .await;
        assert_eq!(code, CodeSortie::Succes);
        assert!(out.contains("r1 : ajouté"));

        // 2. Avant synchronisation, check-sync signale « jamais synchronisé »
        let (code, out, _err) =
            executer_sans_secret(&["equipement", "r1", "check-sync"], &serveur, &secret).await;
        assert_eq!(code, CodeSortie::Ecart);
        assert!(out.contains("jamais synchronisé"));

        // 3. charger-modeles et réutilisation du ContexteYang tant que l'empreinte ne change pas
        let (code, out, err) =
            executer_sans_secret(&["equipement", "r1", "charger-modeles"], &serveur, &secret).await;
        assert_eq!(code, CodeSortie::Succes, "err: {err}");
        assert!(out.contains("r1 : modèles chargés"));

        let ctx1 = serveur.modeles(&id_r1).await.expect("contexte 1");
        let ctx2 = serveur.modeles(&id_r1).await.expect("contexte 2");
        assert!(
            Arc::ptr_eq(&ctx1, &ctx2),
            "le ContexteYang compilé doit être réutilisé tant que l'empreinte ne change pas"
        );

        // 4. sync-from
        let (code, out, err) =
            executer_sans_secret(&["equipement", "r1", "sync-from"], &serveur, &secret).await;
        assert_eq!(code, CodeSortie::Succes, "err: {err}");
        assert!(out.contains("r1 : synchronisé"));

        // 5. show-config
        let (code, out, _err) =
            executer_sans_secret(&["equipement", "r1", "show-config"], &serveur, &secret).await;
        assert_eq!(code, CodeSortie::Succes);
        assert!(out.contains("<name>sr-initial</name>"));

        // 6. plan (hors-ligne, y compris sur une nouvelle instance de Serveur)
        drop(serveur);
        let serveur2 = Serveur::ouvrir(&config).expect("réouverture serveur");
        let (code, texte_plan, err) = executer_sans_secret(
            &[
                "equipement",
                "r1",
                "plan",
                "--set",
                "/nokia-conf:configure/system/name=sr-modifie",
            ],
            &serveur2,
            &secret,
        )
        .await;
        assert_eq!(code, CodeSortie::Succes, "err: {err}");
        assert!(texte_plan.contains("sr-modifie"));
        assert!(texte_plan.contains("empreinte :"));

        // 7. appliquer
        let (code, out, err) = executer_sans_secret(
            &[
                "equipement",
                "r1",
                "appliquer",
                "--set",
                "/nokia-conf:configure/system/name=sr-modifie",
                "--message",
                "renommer systeme",
            ],
            &serveur2,
            &secret,
        )
        .await;
        assert_eq!(code, CodeSortie::Succes, "err: {err}");
        assert!(out.contains("appliqué : équipement r1"));

        // 8. check-sync et compare-config (« en phase »)
        let (code, out, _err) =
            executer_sans_secret(&["equipement", "r1", "check-sync"], &serveur2, &secret).await;
        assert_eq!(code, CodeSortie::Succes);
        assert!(out.contains("r1 : en phase"));

        let (code, out, _err) =
            executer_sans_secret(&["equipement", "r1", "compare-config"], &serveur2, &secret).await;
        assert_eq!(code, CodeSortie::Succes);
        assert!(out.is_empty());

        // 9. historique et détail du dernier commit
        let (code, texte_hist, _err) =
            executer_sans_secret(&["historique"], &serveur2, &secret).await;
        assert_eq!(code, CodeSortie::Succes);
        assert!(texte_hist.contains("renommer systeme"));

        let dernier = serveur2
            .magasin
            .dernier_commit()
            .expect("lecture dernier commit")
            .expect("au moins un commit");
        let num_str = dernier.0.to_string();
        let (code, texte_detail, err) = executer_sans_secret(
            &["historique", &num_str, "--equipement", "r1"],
            &serveur2,
            &secret,
        )
        .await;
        assert_eq!(code, CodeSortie::Succes, "err: {err}");
        assert!(texte_detail.contains("renommer systeme"));
        assert!(texte_detail.contains("sr-modifie"));

        // 10. Écart provoqué : modification hors-bande du simulateur puis check-sync et compare-config
        let xml_derive = r#"<data xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><configure xmlns="urn:nokia.com:sros:ns:yang:sr:conf"><system><name>sr-derive</name></system></configure></data>"#;
        sim.remplacer_config(
            Datastore::Running,
            NoeudXml::analyser(xml_derive).expect("xml dérive valide"),
        );
        let (code, out, _err) =
            executer_sans_secret(&["equipement", "r1", "check-sync"], &serveur2, &secret).await;
        assert_eq!(code, CodeSortie::Ecart);
        assert!(out.contains("écart avec la copie"));

        let (code, out, _err) =
            executer_sans_secret(&["equipement", "r1", "compare-config"], &serveur2, &secret).await;
        assert_eq!(code, CodeSortie::Ecart);
        assert!(out.contains("sr-derive"));

        sim.arreter().await;
        let _ = std::fs::remove_dir_all(racine_tmp);
    }

    // exigence: BRIEF-TEST-1
    #[tokio::test]
    async fn deux_equipements_memes_modeles_modeles_et_detail_commit() {
        let var_u = "CARGO_PKG_NAME";
        let var_p = "CARGO_MANIFEST_DIR";
        let utilisateur = std::env::var(var_u).expect("CARGO_PKG_NAME défini par cargo");
        let secret = std::env::var(var_p).expect("CARGO_MANIFEST_DIR défini par cargo");

        let sim = demarrer_simulateur_nokia(&utilisateur, &secret).await;
        let port = sim.adresse().port().to_string();
        let empreinte_hote = sim.empreinte_cle_hote();

        let racine_tmp =
            std::env::temp_dir().join(format!("nos-server-2eq-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&racine_tmp);
        let config = Configuration {
            donnees: racine_tmp.join("donnees"),
            cache_schemas: racine_tmp.join("cache-schemas"),
            profils: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../profils"),
            ..Configuration::default()
        };

        let serveur = Serveur::ouvrir(&config).expect("ouverture serveur");
        let id_r1 = IdEquipement::nouveau("r1").expect("id r1 valide");
        let id_r2 = IdEquipement::nouveau("r2").expect("id r2 valide");

        for id in ["r1", "r2"] {
            let (code, _out, err) = executer_sans_secret(
                &[
                    "equipement",
                    id,
                    "ajouter",
                    "--hote",
                    "127.0.0.1",
                    "--port",
                    &port,
                    "--profil",
                    "nokia-sros",
                    "--empreinte-hote",
                    &empreinte_hote,
                    "--var-utilisateur",
                    var_u,
                    "--var-mot-de-passe",
                    var_p,
                ],
                &serveur,
                &secret,
            )
            .await;
            assert_eq!(code, CodeSortie::Succes, "err: {err}");
        }

        let r1_sync = serveur
            .synchroniser_depuis(&id_r1, "alice")
            .await
            .expect("sync r1");
        let r2_sync = serveur
            .synchroniser_depuis(&id_r2, "alice")
            .await
            .expect("sync r2");
        let commit_r1 = r1_sync.version.expect("version r1");
        let commit_r2 = r2_sync.version.expect("version r2");

        // Réouverture à froid : `par_empreinte` et `par_equipement` sont vides.
        // Le premier `modeles(&id_r1)` peuple `par_empreinte`, le second `modeles(&id_r2)`
        // emprunte la branche `par_empreinte.get(&emp)` (sans double verrouillage).
        drop(serveur);
        let serveur_froid = Serveur::ouvrir(&config).expect("réouverture à froid");
        let ctx_r1 = serveur_froid.modeles(&id_r1).await.expect("modeles r1");
        let ctx_r2 = serveur_froid.modeles(&id_r2).await.expect("modeles r2");
        assert!(
            Arc::ptr_eq(&ctx_r1, &ctx_r2),
            "r1 et r2 partagent la même instance Arc<ContexteYang>"
        );

        // Même vérification en passant par la reconstruction depuis les capacités (sans fichiers .xml).
        drop(serveur_froid);
        let _ = std::fs::remove_dir_all(config.donnees.join("schemas"));
        let serveur_sans_xml = Serveur::ouvrir(&config).expect("réouverture sans xml");
        let ctx_caps_r1 = serveur_sans_xml
            .modeles(&id_r1)
            .await
            .expect("modeles r1 depuis capacités");
        let ctx_caps_r2 = serveur_sans_xml
            .modeles(&id_r2)
            .await
            .expect("modeles r2 depuis capacités");
        assert!(Arc::ptr_eq(&ctx_caps_r1, &ctx_caps_r2));

        // Et vérification via `detail_commit` à froid (sans fichiers .xml).
        drop(serveur_sans_xml);
        let _ = std::fs::remove_dir_all(config.donnees.join("schemas"));
        let serveur_detail = Serveur::ouvrir(&config).expect("réouverture pour detail_commit");
        let d1 = serveur_detail
            .detail_commit(commit_r1)
            .await
            .expect("detail_commit r1")
            .expect("commit r1 présent");
        let d2 = serveur_detail
            .detail_commit(commit_r2)
            .await
            .expect("detail_commit r2")
            .expect("commit r2 présent");
        assert_eq!(d1.resume.numero, commit_r1);
        assert_eq!(d2.resume.numero, commit_r2);

        sim.arreter().await;
        let _ = std::fs::remove_dir_all(racine_tmp);
    }

    // exigence: BRIEF-TEST-1
    #[tokio::test]
    async fn invalidation_contexte_si_capacites_changent_et_retrait_equipement() {
        let var_u = "CARGO_PKG_NAME";
        let var_p = "CARGO_MANIFEST_DIR";
        let utilisateur = std::env::var(var_u).expect("CARGO_PKG_NAME défini par cargo");
        let secret = std::env::var(var_p).expect("CARGO_MANIFEST_DIR défini par cargo");

        let sim = demarrer_simulateur_nokia(&utilisateur, &secret).await;
        let port = sim.adresse().port().to_string();
        let empreinte_hote = sim.empreinte_cle_hote();

        let racine_tmp =
            std::env::temp_dir().join(format!("nos-server-inval-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&racine_tmp);
        let config = Configuration {
            donnees: racine_tmp.join("donnees"),
            cache_schemas: racine_tmp.join("cache-schemas"),
            profils: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../profils"),
            ..Configuration::default()
        };

        let serveur = Serveur::ouvrir(&config).expect("ouverture serveur");
        let id_r1 = IdEquipement::nouveau("r1").expect("id r1 valide");
        let eq = Equipement {
            id: id_r1.clone(),
            hote: "127.0.0.1".to_owned(),
            port: port.parse().expect("port valide"),
            profil: "nokia-sros".to_owned(),
            identifiants: nos_devices::inventaire::SourceIdentifiants::Environnement {
                utilisateur: var_u.to_owned(),
                mot_de_passe: var_p.to_owned(),
            },
            empreinte_hote,
            capacites: Vec::new(),
        };
        serveur
            .ajouter_equipement(eq, "alice")
            .await
            .expect("ajout r1");
        let ctx_initial = serveur
            .charger_modeles(&id_r1, "alice")
            .await
            .expect("chargement initial");
        assert!(serveur.chemin_schema_equipement(&id_r1).exists());

        // On dépose une nouvelle révision de `nokia-conf` dans le cache et dans les capacités
        // enregistrées de r1 : le contexte en mémoire et le fichier `<id>.xml` (écrit avec les
        // anciennes capacités) doivent être invalidés au profit du nouveau schéma compilé.
        let module_v2 = MODULE_NOKIA_CONF.replace("revision 2025-10-01;", "revision 2025-11-01;");
        std::fs::write(
            config.cache_schemas.join("nokia-conf@2025-11-01.yang"),
            module_v2,
        )
        .expect("écriture module nokia-conf@2025-11-01 dans le cache");

        let nouvelles_caps: Vec<String> = Inventaire::sur(&serveur.magasin)
            .obtenir(&id_r1)
            .expect("lecture r1")
            .expect("r1 existe")
            .capacites
            .into_iter()
            .map(|c| c.replace("revision=2025-10-01", "revision=2025-11-01"))
            .collect();
        Inventaire::sur(&serveur.magasin)
            .memoriser_capacites(&id_r1, &nouvelles_caps, "alice", maintenant())
            .expect("mémorisation nouvelles capacités");

        let ctx_nouveau = serveur
            .modeles(&id_r1)
            .await
            .expect("modeles après changement de capacités");
        assert_ne!(
            ctx_initial.empreinte(),
            ctx_nouveau.empreinte(),
            "le contexte doit être reconstruit quand les capacités enregistrées diffèrent du fichier"
        );

        // Un retrait en échec (équipement inconnu) renvoie une erreur, tandis que le retrait
        // réussi de r1 supprime bien son fichier de schéma `<id>.xml`.
        let id_inconnu = IdEquipement::nouveau("inconnu").expect("id valide");
        assert!(
            serveur
                .retirer_equipement(&id_inconnu, "alice")
                .await
                .is_err()
        );
        assert!(serveur.chemin_schema_equipement(&id_r1).exists());

        serveur
            .retirer_equipement(&id_r1, "alice")
            .await
            .expect("retrait r1 réussi");
        assert!(!serveur.chemin_schema_equipement(&id_r1).exists());

        sim.arreter().await;
        let _ = std::fs::remove_dir_all(racine_tmp);
    }

    // exigence: BRIEF-TEST-1
    // référence de spec non reconnue (pas une citation active): NSO-TXN-ATOMIQUE-02
    #[tokio::test]
    async fn synchronisation_clot_transaction_inachevee_y_compris_inchange() {
        let var_u = "CARGO_PKG_NAME";
        let var_p = "CARGO_MANIFEST_DIR";
        let utilisateur = std::env::var(var_u).expect("CARGO_PKG_NAME défini par cargo");
        let mot_de_passe = std::env::var(var_p).expect("CARGO_MANIFEST_DIR défini par cargo");

        let sim = demarrer_simulateur_nokia(&utilisateur, &mot_de_passe).await;
        let port = sim.adresse().port().to_string();
        let empreinte_hote = sim.empreinte_cle_hote();

        let racine_tmp =
            std::env::temp_dir().join(format!("nos-server-clot-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&racine_tmp);
        let config = Configuration {
            donnees: racine_tmp.join("donnees"),
            cache_schemas: racine_tmp.join("cache-schemas"),
            profils: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../profils"),
            ..Configuration::default()
        };

        let serveur = Serveur::ouvrir(&config).expect("ouverture serveur");
        let id_r1 = IdEquipement::nouveau("r1").expect("id r1 valide");
        let eq = Equipement {
            id: id_r1.clone(),
            hote: "127.0.0.1".to_owned(),
            port: port.parse().expect("port valide"),
            profil: "nokia-sros".to_owned(),
            identifiants: nos_devices::inventaire::SourceIdentifiants::Environnement {
                utilisateur: var_u.to_owned(),
                mot_de_passe: var_p.to_owned(),
            },
            empreinte_hote,
            capacites: Vec::new(),
        };
        serveur
            .ajouter_equipement(eq, "alice")
            .await
            .expect("ajout r1");

        // Première synchronisation pour établir la copie de référence.
        let r1 = serveur
            .synchroniser_depuis(&id_r1, "alice")
            .await
            .expect("premier sync-from");
        assert!(!r1.inchange);

        // On insère une transaction inachevée dans le magasin.
        let emp = EmpreintePlan::depuis_octets([0x11; 32]);
        serveur
            .magasin
            .valider_commit(NouveauCommit {
                auteur: "alice".to_owned(),
                message: message_debut(IdTransaction::depuis_valeur(0x42), &id_r1, &emp),
                horodatage: maintenant(),
                changements: Vec::new(),
            })
            .expect("marqueur début");
        assert_eq!(
            serveur
                .transactions_a_resoudre(&id_r1)
                .await
                .expect("lecture transactions")
                .len(),
            1
        );

        // Appel direct à synchroniser_depuis (hors de la commande sync-from de WP125)
        // alors que la configuration sur l'équipement est inchangée.
        let r2 = serveur
            .synchroniser_depuis(&id_r1, "alice")
            .await
            .expect("second sync-from inchangé");
        assert!(r2.inchange);
        assert!(
            serveur
                .transactions_a_resoudre(&id_r1)
                .await
                .expect("transactions après sync inchangé")
                .is_empty(),
            "la transaction inachevée doit être close après synchroniser_depuis, même inchangé"
        );

        // Même vérification quand la configuration a changé sur le simulateur.
        let xml_mod = r#"<data xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><configure xmlns="urn:nokia.com:sros:ns:yang:sr:conf"><system><name>sr-externe</name></system></configure></data>"#;
        sim.remplacer_config(
            Datastore::Running,
            NoeudXml::analyser(xml_mod).expect("xml modifié"),
        );
        serveur
            .magasin
            .valider_commit(NouveauCommit {
                auteur: "alice".to_owned(),
                message: message_debut(IdTransaction::depuis_valeur(0x43), &id_r1, &emp),
                horodatage: maintenant(),
                changements: Vec::new(),
            })
            .expect("second marqueur début");
        assert_eq!(
            serveur
                .transactions_a_resoudre(&id_r1)
                .await
                .expect("lecture transactions")
                .len(),
            1
        );

        let r3 = serveur
            .synchroniser_depuis(&id_r1, "alice")
            .await
            .expect("troisième sync-from avec changement");
        assert!(!r3.inchange);
        assert!(
            serveur
                .transactions_a_resoudre(&id_r1)
                .await
                .expect("transactions après sync modifié")
                .is_empty(),
            "la transaction inachevée doit être close après synchroniser_depuis"
        );

        sim.arreter().await;
        let _ = std::fs::remove_dir_all(racine_tmp);
    }

    #[test]
    fn une_annexe_de_memoire_annoncee_mais_absente_est_une_erreur() {
        let racine = dossier_test("annexe-absente");
        let magasin = Magasin::ouvrir(&racine.join("store.redb"), OptionsMagasin::default())
            .expect("magasin créé");
        let erreur = lire_annexe_obligatoire(&magasin, "service_memoire/module:service[name='x']")
            .expect_err("annexe absente refusée");
        assert!(
            erreur
                .to_string()
                .contains("annexe de mémoire listée mais absente")
        );
        let _ = std::fs::remove_dir_all(racine);
    }

    #[test]
    fn point_instance_resout_deux_points_ayant_la_meme_cle() {
        let yang_ncs = r#"module tailf-ncs { yang-version 1.1; namespace "http://tail-f.com/yang/ncs"; prefix ncs; extension servicepoint { argument name; } }"#;
        let yang_a = r#"module service-a { yang-version 1.1; namespace "urn:service:a"; prefix a; import tailf-ncs { prefix ncs; } list vpn { key name; ncs:servicepoint "pointA"; leaf name { type string; } } }"#;
        let yang_b = r#"module service-b { yang-version 1.1; namespace "urn:service:b"; prefix b; import tailf-ncs { prefix ncs; } list vpn { key name; ncs:servicepoint "pointB"; leaf name { type string; } } }"#;
        let schema = Arc::new(
            ConstructeurContexte::nouveau()
                .ajouter_module_texte(yang_ncs, nos_yang::contexte::FormatSource::Yang)
                .and_then(|constructeur| {
                    constructeur
                        .ajouter_module_texte(yang_a, nos_yang::contexte::FormatSource::Yang)
                })
                .and_then(|constructeur| {
                    constructeur
                        .ajouter_module_texte(yang_b, nos_yang::contexte::FormatSource::Yang)
                })
                .and_then(ConstructeurContexte::compiler)
                .expect("schéma des deux points compilé"),
        );
        let dossier = dossier_test("points-meme-cle");
        let configuration = Configuration {
            donnees: dossier.join("data"),
            cache_schemas: dossier.join("cache"),
            profils: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../profils"),
            ..Configuration::default()
        };
        let serveur = Serveur::ouvrir(&configuration).expect("serveur ouvert");
        serveur
            .schemas_services
            .par_equipement
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert("schema-test".to_owned(), schema);
        let chemin = nos_data::chemin::CheminDonnees::analyser("/service-b:vpn[name='vpn1']")
            .expect("chemin du point B analysé");
        let instance = IdInstance::depuis_chemin(&chemin);
        assert_eq!(serveur.point_instance(&instance).as_deref(), Some("pointB"));
        let _ = std::fs::remove_dir_all(dossier);
    }

    #[test]
    fn cle_service_compare_toutes_les_cles_dans_leur_ordre() {
        let chemin = nos_data::chemin::CheminDonnees::analyser(
            "/service-a:vpn[first='alpha'][second='beta']",
        )
        .expect("chemin à clés multiples analysé");
        assert!(cle_instance_correspond(&chemin, "alpha,beta"));
        assert!(!cle_instance_correspond(&chemin, "beta,alpha"));
        assert!(!cle_instance_correspond(&chemin, "alpha"));
        let chemin_virgule = nos_data::chemin::CheminDonnees::analyser(
            "/service-a:vpn[first='alpha,beta'][second='gamma']",
        )
        .expect("chemin à valeur contenant une virgule analysé");
        assert!(!cle_instance_correspond(
            &chemin_virgule,
            "alpha,beta,gamma"
        ));
    }

    #[tokio::test]
    async fn deux_modifications_concurrentes_de_la_meme_instance_sont_serialisees() {
        let dossier = dossier_test("verrou-service-concurrent");
        let configuration = Configuration {
            donnees: dossier.join("data"),
            cache_schemas: dossier.join("cache"),
            profils: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../profils"),
            transactions: crate::config::ReglagesServeur {
                delai_verrou: std::time::Duration::from_millis(2),
                ..Default::default()
            },
            ..Configuration::default()
        };
        let serveur = Serveur::ouvrir(&configuration).expect("serveur ouvert");
        let cles = vec!["service:pointA/service-a:vpn[name='vpn1']".to_owned()];
        let garde = serveur
            .verrouiller_instances(&cles)
            .await
            .expect("premier verrou obtenu");
        let seconde = serveur.verrouiller_instances(&cles).await;
        assert!(
            seconde.is_err(),
            "la seconde modification concurrente doit échouer"
        );
        drop(garde);
        let _ = std::fs::remove_dir_all(dossier);
    }

    #[test]
    fn lecture_template_est_bornee_et_refuse_les_liens_symboliques() {
        let racine = dossier_test("fichier-borne");
        let normal = racine.join("normal.xml");
        std::fs::write(&normal, "<template/>").expect("template écrit");
        assert_eq!(
            lire_fichier_service(&normal, true).as_deref(),
            Ok("<template/>")
        );
        let trop_grand = racine.join("trop-grand.xml");
        std::fs::write(&trop_grand, vec![b'x'; LIMITE_FICHIER_SERVICE as usize + 1])
            .expect("fichier de test écrit");
        assert!(lire_fichier_service(&trop_grand, true).is_err());
        #[cfg(unix)]
        {
            let lien = racine.join("lien.yaml");
            std::os::unix::fs::symlink(&normal, &lien).expect("lien de test créé");
            assert!(lire_fichier_service(&lien, true).is_err());
        }
        let _ = std::fs::remove_dir_all(racine);
    }

    #[tokio::test]
    async fn memoire_corrompue_nempeche_pas_ouverture_mais_echoue_au_chargement_service() {
        let dossier = dossier_test("memoire-lazy-corrompue");
        let configuration = Configuration {
            donnees: dossier.join("data"),
            cache_schemas: dossier.join("cache"),
            profils: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../profils"),
            ..Configuration::default()
        };
        {
            let serveur = Serveur::ouvrir(&configuration).expect("ouverture sans lire la mémoire");
            serveur
                .magasin
                .valider_commit(NouveauCommit {
                    auteur: "test".to_owned(),
                    message: "annexe de test corrompue".to_owned(),
                    horodatage: maintenant(),
                    changements: vec![nos_store::moteur::ChangementEquipement::Annexe {
                        cle: format!("{PREFIXE_ANNEXE_MEMOIRE}/fixture:service[name='x']"),
                        octets: Some(vec![0, 1, 2]),
                    }],
                })
                .expect("annexe corrompue enregistrée");
        }
        let serveur = Serveur::ouvrir(&configuration).expect("J1/J2 ne lit pas la mémoire service");
        assert!(
            serveur
                .memoire_services
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_none()
        );
        let erreur = serveur
            .charger()
            .await
            .expect_err("chargement service refuse la corruption");
        assert!(matches!(
            erreur,
            nos_services::erreurs::ErreurService::MemoireCorrompue { .. }
        ));
        let _ = std::fs::remove_dir_all(dossier);
    }

    #[test]
    fn schemas_de_tous_les_equipements_sont_ordonnes_et_visibles() {
        let schemas = SchemaServices::default();
        let schema = Arc::new(
            ConstructeurContexte::nouveau()
                .compiler()
                .expect("schéma vide compilé"),
        );
        {
            let mut par_equipement = schemas
                .par_equipement
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            par_equipement.insert("r-b".to_owned(), Arc::clone(&schema));
            par_equipement.insert("r-a".to_owned(), schema);
        }
        schemas
            .profils
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend([
                (String::from("r-a"), String::from("même-profil")),
                (String::from("r-b"), String::from("même-profil")),
            ]);
        schemas
            .par_paquet
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                "paquet-schema".to_owned(),
                Arc::new(
                    ConstructeurContexte::nouveau()
                        .compiler()
                        .expect("schéma paquet compilé"),
                ),
            );
        assert_eq!(schemas.equipements(), vec!["r-a", "r-b"]);
        assert_eq!(schemas.profil("r-a").as_deref(), Some("même-profil"));
        assert_eq!(schemas.profil("r-b").as_deref(), Some("même-profil"));
    }

    /// Régression WP423 (4e et 5e passes) : concurrence sur la candidate partagée, `persist`,
    /// arrêt du serveur. Les tests passent par le trait `Coeur`, comme les portes.
    mod regression_j4 {
        use super::*;
        use nos_data::chemin::CheminDonnees;
        use nos_north::tls::{
            Coeur, ConfirmeNord, Datastore, Identite, Methode, ModificationNord, OptionsCommitNord,
            Porte, VersionLue,
        };

        const MODULE_DEUX_FEUILLES: &str = r#"module nokia-conf {
            yang-version 1.1;
            namespace "urn:nokia.com:sros:ns:yang:sr:conf";
            prefix conf;
            revision 2025-10-01;
            container configure {
                container system {
                    leaf name { type string; }
                    leaf contact { type string; }
                }
            }
        }"#;

        struct PosteJ4 {
            dossier: PathBuf,
            configuration: Configuration,
            serveur: Arc<Serveur>,
            coeur: Arc<CoeurServeur>,
            simulateurs: Vec<nos_testkit::sim_netconf::PoigneeSimulateur>,
            ids: Vec<IdEquipement>,
        }

        /// Monte un serveur sur un dossier temporaire avec `nombre` équipements simulés locaux
        /// (`r1`, `r2`…) déjà synchronisés ; chacun a `name = equip-<n>-initial` et
        /// `contact = contact-initial`.
        async fn monter_poste_j4(nom: &str, nombre: usize) -> PosteJ4 {
            let var_u = "CARGO_PKG_NAME";
            let var_p = "CARGO_MANIFEST_DIR";
            let utilisateur = std::env::var(var_u).expect("variable de test définie");
            let secret = std::env::var(var_p).expect("secret de test défini");
            let dossier = dossier_test(nom);
            let configuration = Configuration {
                donnees: dossier.join("donnees"),
                cache_schemas: dossier.join("cache-schemas"),
                profils: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../profils"),
                ..Configuration::default()
            };
            let serveur =
                Arc::new(Serveur::ouvrir(&configuration).expect("serveur de test ouvert"));
            let mut simulateurs = Vec::new();
            let mut ids = Vec::new();
            for rang in 1..=nombre {
                let mut config_sim = ConfigSimulateur::nouvelle_j2(
                    &format!("sim-wp423-{rang}"),
                    Authentification::MotDePasse {
                        utilisateur: utilisateur.clone(),
                        mot_de_passe: secret.clone(),
                    },
                );
                config_sim.capacites_supplementaires = vec![
                    "urn:nokia.com:sros:ns:yang:sr:conf?module=nokia-conf&revision=2025-10-01"
                        .to_owned(),
                ];
                config_sim.modules = vec![ModuleYang {
                    nom: "nokia-conf".to_owned(),
                    revision: "2025-10-01".to_owned(),
                    espace_noms: "urn:nokia.com:sros:ns:yang:sr:conf".to_owned(),
                    texte: MODULE_DEUX_FEUILLES.to_owned(),
                }];
                let xml_init = format!(
                    r#"<data xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><configure xmlns="urn:nokia.com:sros:ns:yang:sr:conf"><system><name>equip-{rang}-initial</name><contact>contact-initial</contact></system></configure></data>"#
                );
                config_sim.config_initiale = Some(Arc::new(
                    NoeudXml::analyser(&xml_init).expect("xml initial valide"),
                ));
                let simulateur = Simulateur::demarrer(config_sim)
                    .await
                    .expect("simulateur démarré");
                let identifiant = format!("r{rang}");
                let port = simulateur.adresse().port().to_string();
                let empreinte = simulateur.empreinte_cle_hote();
                let (code, _, erreur) = executer_sans_secret(
                    &[
                        "equipement",
                        &identifiant,
                        "ajouter",
                        "--hote",
                        "127.0.0.1",
                        "--port",
                        &port,
                        "--profil",
                        "nokia-sros",
                        "--empreinte-hote",
                        &empreinte,
                        "--var-utilisateur",
                        var_u,
                        "--var-mot-de-passe",
                        var_p,
                    ],
                    &serveur,
                    &secret,
                )
                .await;
                assert_eq!(code, CodeSortie::Succes, "{erreur}");
                let (code, _, erreur) = executer_sans_secret(
                    &["equipement", &identifiant, "sync-from"],
                    &serveur,
                    &secret,
                )
                .await;
                assert_eq!(code, CodeSortie::Succes, "{erreur}");
                ids.push(IdEquipement::nouveau(&identifiant).expect("identifiant valide"));
                simulateurs.push(simulateur);
            }
            let schema_serveur = Arc::new(
                ConstructeurContexte::nouveau()
                    .ajouter_module_texte(
                        MODULE_DEUX_FEUILLES,
                        nos_yang::contexte::FormatSource::Yang,
                    )
                    .expect("module ajouté")
                    .compiler()
                    .expect("schéma serveur compilé"),
            );
            let coeur = Arc::new(CoeurServeur::nouveau(Arc::clone(&serveur), schema_serveur));
            PosteJ4 {
                dossier,
                configuration,
                serveur,
                coeur,
                simulateurs,
                ids,
            }
        }

        fn identite_test(session: u32) -> Identite {
            Identite::nouvelle(
                "porte-test",
                Methode::MotDePasse,
                "127.0.0.1".parse().expect("IP valide"),
                Porte::Netconf,
            )
            .avec_session(session)
        }

        fn chemin_feuille(feuille: &str) -> CheminDonnees {
            CheminDonnees::analyser(&format!("/nokia-conf:configure/system/{feuille}"))
                .expect("chemin de feuille valide")
        }

        fn valeur_de(arbre: &ArbreDonnees, feuille: &str) -> Option<String> {
            arbre
                .obtenir(&chemin_feuille(feuille))
                .and_then(|noeud| noeud.valeur())
                .map(nos_data::valeur::Valeur::canonique)
        }

        async fn running(serveur: &Serveur, id: &IdEquipement, feuille: &str) -> Option<String> {
            let arbre = serveur
                .lire_config(id, None)
                .await
                .expect("running lu")
                .expect("running présent");
            valeur_de(&arbre, feuille)
        }

        async fn candidate(
            coeur: &CoeurServeur,
            id: &IdEquipement,
            feuille: &str,
        ) -> Option<String> {
            let arbre = Coeur::lire_config(
                coeur,
                &identite_test(900),
                Datastore::Candidate,
                &nos_north::tls::CibleNord::Equipement {
                    id: id.clone(),
                    chemin: CheminDonnees::racine(),
                },
                VersionLue::Courante,
            )
            .await
            .expect("candidate lue")
            .expect("candidate présente");
            valeur_de(&arbre, feuille)
        }

        fn candidate_vide(coeur: &CoeurServeur) -> bool {
            coeur
                .candidate
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_empty()
        }

        /// Édition de `candidate` (fusion) d'une seule feuille.
        async fn edition(
            serveur: &Serveur,
            id: &IdEquipement,
            feuille: &str,
            valeur: &str,
        ) -> ModificationNord {
            let schema = serveur.modeles(id).await.expect("schéma de l'équipement");
            let xml = format!(
                r#"<configure xmlns="urn:nokia.com:sros:ns:yang:sr:conf"><system><{feuille}>{valeur}</{feuille}></system></configure>"#
            );
            let edition = nos_data::codec_xml::decoder_edition_xml(
                &schema,
                xml.as_bytes(),
                &nos_data::codec_xml::OptionsDecodage::default(),
            )
            .expect("édition décodée");
            ModificationNord {
                equipement: Some(id.clone()),
                cible: CibleModification::Edition(edition),
            }
        }

        /// Écriture directe sur `running` : l'arbre voulu est la copie courante modifiée.
        async fn voulue(
            serveur: &Serveur,
            id: &IdEquipement,
            feuille: &str,
            valeur: &str,
        ) -> ModificationNord {
            let mut arbre = serveur
                .lire_config(id, None)
                .await
                .expect("running lu")
                .expect("running présent");
            arbre
                .definir_texte(&chemin_feuille(feuille), valeur)
                .expect("valeur valide");
            ModificationNord {
                equipement: Some(id.clone()),
                cible: CibleModification::Voulue(arbre),
            }
        }

        fn est_candidate_perime(erreur: &ErreurNord) -> bool {
            matches!(
                erreur,
                ErreurNord::Protocole { app_tag: Some(tag), etiquette, .. }
                    if tag == "candidate-perime"
                        && *etiquette == nos_north::erreurs::EtiquetteErreur::OperationFailed
            )
        }

        fn fin(poste: PosteJ4) {
            let PosteJ4 {
                dossier,
                serveur,
                coeur,
                simulateurs,
                ..
            } = poste;
            drop(coeur);
            drop(serveur);
            drop(simulateurs);
            let _ = std::fs::remove_dir_all(dossier);
        }

        // exigence: RFC6241-8.3.1-MUST-1
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn deux_modifier_candidate_concurrents_gardent_les_deux_modifications() {
            let poste = monter_poste_j4("wp423-modif-concurrentes", 1).await;
            let id = poste.ids[0].clone();
            for tour in 0..40 {
                Coeur::annuler_candidate(&*poste.coeur, &identite_test(1))
                    .await
                    .expect("candidate remise à zéro");
                let nom = edition(&poste.serveur, &id, "name", &format!("nom-{tour}")).await;
                let contact =
                    edition(&poste.serveur, &id, "contact", &format!("contact-{tour}")).await;
                let (c1, c2) = (Arc::clone(&poste.coeur), Arc::clone(&poste.coeur));
                let (a, b) = tokio::join!(
                    tokio::spawn(async move {
                        Coeur::modifier_candidate(&*c1, &identite_test(1), vec![nom]).await
                    }),
                    tokio::spawn(async move {
                        Coeur::modifier_candidate(&*c2, &identite_test(2), vec![contact]).await
                    }),
                );
                a.expect("tâche 1 terminée").expect("modification nom");
                b.expect("tâche 2 terminée").expect("modification contact");
                assert_eq!(
                    candidate(&poste.coeur, &id, "name").await,
                    Some(format!("nom-{tour}")),
                    "tour {tour} : la modification de `name` est perdue"
                );
                assert_eq!(
                    candidate(&poste.coeur, &id, "contact").await,
                    Some(format!("contact-{tour}")),
                    "tour {tour} : la modification de `contact` est perdue"
                );
            }
            fin(poste);
        }

        // exigence: RFC6241-8.3.1-MUST-1
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn commit_candidate_et_annuler_candidate_ne_ressuscitent_aucune_entree() {
            let poste = monter_poste_j4("wp423-commit-annuler", 1).await;
            let id = poste.ids[0].clone();
            let session = identite_test(1);
            let mut attendu = "equip-1-initial".to_owned();

            // Annulation puis commit d'un plan déjà préparé : refusé, running intact.
            let modif = edition(&poste.serveur, &id, "name", "abandonne").await;
            Coeur::modifier_candidate(&*poste.coeur, &session, vec![modif])
                .await
                .expect("candidate modifiée");
            let plan = Coeur::preparer_plan_candidate(&*poste.coeur, &session)
                .await
                .expect("plan de candidate");
            Coeur::annuler_candidate(&*poste.coeur, &session)
                .await
                .expect("candidate annulée");
            let erreur = Coeur::appliquer_plan(
                &*poste.coeur,
                &session,
                &plan,
                &OptionsCommitNord::nouvelles("netconf commit"),
            )
            .await
            .expect_err("un plan de candidate annulée ne se publie pas");
            assert!(est_candidate_perime(&erreur), "{erreur:?}");
            assert_eq!(
                running(&poste.serveur, &id, "name").await,
                Some(attendu.clone())
            );
            assert!(candidate_vide(&poste.coeur), "aucune entrée ressuscitée");

            // Commit et annulation simultanés : l'un puis l'autre, jamais un mélange.
            for tour in 0..15 {
                let valeur = format!("tour-{tour}");
                let modif = edition(&poste.serveur, &id, "name", &valeur).await;
                Coeur::modifier_candidate(&*poste.coeur, &session, vec![modif])
                    .await
                    .expect("candidate modifiée");
                let plan = Coeur::preparer_plan_candidate(&*poste.coeur, &session)
                    .await
                    .expect("plan de candidate");
                let (c1, c2) = (Arc::clone(&poste.coeur), Arc::clone(&poste.coeur));
                let (commit, annulation) = tokio::join!(
                    tokio::spawn(async move {
                        Coeur::appliquer_plan(
                            &*c1,
                            &identite_test(1),
                            &plan,
                            &OptionsCommitNord::nouvelles("netconf commit"),
                        )
                        .await
                    }),
                    tokio::spawn(
                        async move { Coeur::annuler_candidate(&*c2, &identite_test(2)).await }
                    ),
                );
                annulation
                    .expect("tâche d'annulation terminée")
                    .expect("annulation");
                match commit.expect("tâche de commit terminée") {
                    Ok(_) => attendu = valeur,
                    Err(erreur) => assert!(
                        est_candidate_perime(&erreur),
                        "tour {tour} : refus inattendu {erreur:?}"
                    ),
                }
                assert!(
                    candidate_vide(&poste.coeur),
                    "tour {tour} : une entrée de candidate est ressuscitée"
                );
                assert_eq!(
                    running(&poste.serveur, &id, "name").await,
                    Some(attendu.clone()),
                    "tour {tour} : running doit refléter l'issue du commit"
                );
                assert_eq!(
                    candidate(&poste.coeur, &id, "name").await,
                    Some(attendu.clone()),
                    "tour {tour} : la candidate relue doit égaler running"
                );
                Coeur::annuler_candidate(&*poste.coeur, &session)
                    .await
                    .expect("candidate relue remise à zéro");
            }
            fin(poste);
        }

        // exigence: RFC6241-8.3.1-MUST-1
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn deux_commits_de_candidate_sur_la_meme_base_un_seul_reussit() {
            let poste = monter_poste_j4("wp423-commits-simultanes", 1).await;
            let id = poste.ids[0].clone();
            let session = identite_test(1);
            for (variante, deux_plans) in [("meme-plan", false), ("deux-plans", true)] {
                let valeur = format!("valeur-{variante}");
                let modif = edition(&poste.serveur, &id, "name", &valeur).await;
                Coeur::modifier_candidate(&*poste.coeur, &session, vec![modif])
                    .await
                    .expect("candidate modifiée");
                let plan_a = Coeur::preparer_plan_candidate(&*poste.coeur, &session)
                    .await
                    .expect("premier plan");
                let plan_b = if deux_plans {
                    Coeur::preparer_plan_candidate(&*poste.coeur, &session)
                        .await
                        .expect("second plan")
                } else {
                    plan_a.clone()
                };
                let avant = poste
                    .serveur
                    .journal(Some(&id))
                    .await
                    .expect("journal lu")
                    .iter()
                    .filter(|commit| commit.message.starts_with("netconf commit"))
                    .count();
                let (c1, c2) = (Arc::clone(&poste.coeur), Arc::clone(&poste.coeur));
                let (a, b) = tokio::join!(
                    tokio::spawn(async move {
                        Coeur::appliquer_plan(
                            &*c1,
                            &identite_test(1),
                            &plan_a,
                            &OptionsCommitNord::nouvelles("netconf commit"),
                        )
                        .await
                    }),
                    tokio::spawn(async move {
                        Coeur::appliquer_plan(
                            &*c2,
                            &identite_test(2),
                            &plan_b,
                            &OptionsCommitNord::nouvelles("netconf commit"),
                        )
                        .await
                    }),
                );
                let resultats = [a.expect("tâche A terminée"), b.expect("tâche B terminée")];
                let reussis = resultats.iter().filter(|r| r.is_ok()).count();
                let perimes = resultats
                    .iter()
                    .filter(|r| r.as_ref().err().is_some_and(est_candidate_perime))
                    .count();
                assert_eq!(
                    (reussis, perimes),
                    (1, 1),
                    "{variante} : un commit réussit, l'autre est candidate-perime : {resultats:?}"
                );
                let apres = poste
                    .serveur
                    .journal(Some(&id))
                    .await
                    .expect("journal lu")
                    .iter()
                    .filter(|commit| commit.message.starts_with("netconf commit"))
                    .count();
                assert_eq!(apres, avant + 1, "{variante} : un seul commit écrit");
                assert_eq!(running(&poste.serveur, &id, "name").await, Some(valeur));
                Coeur::annuler_candidate(&*poste.coeur, &session)
                    .await
                    .expect("candidate remise à zéro");
            }
            fin(poste);
        }

        // exigence: RFC6241-8.3.1-MUST-1
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn candidate_sur_deux_equipements_plan_et_commit_couvrent_les_deux() {
            let poste = monter_poste_j4("wp423-deux-equipements", 2).await;
            let (r1, r2) = (poste.ids[0].clone(), poste.ids[1].clone());
            let session = identite_test(1);

            // r1 est dans la candidate mais inchangé ; seul r2 diffère : le plan n'est pas vide.
            let inchange = edition(&poste.serveur, &r1, "name", "equip-1-initial").await;
            let change = edition(&poste.serveur, &r2, "contact", "contact-r2").await;
            Coeur::modifier_candidate(&*poste.coeur, &session, vec![inchange, change])
                .await
                .expect("candidate modifiée");
            let plan = Coeur::preparer_plan_candidate(&*poste.coeur, &session)
                .await
                .expect("plan de candidate");
            assert_eq!(plan.equipements, vec![r1.clone(), r2.clone()]);
            assert!(
                !plan.vide,
                "la différence de r2 ne doit pas être masquée par r1"
            );
            let mut a_blanc = OptionsCommitNord::nouvelles("netconf commit");
            a_blanc.sans_effet = true;
            let resultat = Coeur::appliquer_plan(&*poste.coeur, &session, &plan, &a_blanc)
                .await
                .expect("commit à blanc");
            let texte = resultat.plan_texte.expect("texte du plan");
            assert!(
                texte.contains("contact-r2"),
                "le plan à blanc doit décrire r2 : {texte}"
            );
            assert_eq!(
                running(&poste.serveur, &r2, "contact").await.as_deref(),
                Some("contact-initial")
            );

            // Les deux équipements modifiés : le commit change les deux.
            let modif_r1 = edition(&poste.serveur, &r1, "contact", "contact-r1").await;
            Coeur::modifier_candidate(&*poste.coeur, &session, vec![modif_r1])
                .await
                .expect("r1 modifié");
            let plan = Coeur::preparer_plan_candidate(&*poste.coeur, &session)
                .await
                .expect("plan de candidate");
            assert_eq!(plan.equipements, vec![r1.clone(), r2.clone()]);
            assert!(!plan.vide);
            Coeur::appliquer_plan(
                &*poste.coeur,
                &session,
                &plan,
                &OptionsCommitNord::nouvelles("netconf commit"),
            )
            .await
            .expect("commit de la candidate");
            assert_eq!(
                running(&poste.serveur, &r1, "contact").await.as_deref(),
                Some("contact-r1")
            );
            assert_eq!(
                running(&poste.serveur, &r2, "contact").await.as_deref(),
                Some("contact-r2")
            );
            assert!(candidate_vide(&poste.coeur));
            fin(poste);
        }

        // exigence: RFC6241-8.4.1-MUST-5
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn fin_de_session_garde_le_commit_confirme_avec_persist_et_annule_sans() {
            let poste = monter_poste_j4("wp423-persist", 1).await;
            let id = poste.ids[0].clone();
            let coeur = &*poste.coeur;

            // Avec `persist` : la fin de session ne l'annule pas.
            let session = identite_test(31);
            let plan = Coeur::preparer_plan(
                coeur,
                &session,
                vec![voulue(&poste.serveur, &id, "name", "avec-persist").await],
            )
            .await
            .expect("plan préparé");
            let mut options = OptionsCommitNord::nouvelles("netconf commit");
            options.confirme = Some(ConfirmeNord {
                delai: std::time::Duration::from_secs(300),
                persist: Some("jeton-wp423".to_owned()),
            });
            Coeur::appliquer_plan(coeur, &session, &plan, &options)
                .await
                .expect("commit confirmé avec persist");
            Coeur::session_terminee(coeur, 31)
                .await
                .expect("fin de session");
            let etat = Coeur::etat_confirmation(coeur)
                .await
                .expect("état lu")
                .expect("le commit confirmé avec persist survit à sa session");
            assert_eq!(etat.persist.as_deref(), Some("jeton-wp423"));
            // La copie locale n'avance qu'à la confirmation.
            assert_eq!(
                running(&poste.serveur, &id, "name").await.as_deref(),
                Some("equip-1-initial")
            );
            Coeur::confirmer(coeur, &identite_test(32), etat.persist.as_deref())
                .await
                .expect("confirmation depuis une autre session");
            assert_eq!(
                running(&poste.serveur, &id, "name").await.as_deref(),
                Some("avec-persist")
            );
            assert!(
                Coeur::etat_confirmation(coeur)
                    .await
                    .expect("état lu")
                    .is_none()
            );

            // Sans `persist` : la fin de session l'annule et running revient en arrière.
            let session = identite_test(33);
            let plan = Coeur::preparer_plan(
                coeur,
                &session,
                vec![voulue(&poste.serveur, &id, "name", "sans-persist").await],
            )
            .await
            .expect("plan préparé");
            let mut options = OptionsCommitNord::nouvelles("netconf commit");
            options.confirme = Some(ConfirmeNord {
                delai: std::time::Duration::from_secs(300),
                persist: None,
            });
            Coeur::appliquer_plan(coeur, &session, &plan, &options)
                .await
                .expect("commit confirmé sans persist");
            assert!(
                Coeur::etat_confirmation(coeur)
                    .await
                    .expect("état lu")
                    .is_some()
            );
            Coeur::session_terminee(coeur, 33)
                .await
                .expect("fin de session");
            assert!(
                Coeur::etat_confirmation(coeur)
                    .await
                    .expect("état lu")
                    .is_none(),
                "sans persist, la fin de session annule le commit confirmé"
            );
            assert_eq!(
                running(&poste.serveur, &id, "name").await.as_deref(),
                Some("avec-persist")
            );
            fin(poste);
        }

        // exigence: RFC6241-8.4.1-MUST-5
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn arret_du_serveur_ne_confirme_ni_n_annule_puis_la_reprise_le_traite() {
            let poste = monter_poste_j4("wp423-arret", 1).await;
            let id = poste.ids[0].clone();
            let session = identite_test(41);
            let plan = Coeur::preparer_plan(
                &*poste.coeur,
                &session,
                vec![voulue(&poste.serveur, &id, "name", "en-attente-arret").await],
            )
            .await
            .expect("plan préparé");
            let mut options = OptionsCommitNord::nouvelles("netconf commit");
            options.confirme = Some(ConfirmeNord {
                delai: std::time::Duration::from_secs(300),
                persist: None,
            });
            let resultat = Coeur::appliquer_plan(&*poste.coeur, &session, &plan, &options)
                .await
                .expect("commit confirmé sans persist");

            // Chemin d'arrêt de `servir_j4` : `marquer_arret`, puis fermeture des sessions.
            poste.coeur.marquer_arret();
            Coeur::session_terminee(&*poste.coeur, 41)
                .await
                .expect("fermeture de session à l'arrêt");
            let etat = Coeur::etat_confirmation(&*poste.coeur)
                .await
                .expect("état lu")
                .expect("l'arrêt ne doit pas annuler le commit confirmé");
            let jeton = etat.persist.clone().expect("jeton présent");
            let en_cours = poste
                .serveur
                .etat_transactions()
                .await
                .expect("transactions lues");
            assert!(
                en_cours.iter().any(|t| t.marque.id == resultat.transaction
                    && t.etat == nos_txn::confirme::EtatConfirmation::EnAttente),
                "toujours en attente dans le magasin : {en_cours:?}"
            );

            // Redémarrage : la reprise voit l'attente non échue et la laisse ; une fois
            // l'échéance passée, elle la résout par un retour à la copie.
            let PosteJ4 {
                dossier,
                configuration,
                serveur,
                coeur,
                simulateurs,
                ..
            } = poste;
            drop(coeur);
            drop(serveur);
            let repris = Arc::new(Serveur::ouvrir(&configuration).expect("serveur redémarré"));
            let rapport = repris
                .reprendre_au_demarrage()
                .await
                .expect("reprise au démarrage");
            assert!(
                rapport.en_attente.contains(&resultat.transaction),
                "la reprise doit reconnaître l'attente non échue : {rapport:?}"
            );
            assert!(
                rapport.transactions.is_empty(),
                "rien n'est encore à résoudre"
            );
            let echeance_passee = nos_txn::confirme::MarqueAttente {
                id: resultat.transaction,
                jusqu_a: Horodatage(1),
                jeton,
                equipements: vec![id.clone()],
                message: "arrêt du serveur".to_owned(),
            };
            repris
                .magasin
                .valider_commit(NouveauCommit {
                    auteur: "porte-test".to_owned(),
                    message: nos_txn::confirme::message_attente(&echeance_passee),
                    horodatage: maintenant(),
                    changements: Vec::new(),
                })
                .expect("échéance passée persistée");
            let rapport = repris
                .reprendre_au_demarrage()
                .await
                .expect("reprise après échéance");
            assert!(
                rapport
                    .transactions
                    .iter()
                    .any(|t| t.id == resultat.transaction
                        && t.equipements.iter().any(|(equipement, issue)| {
                            equipement == &id
                                && matches!(
                                    issue,
                                    nos_txn::transaction::IssueReprise::Annulee
                                        | nos_txn::transaction::IssueReprise::Restauree
                                        | nos_txn::transaction::IssueReprise::DejaALaCopie
                                )
                        })),
                "la reprise du démarrage suivant doit traiter le commit : {rapport:?}"
            );
            assert_eq!(
                running(&repris, &id, "name").await.as_deref(),
                Some("equip-1-initial")
            );
            drop(repris);
            drop(simulateurs);
            let _ = std::fs::remove_dir_all(dossier);
        }
    }

    fn identite_cli_test(nom: &str) -> nos_north::tls::Identite {
        nos_north::tls::Identite::nouvelle(
            nom,
            nos_north::tls::Methode::MotDePasse,
            std::net::IpAddr::from([127, 0, 0, 1]),
            nos_north::tls::Porte::Cli,
        )
    }

    fn fiche_cli_test(
        nom: &str,
        port: u16,
        utilisateur: &str,
        mot_de_passe: &str,
    ) -> nos_north::tls::DemandeEquipement {
        nos_north::tls::DemandeEquipement::Declarer(nos_north::tls::FicheEquipementNord {
            id: IdEquipement::nouveau(nom).expect("nom valide"),
            adresse: Some("127.0.0.1".to_owned()),
            port: Some(port),
            profil: Some("nokia-sros".to_owned()),
            identifiants: Some((utilisateur.to_owned(), mot_de_passe.to_owned())),
        })
    }

    // exigence: NSO-DEVICE-SCHEMAS-08
    // exigence: NSO-DEVICE-HOSTKEY-01
    // exigence: BRIEF-SEC-5
    #[tokio::test]
    async fn equipements_cli_declarer_cles_sync_check_compare_puis_retirer() {
        use nos_north::tls::{Coeur, DemandeEquipement};
        let var_utilisateur = "CARGO_PKG_NAME";
        let var_mot_de_passe = "CARGO_MANIFEST_DIR";
        let utilisateur = std::env::var(var_utilisateur).expect("variable de test définie");
        let secret = std::env::var(var_mot_de_passe).expect("secret de test défini");
        let simulateur = demarrer_simulateur_nokia_j2(&utilisateur, &secret).await;
        let port = simulateur.adresse().port();
        let dossier = dossier_test("equipements-cli");
        let configuration = Configuration {
            donnees: dossier.join("donnees"),
            cache_schemas: dossier.join("cache-schemas"),
            profils: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../profils"),
            ..Configuration::default()
        };
        let serveur = Arc::new(Serveur::ouvrir(&configuration).expect("serveur de test ouvert"));
        let schema_serveur = Arc::new(
            ConstructeurContexte::nouveau()
                .ajouter_module_texte(MODULE_NOKIA_CONF, nos_yang::contexte::FormatSource::Yang)
                .expect("module ajouté")
                .compiler()
                .expect("schéma compilé"),
        );
        let coeur = CoeurServeur::nouveau(Arc::clone(&serveur), schema_serveur);
        let alice = identite_cli_test("alice");
        let id = IdEquipement::nouveau("sros1").expect("nom valide");

        let ajout = coeur
            .gerer_equipement(
                &alice,
                fiche_cli_test("sros1", port, var_utilisateur, var_mot_de_passe),
            )
            .await
            .expect("équipement ajouté");
        assert!(
            ajout.reussi && ajout.texte.contains("sros1 : ajouté"),
            "{ajout:?}"
        );

        // Une fiche incomplète pour un équipement nouveau est refusée.
        let incomplet = coeur
            .gerer_equipement(
                &alice,
                DemandeEquipement::Declarer(nos_north::tls::FicheEquipementNord {
                    id: IdEquipement::nouveau("sros2").expect("nom valide"),
                    adresse: Some("127.0.0.1".to_owned()),
                    port: None,
                    profil: None,
                    identifiants: None,
                }),
            )
            .await;
        assert!(incomplet.is_err(), "fiche incomplète refusée");

        // Avant la récupération de la clé d'hôte, la connexion est refusée.
        let avant = coeur
            .gerer_equipement(&alice, DemandeEquipement::SyncFrom(id.clone()))
            .await
            .expect("résultat rendu");
        assert!(!avant.reussi, "clé d'hôte absente : {avant:?}");

        let cles = coeur
            .gerer_equipement(&alice, DemandeEquipement::RecupererClesHote(id.clone()))
            .await
            .expect("clé d'hôte lue");
        assert!(
            cles.texte.contains(&simulateur.empreinte_cle_hote()),
            "empreinte du simulateur : {cles:?}"
        );
        let fiche = Inventaire::sur(&serveur.magasin)
            .obtenir(&id)
            .expect("fiche lue")
            .expect("fiche présente");
        assert_eq!(fiche.empreinte_hote, simulateur.empreinte_cle_hote());
        let encore = coeur
            .gerer_equipement(&alice, DemandeEquipement::RecupererClesHote(id.clone()))
            .await
            .expect("clé d'hôte relue");
        assert!(encore.texte.contains("inchangée"), "{encore:?}");

        let sync = coeur
            .gerer_equipement(&alice, DemandeEquipement::SyncFrom(id.clone()))
            .await
            .expect("sync-from");
        assert!(
            sync.reussi && sync.texte.contains("synchronisé"),
            "{sync:?}"
        );
        let check = coeur
            .gerer_equipement(&alice, DemandeEquipement::CheckSync(id.clone()))
            .await
            .expect("check-sync");
        assert!(check.reussi, "{check:?}");
        let ecarts = coeur
            .gerer_equipement(&alice, DemandeEquipement::CompareConfig(id.clone()))
            .await
            .expect("compare-config");
        assert!(ecarts.reussi, "{ecarts:?}");
        for texte in [&ajout.texte, &cles.texte, &sync.texte, &check.texte] {
            assert!(!texte.contains(&secret), "aucun secret dans les sorties");
        }

        // Les commits d'inventaire portent l'utilisateur de la CLI pour auteur.
        let journal = Moteur::journal(&*serveur, Some(&id))
            .await
            .expect("journal");
        assert!(
            journal.iter().any(|c| c.auteur == "alice"),
            "auteur alice : {journal:?}"
        );

        // Modification partielle puis retrait.
        let modif = coeur
            .gerer_equipement(
                &alice,
                DemandeEquipement::Declarer(nos_north::tls::FicheEquipementNord {
                    id: id.clone(),
                    adresse: None,
                    port: Some(port),
                    profil: None,
                    identifiants: None,
                }),
            )
            .await
            .expect("modification");
        assert!(modif.texte.contains("inchangé"), "{modif:?}");
        let retrait = coeur
            .gerer_equipement(&alice, DemandeEquipement::Retirer(id.clone()))
            .await
            .expect("retrait");
        assert!(retrait.texte.contains("sros1 : retiré"), "{retrait:?}");
        assert!(
            Inventaire::sur(&serveur.magasin)
                .obtenir(&id)
                .expect("fiche lue")
                .is_none()
        );
        drop(coeur);
        drop(serveur);
        let _ = std::fs::remove_dir_all(dossier);
    }

    // exigence: NSO-OPS-NACM-03
    // exigence: NSO-OPS-NACM-12
    #[tokio::test]
    async fn equipment_nacm_denies_before_store_and_counts_cli_refusal() {
        use nos_north::tls::{Coeur, DemandeEquipement};

        let dossier = dossier_test("nacm-equipements-assemblage");
        let configuration = Configuration {
            donnees: dossier.join("donnees"),
            cache_schemas: dossier.join("cache-schemas"),
            profils: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../profils"),
            ..Configuration::default()
        };
        let serveur = Arc::new(Serveur::ouvrir(&configuration).expect("serveur ouvert"));
        let schema = Arc::new(
            ConstructeurContexte::nouveau()
                .compiler()
                .expect("schéma vide"),
        );
        let politique: yaml_serde::Value = yaml_serde::from_str(
            "cmd_exec_default: permit\ngroups: {lecteurs: [bob]}\nrules: [{name: deny-sync, groups: [lecteurs], command: [devices, device, '*', sync-from], access: exec, action: deny}]\n",
        )
        .expect("YAML de politique valide");
        let nacm = crate::nacm_equipements::NacmEquipements::depuis_yaml(&politique)
            .expect("politique compilée");
        let coeur = CoeurServeur::nouveau(Arc::clone(&serveur), schema).avec_nacm_equipements(nacm);
        let id = IdEquipement::nouveau("absent").expect("identifiant valide");

        let metriques = dossier.join("metriques.prom");
        crate::observabilite::ecrire_metriques(&metriques).expect("métriques initiales écrites");
        let avant = std::fs::read_to_string(&metriques).expect("métriques lues");
        let valeur_avant = cli_nacm_counter(&avant);

        let resultat = coeur
            .gerer_equipement(
                &identite_cli_test("bob"),
                DemandeEquipement::SyncFrom(id.clone()),
            )
            .await;
        assert!(matches!(
            resultat,
            Err(ErreurNord::Protocole {
                etiquette: nos_north::erreurs::EtiquetteErreur::AccessDenied,
                ..
            })
        ));
        assert!(
            Inventaire::sur(&serveur.magasin)
                .obtenir(&id)
                .expect("lecture de l'inventaire")
                .is_none()
        );
        assert!(
            Moteur::lister_equipements(&*serveur)
                .await
                .expect("inventaire listé")
                .is_empty()
        );

        let autorise = coeur
            .gerer_equipement(&identite_cli_test("alice"), DemandeEquipement::SyncFrom(id))
            .await;
        assert!(!matches!(
            autorise,
            Err(ErreurNord::Protocole {
                etiquette: nos_north::erreurs::EtiquetteErreur::AccessDenied,
                ..
            })
        ));

        crate::observabilite::ecrire_metriques(&metriques).expect("métriques finales écrites");
        let apres = std::fs::read_to_string(&metriques).expect("métriques finales lues");
        assert_eq!(cli_nacm_counter(&apres), valeur_avant + 1);
        let _ = std::fs::remove_dir_all(dossier);
    }

    fn cli_nacm_counter(metrics: &str) -> u64 {
        metrics
            .lines()
            .find(|ligne| ligne.starts_with("nos_nacm_refus_total{porte=\"cli\"}"))
            .and_then(|ligne| ligne.split_whitespace().last())
            .and_then(|valeur| valeur.parse().ok())
            .unwrap_or_default()
    }
}
