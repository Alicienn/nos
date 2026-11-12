//! Assemblage des contrats de stockage et de commandes de J1.

use std::collections::HashMap;
use std::fmt::Write as _;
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
use nos_services::servicepoint::RegistreServicePoint;
use nos_services::template::Template;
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
use nos_txn::verrous::GestionnaireVerrous;
use nos_yang::bibliotheque::{Conformite, EntreeModule, JeuDeModules};
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, EmpreinteSchema};
use serde::Deserialize;

use crate::config::Configuration;

#[derive(Default)]
struct EtatSchemas {
    par_empreinte: HashMap<EmpreinteSchema, Arc<ContexteYang>>,
    par_equipement: HashMap<IdEquipement, (Vec<String>, Arc<ContexteYang>)>,
    clotures_recentes: HashMap<IdEquipement, Vec<NumeroCommit>>,
}

/// Moteur J1 tenant ouvert le magasin et les chemins configurés.
pub struct Serveur {
    donnees: PathBuf,
    magasin: Magasin,
    profils: RegistreProfils,
    cache: CacheSchemas,
    schemas: Mutex<EtatSchemas>,
    verrous: GestionnaireVerrous,
    reglages: ReglagesTransaction,
    transactions: Mutex<HashMap<nos_txn::suivi::IdTransaction, Transaction>>,
    retour_prepare: Mutex<Option<PreparationRetour>>,
    registre_services: Arc<RegistreServicePoint>,
    paquets: Vec<EtatPaquet>,
}

impl Serveur {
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
        std::fs::create_dir_all(&configuration.donnees).with_context(|| {
            format!(
                "création du répertoire de données {}",
                configuration.donnees.display()
            )
        })?;
        let magasin = Magasin::ouvrir(
            &configuration.donnees.join("store.redb"),
            OptionsMagasin::default(),
        )
        .with_context(|| {
            format!(
                "ouverture du magasin dans {}",
                configuration.donnees.display()
            )
        })?;
        let profils =
            RegistreProfils::depuis_repertoire(&configuration.profils).with_context(|| {
                format!(
                    "chargement des profils depuis {}",
                    configuration.profils.display()
                )
            })?;
        let cache = CacheSchemas::nouveau(configuration.cache_schemas.clone())
            .context("initialisation du cache des modèles")?;
        let registre_services = Arc::new(RegistreServicePoint::nouveau());
        let paquets = charger_services(configuration, &registre_services);
        Ok(Self {
            donnees: configuration.donnees.clone(),
            magasin,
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
        })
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
        nos_txn::application::appliquer_plan(plan, &connecteur, &eq, &self.magasin, &options)
            .await
            .map_err(|e| ErreurNord::Transaction(Box::new(e)))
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

        let equipements = Inventaire::sur(&self.magasin).lister().ok()?;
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
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Substitut {
    version: u32,
    point_de_service: String,
    regles: Vec<RegleSubstitut>,
}

#[derive(Debug, Deserialize)]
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
) -> Vec<EtatPaquet> {
    let mut etats = Vec::new();
    if let Some(dossier) = configuration.paquets.as_deref() {
        match charger_dossier_tolerant(dossier) {
            Ok(resultat) => {
                let source_ncs = SourceModelesNcs::depuis_environnement();
                let mut modeles_valides = HashMap::new();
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
                        let courant =
                            std::mem::replace(&mut constructeur, ConstructeurContexte::nouveau());
                        match courant.ajouter_fichier(fichier) {
                            Ok(suivant) => constructeur = suivant,
                            Err(erreur) => {
                                echec = Some(erreur.to_string());
                                break;
                            }
                        }
                    }
                    if echec.is_none() && !paquet.modeles_yang().is_empty() {
                        match constructeur.compiler() {
                            Ok(schema) => {
                                modeles_valides.insert(nom.clone(), Arc::new(schema));
                            }
                            Err(erreur) => echec = Some(erreur.to_string()),
                        }
                    }
                    let mut templates = Vec::new();
                    if echec.is_none() {
                        for entree in paquet.templates() {
                            let contenu = match std::fs::read_to_string(entree.fichier()) {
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
                    for template in templates {
                        if let Err(erreur) = registre.enregistrer_template(template) {
                            let raison = erreur.to_string();
                            eprintln!("avertissement : paquet {nom} : {raison}");
                            tracing::warn!(paquet = %nom, erreur = %raison, "échec d'enregistrement d'un template");
                        }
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
                let _ = modeles_valides;
            }
            Err(erreur) => {
                let raison = erreur.to_string();
                eprintln!("avertissement : paquet {} : {raison}", dossier.display());
                tracing::warn!(dossier = %dossier.display(), erreur = %raison, "chargement du dossier de paquets impossible");
            }
        }
    }
    if let Some(fichier) = configuration.substitut.as_deref()
        && let Err(raison) = valider_substitut(fichier)
    {
        eprintln!("avertissement : substitut {raison}");
        tracing::warn!(erreur = %raison, "substitut de service ignoré");
    }
    etats
}

fn signaler_paquet(nom: &str, raison: &str) {
    eprintln!("avertissement : paquet {nom} : {raison}");
    tracing::warn!(paquet = %nom, erreur = %raison, "paquet écarté au démarrage");
}

fn valider_substitut(fichier: &Path) -> Result<Substitut, String> {
    let contenu = std::fs::read_to_string(fichier)
        .map_err(|erreur| format!("{} : lecture impossible : {erreur}", fichier.display()))?;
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
        let points = self
            .registre_services
            .points()
            .into_iter()
            .map(|point| nos_north::commandes::PointServiceListe {
                point,
                instances: Vec::new(),
            })
            .collect();
        std::future::ready(Ok(ListeServices {
            points,
            paquets: self.paquets.clone(),
        }))
    }

    fn calculer_service(
        &self,
        _demande: &nos_north::commandes::DemandeService,
        _format: nos_services::previsualisation::FormatPrevisualisation,
        _meta_donnees: bool,
    ) -> impl std::future::Future<Output = Result<nos_north::commandes::ProjetService, ErreurNord>> + Send
    {
        std::future::ready(Err(ErreurNord::Usage {
            message: "les instances de service ne sont pas encore raccordées au magasin".to_owned(),
        }))
    }

    fn appliquer_service(
        &self,
        _demande: &nos_north::commandes::DemandeService,
        _empreinte: Option<EmpreintePlan>,
        _message: &str,
        _auteur: &str,
    ) -> impl std::future::Future<Output = Result<nos_north::commandes::RapportService, ErreurNord>> + Send
    {
        std::future::ready(Err(ErreurNord::Usage {
            message: "les instances de service ne sont pas encore raccordées au magasin".to_owned(),
        }))
    }

    fn verifier_synchro_service(
        &self,
        _point: &str,
        _cle: &str,
    ) -> impl std::future::Future<
        Output = Result<nos_services::redeploiement::EtatSynchroService, ErreurNord>,
    > + Send {
        std::future::ready(Err(ErreurNord::Usage {
            message: "les instances de service ne sont pas encore raccordées au magasin".to_owned(),
        }))
    }

    fn modifications_service(
        &self,
        _point: &str,
        _cle: &str,
        _inverse: bool,
        _format: nos_services::previsualisation::FormatModifications,
    ) -> impl std::future::Future<Output = Result<String, ErreurNord>> + Send {
        std::future::ready(Err(ErreurNord::Usage {
            message: "les instances de service ne sont pas encore raccordées au magasin".to_owned(),
        }))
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
        let connecteur = ConnecteurNetconf::nouveau();
        let horloge = HorlogeSysteme;
        let mut contexte =
            ContexteTransaction::nouveau(&self.magasin, &connecteur, &self.verrous, self, &horloge)
                .avec_reglages(self.reglages.clone());
        let cle = CleMaitresse::depuis_environnement().ok();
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
        let plan = transaction
            .planifier(&contexte, &options)
            .map_err(|e| ErreurNord::Transaction(Box::new(e)))?;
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
        let connecteur = ConnecteurNetconf::nouveau();
        let horloge = HorlogeSysteme;
        let mut contexte =
            ContexteTransaction::nouveau(&self.magasin, &connecteur, &self.verrous, self, &horloge)
                .avec_reglages(self.reglages.clone())
                .avec_verificateur_retour(self);
        let cle = CleMaitresse::depuis_environnement().ok();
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
        transaction
            .appliquer(&contexte, plan, &options)
            .await
            .map_err(|e| ErreurNord::Transaction(Box::new(e)))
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
                .avec_reglages(self.reglages.clone());
        let cle = CleMaitresse::depuis_environnement().ok();
        if let Some(cle) = cle.as_ref() {
            ctx = ctx.avec_cle_maitresse(cle);
        }
        let mut options = OptionsConfirmation::nouvelles(auteur);
        options.persist_id = persist_id.map(str::to_owned);
        options.message = message.map(str::to_owned);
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
        let connecteur = ConnecteurNetconf::nouveau();
        let horloge = HorlogeSysteme;
        let mut ctx =
            ContexteTransaction::nouveau(&self.magasin, &connecteur, &self.verrous, self, &horloge)
                .avec_reglages(self.reglages.clone());
        let cle = CleMaitresse::depuis_environnement().ok();
        if let Some(cle) = cle.as_ref() {
            ctx = ctx.avec_cle_maitresse(cle);
        }
        let mut options = OptionsConfirmation::nouvelles(auteur);
        options.persist_id = persist_id.map(str::to_owned);
        nos_txn::confirme::annuler(&ctx, id, &options)
            .await
            .map_err(|e| ErreurNord::Transaction(Box::new(e)))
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
                .avec_reglages(self.reglages.clone())
                .avec_verificateur_retour(self);
        let cle = CleMaitresse::depuis_environnement().ok();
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

#[cfg(test)]
mod tests {
    use super::*;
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

    fn args_vec(tranche: &[&str]) -> Vec<String> {
        tranche.iter().map(|s| (*s).to_owned()).collect()
    }

    fn dossier_test(nom: &str) -> PathBuf {
        let chemin = std::env::temp_dir().join(format!("nos-wp323-{nom}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&chemin);
        std::fs::create_dir_all(&chemin).expect("dossier de test créé");
        chemin
    }

    // exigence: NSO-PKG-STRUCTURE-02
    #[test]
    fn accepte_le_substitut_exemple_et_refuse_schema_invalide() {
        let exemple = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../exemples/l3vpn-j3/substitut.yaml");
        let substitut = valider_substitut(&exemple).expect("substitut d'exemple valide");
        assert_eq!(substitut.version, 1);

        let racine = dossier_test("substitut");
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

    // exigence: NSO-PKG-CHARGEMENT-01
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
        let etats = charger_services(&configuration, &registre);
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

    async fn demarrer_simulateur_nokia(
        utilisateur: &str,
        mot_de_passe: &str,
    ) -> nos_testkit::sim_netconf::PoigneeSimulateur {
        let mut config_sim = ConfigSimulateur::nouvelle(
            "sim-wp127",
            Authentification::MotDePasse {
                utilisateur: utilisateur.to_owned(),
                mot_de_passe: mot_de_passe.to_owned(),
            },
        );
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

    // exigence: NSO-TXN-ATOMIQUE-02, BRIEF-TEST-1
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
}
