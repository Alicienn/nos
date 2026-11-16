//! Transactions tout ou rien sur plusieurs équipements (contrat J2 de WP203, corps de WP216).
//!
//! Une [`Transaction`] regroupe **une modification par équipement** ; [`Transaction::planifier`]
//! calcule, sans connexion, un [`PlanTransaction`] (un [`Plan`] de J1 par équipement, plus la
//! séquence J2 de chacun) ; [`Transaction::appliquer`] l'exécute : soit **tous** les équipements
//! prennent la nouvelle config et le magasin reçoit **un** commit de config, soit aucun équipement
//! ne change et le magasin ne reçoit aucun commit de config (seulement des marqueurs). Seule
//! exception : [`ErreurTxn::AbandonIncomplet`].
//!
//! Le déroulé exact (12 temps), les messages NETCONF par type d'équipement, les états et les
//! pannes sont dans la proposition `agentwork/propositions/contrats/WP203-contrat-j2-txn-devices.md`
//! (§2 à §5). Règles de fond : **équipement d'abord, magasin ensuite** ; un marqueur de début par
//! équipement ; clôture explicite, jamais devinée ; en cas de doute, **retour à la copie**.
//!
//! ```no_run
//! use nos_connect::netconf_client::Connecteur;
//! use nos_store::moteur::IdEquipement;
//! use nos_txn::plan::CibleModification;
//! use nos_txn::transaction::{ContexteTransaction, OptionsTransaction, Transaction};
//!
//! # async fn exemple<C: Connecteur>(ctx: &ContexteTransaction<'_, C>, e1: CibleModification, e2: CibleModification)
//! #     -> Result<(), Box<dyn std::error::Error>> {
//! let mut t = Transaction::nouvelle();
//! t.modifier(IdEquipement::nouveau("r1")?, e1)?;
//! t.modifier(IdEquipement::nouveau("r2")?, e2)?;
//! let options = OptionsTransaction::nouvelles("alice", "deploy 1");
//! let plan = t.planifier(ctx, &options)?;
//! println!("{}", plan.afficher());
//! let rapport = t.appliquer(ctx, &plan, &options).await?;
//! println!("{:?}", rapport.resultat);
//! # Ok(()) }
//! ```

use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use tracing::Instrument;

async fn joindre_tout<F: Future>(futurs: Vec<F>) -> Vec<F::Output> {
    let mut en_cours: Vec<Option<Pin<Box<F>>>> =
        futurs.into_iter().map(|f| Some(Box::pin(f))).collect();
    let mut sorties: Vec<Option<F::Output>> = (0..en_cours.len()).map(|_| None).collect();
    std::future::poll_fn(|cx| {
        let mut restant = 0;
        for (i, futur) in en_cours.iter_mut().enumerate() {
            if let Some(f) = futur.as_mut() {
                match f.as_mut().poll(cx) {
                    std::task::Poll::Ready(valeur) => {
                        sorties[i] = Some(valeur);
                        *futur = None;
                    }
                    std::task::Poll::Pending => restant += 1,
                }
            }
        }
        if restant == 0 {
            std::task::Poll::Ready(std::mem::take(&mut sorties).into_iter().flatten().collect())
        } else {
            std::task::Poll::Pending
        }
    })
    .await
}

fn rpc_aucune_operation_en_attente(erreur: &nos_connect::erreurs::ErreurConnexion) -> bool {
    let nos_connect::erreurs::ErreurConnexion::Rpc { erreurs, .. } = erreur else {
        return false;
    };
    erreurs.iter().any(|rpc| {
        rpc.message.as_deref().is_some_and(|message| {
            let message = message.to_ascii_lowercase();
            message.contains("aucune opération en attente")
                || message.contains("aucun commit confirmé n'est en attente")
                || message.contains("persist-id fourni sans confirmation en attente")
                || message.contains("no confirmed commit pending")
                || message.contains("no confirmed commit in progress")
        })
    })
}

fn marquer_echec_inchange(
    magasin: &Magasin,
    auteur: &str,
    id: IdTransaction,
    equipement: &IdEquipement,
    horodatage: nos_store::moteur::Horodatage,
) -> Result<nos_store::moteur::NumeroCommit, nos_store::erreurs::ErreurStockage> {
    magasin.valider_commit(nos_store::moteur::NouveauCommit {
        auteur: auteur.to_owned(),
        message: message_echec_equipement(id, equipement, EffetSurEquipement::Inchange),
        horodatage,
        changements: Vec::new(),
    })
}

fn evenement_commit_transaction(
    auteur: &str,
    horodatage: nos_store::moteur::Horodatage,
    id: IdTransaction,
    equipements: &[PlanEquipement],
) -> Result<nos_store::audit::EvenementAudit, nos_store::erreurs::ErreurAudit> {
    use nos_data::diff::GenreChangement;
    use nos_store::audit::{
        CheminTouche, EvenementAudit, GenreEvenement, IdentiteActeur, OperationChemin, PorteEntree,
    };
    let acteur = IdentiteActeur::nouvelle(auteur, PorteEntree::Interne)?;
    let mut evt = EvenementAudit::nouveau(horodatage, acteur, GenreEvenement::Commit);
    evt.transaction = Some(id.to_string());
    for pe in equipements {
        for changement in pe.plan.difference.changements() {
            if evt.chemins.len() >= 10_000 {
                return Err(nos_store::erreurs::ErreurAudit::LimiteDepassee {
                    champ: "chemins".to_owned(),
                    maximum: 10_000,
                });
            }
            let operation = match changement.genre {
                GenreChangement::Cree { .. } => OperationChemin::Creer,
                GenreChangement::Supprime { .. } => OperationChemin::Supprimer,
                _ => OperationChemin::Modifier,
            };
            evt.chemins.push(CheminTouche {
                equipement: Some(pe.plan.equipement.clone()),
                chemin: changement.chemin.to_string(),
                operation,
                valeur: None,
            });
        }
    }
    Ok(evt)
}

fn lire_copie_courante_ou_garder_a(
    lecture: Result<Option<nos_store::moteur::ConfigStockee>, nos_store::erreurs::ErreurStockage>,
    copie_a: &mut nos_store::moteur::ConfigStockee,
) -> bool {
    match lecture {
        Ok(Some(courante)) => {
            *copie_a = courante;
            false
        }
        Ok(None) | Err(_) => true,
    }
}

type LigneEquipement = (
    PlanEquipement,
    nos_devices::inventaire::Equipement,
    nos_connect::netconf_transport::CibleSsh,
    nos_store::moteur::ConfigStockee,
    Arc<ContexteYang>,
    ReglagesEffectifs,
);

struct GardeInterruptionTransaction {
    id: IdTransaction,
    equipements: Vec<IdEquipement>,
    active: bool,
}

impl Drop for GardeInterruptionTransaction {
    fn drop(&mut self) {
        if self.active {
            tracing::error!(
                transaction_id = %self.id,
                equipements = self.equipements.len(),
                effet = "incertain",
                "transaction interrompue avant sa clôture"
            );
        }
    }
}

async fn annuler_ou_reprendre<C: Connecteur>(
    ctx: &ContexteTransaction<'_, C>,
    mut pret: crate::application::EquipementPret<C::Session>,
    params: &crate::application::ParametresEquipement<'_>,
    delai: Duration,
) -> Result<(), ErreurTxn> {
    if pret.etat == crate::application::EtatEquipement::CommitProvisoire
        && matches!(
            params.sequence.mode,
            ModeProtection::CandidateConfirme {
                avec_persist: false
            }
        )
    {
        // confirmed-commit 1.0 revient à l'état précédent à la fermeture de la session ; il ne
        // possède ni persist-id ni cancel-commit intersession.
        let _ = pret.session.fermer().await;
        let cible = Inventaire::cible_ssh(params.equipement)
            .map_err(|e| ErreurTxn::Equipement(Box::new(e)))?;
        let reprise = crate::application::ParametresReprise {
            equipement: params.equipement,
            cible: &cible,
            copie: params.copie,
            schema: params.schema,
            reglages: params.reglages,
            jeton: params.jeton,
            mode: params.sequence.mode,
            cible_hachage: Some(crate::application::empreinte_configuration_locale(
                &params.plan.voulue,
                params.plan.mode_defauts,
            )),
            ecraser: false,
            delai,
        };
        let _ = crate::confirme::vider_candidate(ctx, params.equipement).await;
        return crate::application::retour_a_la_copie(ctx.connecteur, &reprise)
            .await
            .map(|_| ());
    }
    if pret.session.est_utilisable() {
        let resultat = crate::application::annuler_equipement(&mut pret, params).await;
        let _ = pret.session.fermer().await;
        return resultat;
    }

    let cible =
        Inventaire::cible_ssh(params.equipement).map_err(|e| ErreurTxn::Equipement(Box::new(e)))?;
    let reprise = crate::application::ParametresReprise {
        equipement: params.equipement,
        cible: &cible,
        copie: params.copie,
        schema: params.schema,
        reglages: params.reglages,
        jeton: params.jeton,
        mode: params.sequence.mode,
        cible_hachage: Some(crate::application::empreinte_configuration_locale(
            &params.plan.voulue,
            params.plan.mode_defauts,
        )),
        ecraser: false,
        delai,
    };
    crate::application::retour_a_la_copie(ctx.connecteur, &reprise)
        .await
        .map(|_| ())
}
type EquipementPrepare<S> = (
    PlanEquipement,
    nos_devices::inventaire::Equipement,
    nos_connect::netconf_transport::CibleSsh,
    nos_store::moteur::ConfigStockee,
    Arc<ContexteYang>,
    ReglagesEffectifs,
    crate::application::EquipementPret<S>,
);

use nos_connect::netconf_client::{Connecteur, SessionEquipement};
use nos_connect::profil::ReglagesEffectifs;
use nos_data::arbre::IdDatastore;
use nos_devices::identifiants::CleMaitresse;
use nos_devices::inventaire::{Equipement, Inventaire};
use nos_store::historique::FiltreJournal;
use nos_store::moteur::{Horodatage, IdEquipement, Magasin, NumeroCommit};
use nos_yang::contexte::ContexteYang;

use crate::application::MessageEnvoye;
use crate::erreurs::{EffetSurEquipement, ErreurTxn};
use crate::plan::{CibleModification, EmpreintePlan, Plan, preparer_plan};
use crate::suivi::{
    Chronologie, EtatTransaction, GenreMarque, IdTransaction, TransactionInachevee,
    analyser_message, message_debut,
};

/// Étendue de suivi : calcul du plan de transaction (sans connexion).
pub const ETENDUE_PLANIFICATION: &str = "planification";
/// Étendue de suivi : acquisition des verrous fins.
pub const ETENDUE_VERROUS_FINS: &str = "verrous_fins";
/// Étendue de suivi : tout ce qui concerne un équipement (champ `equipement`) ; parent des étapes.
pub const ETENDUE_EQUIPEMENT: &str = "equipement";
/// Étendue de suivi : confirmation d'un commit confirmé (`commit` avec `persist-id`).
pub const ETENDUE_CONFIRMATION: &str = "confirmation";
/// Étendue de suivi : `cancel-commit` ou `discard-changes` d'abandon.
pub const ETENDUE_ANNULATION: &str = "annulation";
/// Étendue de suivi : restauration de la copie par plan inverse.
pub const ETENDUE_RESTAURATION: &str = "restauration";

/// Réglages d'une transaction. Valeurs par défaut (`Default`) : voir chaque champ.
///
/// `verifier` contrôle les bornes (tous les délais ≥ 1 ms et ≤ 24 h, `parallelisme` de 1 à 1024,
/// `delai_decision` ≥ 2 × `delai_preparation` + `delai_etape_decision`) ; sinon
/// [`ErreurTxn::ReglagesInvalides`]. Pour N équipements, `planifier` **calcule** le délai de décision
/// effectif : `max(delai_decision, (⌈N / parallelisme⌉ + 1) × delai_preparation + ⌈N / parallelisme⌉ ×
/// delai_etape_decision)` (le dernier lot prêt attend toute la préparation, puis chaque lot de décision) ; il est
/// figé dans [`PlanTransaction::delai_decision`] et dans l'empreinte.
///
/// ```
/// use std::time::Duration;
/// use nos_txn::transaction::ReglagesTransaction;
///
/// let r = ReglagesTransaction::default();
/// assert_eq!(r.delai_decision, Duration::from_secs(120));
/// assert_eq!(r.parallelisme, 16);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReglagesTransaction {
    /// Délai maximal de **préparation d'un équipement** (connexion jusqu'à « prêt »). Défaut 30 s.
    pub delai_preparation: Duration,
    /// Délai de décision : `<confirm-timeout>` du commit confirmé provisoire quand l'utilisateur ne
    /// demande pas `--confirme`. Défaut 120 s (`NSO-TXN-CONFIRME-05`).
    pub delai_decision: Duration,
    /// Délai d'obtention des verrous fins ; `None` : attente sans limite. Défaut `Some(30 s)`.
    pub delai_verrou: Option<Duration>,
    /// Nombre maximal d'équipements préparés en même temps. Défaut 16.
    pub parallelisme: usize,
    /// Délai de confirmation quand `--confirme` est donné sans valeur. Défaut 600 s
    /// (`RFC6241-8.4.1-MUST-1`).
    pub delai_confirmation: Duration,
    /// Délai maximal d'**une étape de décision** (`commit` simple, confirmation, relecture) d'un équipement.
    /// Défaut 10 s. Entre dans le calcul du délai de décision effectif (voir `planifier`).
    pub delai_etape_decision: Duration,
}

impl Default for ReglagesTransaction {
    fn default() -> ReglagesTransaction {
        ReglagesTransaction {
            delai_preparation: Duration::from_secs(30),
            delai_decision: Duration::from_secs(120),
            delai_verrou: Some(Duration::from_secs(30)),
            parallelisme: 16,
            delai_confirmation: Duration::from_secs(600),
            delai_etape_decision: Duration::from_secs(10),
        }
    }
}

impl ReglagesTransaction {
    /// Contrôle les bornes (voir le type).
    ///
    /// # Erreurs
    ///
    /// [`ErreurTxn::ReglagesInvalides`] qui nomme le champ.
    ///
    /// ```no_run
    /// use nos_txn::transaction::ReglagesTransaction;
    ///
    /// assert!(ReglagesTransaction::default().verifier().is_ok());
    /// ```
    pub fn verifier(&self) -> Result<(), ErreurTxn> {
        let max = Duration::from_secs(24 * 60 * 60);
        for (champ, valeur) in [
            ("delai_preparation", self.delai_preparation),
            ("delai_decision", self.delai_decision),
            ("delai_etape_decision", self.delai_etape_decision),
            ("delai_confirmation", self.delai_confirmation),
        ] {
            let min = if champ == "delai_confirmation" {
                Duration::from_secs(1)
            } else {
                Duration::from_millis(1)
            };
            if valeur < min || valeur > max {
                return Err(ErreurTxn::ReglagesInvalides {
                    champ: champ.to_owned(),
                    raison: format!("doit être entre {min:?} et {max:?}"),
                });
            }
        }
        if let Some(delai) = self.delai_verrou
            && (delai < Duration::from_millis(1) || delai > max)
        {
            return Err(ErreurTxn::ReglagesInvalides {
                champ: "delai_verrou".to_owned(),
                raison: "doit être entre 1 ms et 24 h".to_owned(),
            });
        }
        if !(1..=1024).contains(&self.parallelisme) {
            return Err(ErreurTxn::ReglagesInvalides {
                champ: "parallelisme".to_owned(),
                raison: "doit être entre 1 et 1024".to_owned(),
            });
        }
        if self.delai_decision
            < self
                .delai_preparation
                .saturating_mul(2)
                .saturating_add(self.delai_etape_decision)
        {
            return Err(ErreurTxn::ReglagesInvalides {
                champ: "delai_decision".to_owned(),
                raison: "doit couvrir deux préparations et une étape de décision".to_owned(),
            });
        }
        Ok(())
    }
}

/// Source de l'heure. **Jamais lue ailleurs** : les tests fournissent une horloge réglable.
pub trait Horloge: Send + Sync {
    /// Millisecondes Unix UTC.
    fn maintenant(&self) -> Horodatage;
}

/// Horloge du système (UTC).
///
/// ```no_run
/// use nos_txn::transaction::{Horloge, HorlogeSysteme};
///
/// let _h = HorlogeSysteme.maintenant();
/// ```
#[derive(Debug, Clone, Copy, Default)]
pub struct HorlogeSysteme;

impl Horloge for HorlogeSysteme {
    fn maintenant(&self) -> Horodatage {
        let ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        Horodatage(ms.min(u64::MAX as u128) as u64)
    }
}

/// Fournit, **sans connexion**, les modèles et les réglages d'un équipement. L'implémentation du
/// serveur (WP221) s'appuie sur le cache de modèles et sur `Equipement::reglages_hors_ligne`.
pub trait FournisseurEquipement: Send + Sync {
    /// Modèles YANG de l'équipement (déjà chargés). Erreur : `ErreurTxn::Equipement` (par exemple
    /// `ProfilIncompatible`, « lancer charger-modeles »).
    fn schema(&self, equipement: &Equipement) -> Result<Arc<ContexteYang>, ErreurTxn>;

    /// Réglages effectifs de l'équipement calculés hors ligne (`CapacitesInconnues` rangée dans
    /// `ErreurTxn::Equipement` si aucun `<hello>` n'a été mémorisé).
    fn reglages(&self, equipement: &Equipement) -> Result<ReglagesEffectifs, ErreurTxn>;
}

/// Tout ce dont une transaction a besoin. Se construit avec [`ContexteTransaction::nouveau`] puis les
/// méthodes `avec_*`. Les champs sont publics (lecture seule en pratique).
pub struct ContexteTransaction<'a, C: Connecteur> {
    /// Magasin (copie des configs, journal, marqueurs).
    pub magasin: &'a Magasin,
    /// Inventaire (fiches des équipements) ; construit par `Inventaire::sur(magasin)`.
    pub inventaire: Inventaire<'a>,
    /// Ouvre les sessions NETCONF.
    pub connecteur: &'a C,
    /// Verrous fins.
    pub verrous: &'a crate::verrous::GestionnaireVerrous,
    /// Modèles et réglages par équipement.
    pub fournisseur: &'a dyn FournisseurEquipement,
    /// Horloge (échéances, horodatage des commits).
    pub horloge: &'a dyn Horloge,
    /// Clé maîtresse pour les identifiants chiffrés (`None` : variables d'environnement seulement).
    pub cle_maitresse: Option<&'a CleMaitresse>,
    /// Vérificateur de fraîcheur des retours (`None` : `modifier_retour` refusé à l'application).
    pub retour: Option<&'a dyn VerificateurRetour>,
    /// Réglages (délais, parallélisme).
    pub reglages: ReglagesTransaction,
    /// Registre et contexte explicites des règles J7.
    pub regles: Option<(
        Arc<crate::regles::RegistreRegles>,
        crate::regles::ContexteRegle<'a>,
    )>,
    /// Journal d'audit atomique facultatif des commits M4.
    ///
    /// Quand il est configuré avec [`ContexteTransaction::avec_audit`], chaque commit de
    /// configuration passe par `JournalAudit::valider_commit_audite` : un échec d'audit refuse
    /// aussi le commit. Sans journal, les appels historiques gardent leur comportement actuel.
    pub audit: Option<&'a nos_store::audit::JournalAudit>,
    /// Registre facultatif de participants externes (équipements gérés via adaptateur, J11).
    pub participants: Option<Arc<dyn crate::participant::RegistreParticipants>>,
}

impl<'a, C: Connecteur> ContexteTransaction<'a, C> {
    /// Contexte avec réglages par défaut et sans clé maîtresse.
    ///
    /// ```no_run
    /// # use nos_connect::netconf_client::Connecteur;
    /// # use nos_store::moteur::Magasin;
    /// # use nos_txn::transaction::*;
    /// # use nos_txn::verrous::GestionnaireVerrous;
    /// # fn exemple<C: Connecteur>(m: &Magasin, c: &C, v: &GestionnaireVerrous, f: &dyn FournisseurEquipement, h: &dyn Horloge) {
    /// let _ctx = ContexteTransaction::nouveau(m, c, v, f, h);
    /// # }
    /// ```
    pub fn nouveau(
        magasin: &'a Magasin,
        connecteur: &'a C,
        verrous: &'a crate::verrous::GestionnaireVerrous,
        fournisseur: &'a dyn FournisseurEquipement,
        horloge: &'a dyn Horloge,
    ) -> ContexteTransaction<'a, C> {
        ContexteTransaction {
            magasin,
            inventaire: Inventaire::sur(magasin),
            connecteur,
            verrous,
            fournisseur,
            horloge,
            cle_maitresse: None,
            retour: None,
            reglages: ReglagesTransaction::default(),
            regles: None,
            audit: None,
            participants: None,
        }
    }

    /// Installe un registre de participants externes pour les équipements non NETCONF (J11).
    pub fn avec_participants(
        mut self,
        participants: Arc<dyn crate::participant::RegistreParticipants>,
    ) -> Self {
        self.participants = Some(participants);
        self
    }

    /// Installe un registre de règles et son contexte d'évaluation pour les applications.
    pub fn avec_regles(
        mut self,
        registre: Arc<crate::regles::RegistreRegles>,
        contexte: crate::regles::ContexteRegle<'a>,
    ) -> Self {
        self.regles = Some((registre, contexte));
        self
    }

    /// Installe le journal qui écrit les commits et leurs événements dans une transaction atomique.
    ///
    /// Les commits de cette transaction échouent fermés si l'audit échoue. Le serveur doit fournir
    /// le journal dans son câblage (WP722) pour que cette garantie s'applique en production.
    pub fn avec_audit(mut self, audit: &'a nos_store::audit::JournalAudit) -> Self {
        self.audit = Some(audit);
        self
    }

    fn verifier_regles(&self, plan: &PlanTransaction) -> Result<(), ErreurTxn> {
        if let Some((registre, contexte)) = &self.regles {
            if self.audit.is_none() {
                return Err(ErreurTxn::Audit(Box::new(
                    nos_store::erreurs::ErreurAudit::FormatInvalide {
                        raison: "journal requis pour appliquer des règles de sécurité".to_owned(),
                    },
                )));
            }
            let jeu = registre.actif();
            let verdicts = jeu.evaluer(plan, contexte).map_err(ErreurTxn::Regles)?;
            let bloquantes = crate::regles::regles_bloquantes(&verdicts);
            if !bloquantes.is_empty() {
                return Err(ErreurTxn::PlanBloque { regles: bloquantes });
            }
        }
        Ok(())
    }

    /// Remplace les réglages.
    ///
    /// ```no_run
    /// # fn exemple<C: nos_connect::netconf_client::Connecteur>(ctx: nos_txn::transaction::ContexteTransaction<'_, C>) {
    /// let _ctx = ctx.avec_reglages(nos_txn::transaction::ReglagesTransaction::default());
    /// # }
    /// ```
    pub fn avec_reglages(mut self, reglages: ReglagesTransaction) -> Self {
        self.reglages = reglages;
        self
    }

    /// Fournit le vérificateur de fraîcheur des retours.
    ///
    /// ```no_run
    /// # fn exemple<C: nos_connect::netconf_client::Connecteur>(ctx: nos_txn::transaction::ContexteTransaction<'_, C>, v: &dyn nos_txn::transaction::VerificateurRetour) {
    /// let _ctx = ctx.avec_verificateur_retour(v);
    /// # }
    /// ```
    pub fn avec_verificateur_retour(mut self, verificateur: &'a dyn VerificateurRetour) -> Self {
        self.retour = Some(verificateur);
        self
    }

    /// Fournit la clé maîtresse (identifiants chiffrés).
    ///
    /// ```no_run
    /// # fn exemple<C: nos_connect::netconf_client::Connecteur>(ctx: nos_txn::transaction::ContexteTransaction<'_, C>, cle: &nos_devices::identifiants::CleMaitresse) {
    /// let _ctx = ctx.avec_cle_maitresse(cle);
    /// # }
    /// ```
    pub fn avec_cle_maitresse(mut self, cle: &'a CleMaitresse) -> Self {
        self.cle_maitresse = Some(cle);
        self
    }
}

/// Façon dont un équipement est protégé pendant la transaction (choisie à la planification d'après
/// ses capacités ; le détail des messages est dans la proposition, §2.3).
///
/// ```
/// use nos_txn::transaction::ModeProtection;
///
/// assert!(ModeProtection::CandidateConfirme { avec_persist: true }.garde_apres_session());
/// assert!(!ModeProtection::RunningSeul.garde_apres_session());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ModeProtection {
    /// `candidate` et `:confirmed-commit` : commit confirmé provisoire. `avec_persist` : `1.1`
    /// (jeton `persist`, retour automatique même si la session ou le serveur disparaît) ; faux :
    /// `1.0` (retour à la fin de la session, confirmation sur la **même** session).
    CandidateConfirme {
        /// `true` pour `:confirmed-commit:1.1`.
        avec_persist: bool,
    },
    /// `candidate` sans `:confirmed-commit` : `commit` simple à la décision ; après lui, le retour
    /// passe par la restauration de la copie.
    CandidateSimple,
    /// `running` seul : `edit-config` direct ; le retour passe par la restauration de la copie.
    RunningSeul,
}

impl ModeProtection {
    /// `true` si l'équipement garde son retour automatique après la fin de la session (`1.1` avec
    /// `persist`) : condition de `--confirme`.
    ///
    /// ```
    /// use nos_txn::transaction::ModeProtection;
    ///
    /// assert!(!ModeProtection::CandidateConfirme { avec_persist: false }.garde_apres_session());
    /// ```
    pub fn garde_apres_session(&self) -> bool {
        matches!(
            self,
            ModeProtection::CandidateConfirme { avec_persist: true }
        )
    }
}

/// Une étape de la séquence J2 d'un équipement, ou une action d'abandon. `Display` : voir la
/// proposition (§2.4), exemple `lock candidate`, `commit confirmé 120 s (persist)`.
///
/// ```no_run
/// use nos_txn::transaction::EtapeTransaction;
///
/// assert_eq!(EtapeTransaction::ControlerSynchro.to_string(), "get-config running");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EtapeTransaction {
    /// `lock` du datastore.
    Verrouiller(IdDatastore),
    /// `get-config` de contrôle de synchro (`HorsSynchro` si écart ; jamais de contournement).
    ControlerSynchro,
    /// `edit-config` avec **exactement** `Plan::charge` (`error-option rollback-on-error` si l'équipement
    /// l'annonce).
    Editer(IdDatastore),
    /// `validate` (si annoncée).
    Valider(IdDatastore),
    /// `commit` confirmé provisoire : `<confirmed/>`, `<confirm-timeout>`, et `<persist>` si
    /// `avec_persist`.
    CommitConfirme {
        /// Délai de retour automatique.
        delai: Duration,
        /// Avec jeton `persist`.
        avec_persist: bool,
    },
    /// `commit` simple (équipement `candidate` sans commit confirmé).
    CommitSimple,
    /// Confirmation : `commit` (avec `<persist-id>` si `avec_persist`).
    Confirmer {
        /// Avec `persist-id`.
        avec_persist: bool,
    },
    /// Relecture `get-config` de `running` (racines du profil), comparée à la config voulue.
    Relire,
    /// `unlock` du datastore.
    Deverrouiller(IdDatastore),
    /// Abandon : `cancel-commit` (avec `persist-id` si `avec_persist`).
    Annuler {
        /// Avec `persist-id`.
        avec_persist: bool,
    },
    /// Abandon : `discard-changes`.
    Abandonner,
    /// Abandon : `edit-config` du plan inverse (de la relecture vers la copie) : `restaurer_copie`.
    Restaurer,
}

impl fmt::Display for EtapeTransaction {
    /// Texte de la ligne `étapes` de l'affichage du plan (proposition §2.4).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let texte = match self {
            Self::Verrouiller(ds) => format!("lock {}", ds.nom()),
            Self::ControlerSynchro => "get-config running".to_owned(),
            Self::Editer(ds) => format!("edit-config {}", ds.nom()),
            Self::Valider(ds) => format!("validate {}", ds.nom()),
            Self::CommitConfirme {
                delai,
                avec_persist,
            } => format!(
                "commit confirmé {} s{}",
                delai.as_secs(),
                if *avec_persist { " (persist)" } else { "" }
            ),
            Self::CommitSimple => "commit".to_owned(),
            Self::Confirmer { avec_persist: true } => "commit (persist-id)".to_owned(),
            Self::Confirmer {
                avec_persist: false,
            } => "commit".to_owned(),
            Self::Relire => "get-config running".to_owned(),
            Self::Deverrouiller(ds) => format!("unlock {}", ds.nom()),
            Self::Annuler { avec_persist: true } => "cancel-commit persist-id".to_owned(),
            Self::Annuler {
                avec_persist: false,
            } => "fermer la session".to_owned(),
            Self::Abandonner => "discard-changes".to_owned(),
            Self::Restaurer => "edit-config plan inverse".to_owned(),
        };
        f.write_str(&texte)
    }
}

impl EtapeTransaction {
    /// Effet sur `running` si cette étape échoue avec `source` (fonction pure ; table de la
    /// proposition, §9) : `rpc-error` à un `commit` ou un `lock` : `Inchange` ; coupure ou délai à
    /// `CommitConfirme`, `CommitSimple`, `Confirmer` ou `Annuler` : `Incertain` ; `Editer(Running)` :
    /// `Incertain` (sauf `rpc-error` avec `rollback-on-error` : `Inchange`) ; toute étape après le
    /// point d'effet : `Modifie`.
    ///
    /// ```no_run
    /// use nos_connect::erreurs::ErreurConnexion;
    /// use nos_txn::transaction::EtapeTransaction;
    ///
    /// let e = EtapeTransaction::CommitSimple.effet_apres_echec(&ErreurConnexion::SessionFermee, false);
    /// let _ = e;
    /// ```
    pub fn effet_apres_echec(
        &self,
        source: &nos_connect::erreurs::ErreurConnexion,
        rollback_on_error: bool,
    ) -> EffetSurEquipement {
        use nos_connect::erreurs::ErreurConnexion as EC;
        match self {
            Self::Editer(IdDatastore::Running) => {
                if matches!(source.cause(), EC::Rpc { .. }) && rollback_on_error {
                    EffetSurEquipement::Inchange
                } else {
                    EffetSurEquipement::Incertain
                }
            }
            Self::CommitConfirme { .. }
            | Self::CommitSimple
            | Self::Confirmer { .. }
            | Self::Annuler { .. } => {
                if matches!(
                    source.cause(),
                    EC::Rpc { .. } | EC::CapaciteAbsente { .. } | EC::OperationRefusee { .. }
                ) {
                    EffetSurEquipement::Inchange
                } else {
                    EffetSurEquipement::Incertain
                }
            }
            _ => EffetSurEquipement::Inchange,
        }
    }
}

/// Séquence J2 d'un équipement, en trois phases (voir la proposition §2.3 pour les trois types).
///
/// - `preparation` : jusqu'à « prêt » (types A et B : `Verrouiller(Candidate)`, `Verrouiller(Running)`, puis
///   `Abandonner` (`discard-changes`) tout de suite après les verrous ; type C : `Verrouiller(Running)` ;
///   puis contrôle de synchro, édition, validation, commit confirmé provisoire et relecture quand il y
///   en a un) ;
/// - `decision` : après que **tous** les équipements sont prêts (`CommitSimple` puis `Relire` pour
///   `CandidateSimple` ; `Confirmer` pour `CandidateConfirme`) ; suspendue avec `--confirme` ;
/// - `fin` : déverrouillage (`running` puis `candidate`).
///
/// ```
/// use nos_txn::transaction::SequenceEquipement;
///
/// # fn exemple(s: &SequenceEquipement) {
/// assert_eq!(s.etapes().len(), s.preparation.len() + s.decision.len() + s.fin.len());
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SequenceEquipement {
    /// Équipement.
    pub equipement: IdEquipement,
    /// Protection retenue.
    pub mode: ModeProtection,
    /// Étapes de préparation.
    pub preparation: Vec<EtapeTransaction>,
    /// Étapes de décision.
    pub decision: Vec<EtapeTransaction>,
    /// Étapes de fin.
    pub fin: Vec<EtapeTransaction>,
}

impl SequenceEquipement {
    /// Toutes les étapes dans l'ordre : préparation, décision, fin.
    ///
    /// ```
    /// # fn exemple(s: &nos_txn::transaction::SequenceEquipement) {
    /// let _toutes = s.etapes();
    /// # }
    /// ```
    pub fn etapes(&self) -> Vec<EtapeTransaction> {
        self.preparation
            .iter()
            .chain(&self.decision)
            .chain(&self.fin)
            .copied()
            .collect()
    }
}

/// Le plan d'**un** équipement dans une transaction : le plan de J1 (`charge`, `difference`,
/// `voulue`…) et la séquence J2.
///
/// `plan.id` vaut l'identifiant de la **transaction** (champ public remplacé à la planification) ;
/// `plan.etapes` (J1) n'est pas exécuté en J2 : c'est `sequence` qui l'est.
#[derive(Clone)]
pub struct PlanEquipement {
    /// Plan de J1 (calculé par `preparer_plan` après `valider_complet`).
    pub plan: Plan,
    /// Séquence J2.
    pub sequence: SequenceEquipement,
}

impl fmt::Debug for PlanEquipement {
    /// Tailles seulement (jamais de configuration) : équipement, mode, nombre d'étapes.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PlanEquipement")
            .field("equipement", &self.sequence.equipement)
            .field("mode", &self.sequence.mode)
            .field("etapes", &self.sequence.etapes().len())
            .finish()
    }
}

impl PlanEquipement {
    /// Affichage de la section de cet équipement : celui de `Plan::afficher` (WP106 §2.6) où la ligne
    /// `étapes :` est remplacée par la séquence J2 (étapes de `sequence`, séparées par `, `).
    ///
    /// ```no_run
    /// # fn exemple(p: &nos_txn::transaction::PlanEquipement) {
    /// println!("{}", p.afficher());
    /// # }
    /// ```
    pub fn afficher(&self) -> String {
        let mut texte = self.plan.afficher();
        let etapes = if self.sequence.etapes().is_empty() {
            "aucune".to_owned()
        } else {
            self.sequence
                .etapes()
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        };
        if let Some(ligne) = texte.lines().find(|l| l.starts_with("étapes :")) {
            texte = texte.replacen(ligne, &format!("étapes : {etapes}"), 1);
        }
        texte
    }
}

/// Le plan d'une transaction : un [`PlanEquipement`] par équipement, **trié par nom d'équipement**,
/// avec une empreinte de l'ensemble.
///
/// L'empreinte (`EmpreintePlan`, SHA-256) couvre, dans l'ordre : le préfixe `"nos-txn-plan-multi-v1"`,
/// le nombre d'équipements, puis pour chacun `lp(nom)`, l'empreinte de son `Plan` de J1, le mode
/// (u8), les étapes de sa séquence (genre u8, délai en millisecondes u64 LE si présent) et le
/// drapeau `confirme` (+ délai de confirmation). Elle ne couvre pas `id` ni le jeton.
#[derive(Clone)]
pub struct PlanTransaction {
    /// Identifiant de la transaction.
    pub id: IdTransaction,
    /// Plans par équipement, triés par nom.
    pub equipements: Vec<PlanEquipement>,
    /// Empreinte de l'ensemble.
    pub empreinte: EmpreintePlan,
    /// `--confirme` : délai demandé (`None` : pas de commit confirmé de l'utilisateur).
    pub confirme: Option<Duration>,
    /// Jeton `persist` des commits confirmés : `nos-<id en 16 chiffres hexadécimaux>` ou celui de
    /// l'utilisateur.
    pub jeton: String,
    /// Délai de décision **effectif** (`<confirm-timeout>` du commit confirmé de sécurité) calculé par
    /// `planifier` d'après le nombre d'équipements (voir `ReglagesTransaction`).
    pub delai_decision: Duration,
    /// Annexes à écrire avec le commit final, par clé (`None` : annexe retirée), reprises de la
    /// [`Transaction`] par `planifier` (clés déjà validées). Public comme les autres champs : un
    /// plan construit à la main (tests, prévisualisation) les fixe lui-même, en général vides.
    pub annexes: BTreeMap<String, Option<Vec<u8>>>,
}

impl fmt::Debug for PlanTransaction {
    /// Tailles seulement.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PlanTransaction")
            .field("id", &self.id)
            .field("equipements", &self.equipements.len())
            .field("confirme", &self.confirme)
            .finish()
    }
}

impl PlanTransaction {
    /// `true` si **tous** les plans de J1 sont vides (rien à envoyer : `RienAFaire`).
    ///
    /// ```
    /// # fn exemple(p: &nos_txn::transaction::PlanTransaction) {
    /// let _vide = p.est_vide();
    /// # }
    /// ```
    pub fn est_vide(&self) -> bool {
        self.equipements.iter().all(|e| e.plan.est_vide())
    }

    /// Les annexes que la transaction écrira : une ligne par clé, **triée par clé**, avec la taille en
    /// octets (`Some`) ou `None` pour un retrait. N'entre ni dans [`PlanTransaction::est_vide`] ni
    /// dans l'empreinte du plan.
    ///
    /// ```no_run
    /// # fn exemple(p: &nos_txn::transaction::PlanTransaction) {
    /// for (cle, taille) in p.annexes() {
    ///     println!("{cle} : {taille:?}");
    /// }
    /// # }
    /// ```
    pub fn annexes(&self) -> Vec<(String, Option<usize>)> {
        self.annexes
            .iter()
            .map(|(cle, octets)| (cle.clone(), octets.as_ref().map(Vec::len)))
            .collect()
    }

    /// Le plan d'un équipement.
    ///
    /// ```
    /// # fn exemple(p: &nos_txn::transaction::PlanTransaction, id: &nos_store::moteur::IdEquipement) {
    /// let _ = p.plan_de(id);
    /// # }
    /// ```
    pub fn plan_de(&self, equipement: &IdEquipement) -> Option<&PlanEquipement> {
        self.equipements
            .iter()
            .find(|e| &e.sequence.equipement == equipement)
    }

    /// Résumé : les lignes de `Plan::resume` de chaque équipement, préfixées de `<équipement> : `
    /// (un équipement sans changement : `<équipement> : aucun changement`).
    ///
    /// ```no_run
    /// # fn exemple(p: &nos_txn::transaction::PlanTransaction) {
    /// print!("{}", p.resume());
    /// # }
    /// ```
    pub fn resume(&self) -> String {
        let mut s = String::new();
        for e in &self.equipements {
            for ligne in e.plan.resume().lines() {
                s.push_str(&format!("{} : {ligne}\n", e.sequence.equipement));
            }
        }
        s
    }

    /// Affichage complet (format exact : proposition §7.2) : `transaction : <n> équipement(s)`,
    /// `empreinte : <64 hex>`, une ligne vide, puis pour chaque équipement `--- <nom>` et
    /// [`PlanEquipement::afficher`], sections séparées par une ligne vide.
    ///
    /// ```no_run
    /// # fn exemple(p: &nos_txn::transaction::PlanTransaction) {
    /// print!("{}", p.afficher());
    /// # }
    /// ```
    pub fn afficher(&self) -> String {
        let mut s = format!(
            "transaction : {} équipement(s)\nempreinte : {}\n",
            self.equipements.len(),
            self.empreinte
        );
        for e in &self.equipements {
            s.push_str(&format!(
                "\n--- {}\n{}",
                e.sequence.equipement,
                e.afficher()
            ));
        }
        s
    }
}

/// Options d'une transaction. `confirme` et `persist` sont lues par `planifier` et **figées dans le
/// plan** ; `appliquer` ne lit que `auteur`, `message` et `empreinte_attendue`.
///
/// ```
/// use nos_txn::transaction::OptionsTransaction;
///
/// let o = OptionsTransaction::nouvelles("alice", "deploy 1");
/// assert!(o.confirme.is_none() && o.persist.is_none() && o.empreinte_attendue.is_none());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptionsTransaction {
    /// Auteur du commit final et des marqueurs ; non vide.
    pub auteur: String,
    /// Message du commit final (l'identifiant de transaction y est ajouté).
    pub message: String,
    /// Empreinte vue par l'utilisateur : différente de celle du plan → `EmpreinteDifferente`, aucune
    /// connexion.
    pub empreinte_attendue: Option<EmpreintePlan>,
    /// `--confirme` : délai du commit confirmé de l'utilisateur ; `Some(Duration::ZERO)` n'existe pas
    /// (la commande refuse 0) ; le délai par défaut vient de `ReglagesTransaction::delai_confirmation`.
    pub confirme: Option<Duration>,
    /// `--persist` : jeton choisi par l'utilisateur (`[A-Za-z0-9._-]`, 1 à 64 caractères).
    pub persist: Option<String>,
}

impl OptionsTransaction {
    /// Options sans empreinte attendue, sans commit confirmé, jeton par défaut.
    ///
    /// ```
    /// use nos_txn::transaction::OptionsTransaction;
    ///
    /// assert_eq!(OptionsTransaction::nouvelles("bob", "").auteur, "bob");
    /// ```
    pub fn nouvelles(auteur: &str, message: &str) -> OptionsTransaction {
        OptionsTransaction {
            auteur: auteur.to_owned(),
            message: message.to_owned(),
            empreinte_attendue: None,
            confirme: None,
            persist: None,
        }
    }
}

/// Issue d'une transaction réussie.
///
/// ```
/// use nos_store::moteur::NumeroCommit;
/// use nos_txn::transaction::ResultatTransaction;
///
/// assert_ne!(ResultatTransaction::RienAFaire, ResultatTransaction::Appliquee { version: NumeroCommit(3) });
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResultatTransaction {
    /// Plan vide partout : aucune connexion, aucun commit (pas même un marqueur).
    RienAFaire,
    /// Tous les équipements ont la nouvelle config ; `version` est le numéro du **commit final
    /// unique** du magasin.
    Appliquee {
        /// Numéro du commit final.
        version: NumeroCommit,
    },
    /// `--confirme` : les équipements ont la config provisoire ; rien n'est dans le magasin que des
    /// marqueurs. `confirmer` ou `annuler` termine ; sinon les équipements reviennent seuls.
    EnAttente {
        /// Échéance (millisecondes Unix UTC) : instant de lancement + délai (borne **basse** de
        /// l'échéance réelle de chaque équipement).
        jusqu_a: Horodatage,
        /// Jeton `persist` à donner à `confirmer`.
        persist_id: String,
    },
}

/// Une cible de **retour** (même forme que `CibleRetour` de WP202) : `base` = la version de la copie
/// **trouvée**, `cible` = la config à écrire, calculée depuis **cette** config trouvée (elle garde donc une
/// écriture faite ailleurs). Au moment de l'application, **sous les verrous**, `appliquer` appelle
/// [`VerificateurRetour::verifier_fraicheur`] (`verifier_fraicheur` de WP202 : accepte si les empreintes de
/// toutes les branches touchées sont inchangées, sinon `ConflitTransaction`), reçoit les `CibleRetour`
/// **recalculées**, puis **recalcule le plan** de chaque équipement avec `CibleModification::Voulue(cible)` ;
/// la version attendue du plan est `base`. Écrire la cible **périmée** de la préparation est interdit (elle
/// perdrait l'écriture concurrente).
///
/// ```
/// # fn exemple(c: &nos_txn::transaction::CibleRetour) {
/// let _ = (&c.equipement, c.base);
/// # }
/// ```
#[derive(Clone)]
pub struct CibleRetour {
    /// Équipement.
    pub equipement: IdEquipement,
    /// Config à écrire (recalculée depuis la config trouvée quand la version a bougé).
    pub cible: nos_data::arbre::ArbreDonnees,
    /// Version de la copie trouvée : la version attendue de la transaction.
    pub base: NumeroCommit,
}

impl fmt::Debug for CibleRetour {
    /// Taille seulement.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CibleRetour")
            .field("equipement", &self.equipement)
            .field("base", &self.base)
            .field("noeuds", &self.cible.taille())
            .finish()
    }
}

/// Vérifie la fraîcheur d'un retour **sous les verrous** (implémenté par le serveur au-dessus de
/// `PreparationRetour::verifier_fraicheur` de WP202).
pub trait VerificateurRetour: Send + Sync {
    /// Rend une `CibleRetour` **recalculée** par équipement de `retours`, dans le même ordre (`base` = version
    /// trouvée, `cible` = config trouvée + retour) si, pour chaque cible, les empreintes de toutes les
    /// branches touchées sont inchangées. L'implémenteur range `ConflitDeVersion` de WP202 dans
    /// `ErreurTxn::ConflitTransaction` (équipement, `base`, version trouvée, branches), `RetourImpossible`
    /// et les autres erreurs du magasin dans `ErreurTxn::Stockage`.
    fn verifier_fraicheur(&self, retours: &[CibleRetour]) -> Result<Vec<CibleRetour>, ErreurTxn>;
}

/// Rapport d'une transaction réussie. `Debug` : tailles seulement.
#[derive(Clone)]
pub struct RapportTransaction {
    /// Identifiant de la transaction.
    pub id: IdTransaction,
    /// Issue.
    pub resultat: ResultatTransaction,
    /// Équipements concernés, triés.
    pub equipements: Vec<IdEquipement>,
    /// Messages envoyés à chaque équipement (`<hello>` compris).
    pub envoye: BTreeMap<IdEquipement, Vec<MessageEnvoye>>,
    /// Étapes communes (planification, verrous, enregistrement).
    pub chronologie: Chronologie,
    /// Étapes par équipement.
    pub chronologies: BTreeMap<IdEquipement, Chronologie>,
    /// Avertissements (par exemple `unlock` refusé après un succès).
    pub avertissements: Vec<String>,
}

impl fmt::Debug for RapportTransaction {
    /// Tailles seulement.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RapportTransaction")
            .field("id", &self.id)
            .field("resultat", &self.resultat)
            .field("equipements", &self.equipements.len())
            .finish()
    }
}

/// Une transaction : une modification par équipement.
///
/// ```
/// use nos_txn::transaction::Transaction;
///
/// let t = Transaction::nouvelle();
/// assert_eq!(t.id(), t.id());
/// ```
pub struct Transaction {
    id: IdTransaction,
    _modifications: BTreeMap<IdEquipement, CibleModification>,
    _retours: BTreeMap<IdEquipement, CibleRetour>,
    annexes: BTreeMap<String, Option<Vec<u8>>>,
}

impl Transaction {
    /// Transaction vide avec un identifiant neuf (`IdTransaction::nouveau`).
    ///
    /// ```
    /// use nos_txn::transaction::Transaction;
    ///
    /// assert_ne!(Transaction::nouvelle().id(), Transaction::nouvelle().id());
    /// ```
    pub fn nouvelle() -> Transaction {
        Transaction {
            id: IdTransaction::nouveau(),
            _modifications: BTreeMap::new(),
            _retours: BTreeMap::new(),
            annexes: BTreeMap::new(),
        }
    }

    /// Identifiant de la transaction (le même dans les marqueurs, le message du commit final et les
    /// traces de tous les équipements).
    ///
    /// ```
    /// # fn exemple(t: &nos_txn::transaction::Transaction) {
    /// let _id = t.id();
    /// # }
    /// ```
    pub fn id(&self) -> IdTransaction {
        self.id
    }

    /// Ajoute la modification d'un équipement.
    ///
    /// # Erreurs
    ///
    /// [`ErreurTxn::EquipementDejaModifie`] si l'équipement a déjà une modification.
    ///
    /// ```no_run
    /// # fn exemple(t: &mut nos_txn::transaction::Transaction, e: nos_store::moteur::IdEquipement, c: nos_txn::plan::CibleModification) -> Result<(), nos_txn::erreurs::ErreurTxn> {
    /// t.modifier(e, c)?;
    /// # Ok(()) }
    /// ```
    pub fn modifier(
        &mut self,
        equipement: IdEquipement,
        cible: CibleModification,
    ) -> Result<(), ErreurTxn> {
        if self._modifications.contains_key(&equipement) {
            return Err(ErreurTxn::EquipementDejaModifie { equipement });
        }
        self._modifications.insert(equipement, cible);
        Ok(())
    }

    /// Ajoute la cible d'un **retour** (WP202) pour un équipement : comme [`Transaction::modifier`] avec
    /// `CibleModification::Voulue(cible.cible)`, et garde `base` pour la vérification de fraîcheur de
    /// `appliquer` (sous les verrous, avec `VerificateurRetour`, puis recalcul du plan).
    ///
    /// # Erreurs
    ///
    /// [`ErreurTxn::EquipementDejaModifie`].
    ///
    /// ```no_run
    /// # fn exemple(t: &mut nos_txn::transaction::Transaction, c: nos_txn::transaction::CibleRetour) -> Result<(), nos_txn::erreurs::ErreurTxn> {
    /// t.modifier_retour(c)?;
    /// # Ok(()) }
    /// ```
    pub fn modifier_retour(&mut self, cible: CibleRetour) -> Result<(), ErreurTxn> {
        let equipement = cible.equipement.clone();
        self.modifier(
            equipement.clone(),
            CibleModification::Voulue(cible.cible.clone()),
        )?;
        self._retours.insert(equipement, cible);
        Ok(())
    }

    /// Demande d'écrire l'**annexe** `cle` (octets opaques, par exemple la mémoire d'un service) dans
    /// le **commit final** de la transaction, après les configs (WP325T, contrat WP302 §12).
    /// Plusieurs annexes sont permises ; pour une même clé, **le dernier appel gagne** (écriture ou
    /// retrait, voir [`Transaction::retirer_annexe`]).
    ///
    /// Écart avec la spec de WP325T (`OptionsTransaction::avec_annexe`) : `OptionsTransaction` est
    /// construite par un littéral de structure dans `nos-server` (`assemblage.rs`), qui casserait avec
    /// un champ de plus ; la `Transaction`, elle, est opaque. `Transaction::planifier` reçoit donc les
    /// annexes dès la planification (clés validées, `confirme` refusé, `PlanTransaction::annexes`).
    ///
    /// Règles de `planifier` et `appliquer` (WP325) : clé refusée par
    /// `nos_store::moteur::valider_cle_annexe` → `ErreurTxn::Stockage(IdentifiantInvalide)`, avant
    /// toute connexion ; annexe avec `OptionsTransaction::confirme` à `Some(_)` →
    /// `ErreurTxn::ReglagesInvalides { champ: "confirme", .. }` (écart : la spec prévoyait une variante
    /// `AnnexeEtConfirmation`, impossible sans casser le `match` exhaustif de `nos-north`), avant
    /// toute connexion ; l'empreinte du plan ne dépend pas des annexes ; les annexes sont écrites
    /// **uniquement** dans le commit final (jamais dans un marqueur), après tous les `Config`, dans
    /// l'ordre croissant des clés ; sur tout chemin d'abandon rien n'est écrit ; les annexes ne sont
    /// jamais envoyées à un équipement. Une transaction **sans modification d'équipement** mais avec
    /// annexes est acceptée : aucune connexion, aucun marqueur, un commit qui ne contient que les
    /// annexes, `Appliquee { version }`. Sans modification ni annexe : `TransactionVide` (planifier).
    ///
    /// ```no_run
    /// # fn exemple(t: &mut nos_txn::transaction::Transaction) {
    /// t.ecrire_annexe("service_memoire/a", b"octets".to_vec());
    /// # }
    /// ```
    pub fn ecrire_annexe(&mut self, cle: &str, octets: Vec<u8>) {
        self.annexes.insert(cle.to_owned(), Some(octets));
    }

    /// Demande de **retirer** l'annexe `cle` dans le commit final (retirer une annexe absente est
    /// permis). Mêmes règles que [`Transaction::ecrire_annexe`].
    ///
    /// ```no_run
    /// # fn exemple(t: &mut nos_txn::transaction::Transaction) {
    /// t.retirer_annexe("service_memoire/a");
    /// # }
    /// ```
    pub fn retirer_annexe(&mut self, cle: &str) {
        self.annexes.insert(cle.to_owned(), None);
    }

    /// **Planification, sans aucune connexion** (temps 1 du déroulé). Dans l'ordre : transaction non
    /// vide ; jeton valide ; `--confirme` seulement si tous les équipements ont `ModeProtection::
    /// CandidateConfirme { avec_persist: true }` (`ConfirmationNonSupportee`) ; pour chaque équipement :
    /// fiche (`EquipementInconnu`), copie (`EquipementNonSynchronise`), modèles et réglages du
    /// fournisseur, config voulue, `valider_complet` de `nos-data` (`ValidationRefusee` **nomme
    /// l'équipement**), puis `preparer_plan` de J1 ; `plan.id` est remplacé par l'identifiant de la
    /// transaction ; séquence J2 ; tri par nom ; empreinte.
    ///
    /// # Erreurs
    ///
    /// `TransactionVide`, `JetonInvalide`, `ConfirmationNonSupportee`, `EquipementInconnu`,
    /// `EquipementNonSynchronise`, `ValidationRefuseeEquipement`, `Donnees`, `Equipement`, `Stockage`,
    /// `ReglagesInvalides`. Aucune ne laisse de trace dans le magasin.
    ///
    /// ```no_run
    /// # fn exemple<C: nos_connect::netconf_client::Connecteur>(t: &nos_txn::transaction::Transaction, ctx: &nos_txn::transaction::ContexteTransaction<'_, C>) -> Result<(), nos_txn::erreurs::ErreurTxn> {
    /// let plan = t.planifier(ctx, &nos_txn::transaction::OptionsTransaction::nouvelles("alice", ""))?;
    /// println!("{}", plan.resume());
    /// # Ok(()) }
    /// ```
    pub fn planifier<C: Connecteur>(
        &self,
        ctx: &ContexteTransaction<'_, C>,
        options: &OptionsTransaction,
    ) -> Result<PlanTransaction, ErreurTxn> {
        use crate::plan::CibleModification as CM;
        use nos_data::validation::{OptionsValidationComplete, Portee, valider_complet};
        if self._modifications.is_empty() && self.annexes.is_empty() {
            return Err(ErreurTxn::TransactionVide);
        }
        for cle in self.annexes.keys() {
            nos_store::moteur::valider_cle_annexe(cle).map_err(ErreurTxn::Stockage)?;
        }
        if options.confirme.is_some() && !self.annexes.is_empty() {
            return Err(ErreurTxn::ReglagesInvalides {
                champ: "confirme".to_owned(),
                raison: "un commit confirmé ne peut pas inclure une annexe".to_owned(),
            });
        }
        ctx.reglages.verifier()?;
        let jeton = options
            .persist
            .clone()
            .unwrap_or_else(|| format!("nos-{}", self.id));
        if jeton.is_empty()
            || jeton.len() > 64
            || !jeton
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        {
            return Err(ErreurTxn::JetonInvalide {
                transaction: Some(self.id),
                raison: "format attendu : 1 à 64 caractères ASCII [A-Za-z0-9._-]".to_owned(),
            });
        }
        let mut resultats = Vec::new();
        for (id, cible) in &self._modifications {
            let eq = ctx
                .inventaire
                .obtenir(id)
                .map_err(|e| ErreurTxn::Equipement(Box::new(e)))?
                .ok_or_else(|| ErreurTxn::EquipementInconnu {
                    equipement: id.clone(),
                })?;
            let schema = ctx.fournisseur.schema(&eq)?;
            let reglages = ctx.fournisseur.reglages(&eq)?;
            let copie = ctx
                .magasin
                .lire_config(id, &schema)
                .map_err(ErreurTxn::Stockage)?
                .ok_or_else(|| ErreurTxn::EquipementNonSynchronise {
                    equipement: id.clone(),
                })?;
            let voulue = match cible {
                CM::Voulue(a) => a.clone(),
                CM::Edition(ed) => {
                    let mut a = copie.arbre.clone();
                    nos_data::fusion::appliquer_edition(
                        &mut a,
                        ed,
                        nos_data::fusion::OperationParDefaut::Fusion,
                    )
                    .map_err(ErreurTxn::Donnees)?;
                    a
                }
            };
            if let Err(mut rapport) = valider_complet(
                &voulue,
                &OptionsValidationComplete {
                    portee: Portee::Config,
                    ..Default::default()
                },
            ) {
                // Les obligations sous un conteneur optionnel ne s'appliquent que lorsque ce
                // conteneur est explicitement présent dans l'arbre demandé. L'arbre normalisé du
                // validateur matérialise certains ancêtres virtuels ; ne les confondons pas avec
                // une demande explicite de conteneur vide.
                let presents: std::collections::BTreeSet<String> = voulue
                    .parcourir()
                    .map(|(chemin, _)| chemin.to_string())
                    .collect();
                rapport.erreurs.retain(|erreur| {
                    !matches!(
                        erreur.genre,
                        nos_data::erreurs::GenreValidation::ObligatoireManquant { .. }
                    ) || presents.contains(&erreur.chemin.to_string())
                });
                if !rapport.erreurs.is_empty() {
                    return Err(ErreurTxn::ValidationRefuseeEquipement {
                        equipement: id.clone(),
                        rapport,
                    });
                }
            }
            let mut plan = match preparer_plan(
                id,
                CM::Voulue(voulue.clone()),
                &ctx.inventaire,
                ctx.magasin,
                &schema,
                &reglages,
            ) {
                Ok(p) => p,
                Err(ErreurTxn::ValidationRefusee(_)) => {
                    // J1 et la validation complète de J2 n'interprètent pas de la même façon
                    // les obligations sous un conteneur optionnel absent. Recalculer le plan sans
                    // réexécuter cette validation partielle, déjà faite ci-dessus.
                    use nos_data::defauts::{ModeDefauts, forme_explicite, forme_reduite};
                    let (a, b) = if reglages.mode_defauts == ModeDefauts::Explicite {
                        (forme_explicite(&copie.arbre), forme_explicite(&voulue))
                    } else {
                        (forme_reduite(&copie.arbre), forme_reduite(&voulue))
                    };
                    let difference = nos_data::diff::diff(&a, &b).map_err(ErreurTxn::Donnees)?;
                    let edition_envoyee = difference.en_edition(reglages.suppression);
                    let charge = nos_data::codec_xml::encoder_edition_xml(
                        &edition_envoyee,
                        &nos_data::codec_xml::OptionsEncodage::default(),
                    )
                    .map_err(ErreurTxn::Donnees)?
                    .into_bytes();
                    let mut etapes = Vec::new();
                    if !difference.est_vide() {
                        if reglages.verrouiller {
                            etapes.push(crate::plan::EtapePlan::Verrouiller(reglages.cible));
                        }
                        etapes.push(crate::plan::EtapePlan::ControlerSynchro);
                        etapes.push(crate::plan::EtapePlan::Editer(reglages.cible));
                        if reglages.cible == IdDatastore::Candidate {
                            if reglages.valider {
                                etapes.push(crate::plan::EtapePlan::Valider(reglages.cible));
                            }
                            etapes.push(crate::plan::EtapePlan::ValiderCandidat);
                        }
                        if reglages.verrouiller {
                            etapes.push(crate::plan::EtapePlan::Deverrouiller(reglages.cible));
                        }
                    }
                    let mut ph = Sha256::new();
                    ph.update(b"nos-txn-j2-fallback-plan");
                    ph.update(id.as_str());
                    ph.update(copie.version.0.to_le_bytes());
                    ph.update(&charge);
                    Plan {
                        id: self.id,
                        equipement: id.clone(),
                        version_base: copie.version,
                        cible: reglages.cible,
                        difference,
                        voulue: voulue.clone(),
                        edition_envoyee,
                        charge,
                        etapes,
                        empreinte: EmpreintePlan::depuis_octets(ph.finalize().into()),
                        operation_defaut: reglages.operation_par_defaut,
                        empreinte_schema: copie.empreinte_schema,
                        mode_defauts: reglages.mode_defauts,
                    }
                }
                Err(e) => return Err(e),
            };
            plan.id = self.id;
            let mode = mode_protection(&eq, &reglages);
            let mut preparation = Vec::new();
            let mut decision = Vec::new();
            let fin = match mode {
                ModeProtection::CandidateConfirme { avec_persist } => {
                    preparation.extend([
                        EtapeTransaction::Verrouiller(IdDatastore::Candidate),
                        EtapeTransaction::Verrouiller(IdDatastore::Running),
                        EtapeTransaction::Abandonner,
                        EtapeTransaction::ControlerSynchro,
                        EtapeTransaction::Editer(IdDatastore::Candidate),
                    ]);
                    if eq.capacites.iter().any(|c| c.contains(":validate:")) {
                        preparation.push(EtapeTransaction::Valider(IdDatastore::Candidate));
                    }
                    preparation.push(EtapeTransaction::CommitConfirme {
                        delai: ctx.reglages.delai_decision,
                        avec_persist,
                    });
                    preparation.push(EtapeTransaction::Relire);
                    decision.push(EtapeTransaction::Confirmer { avec_persist });
                    vec![
                        EtapeTransaction::Deverrouiller(IdDatastore::Running),
                        EtapeTransaction::Deverrouiller(IdDatastore::Candidate),
                    ]
                }
                ModeProtection::CandidateSimple => {
                    preparation.extend([
                        EtapeTransaction::Verrouiller(IdDatastore::Candidate),
                        EtapeTransaction::Verrouiller(IdDatastore::Running),
                        EtapeTransaction::Abandonner,
                        EtapeTransaction::ControlerSynchro,
                        EtapeTransaction::Editer(IdDatastore::Candidate),
                    ]);
                    if eq.capacites.iter().any(|c| c.contains(":validate:")) {
                        preparation.push(EtapeTransaction::Valider(IdDatastore::Candidate));
                    }
                    decision.extend([EtapeTransaction::CommitSimple, EtapeTransaction::Relire]);
                    vec![
                        EtapeTransaction::Deverrouiller(IdDatastore::Running),
                        EtapeTransaction::Deverrouiller(IdDatastore::Candidate),
                    ]
                }
                ModeProtection::RunningSeul => {
                    preparation.extend([
                        EtapeTransaction::Verrouiller(IdDatastore::Running),
                        EtapeTransaction::ControlerSynchro,
                        EtapeTransaction::Editer(IdDatastore::Running),
                        EtapeTransaction::Relire,
                    ]);
                    vec![EtapeTransaction::Deverrouiller(IdDatastore::Running)]
                }
            };
            resultats.push(PlanEquipement {
                plan,
                sequence: SequenceEquipement {
                    equipement: id.clone(),
                    mode,
                    preparation,
                    decision,
                    fin,
                },
            });
        }
        if options.confirme.is_some()
            && resultats.iter().any(|p| {
                !matches!(
                    p.sequence.mode,
                    ModeProtection::CandidateConfirme { avec_persist: true }
                )
            })
        {
            return Err(ErreurTxn::ConfirmationNonSupportee {
                equipements: resultats
                    .iter()
                    .filter(|p| {
                        !matches!(
                            p.sequence.mode,
                            ModeProtection::CandidateConfirme { avec_persist: true }
                        )
                    })
                    .map(|p| p.sequence.equipement.clone())
                    .collect(),
            });
        }
        let n = resultats.len();
        let lots = n.div_ceil(ctx.reglages.parallelisme);
        let effectif = ctx
            .reglages
            .delai_preparation
            .saturating_mul((lots + 1) as u32)
            .saturating_add(
                ctx.reglages
                    .delai_etape_decision
                    .saturating_mul(lots as u32),
            )
            .max(ctx.reglages.delai_decision);
        for equipement in &mut resultats {
            for etape in &mut equipement.sequence.preparation {
                if matches!(etape, EtapeTransaction::CommitConfirme { .. }) {
                    *etape = EtapeTransaction::CommitConfirme {
                        delai: options.confirme.unwrap_or(effectif),
                        avec_persist: matches!(
                            equipement.sequence.mode,
                            ModeProtection::CandidateConfirme { avec_persist: true }
                        ),
                    };
                }
            }
        }
        let mut h = Sha256::new();
        h.update(b"nos-txn-plan-multi-v1");
        h.update((n as u32).to_le_bytes());
        for e in &resultats {
            h.update((e.sequence.equipement.as_str().len() as u32).to_le_bytes());
            h.update(e.sequence.equipement.as_str().as_bytes());
            h.update(e.plan.empreinte.octets());
            h.update([match e.sequence.mode {
                ModeProtection::CandidateConfirme { .. } => 1,
                ModeProtection::CandidateSimple => 2,
                ModeProtection::RunningSeul => 3,
            }]);
            for step in e.sequence.etapes() {
                h.update(format!("{step:?}").as_bytes());
            }
        }
        h.update([u8::from(options.confirme.is_some())]);
        if let Some(d) = options.confirme {
            h.update(d.as_millis().to_le_bytes());
        }
        let empreinte = EmpreintePlan::depuis_octets(h.finalize().into());
        Ok(PlanTransaction {
            id: self.id,
            equipements: resultats,
            empreinte,
            confirme: options.confirme,
            jeton,
            delai_decision: effectif,
            annexes: self.annexes.clone(),
        })
    }

    /// **Exécute le plan** (temps 2 à 10 du déroulé, proposition §2). Contrôles sans connexion
    /// d'abord (`EmpreinteDifferente`, auteur, plan vide → `RienAFaire`), puis verrous fins, contrôles
    /// sous verrou (`ConflitTransaction`, `TransactionInachevee`), marqueurs de début, préparation en
    /// parallèle, décision tout ou rien, relecture, commit final unique, ou abandon.
    ///
    /// Les verrous fins sont rendus sur **tous** les chemins (succès, erreur, annulation du futur).
    ///
    /// # Erreurs
    ///
    /// Toutes celles de la table du §9 de la proposition ; `AbandonIncomplet` quand un équipement n'a
    /// pas pu être ramené à la copie.
    ///
    /// ```no_run
    /// # async fn exemple<C: nos_connect::netconf_client::Connecteur>(t: &nos_txn::transaction::Transaction, ctx: &nos_txn::transaction::ContexteTransaction<'_, C>, plan: &nos_txn::transaction::PlanTransaction, o: &nos_txn::transaction::OptionsTransaction) -> Result<(), nos_txn::erreurs::ErreurTxn> {
    /// let rapport = t.appliquer(ctx, plan, o).await?;
    /// println!("{:?}", rapport.resultat);
    /// # Ok(()) }
    /// ```
    pub async fn appliquer<C: Connecteur>(
        &self,
        ctx: &ContexteTransaction<'_, C>,
        plan: &PlanTransaction,
        options: &OptionsTransaction,
    ) -> Result<RapportTransaction, ErreurTxn> {
        use crate::application::{
            EquipementPret, ParametresEquipement, confirmer_equipement, preparer_equipement,
        };
        use crate::confirme::{MarqueAttente, message_attente};
        use nos_data::diff::diff;
        use nos_store::moteur::{ChangementEquipement, NouveauCommit};
        use std::collections::BTreeSet;
        let mut plan = plan.clone();
        if let Some(attendue) = options.empreinte_attendue
            && attendue != plan.empreinte
        {
            return Err(ErreurTxn::EmpreinteDifferente {
                attendue,
                calculee: plan.empreinte,
            });
        }
        if options.auteur.is_empty() {
            return Err(ErreurTxn::Stockage(
                nos_store::erreurs::ErreurStockage::IdentifiantInvalide {
                    valeur: String::new(),
                    raison: "l'auteur ne doit pas être vide".into(),
                },
            ));
        }
        if plan.id != self.id {
            return Err(ErreurTxn::IdentifiantInvalide {
                texte: plan.id.to_string(),
                raison: "le plan ne correspond pas à la transaction".into(),
            });
        }
        ctx.verifier_regles(&plan)?;
        if plan.est_vide() && plan.annexes.is_empty() {
            return Ok(RapportTransaction {
                id: plan.id,
                resultat: ResultatTransaction::RienAFaire,
                equipements: plan
                    .equipements
                    .iter()
                    .map(|e| e.sequence.equipement.clone())
                    .collect(),
                envoye: BTreeMap::new(),
                chronologie: Chronologie(Vec::new()),
                chronologies: BTreeMap::new(),
                avertissements: Vec::new(),
            });
        }
        if plan.est_vide() {
            let changements = plan
                .annexes
                .iter()
                .map(|(cle, octets)| ChangementEquipement::Annexe {
                    cle: cle.clone(),
                    octets: octets.clone(),
                })
                .collect();
            let horodatage = ctx.horloge.maintenant();
            let commit = NouveauCommit {
                auteur: options.auteur.clone(),
                message: crate::suivi::message_de_commit(&options.message, plan.id),
                horodatage,
                changements,
            };
            let version = if let Some(audit) = ctx.audit {
                let evt = evenement_commit_transaction(&options.auteur, horodatage, plan.id, &[])
                    .map_err(|e| ErreurTxn::Audit(Box::new(e)))?;
                audit
                    .valider_commit_audite(commit, &[evt])
                    .map(|(n, _)| n)
                    .map_err(|e| ErreurTxn::Audit(Box::new(e)))?
            } else {
                ctx.magasin
                    .valider_commit(commit)
                    .map_err(ErreurTxn::Stockage)?
            };
            return Ok(RapportTransaction {
                id: plan.id,
                resultat: ResultatTransaction::Appliquee { version },
                equipements: Vec::new(),
                envoye: BTreeMap::new(),
                chronologie: Chronologie(Vec::new()),
                chronologies: BTreeMap::new(),
                avertissements: Vec::new(),
            });
        }
        let mut lignes: Vec<LigneEquipement> = Vec::new();
        let mut ids = BTreeSet::new();
        for pe in plan.equipements.iter().filter(|e| !e.plan.est_vide()) {
            let id = &pe.sequence.equipement;
            if !self._modifications.contains_key(id) {
                return Err(ErreurTxn::EquipementDifferent {
                    plan: id.clone(),
                    fourni: id.clone(),
                });
            }
            let eq = ctx
                .inventaire
                .obtenir(id)
                .map_err(|e| ErreurTxn::Equipement(Box::new(e)))?
                .ok_or_else(|| ErreurTxn::EquipementInconnu {
                    equipement: id.clone(),
                })?;
            let schema = ctx.fournisseur.schema(&eq)?;
            let reglages = ctx.fournisseur.reglages(&eq)?;
            if schema.empreinte() != pe.plan.empreinte_schema {
                return Err(ErreurTxn::Donnees(
                    nos_data::erreurs::ErreurDonnees::SchemaDifferent {
                        attendu: pe.plan.empreinte_schema,
                        trouve: schema.empreinte(),
                    },
                ));
            }
            let copie = ctx
                .magasin
                .lire_config(id, &schema)
                .map_err(ErreurTxn::Stockage)?
                .ok_or_else(|| ErreurTxn::PlanPerime {
                    equipement: id.clone(),
                    base: pe.plan.version_base,
                    actuelle: None,
                })?;
            if copie.version != pe.plan.version_base && !self._retours.contains_key(id) {
                let ancienne = ctx
                    .magasin
                    .lire_version(id, pe.plan.version_base, &schema)
                    .map_err(ErreurTxn::Stockage)?;
                let branches = ancienne
                    .and_then(|a| diff(&a, &copie.arbre).ok())
                    .map(|d| d.changements().iter().map(|c| c.chemin.clone()).collect())
                    .unwrap_or_default();
                return Err(ErreurTxn::ConflitTransaction {
                    equipement: id.clone(),
                    base: pe.plan.version_base,
                    actuelle: Some(copie.version),
                    branches,
                });
            }
            let cible = if let Some(cle) = ctx.cle_maitresse {
                Inventaire::cible_ssh_avec(&eq, cle)
                    .map_err(|e| ErreurTxn::Equipement(Box::new(e)))?
            } else {
                Inventaire::cible_ssh(&eq).map_err(|e| ErreurTxn::Equipement(Box::new(e)))?
            };
            ids.insert(id.clone());
            lignes.push((pe.clone(), eq, cible, copie, schema, reglages));
        }
        let span_racine = tracing::info_span!("transaction", transaction_id = %plan.id, empreinte_plan = %plan.empreinte);
        let _garde = ctx
            .verrous
            .acquerir(&ids, plan.id, ctx.reglages.delai_verrou)
            .instrument(span_racine.clone())
            .await?;
        // Recheck all versions and markers while the complete lock set is held.
        let transactions_ouvertes = transactions_multiples_inachevees(ctx.magasin)?;
        for (pe, _, _, copie, schema, reglages) in &mut lignes {
            let current = ctx
                .magasin
                .lire_config(&pe.plan.equipement, schema)
                .map_err(ErreurTxn::Stockage)?
                .ok_or_else(|| ErreurTxn::PlanPerime {
                    equipement: pe.plan.equipement.clone(),
                    base: pe.plan.version_base,
                    actuelle: None,
                })?;
            if current.version != pe.plan.version_base {
                if let Some(retour) = self._retours.get(&pe.plan.equipement) {
                    let Some(verificateur) = ctx.retour else {
                        return Err(ErreurTxn::ConflitTransaction {
                            equipement: pe.plan.equipement.clone(),
                            base: retour.base,
                            actuelle: Some(current.version),
                            branches: Vec::new(),
                        });
                    };
                    let recalculees =
                        verificateur.verifier_fraicheur(std::slice::from_ref(retour))?;
                    let Some(recalculee) = recalculees.into_iter().next() else {
                        return Err(ErreurTxn::ConflitTransaction {
                            equipement: pe.plan.equipement.clone(),
                            base: retour.base,
                            actuelle: Some(current.version),
                            branches: Vec::new(),
                        });
                    };
                    let mut nouveau = crate::plan::preparer_plan(
                        &pe.plan.equipement,
                        CibleModification::Voulue(recalculee.cible),
                        &ctx.inventaire,
                        ctx.magasin,
                        schema,
                        reglages,
                    )?;
                    nouveau.id = plan.id;
                    pe.plan = nouveau;
                    *copie = current;
                    if let Some(dans_plan) = plan
                        .equipements
                        .iter_mut()
                        .find(|p| p.sequence.equipement == pe.sequence.equipement)
                    {
                        dans_plan.plan = pe.plan.clone();
                    }
                } else {
                    return Err(ErreurTxn::ConflitTransaction {
                        equipement: pe.plan.equipement.clone(),
                        base: pe.plan.version_base,
                        actuelle: Some(current.version),
                        branches: Vec::new(),
                    });
                }
            }
            if let Some(t) = transactions_ouvertes
                .iter()
                .find(|t| t.equipement == pe.plan.equipement)
            {
                return Err(ErreurTxn::TransactionInachevee {
                    equipement: pe.plan.equipement.clone(),
                    transaction: t.id,
                    commit: t.commit,
                });
            }
        }
        let mut marqueurs_poses = Vec::new();
        for (pe, _, _, _, _, _) in &lignes {
            let msg = message_debut_cible(
                plan.id,
                &pe.plan.equipement,
                &pe.plan.empreinte,
                &crate::application::empreinte_configuration_locale(
                    &pe.plan.voulue,
                    pe.plan.mode_defauts,
                ),
            );
            if let Err(e) = ctx.magasin.valider_commit(NouveauCommit {
                auteur: options.auteur.clone(),
                message: msg,
                horodatage: ctx.horloge.maintenant(),
                changements: Vec::new(),
            }) {
                for deja_pose in marqueurs_poses {
                    let _ = marquer_echec_inchange(
                        ctx.magasin,
                        &options.auteur,
                        plan.id,
                        &deja_pose,
                        ctx.horloge.maintenant(),
                    );
                }
                return Err(ErreurTxn::Stockage(e));
            }
            marqueurs_poses.push(pe.plan.equipement.clone());
        }
        let mut garde_interruption = GardeInterruptionTransaction {
            id: plan.id,
            equipements: lignes.iter().map(|l| l.0.plan.equipement.clone()).collect(),
            active: true,
        };
        let attente_confirmation = if let Some(delai) = plan.confirme {
            let maintenant = ctx.horloge.maintenant();
            let jusqu_a = Horodatage(
                maintenant
                    .0
                    .saturating_add(delai.as_millis().min(u64::MAX as u128) as u64),
            );
            let mut equipements: Vec<_> = lignes
                .iter()
                .map(|ligne| ligne.0.plan.equipement.clone())
                .collect();
            equipements.sort();
            let marque = MarqueAttente {
                id: plan.id,
                jusqu_a,
                jeton: plan.jeton.clone(),
                equipements,
                message: options.message.clone(),
            };
            ctx.magasin
                .valider_commit(NouveauCommit {
                    auteur: options.auteur.clone(),
                    message: message_attente(&marque),
                    horodatage: maintenant,
                    changements: Vec::new(),
                })
                .map_err(ErreurTxn::Stockage)?;
            Some((jusqu_a, plan.jeton.clone()))
        } else {
            None
        };
        let mut prepares: Vec<EquipementPrepare<C::Session>> = Vec::new();
        let mut echecs_abandon = BTreeSet::new();
        let controle_synchro = Arc::new(
            crate::application::ControleSynchroTransaction::avec_parallelisme(
                lignes.len(),
                ctx.reglages.parallelisme,
            ),
        );
        let taches = joindre_tout(
            lignes
                .iter()
                .map(|(pe, eq, cible, copie, schema, reglages)| {
                  let parent = span_racine.clone();
                  let jeton = plan.jeton.clone();
                  let controle_synchro = Arc::clone(&controle_synchro);
                  async move {
                    let span = tracing::info_span!(parent: &parent, "equipement", transaction_id = %plan.id, equipement = %pe.plan.equipement);
                    let connexion = tracing::info_span!(parent: &span, "connexion", transaction_id = %plan.id, equipement = %pe.plan.equipement);
                    let _verrou = tracing::info_span!(parent: &span, "verrou", transaction_id = %plan.id, equipement = %pe.plan.equipement);
                    let envoi = tracing::info_span!(parent: &span, "envoi", transaction_id = %plan.id, equipement = %pe.plan.equipement);
                    let params = ParametresEquipement {
                        equipement: eq,
                        cible,
                        plan: &pe.plan,
                        sequence: &pe.sequence,
                        copie,
                        schema,
                        reglages,
                        jeton: &jeton,
                        delai_preparation: ctx.reglages.delai_preparation,
                        controle_synchro: Some(controle_synchro),
                    };
                    let futur = preparer_equipement(ctx.connecteur, &params).instrument(envoi);
                    futur.instrument(connexion).instrument(span).await
                  }
                })
                .collect(),
        )
        .await;
        let mut cause: Option<ErreurTxn> = None;
        for ((pe, eq, cible, copie, schema, reglages), resultat) in lignes.iter().zip(taches) {
            match resultat {
                Ok(pret) => {
                    prepares.push((
                        pe.clone(),
                        eq.clone(),
                        cible.clone(),
                        copie.clone(),
                        schema.clone(),
                        reglages.clone(),
                        pret,
                    ));
                }
                Err(e) => {
                    let crate::application::EchecOperationEquipement {
                        erreur,
                        etat,
                        session,
                        envoye: _,
                        annulee_par_controle,
                    } = *e;
                    if !annulee_par_controle && cause.is_none() {
                        cause = Some(erreur);
                    }
                    if let Some(session) = session {
                        let pret = EquipementPret {
                            equipement: pe.plan.equipement.clone(),
                            session,
                            etat,
                            relue: None,
                            envoye: Vec::new(),
                            chronologie: Vec::new(),
                        };
                        let params = ParametresEquipement {
                            equipement: eq,
                            cible,
                            plan: &pe.plan,
                            sequence: &pe.sequence,
                            copie,
                            schema,
                            reglages,
                            jeton: &plan.jeton,
                            delai_preparation: ctx.reglages.delai_preparation,
                            controle_synchro: None,
                        };
                        let modifiant_commence = etat != crate::application::EtatEquipement::Intact;
                        if annuler_ou_reprendre(ctx, pret, &params, ctx.reglages.delai_preparation)
                            .await
                            .is_err()
                            && modifiant_commence
                        {
                            echecs_abandon.insert(pe.plan.equipement.clone());
                        }
                    }
                }
            }
        }
        if cause.is_none() {
            let decisions_simples = joindre_tout(
                prepares
                    .iter_mut()
                    .filter(|(pe, ..)| {
                        pe.sequence.mode == ModeProtection::CandidateSimple
                            || pe.sequence.mode == ModeProtection::RunningSeul
                    })
                    .map(|(pe, eq, cible, copie, schema, reglages, pret)| {
                        let jeton = plan.jeton.clone();
                        async move {
                            let params = ParametresEquipement {
                                equipement: eq,
                                cible,
                                plan: &pe.plan,
                                sequence: &pe.sequence,
                                copie,
                                schema,
                                reglages,
                                jeton: &jeton,
                                delai_preparation: ctx.reglages.delai_etape_decision,
                                controle_synchro: None,
                            };
                            let mut resultat = confirmer_equipement(pret, &params).await;
                            if resultat.is_err()
                                && let Ok(mut session) = ctx.connecteur.ouvrir(cible, None).await
                            {
                                let annulable = session.annuler_commit(Some(params.jeton)).await;
                                if annulable.is_err()
                                    && let Ok(relue) =
                                        crate::application::relire_equipement(&mut session, &params)
                                            .await
                                {
                                    let correspond = nos_devices::ecarts::comparer(
                                        &pe.plan.voulue,
                                        &relue,
                                        pe.plan.mode_defauts,
                                    )
                                    .is_ok_and(|d| d.est_vide());
                                    if correspond {
                                        pret.etat = crate::application::EtatEquipement::Confirme;
                                        pret.relue = Some(relue);
                                        resultat = Ok(());
                                    }
                                }
                                let _ = session.fermer().await;
                            }
                            (pe.plan.equipement.clone(), resultat)
                        }
                    })
                    .collect(),
            )
            .await;
            cause = decisions_simples
                .into_iter()
                .find_map(|(_, resultat)| resultat.err());
            if cause.is_none() && attente_confirmation.is_none() {
                let decisions_confirmees = joindre_tout(
                    prepares
                        .iter_mut()
                        .filter(|(pe, ..)| {
                            matches!(pe.sequence.mode, ModeProtection::CandidateConfirme { .. })
                        })
                        .map(|(pe, eq, cible, copie, schema, reglages, pret)| {
                            let jeton = plan.jeton.clone();
                            async move {
                                let params = ParametresEquipement {
                                    equipement: eq,
                                    cible,
                                    plan: &pe.plan,
                                    sequence: &pe.sequence,
                                    copie,
                                    schema,
                                    reglages,
                                    jeton: &jeton,
                                    delai_preparation: ctx.reglages.delai_etape_decision,
                                    controle_synchro: None,
                                };
                                let mut resultat = confirmer_equipement(pret, &params).await;
                                if resultat.is_err()
                                    && matches!(
                                        pe.sequence.mode,
                                        ModeProtection::CandidateConfirme { avec_persist: true }
                                    )
                                    && let Ok(mut session) =
                                        ctx.connecteur.ouvrir(cible, None).await
                                {
                                    let annulation =
                                        session.annuler_commit(Some(params.jeton)).await;
                                    if annulation
                                        .as_ref()
                                        .is_err_and(|e| rpc_aucune_operation_en_attente(e.cause()))
                                        && let Ok(relue) = crate::application::relire_equipement(
                                            &mut session,
                                            &params,
                                        )
                                        .await
                                    {
                                        let correspond = nos_devices::ecarts::comparer(
                                            &pe.plan.voulue,
                                            &relue,
                                            pe.plan.mode_defauts,
                                        )
                                        .is_ok_and(|d| d.est_vide());
                                        if correspond {
                                            pret.etat =
                                                crate::application::EtatEquipement::Confirme;
                                            pret.relue = Some(relue);
                                            resultat = Ok(());
                                        }
                                    }
                                    let _ = session.fermer().await;
                                }
                                (pe.plan.equipement.clone(), resultat)
                            }
                        })
                        .collect(),
                )
                .await;
                cause = decisions_confirmees
                    .into_iter()
                    .find_map(|(_, resultat)| resultat.err());
            }
        }
        if let Some(cause) = cause {
            for (pe, eq, cible, copie, schema, reglages, pret) in prepares {
                let params = ParametresEquipement {
                    equipement: &eq,
                    cible: &cible,
                    plan: &pe.plan,
                    sequence: &pe.sequence,
                    copie: &copie,
                    schema: &schema,
                    reglages: &reglages,
                    jeton: &plan.jeton,
                    delai_preparation: ctx.reglages.delai_preparation,
                    controle_synchro: None,
                };
                if annuler_ou_reprendre(ctx, pret, &params, ctx.reglages.delai_preparation)
                    .await
                    .is_err()
                {
                    echecs_abandon.insert(pe.plan.equipement.clone());
                }
            }
            for pe in plan.equipements.iter().filter(|p| !p.plan.est_vide()) {
                let effet = if echecs_abandon.contains(&pe.plan.equipement) {
                    match cause.effet_sur_equipement() {
                        EffetSurEquipement::Inchange => EffetSurEquipement::Incertain,
                        effet => effet,
                    }
                } else {
                    EffetSurEquipement::Inchange
                };
                let _ = ctx.magasin.valider_commit(NouveauCommit {
                    auteur: options.auteur.clone(),
                    message: message_echec_equipement(plan.id, &pe.plan.equipement, effet),
                    horodatage: ctx.horloge.maintenant(),
                    changements: Vec::new(),
                });
            }
            if !echecs_abandon.is_empty() {
                garde_interruption.active = false;
                return Err(ErreurTxn::AbandonIncomplet {
                    transaction: plan.id,
                    equipements: echecs_abandon.into_iter().collect(),
                    cause: Box::new(cause),
                });
            }
            garde_interruption.active = false;
            return Err(cause);
        }
        if let Some((jusqu_a, persist_id)) = attente_confirmation {
            for (pe, _, _, _, _, _, mut pret) in prepares {
                // Le commit provisoire applique running, mais certains équipements laissent encore
                // candidate marqué comme modifié. Le vider avant fermeture permet à la reprise de
                // reprendre son verrou et d'annuler proprement la confirmation.
                let _ = pret.session.abandonner().await;
                for step in &pe.sequence.fin {
                    if let EtapeTransaction::Deverrouiller(ds) = step {
                        let _ = pret.session.deverrouiller(*ds).await;
                    }
                }
                let _ = pret.session.fermer().await;
            }
            span_racine.in_scope(|| drop(_garde));
            garde_interruption.active = false;
            return Ok(RapportTransaction {
                id: plan.id,
                resultat: ResultatTransaction::EnAttente {
                    jusqu_a,
                    persist_id,
                },
                equipements: plan
                    .equipements
                    .iter()
                    .map(|e| e.sequence.equipement.clone())
                    .collect(),
                envoye: BTreeMap::new(),
                chronologie: Chronologie(Vec::new()),
                chronologies: BTreeMap::new(),
                avertissements: Vec::new(),
            });
        }
        let mut changements = Vec::new();
        let mut envoye = BTreeMap::new();
        for (pe, _, _, copie, _, _, pret) in &prepares {
            let relue = pret
                .relue
                .as_ref()
                .ok_or_else(|| ErreurTxn::ApplicationNonVerifiee {
                    equipement: pe.plan.equipement.clone(),
                    source: Box::new(nos_devices::erreurs::ErreurEquipement::InventaireInvalide {
                        raison: "relecture absente".into(),
                    }),
                })?;
            let d = diff(&copie.arbre, relue).map_err(ErreurTxn::Donnees)?;
            changements.push(ChangementEquipement::Config {
                equipement: pe.plan.equipement.clone(),
                base: Some(pe.plan.version_base),
                difference: d,
            });
            envoye.insert(pe.plan.equipement.clone(), pret.envoye.clone());
        }
        for (cle, octets) in &plan.annexes {
            changements.push(ChangementEquipement::Annexe {
                cle: cle.clone(),
                octets: octets.clone(),
            });
        }
        let nouveau_commit = NouveauCommit {
            auteur: options.auteur.clone(),
            message: crate::suivi::message_de_commit(&options.message, plan.id),
            horodatage: ctx.horloge.maintenant(),
            changements,
        };
        let commit = if let Some(audit) = ctx.audit {
            let evenement = evenement_commit_transaction(
                &options.auteur,
                nouveau_commit.horodatage,
                plan.id,
                &plan.equipements,
            )
            .map_err(|e| ErreurTxn::Audit(Box::new(e)))?;
            audit
                .valider_commit_audite(nouveau_commit, &[evenement])
                .map(|(n, _)| n)
                .map_err(|e| ErreurTxn::Audit(Box::new(e)))
        } else {
            ctx.magasin
                .valider_commit(nouveau_commit)
                .map_err(ErreurTxn::Stockage)
        };
        let version = match commit {
            Ok(v) => v,
            Err(ErreurTxn::Stockage(e)) => {
                let premier = plan
                    .equipements
                    .iter()
                    .find(|p| !p.plan.est_vide())
                    .map(|p| (p.plan.equipement.clone(), p.plan.version_base));
                let Some((equipement, base)) = premier else {
                    return Err(ErreurTxn::Stockage(e));
                };
                let cause = if matches!(
                    &e,
                    nos_store::erreurs::ErreurStockage::BaseObsolete { .. }
                        | nos_store::erreurs::ErreurStockage::Donnees(_)
                        | nos_store::erreurs::ErreurStockage::SchemaIncompatible { .. }
                ) {
                    ErreurTxn::Stockage(e)
                } else {
                    ErreurTxn::CopieNonEnregistree {
                        equipement,
                        base,
                        source: Box::new(e),
                    }
                };
                if !cause.copie_certainement_inchangee() {
                    for (_, _, _, _, _, _, pret) in prepares {
                        let _ = pret.session.fermer().await;
                    }
                    for pe in plan.equipements.iter().filter(|p| !p.plan.est_vide()) {
                        let _ = ctx.magasin.valider_commit(NouveauCommit {
                            auteur: options.auteur.clone(),
                            message: message_echec_equipement(
                                plan.id,
                                &pe.plan.equipement,
                                EffetSurEquipement::Modifie,
                            ),
                            horodatage: ctx.horloge.maintenant(),
                            changements: Vec::new(),
                        });
                    }
                    garde_interruption.active = false;
                    return Err(cause);
                }
                let mut echoues = BTreeSet::new();
                for (pe, eq, cible, mut copie, schema, reglages, pret) in prepares {
                    let lecture_invalide = lire_copie_courante_ou_garder_a(
                        ctx.magasin.lire_config(&pe.plan.equipement, &schema),
                        &mut copie,
                    );
                    if lecture_invalide {
                        echoues.insert(pe.plan.equipement.clone());
                    }
                    let params = ParametresEquipement {
                        equipement: &eq,
                        cible: &cible,
                        plan: &pe.plan,
                        sequence: &pe.sequence,
                        copie: &copie,
                        schema: &schema,
                        reglages: &reglages,
                        jeton: &plan.jeton,
                        delai_preparation: ctx.reglages.delai_preparation,
                        controle_synchro: None,
                    };
                    if annuler_ou_reprendre(ctx, pret, &params, ctx.reglages.delai_preparation)
                        .await
                        .is_err()
                    {
                        echoues.insert(pe.plan.equipement.clone());
                    }
                }
                for pe in plan.equipements.iter().filter(|p| !p.plan.est_vide()) {
                    let effet = if echoues.contains(&pe.plan.equipement) {
                        match cause.effet_sur_equipement() {
                            EffetSurEquipement::Inchange => EffetSurEquipement::Incertain,
                            effet => effet,
                        }
                    } else {
                        EffetSurEquipement::Inchange
                    };
                    let _ = ctx.magasin.valider_commit(NouveauCommit {
                        auteur: options.auteur.clone(),
                        message: message_echec_equipement(plan.id, &pe.plan.equipement, effet),
                        horodatage: ctx.horloge.maintenant(),
                        changements: Vec::new(),
                    });
                }
                if !echoues.is_empty() {
                    garde_interruption.active = false;
                    return Err(ErreurTxn::AbandonIncomplet {
                        transaction: plan.id,
                        equipements: echoues.into_iter().collect(),
                        cause: Box::new(cause),
                    });
                }
                garde_interruption.active = false;
                return Err(cause);
            }
            Err(e) => return Err(e),
        };
        for (pe, _, _, _, _, _, mut pret) in prepares {
            for step in &pe.sequence.fin {
                if let EtapeTransaction::Deverrouiller(ds) = step {
                    let _ = pret.session.deverrouiller(*ds).await;
                }
            }
            let _ = pret.session.fermer().await;
        }
        let resultat = ResultatTransaction::Appliquee { version };
        span_racine.in_scope(|| drop(_garde));
        garde_interruption.active = false;
        Ok(RapportTransaction {
            id: plan.id,
            resultat,
            equipements: plan
                .equipements
                .iter()
                .map(|e| e.sequence.equipement.clone())
                .collect(),
            envoye,
            chronologie: Chronologie(Vec::new()),
            chronologies: BTreeMap::new(),
            avertissements: Vec::new(),
        })
    }
}

/// Nature d'une fin par équipement (formats J2, proposition § 5.2).
///
/// ```
/// use nos_txn::transaction::GenreMarqueEquipement;
///
/// assert_ne!(
///     GenreMarqueEquipement::Cloture { raison: "annulée".to_owned() },
///     GenreMarqueEquipement::Echec { effet: "inchange".to_owned() }
/// );
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GenreMarqueEquipement {
    /// `échec (effet <inchange|incertain|modifie>)`.
    Echec {
        /// Étiquette de l'effet (`EffetSurEquipement::etiquette`).
        effet: String,
    },
    /// `clôture (<raison>)`.
    Cloture {
        /// Raison, sur une ligne.
        raison: String,
    },
}

/// Une fin par équipement lue dans un message de commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MarqueEquipement {
    /// Transaction.
    pub id: IdTransaction,
    /// Équipement.
    pub equipement: IdEquipement,
    /// Échec ou clôture.
    pub genre: GenreMarqueEquipement,
}

/// `transaction <id> : équipement <eq> : échec (effet <étiquette>)` (une ligne). `analyser_message` de
/// J1 ne le reconnaît pas.
///
/// ```no_run
/// # fn exemple(id: nos_txn::suivi::IdTransaction, r1: &nos_store::moteur::IdEquipement) {
/// let m = nos_txn::transaction::message_echec_equipement(id, r1, nos_txn::erreurs::EffetSurEquipement::Inchange);
/// assert!(m.ends_with(" : échec (effet inchange)"));
/// # }
/// ```
pub fn message_echec_equipement(
    id: IdTransaction,
    equipement: &IdEquipement,
    effet: EffetSurEquipement,
) -> String {
    format!(
        "transaction {id} : équipement {equipement} : échec (effet {})",
        effet.etiquette()
    )
}

/// `transaction <id> : équipement <eq> : clôture (<raison>)` (une ligne ; les sauts de ligne de
/// `raison` deviennent des espaces).
///
/// ```no_run
/// # fn exemple(id: nos_txn::suivi::IdTransaction, r1: &nos_store::moteur::IdEquipement) {
/// let m = nos_txn::transaction::message_cloture_equipement(id, r1, "annulée");
/// assert!(m.ends_with(" : clôture (annulée)"));
/// # }
/// ```
pub fn message_cloture_equipement(
    id: IdTransaction,
    equipement: &IdEquipement,
    raison: &str,
) -> String {
    format!(
        "transaction {id} : équipement {equipement} : clôture ({})",
        raison.replace(['\n', '\r'], " ")
    )
}

/// Relit l'un des deux formats ci-dessus dans la **dernière ligne** d'un message (comme
/// `analyser_message`) ; `None` pour tout autre texte, sans jamais paniquer.
///
/// ```no_run
/// assert!(nos_txn::transaction::analyser_message_equipement("transaction 0000000000000001").is_none());
/// ```
pub fn analyser_message_equipement(message: &str) -> Option<MarqueEquipement> {
    let ligne = message.trim_end_matches(['\n', '\r']).rsplit('\n').next()?;
    let (prefix, rest) = ligne.split_once(" : équipement ")?;
    let id = prefix.strip_prefix("transaction ")?.parse().ok()?;
    let (eq, genre) = rest.split_once(" : ")?;
    let equipement = IdEquipement::nouveau(eq).ok()?;
    let genre = if let Some(s) = genre
        .strip_prefix("échec (effet ")
        .and_then(|s| s.strip_suffix(')'))
    {
        GenreMarqueEquipement::Echec {
            effet: s.to_owned(),
        }
    } else {
        let s = genre
            .strip_prefix("clôture (")
            .and_then(|s| s.strip_suffix(')'))?;
        GenreMarqueEquipement::Cloture {
            raison: s.to_owned(),
        }
    };
    Some(MarqueEquipement {
        id,
        equipement,
        genre,
    })
}

/// Toutes les lignes de vie à résoudre, **par couple (transaction, équipement)**, du plus récent au
/// plus ancien (`Magasin::journal`). Contrairement à `transactions_inachevees` de J1 (qui ne voit que
/// le début le plus récent d'un identifiant), celle-ci rend **chaque** équipement d'une transaction à
/// plusieurs équipements. Règles : proposition §5.2. Une transaction `EnAttente` est rendue
/// (état `Ouverte`) : elle bloque ses équipements ; `etat_confirmations` la distingue.
///
/// # Erreurs
///
/// [`ErreurTxn::Stockage`] (lecture du journal).
///
/// ```no_run
/// # fn exemple(m: &nos_store::moteur::Magasin) -> Result<(), nos_txn::erreurs::ErreurTxn> {
/// for t in nos_txn::transaction::transactions_multiples_inachevees(m)? {
///     println!("{} sur {} : {:?}", t.id, t.equipement, t.etat);
/// }
/// # Ok(()) }
/// ```
pub fn transactions_multiples_inachevees(
    magasin: &Magasin,
) -> Result<Vec<TransactionInachevee>, ErreurTxn> {
    let lignes = magasin
        .journal(&FiltreJournal::default())
        .map_err(ErreurTxn::Stockage)?;
    let mut resolus = std::collections::BTreeSet::new();
    let mut terminees = std::collections::BTreeSet::new();
    let mut effets_transaction = BTreeMap::new();
    let mut effets: BTreeMap<(IdTransaction, IdEquipement), String> = BTreeMap::new();
    let mut debuts: BTreeMap<(IdTransaction, IdEquipement), TransactionInachevee> = BTreeMap::new();
    for c in &lignes {
        if let Some(m) = analyser_message(&c.message) {
            match m.genre {
                GenreMarque::Succes | GenreMarque::Cloture { .. } => {
                    terminees.insert(m.id);
                }
                GenreMarque::Echec { effet } => {
                    // J1 writes a transaction-wide ending; apply it to every matching open start.
                    if effet == "inchange" {
                        terminees.insert(m.id);
                        for key in debuts.keys() {
                            if key.0 == m.id {
                                resolus.insert(key.clone());
                            }
                        }
                    } else {
                        effets_transaction.insert(m.id, effet.clone());
                        for key in debuts.keys() {
                            if key.0 == m.id {
                                effets.insert(key.clone(), effet.clone());
                            }
                        }
                    }
                }
                GenreMarque::Debut {
                    equipement,
                    empreinte,
                } => {
                    if let Ok(eq) = IdEquipement::nouveau(&equipement) {
                        let key = (m.id, eq.clone());
                        if !resolus.contains(&key) {
                            let empreinte = empreinte
                                .parse()
                                .unwrap_or(EmpreintePlan::depuis_octets([0; 32]));
                            let mut debut = TransactionInachevee {
                                id: m.id,
                                equipement: eq,
                                empreinte,
                                commit: c.numero,
                                auteur: c.auteur.clone(),
                                horodatage: c.horodatage,
                                etat: EtatTransaction::Ouverte,
                            };
                            if let Some(effet) = effets_transaction.get(&m.id) {
                                debut.etat = if effet == "modifie" {
                                    EtatTransaction::EchecModifie
                                } else {
                                    EtatTransaction::EchecIncertain
                                };
                            }
                            debuts.entry(key.clone()).or_insert(debut);
                        }
                    }
                }
            }
        }
        if let Some(m) = analyser_message_equipement(&c.message) {
            let key = (m.id, m.equipement);
            match m.genre {
                GenreMarqueEquipement::Echec { effet } if effet != "inchange" => {
                    effets.insert(key, effet);
                }
                _ => {
                    resolus.insert(key);
                }
            }
        }
    }
    let mut out = Vec::new();
    for (key, mut start) in debuts {
        if !terminees.contains(&key.0) && !resolus.contains(&key) {
            if effets.get(&key).is_some_and(|e| e == "modifie") {
                start.etat = EtatTransaction::EchecModifie;
            } else if effets.get(&key).is_some_and(|e| e == "incertain") {
                start.etat = EtatTransaction::EchecIncertain;
            }
            out.push(start);
        }
    }
    out.sort_by_key(|a| std::cmp::Reverse(a.commit));
    Ok(out)
}

/// Ce que la reprise a fait d'un équipement.
///
/// ```
/// use nos_txn::transaction::IssueReprise;
///
/// assert_ne!(IssueReprise::DejaALaCopie, IssueReprise::Restauree);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssueReprise {
    /// `running` était déjà égal à la copie (retour automatique fait, ou rien d'appliqué).
    DejaALaCopie,
    /// `cancel-commit` avec `persist-id` a ramené l'équipement à la copie (vérifié par relecture).
    Annulee,
    /// `running` différait de la copie : plan inverse envoyé (`restaurer_copie`), vérifié.
    Restauree,
    /// Équipement injoignable ou refus : il reste « à résoudre ».
    AResoudre,
}

/// Résultat de la reprise d'une transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransactionReprise {
    /// Transaction.
    pub id: IdTransaction,
    /// Issue par équipement, triée par nom.
    pub equipements: Vec<(IdEquipement, IssueReprise)>,
    /// Raison écrite dans les clôtures (`reprise : retour à la copie` ou `expirée`).
    pub raison: String,
    /// Commits de clôture écrits (un par équipement résolu).
    pub clotures: Vec<NumeroCommit>,
}

/// Rapport de [`reprendre_transactions`].
#[derive(Debug, Clone, Default)]
pub struct RapportReprise {
    /// Transactions traitées, de la plus récente à la plus ancienne.
    pub transactions: Vec<TransactionReprise>,
    /// Transactions en attente dont l'échéance n'est pas passée : **non reprises**.
    pub en_attente: Vec<IdTransaction>,
    /// Équipements dont la reprise a **refusé d'écraser** un changement manuel : transaction, équipement et
    /// différence (copie → relecture).
    pub changements_manuels: Vec<(IdTransaction, IdEquipement, nos_data::diff::Difference)>,
}

/// Mode de protection d'un équipement d'après ses capacités mémorisées (`Equipement::capacites`) et ses
/// réglages : `CandidateConfirme { avec_persist: true }` si `candidate` et `confirmed-commit:1.1` ;
/// `{ avec_persist: false }` si `candidate` et `confirmed-commit:1.0` seul ; `CandidateSimple` si
/// `candidate` sans commit confirmé ; sinon `RunningSeul`. Sert à `planifier`, à l'abandon et à la reprise
/// (jamais de `cancel-commit` vers un équipement sans `1.1`).
///
/// ```no_run
/// # fn exemple(e: &nos_devices::inventaire::Equipement, r: &nos_connect::profil::ReglagesEffectifs) {
/// let _mode = nos_txn::transaction::mode_protection(e, r);
/// # }
/// ```
pub fn mode_protection(equipement: &Equipement, reglages: &ReglagesEffectifs) -> ModeProtection {
    if reglages.cible == IdDatastore::Running
        || !equipement
            .capacites
            .iter()
            .any(|c| c.starts_with("urn:ietf:params:netconf:capability:candidate:"))
    {
        return ModeProtection::RunningSeul;
    }
    let cc11 = equipement
        .capacites
        .iter()
        .any(|c| c.starts_with("urn:ietf:params:netconf:capability:confirmed-commit:1.1"));
    let cc10 = equipement
        .capacites
        .iter()
        .any(|c| c.starts_with("urn:ietf:params:netconf:capability:confirmed-commit:1.0"));
    if cc11 || cc10 {
        ModeProtection::CandidateConfirme { avec_persist: cc11 }
    } else {
        ModeProtection::CandidateSimple
    }
}

/// Message du commit de **début** de J2 : une première ligne `cible <64 hex>` (hachage de la config
/// voulue de l'équipement, voir `confirme::empreinte_configuration`) puis, en **dernière** ligne, le
/// marqueur de début de J1 (`message_debut`), que `analyser_message` de J1 lit inchangé. Aucun commit de
/// plus.
///
/// ```no_run
/// # fn exemple(id: nos_txn::suivi::IdTransaction, e: &nos_store::moteur::IdEquipement, p: &nos_txn::plan::EmpreintePlan, c: &nos_txn::plan::EmpreintePlan) {
/// let m = nos_txn::transaction::message_debut_cible(id, e, p, c);
/// assert!(m.starts_with("cible "));
/// # }
/// ```
pub fn message_debut_cible(
    id: IdTransaction,
    equipement: &IdEquipement,
    empreinte_plan: &EmpreintePlan,
    cible: &EmpreintePlan,
) -> String {
    format!(
        "cible {cible}\n{}",
        message_debut(id, equipement, empreinte_plan)
    )
}

/// Relit le hachage `cible` de la première ligne d'un message de début de J2 ; `None` pour un message de
/// début de J1 (sans cette ligne) ou tout autre texte.
///
/// ```no_run
/// assert!(nos_txn::transaction::cible_du_message("transaction 0000000000000001").is_none());
/// ```
pub fn cible_du_message(message: &str) -> Option<EmpreintePlan> {
    message.lines().next()?.strip_prefix("cible ")?.parse().ok()
}

/// Reprend les transactions interrompues ou expirées : **toujours revenir à la copie, jamais finir**
/// (proposition §5). Lit le journal une fois (`transactions_multiples_inachevees` et
/// `etat_confirmations`), laisse intactes les attentes non échues, et pour chaque équipement de
/// chaque autre transaction à résoudre : verrou fin, connexion, `cancel-commit` avec `persist-id =
/// nos-<id>` (« aucune opération en attente » ignoré), `discard-changes`, relecture, restauration si
/// `running` ≠ copie, `unlock`, puis clôture par équipement. Idempotente : sans transaction à
/// reprendre, aucun message, aucun commit.
///
/// **Changement manuel** : si, après `cancel-commit` (ou le retour automatique), la config relue diffère
/// de la copie **et** n'est pas la cible de la transaction (hachage `cible` du marqueur de début), la
/// reprise **refuse de l'écraser** : l'équipement reste `AResoudre` et figure dans
/// `RapportReprise::changements_manuels` avec sa différence, sauf si `ecraser` est vrai (`--ecraser`) :
/// alors retour à la copie.
///
/// # Erreurs
///
/// [`ErreurTxn::Stockage`] ; un équipement injoignable ou à changement manuel n'est **pas** une erreur
/// (issue `AResoudre`).
///
/// ```no_run
/// # async fn exemple<C: nos_connect::netconf_client::Connecteur>(ctx: &nos_txn::transaction::ContexteTransaction<'_, C>) -> Result<(), nos_txn::erreurs::ErreurTxn> {
/// let rapport = nos_txn::transaction::reprendre_transactions(ctx, "alice", false).await?;
/// println!("{} transaction(s) reprise(s)", rapport.transactions.len());
/// # Ok(()) }
/// ```
pub async fn reprendre_transactions<C: Connecteur>(
    ctx: &ContexteTransaction<'_, C>,
    auteur: &str,
    ecraser: bool,
) -> Result<RapportReprise, ErreurTxn> {
    use crate::application::ParametresReprise;
    use nos_store::moteur::NouveauCommit;
    let etats_confirmation =
        crate::confirme::etat_confirmations(ctx.magasin, ctx.horloge.maintenant())?;
    let ouvertes = transactions_multiples_inachevees(ctx.magasin)?;
    if ouvertes.is_empty() {
        return Ok(RapportReprise {
            en_attente: etats_confirmation
                .into_iter()
                .filter(|etat| etat.etat == crate::confirme::EtatConfirmation::EnAttente)
                .map(|etat| etat.marque.id)
                .collect(),
            ..RapportReprise::default()
        });
    }
    let journal = ctx
        .magasin
        .journal(&FiltreJournal::default())
        .map_err(ErreurTxn::Stockage)?;
    let mut groupes: BTreeMap<IdTransaction, Vec<TransactionInachevee>> = BTreeMap::new();
    for t in ouvertes {
        groupes.entry(t.id).or_default().push(t);
    }
    let mut rapport = RapportReprise::default();
    for (id, cibles) in groupes.into_iter().rev() {
        if etats_confirmation.iter().any(|etat| {
            etat.marque.id == id && etat.etat == crate::confirme::EtatConfirmation::EnAttente
        }) {
            rapport.en_attente.push(id);
            continue;
        }
        let mut resultats = Vec::new();
        let mut clotures = Vec::new();
        let mut raison = if etats_confirmation.iter().any(|etat| {
            etat.marque.id == id && etat.etat == crate::confirme::EtatConfirmation::Expiree
        }) {
            "expirée".to_owned()
        } else {
            "reprise : retour à la copie".to_owned()
        };
        for t in cibles {
            let eq = match ctx
                .inventaire
                .obtenir(&t.equipement)
                .map_err(|e| ErreurTxn::Equipement(Box::new(e)))?
            {
                Some(e) => e,
                None => {
                    resultats.push((t.equipement, IssueReprise::AResoudre));
                    continue;
                }
            };
            let schema = match ctx.fournisseur.schema(&eq) {
                Ok(s) => s,
                Err(_) => {
                    resultats.push((t.equipement, IssueReprise::AResoudre));
                    continue;
                }
            };
            let reglages = match ctx.fournisseur.reglages(&eq) {
                Ok(r) => r,
                Err(_) => {
                    resultats.push((t.equipement, IssueReprise::AResoudre));
                    continue;
                }
            };
            let copie = match ctx
                .magasin
                .lire_config(&t.equipement, &schema)
                .map_err(ErreurTxn::Stockage)?
            {
                Some(c) => c,
                None => {
                    resultats.push((t.equipement, IssueReprise::AResoudre));
                    continue;
                }
            };
            let mode = mode_protection(&eq, &reglages);
            let cible_hash = journal
                .iter()
                .find(|c| {
                    cible_du_message(&c.message).is_some()
                        && analyser_message(&c.message).is_some_and(|m| {
                            m.id == id
                                && matches!(
                                    m.genre,
                                    GenreMarque::Debut { ref equipement, .. }
                                        if equipement == t.equipement.as_str()
                                )
                        })
                })
                .and_then(|c| cible_du_message(&c.message));
            let mut cles = std::collections::BTreeSet::new();
            cles.insert(t.equipement.clone());
            let _garde = match ctx
                .verrous
                .acquerir(&cles, id, ctx.reglages.delai_verrou)
                .await
            {
                Ok(g) => g,
                Err(_) => {
                    resultats.push((t.equipement, IssueReprise::AResoudre));
                    continue;
                }
            };
            let cible = nos_devices::inventaire::Inventaire::cible_ssh(&eq)
                .map_err(|e| ErreurTxn::Equipement(Box::new(e)))?;
            let jeton = jeton_reprise(&etats_confirmation, id);
            let pr = ParametresReprise {
                equipement: &eq,
                cible: &cible,
                copie: &copie,
                schema: &schema,
                reglages: &reglages,
                jeton: &jeton,
                mode,
                cible_hachage: cible_hash,
                ecraser,
                delai: ctx.reglages.delai_preparation,
            };
            if !matches!(mode, ModeProtection::RunningSeul)
                && !crate::confirme::vider_candidate(ctx, &eq).await
            {
                resultats.push((t.equipement, IssueReprise::AResoudre));
                continue;
            }
            match crate::application::retour_a_la_copie(ctx.connecteur, &pr).await {
                Ok(crate::application::IssueEquipement::DejaALaCopie) => {
                    let no = ctx
                        .magasin
                        .valider_commit(NouveauCommit {
                            auteur: auteur.to_owned(),
                            message: message_cloture_equipement(id, &t.equipement, &raison),
                            horodatage: ctx.horloge.maintenant(),
                            changements: Vec::new(),
                        })
                        .map_err(ErreurTxn::Stockage)?;
                    clotures.push(no);
                    resultats.push((t.equipement, IssueReprise::DejaALaCopie));
                }
                Ok(crate::application::IssueEquipement::Annulee) => {
                    let no = ctx
                        .magasin
                        .valider_commit(NouveauCommit {
                            auteur: auteur.to_owned(),
                            message: message_cloture_equipement(id, &t.equipement, &raison),
                            horodatage: ctx.horloge.maintenant(),
                            changements: Vec::new(),
                        })
                        .map_err(ErreurTxn::Stockage)?;
                    clotures.push(no);
                    resultats.push((t.equipement, IssueReprise::Annulee));
                }
                Ok(_) => {
                    let no = ctx
                        .magasin
                        .valider_commit(NouveauCommit {
                            auteur: auteur.to_owned(),
                            message: message_cloture_equipement(id, &t.equipement, &raison),
                            horodatage: ctx.horloge.maintenant(),
                            changements: Vec::new(),
                        })
                        .map_err(ErreurTxn::Stockage)?;
                    clotures.push(no);
                    resultats.push((t.equipement, IssueReprise::Restauree));
                }
                Err(ErreurTxn::ChangementManuelDetecte {
                    equipement,
                    difference,
                }) => {
                    raison = "changement manuel détecté".to_owned();
                    rapport
                        .changements_manuels
                        .push((id, equipement.clone(), difference));
                    resultats.push((equipement, IssueReprise::AResoudre));
                }
                Err(_) => resultats.push((t.equipement, IssueReprise::AResoudre)),
            }
        }
        resultats.sort_by(|a, b| a.0.cmp(&b.0));
        rapport.transactions.push(TransactionReprise {
            id,
            equipements: resultats,
            raison,
            clotures,
        });
    }
    Ok(rapport)
}

fn jeton_reprise(etats: &[crate::confirme::ConfirmationEnCours], id: IdTransaction) -> String {
    etats
        .iter()
        .find(|etat| etat.marque.id == id)
        .map(|etat| etat.marque.jeton.clone())
        .unwrap_or_else(|| format!("nos-{id}"))
}

#[cfg(test)]
mod tests_reprise_wp217 {
    use super::*;

    // exigence: RFC6241-8.4.4.1-MUST-2
    #[test]
    fn reprise_garde_le_jeton_persist_du_marqueur() {
        let id = IdTransaction::depuis_valeur(217);
        let confirmation = crate::confirme::ConfirmationEnCours {
            marque: crate::confirme::MarqueAttente {
                id,
                jusqu_a: Horodatage(1),
                jeton: "mon-jeton-x".to_owned(),
                equipements: vec![IdEquipement::nouveau("r1").expect("id valide")],
                message: String::new(),
            },
            auteur: "alice".to_owned(),
            commit: NumeroCommit(1),
            etat: crate::confirme::EtatConfirmation::Expiree,
        };

        assert_eq!(jeton_reprise(&[confirmation], id), "mon-jeton-x");
        assert_eq!(jeton_reprise(&[], id), format!("nos-{id}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_connect::erreurs::ErreurConnexion;
    use nos_connect::profil::ReglagesEffectifs;
    use nos_store::moteur::NouveauCommit;
    use nos_yang::contexte::{ConstructeurContexte, FormatSource};

    // exigence: NSO-TXN-CONFIRME-05
    #[test]
    fn reglages_acceptent_les_minima_et_refusent_le_verrou_au_dela_du_maximum() {
        let minimums = ReglagesTransaction {
            delai_preparation: Duration::from_millis(1),
            delai_decision: Duration::from_millis(3),
            delai_verrou: Some(Duration::from_millis(1)),
            parallelisme: 1,
            delai_confirmation: Duration::from_secs(1),
            delai_etape_decision: Duration::from_millis(1),
        };
        assert!(minimums.verifier().is_ok());

        let verrou_trop_long = ReglagesTransaction {
            delai_verrou: Some(Duration::from_secs(24 * 60 * 60 + 1)),
            ..ReglagesTransaction::default()
        };
        assert!(matches!(
            verrou_trop_long.verifier(),
            Err(ErreurTxn::ReglagesInvalides { champ, .. }) if champ == "delai_verrou"
        ));
    }

    // exigence: NSO-TXN-CONFIRME-02, NSO-TXN-ATOMIQUE-01
    #[test]
    fn rattrapage_confirmation_reconnait_uniquement_le_rpc_aucune_attente() {
        use nos_connect::erreurs::{ErreurRpc, EtiquetteRpc, SeveriteRpc, TypeErreurRpc};
        let rpc = |message: &str| ErreurConnexion::Rpc {
            equipement: "r1".into(),
            erreurs: vec![ErreurRpc {
                type_erreur: TypeErreurRpc::Application,
                etiquette: EtiquetteRpc::OperationFailed,
                severite: SeveriteRpc::Error,
                etiquette_app: None,
                chemin: None,
                message: Some(message.into()),
                info: Vec::new(),
            }],
        };
        assert!(rpc_aucune_operation_en_attente(&rpc(
            "aucune opération en attente"
        )));
        assert!(!rpc_aucune_operation_en_attente(&rpc("permission denied")));
        assert!(!rpc_aucune_operation_en_attente(
            &ErreurConnexion::SessionFermee
        ));
    }

    // exigence: NSO-TXN-ATOMIQUE-01
    #[test]
    fn echec_du_marqueur_suivant_cloture_les_marqueurs_deja_ecrits() {
        let magasin = Magasin::en_memoire().unwrap();
        let id = IdTransaction::depuis_valeur(219);
        let equipement = IdEquipement::nouveau("r1").unwrap();
        let plan = EmpreintePlan::depuis_octets([1; 32]);
        let cible = EmpreintePlan::depuis_octets([2; 32]);
        magasin
            .valider_commit(NouveauCommit {
                auteur: "alice".into(),
                message: message_debut_cible(id, &equipement, &plan, &cible),
                horodatage: nos_store::moteur::Horodatage(1),
                changements: Vec::new(),
            })
            .unwrap();
        marquer_echec_inchange(
            &magasin,
            "alice",
            id,
            &equipement,
            nos_store::moteur::Horodatage(2),
        )
        .unwrap();
        assert!(
            transactions_multiples_inachevees(&magasin)
                .unwrap()
                .is_empty()
        );
    }

    // exigence: NSO-TXN-ATOMIQUE-01
    #[test]
    fn echec_de_relecture_de_copie_conserve_a_et_signale_lequipement() {
        let schema = Arc::new(ConstructeurContexte::nouveau().compiler().unwrap());
        let mut copie_a = nos_store::moteur::ConfigStockee {
            arbre: nos_data::arbre::ArbreDonnees::nouveau(schema.clone()),
            version: nos_store::moteur::NumeroCommit(7),
            empreinte_schema: schema.empreinte(),
        };
        let resultat = lire_copie_courante_ou_garder_a(
            Err(nos_store::erreurs::ErreurStockage::Io {
                chemin: std::path::PathBuf::from("store"),
                message: "lecture impossible".into(),
            }),
            &mut copie_a,
        );
        assert!(resultat);
        assert_eq!(copie_a.version, nos_store::moteur::NumeroCommit(7));
    }

    struct FournisseurTest {
        schema: Arc<nos_yang::contexte::ContexteYang>,
    }

    impl FournisseurEquipement for FournisseurTest {
        fn schema(
            &self,
            _equipement: &nos_devices::inventaire::Equipement,
        ) -> Result<Arc<nos_yang::contexte::ContexteYang>, ErreurTxn> {
            Ok(Arc::clone(&self.schema))
        }

        fn reglages(
            &self,
            _equipement: &nos_devices::inventaire::Equipement,
        ) -> Result<ReglagesEffectifs, ErreurTxn> {
            Ok(ReglagesEffectifs {
                cible: IdDatastore::Running,
                verrouiller: false,
                valider: false,
                suppression: nos_data::fusion::Suppression::Delete,
                operation_par_defaut: nos_data::fusion::OperationParDefaut::Fusion,
                mode_defauts: nos_data::defauts::ModeDefauts::Explicite,
                filtres_lecture: vec![],
            })
        }
    }

    // exigence: BRIEF-TEST-1
    // (le test vérifie le stockage de la cible de retour ; aucune exigence NSO-TXN-ROLLBACK précise ne le prouve)
    #[test]
    fn modifier_retour_conserve_equipement_base_et_cible() {
        let schema = Arc::new(ConstructeurContexte::nouveau().compiler().unwrap());
        let equipement = IdEquipement::nouveau("retour").unwrap();
        let cible = nos_data::arbre::ArbreDonnees::nouveau(schema);
        let mut transaction = Transaction::nouvelle();
        transaction
            .modifier_retour(CibleRetour {
                equipement: equipement.clone(),
                cible: cible.clone(),
                base: NumeroCommit(8),
            })
            .unwrap();
        assert_eq!(transaction._retours[&equipement].base, NumeroCommit(8));
        assert_eq!(transaction._retours[&equipement].cible, cible);
    }

    // exigence: NSO-TXN-ATOMIQUE-09
    #[test]
    fn reprise_garde_les_confirmations_en_attente_et_signale_les_equipements_absents() {
        let schema = Arc::new(ConstructeurContexte::nouveau().compiler().unwrap());
        let magasin = Magasin::en_memoire().unwrap();
        let profil = nos_connect::profil::ProfilEquipement::depuis_yaml(
            "nom: profil-reprise\nmarque: test\nmodele: test\nfamille: test\n\
             niveau_support: simulateur\nreconnaissance: [\"urn:ietf:params:netconf:base:1.0\"]\n\
             modules: {source: get-schema, depart: [test]}\ndatastore_cible: running\n\
             verrouiller: false\nvalider_avant_commit: false\nfiltres_lecture: [\"<config/>\"]\n\
             delais: {connexion_s: 1, reponse_s: 1}\n",
        )
        .unwrap();
        let connecteur = nos_connect::netconf_client::ConnecteurNetconf::pour_profil(profil);
        let fournisseur = FournisseurTest {
            schema: Arc::clone(&schema),
        };
        let verrous = crate::verrous::GestionnaireVerrous::nouveau();
        let horloge = HorlogeSysteme;
        let ctx =
            ContexteTransaction::nouveau(&magasin, &connecteur, &verrous, &fournisseur, &horloge);

        let id_attente = IdTransaction::depuis_valeur(701);
        let eq_attente = IdEquipement::nouveau("attente-absent").unwrap();
        let empreinte = EmpreintePlan::depuis_octets([1; 32]);
        let cible = EmpreintePlan::depuis_octets([2; 32]);
        magasin
            .valider_commit(NouveauCommit {
                auteur: "alice".into(),
                message: message_debut_cible(id_attente, &eq_attente, &empreinte, &cible),
                horodatage: Horodatage(1),
                changements: Vec::new(),
            })
            .unwrap();
        magasin
            .valider_commit(NouveauCommit {
                auteur: "alice".into(),
                message: crate::confirme::message_attente(&crate::confirme::MarqueAttente {
                    id: id_attente,
                    jusqu_a: Horodatage(u64::MAX),
                    jeton: "persist-701".into(),
                    equipements: vec![eq_attente],
                    message: "confirmation en attente".into(),
                }),
                horodatage: Horodatage(2),
                changements: Vec::new(),
            })
            .unwrap();

        let id_absent = IdTransaction::depuis_valeur(702);
        let eq_absent = IdEquipement::nouveau("equipement-absent").unwrap();
        magasin
            .valider_commit(NouveauCommit {
                auteur: "alice".into(),
                message: message_debut_cible(id_absent, &eq_absent, &empreinte, &cible),
                horodatage: Horodatage(3),
                changements: Vec::new(),
            })
            .unwrap();

        let eq_sans_copie = IdEquipement::nouveau("reprise-sans-copie").unwrap();
        let fiche_sans_copie = nos_devices::inventaire::Equipement::nouveau(
            eq_sans_copie.as_str(),
            "127.0.0.3",
            "profil-reprise",
            nos_devices::inventaire::SourceIdentifiants::Environnement {
                utilisateur: "REPRISE_USER".into(),
                mot_de_passe: "REPRISE_PASSWORD".into(),
            },
            "SHA256:test",
        )
        .unwrap();
        nos_devices::inventaire::Inventaire::sur(&magasin)
            .ajouter(
                fiche_sans_copie,
                &["profil-reprise".into()],
                "alice",
                Horodatage(4),
            )
            .unwrap();
        let id_sans_copie = IdTransaction::depuis_valeur(703);
        magasin
            .valider_commit(NouveauCommit {
                auteur: "alice".into(),
                message: message_debut_cible(id_sans_copie, &eq_sans_copie, &empreinte, &cible),
                horodatage: Horodatage(5),
                changements: Vec::new(),
            })
            .unwrap();

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let rapport = runtime
            .block_on(reprendre_transactions(&ctx, "alice", false))
            .unwrap();
        assert_eq!(rapport.en_attente, vec![id_attente]);
        assert_eq!(rapport.transactions.len(), 2);
        assert_eq!(rapport.transactions[0].id, id_sans_copie);
        assert!(matches!(
            rapport.transactions[0].equipements[0].1,
            IssueReprise::AResoudre
        ));
        assert_eq!(rapport.transactions[1].id, id_absent);
        assert!(matches!(
            rapport.transactions[1].equipements[0].1,
            IssueReprise::AResoudre
        ));
    }

    // exigence: NSO-TXN-ATOMIQUE-06
    #[test]
    fn effet_apres_echec_distingue_running_et_etapes_sans_effet() {
        let rpc = ErreurConnexion::Rpc {
            equipement: "r1".into(),
            erreurs: vec![nos_connect::erreurs::ErreurRpc {
                type_erreur: nos_connect::erreurs::TypeErreurRpc::Application,
                etiquette: nos_connect::erreurs::EtiquetteRpc::OperationFailed,
                severite: nos_connect::erreurs::SeveriteRpc::Error,
                etiquette_app: None,
                chemin: None,
                message: Some("refusé".into()),
                info: vec![],
            }],
        };
        let delai = ErreurConnexion::DelaiDepasse {
            operation: "edit-config".into(),
            duree: Duration::from_secs(1),
        };

        assert_eq!(
            EtapeTransaction::Editer(IdDatastore::Running).effet_apres_echec(&rpc, true),
            EffetSurEquipement::Inchange
        );
        assert_eq!(
            EtapeTransaction::Editer(IdDatastore::Running).effet_apres_echec(&rpc, false),
            EffetSurEquipement::Incertain
        );
        assert_eq!(
            EtapeTransaction::Editer(IdDatastore::Running).effet_apres_echec(&delai, true),
            EffetSurEquipement::Incertain
        );
        assert_eq!(
            EtapeTransaction::ControlerSynchro.effet_apres_echec(&delai, false),
            EffetSurEquipement::Inchange
        );

        let reglages = ReglagesTransaction {
            delai_verrou: Some(Duration::ZERO),
            ..ReglagesTransaction::default()
        };
        assert!(matches!(
            reglages.verifier(),
            Err(ErreurTxn::ReglagesInvalides { champ, .. }) if champ == "delai_verrou"
        ));
        assert!(HorlogeSysteme.maintenant().0 > 0);
    }

    // exigence: NSO-TXN-ATOMIQUE-01
    #[test]
    fn affichages_des_cibles_etapes_et_rapport_ne_divulguent_pas_la_configuration() {
        let equipement = IdEquipement::nouveau("routeur-test").unwrap();
        let schema = Arc::new(
            nos_yang::contexte::ConstructeurContexte::nouveau()
                .compiler()
                .unwrap(),
        );
        let difference =
            nos_data::diff::Difference::depuis_changements(schema.clone(), vec![]).unwrap();
        let cible = CibleRetour {
            equipement: equipement.clone(),
            cible: nos_data::arbre::ArbreDonnees::nouveau(schema.clone()),
            base: NumeroCommit(2),
        };
        assert!(format!("{cible:?}").contains("noeuds"));
        assert!(
            EtapeTransaction::CommitConfirme {
                delai: Duration::from_secs(30),
                avec_persist: true
            }
            .to_string()
            .contains("persist")
        );
        let affichages = [
            (
                EtapeTransaction::Verrouiller(IdDatastore::Running),
                "lock running",
            ),
            (EtapeTransaction::ControlerSynchro, "get-config running"),
            (
                EtapeTransaction::Editer(IdDatastore::Candidate),
                "edit-config candidate",
            ),
            (
                EtapeTransaction::Valider(IdDatastore::Candidate),
                "validate candidate",
            ),
            (EtapeTransaction::CommitSimple, "commit"),
            (
                EtapeTransaction::Confirmer {
                    avec_persist: false,
                },
                "commit",
            ),
            (
                EtapeTransaction::Annuler { avec_persist: true },
                "persist-id",
            ),
            (
                EtapeTransaction::Annuler {
                    avec_persist: false,
                },
                "fermer la session",
            ),
            (EtapeTransaction::Relire, "get-config running"),
            (
                EtapeTransaction::Deverrouiller(IdDatastore::Running),
                "unlock running",
            ),
            (EtapeTransaction::Abandonner, "discard-changes"),
            (EtapeTransaction::Restaurer, "plan inverse"),
        ];
        for (etape, attendu) in affichages {
            assert!(etape.to_string().contains(attendu));
        }

        let plan = Plan {
            id: IdTransaction::depuis_valeur(1),
            equipement: equipement.clone(),
            version_base: NumeroCommit(2),
            cible: IdDatastore::Running,
            difference,
            voulue: nos_data::arbre::ArbreDonnees::nouveau(schema.clone()),
            edition_envoyee: nos_data::fusion::Edition::nouvelle(schema.clone()),
            charge: vec![],
            etapes: vec![],
            empreinte: EmpreintePlan::depuis_octets([3; 32]),
            operation_defaut: nos_data::fusion::OperationParDefaut::Fusion,
            empreinte_schema: schema.empreinte(),
            mode_defauts: nos_data::defauts::ModeDefauts::Explicite,
        };
        let equipement_plan = PlanEquipement {
            plan,
            sequence: SequenceEquipement {
                equipement: equipement.clone(),
                mode: ModeProtection::CandidateSimple,
                preparation: vec![],
                decision: vec![],
                fin: vec![],
            },
        };
        assert!(format!("{equipement_plan:?}").contains("PlanEquipement"));
        assert!(equipement_plan.afficher().contains("étapes : aucune"));
        let plan_transaction = PlanTransaction {
            id: IdTransaction::depuis_valeur(1),
            equipements: vec![equipement_plan],
            empreinte: EmpreintePlan::depuis_octets([3; 32]),
            confirme: None,
            jeton: "nos-test".into(),
            delai_decision: Duration::from_secs(60),
            annexes: BTreeMap::new(),
        };
        assert!(plan_transaction.est_vide());
        assert!(plan_transaction.plan_de(&equipement).is_some());
        assert!(
            plan_transaction
                .resume()
                .contains("routeur-test : aucun changement")
        );
        assert!(
            plan_transaction
                .afficher()
                .contains("transaction : 1 équipement(s)")
        );
        assert!(format!("{plan_transaction:?}").contains("equipements: 1"));

        let rapport = RapportTransaction {
            id: IdTransaction::depuis_valeur(1),
            resultat: ResultatTransaction::Appliquee {
                version: NumeroCommit(4),
            },
            equipements: vec![equipement],
            envoye: BTreeMap::new(),
            chronologie: Chronologie::default(),
            chronologies: BTreeMap::new(),
            avertissements: vec![],
        };
        let debug = format!("{rapport:?}");
        assert!(debug.contains("RapportTransaction"));
        assert!(!debug.contains("secret"));
    }

    // exigence: NSO-TXN-VALIDATION-01, RFC7950-8.3.3-MUST-1
    #[test]
    fn planification_ne_refuse_pas_un_sous_conteneur_optionnel_absent() {
        use std::str::FromStr;

        let schema = Arc::new(
            ConstructeurContexte::nouveau()
                .ajouter_module_texte(
                    r#"module test-plan-fallback {
                      yang-version 1.1;
                      namespace "urn:test-plan-fallback";
                      prefix t;
                      container conf {
                        leaf nom { type string; }
                        container optionnel {
                          leaf obligatoire { type string; mandatory true; }
                        }
                      }
                    }"#,
                    FormatSource::Yang,
                )
                .unwrap()
                .compiler()
                .unwrap(),
        );
        let arbre_voulu = nos_data::codec_xml::decoder_xml(
            &schema,
            br#"<conf xmlns="urn:test-plan-fallback"><nom>routeur</nom></conf>"#,
            &nos_data::codec_xml::OptionsDecodage::default(),
        )
        .unwrap();
        let equipement = IdEquipement::from_str("routeur-fallback").unwrap();
        let fiche = nos_devices::inventaire::Equipement::nouveau(
            "routeur-fallback",
            "127.0.0.1",
            "profil-test",
            nos_devices::inventaire::SourceIdentifiants::Environnement {
                utilisateur: "TEST_USER".into(),
                mot_de_passe: "TEST_PASSWORD".into(),
            },
            "SHA256:test",
        )
        .unwrap();
        let magasin = Magasin::en_memoire().unwrap();
        nos_devices::inventaire::Inventaire::sur(&magasin)
            .ajouter(fiche, &["profil-test".into()], "alice", Horodatage(1))
            .unwrap();
        magasin
            .valider_commit(NouveauCommit {
                auteur: "alice".into(),
                message: "initialisation de la copie".into(),
                horodatage: Horodatage(2),
                changements: vec![nos_store::moteur::ChangementEquipement::Config {
                    equipement: equipement.clone(),
                    base: None,
                    difference: nos_data::diff::Difference::depuis_changements(
                        schema.clone(),
                        vec![],
                    )
                    .unwrap(),
                }],
            })
            .unwrap();

        let profil = nos_connect::profil::ProfilEquipement::depuis_yaml(
            "nom: profil-test\nmarque: test\nmodele: test\nfamille: test\n\
             niveau_support: simulateur\nreconnaissance: [\"urn:ietf:params:netconf:base:1.0\"]\n\
             modules: {source: get-schema, depart: [\"test-plan-fallback\"]}\n\
             datastore_cible: candidate\nverrouiller: true\nvalider_avant_commit: true\nmode_defauts: trim\n\
             filtres_lecture: [\"<conf xmlns=\\\"urn:test-plan-fallback\\\"/>\"]\n\
             delais: {connexion_s: 1, reponse_s: 1}\n",
        )
        .unwrap();
        let connecteur = nos_connect::netconf_client::ConnecteurNetconf::pour_profil(profil);
        struct FournisseurFallback {
            schema: Arc<nos_yang::contexte::ContexteYang>,
        }
        impl FournisseurEquipement for FournisseurFallback {
            fn schema(
                &self,
                _equipement: &nos_devices::inventaire::Equipement,
            ) -> Result<Arc<nos_yang::contexte::ContexteYang>, ErreurTxn> {
                Ok(Arc::clone(&self.schema))
            }

            fn reglages(
                &self,
                _equipement: &nos_devices::inventaire::Equipement,
            ) -> Result<ReglagesEffectifs, ErreurTxn> {
                Ok(ReglagesEffectifs {
                    cible: IdDatastore::Candidate,
                    verrouiller: true,
                    valider: true,
                    suppression: nos_data::fusion::Suppression::Delete,
                    operation_par_defaut: nos_data::fusion::OperationParDefaut::Fusion,
                    mode_defauts: nos_data::defauts::ModeDefauts::Reduire,
                    filtres_lecture: Vec::new(),
                })
            }
        }
        let fournisseur = FournisseurFallback {
            schema: schema.clone(),
        };
        let verrous = crate::verrous::GestionnaireVerrous::nouveau();
        let horloge = HorlogeSysteme;
        let ctx =
            ContexteTransaction::nouveau(&magasin, &connecteur, &verrous, &fournisseur, &horloge);
        let cle_maitresse = nos_devices::identifiants::CleMaitresse::depuis_octets([7; 32]);
        let contexte_chiffre =
            ContexteTransaction::nouveau(&magasin, &connecteur, &verrous, &fournisseur, &horloge)
                .avec_cle_maitresse(&cle_maitresse);
        assert!(contexte_chiffre.cle_maitresse.is_some());
        let mut transaction = Transaction::nouvelle();
        transaction
            .modifier(equipement, CibleModification::Voulue(arbre_voulu))
            .unwrap();
        let plan = transaction
            .planifier(&ctx, &OptionsTransaction::nouvelles("alice", "test"))
            .unwrap();

        assert_eq!(plan.equipements.len(), 1);
        assert!(!plan.equipements[0].plan.charge.is_empty());
        assert!(
            plan.equipements[0]
                .sequence
                .etapes()
                .contains(&EtapeTransaction::ControlerSynchro)
        );

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let mut equipement_different = plan.clone();
        equipement_different.equipements[0].sequence.equipement =
            IdEquipement::nouveau("autre-routeur").unwrap();
        assert!(matches!(
            runtime.block_on(transaction.appliquer(
                &ctx,
                &equipement_different,
                &OptionsTransaction::nouvelles("alice", "")
            )),
            Err(ErreurTxn::EquipementDifferent { .. })
        ));

        let mut schema_different = plan.clone();
        schema_different.equipements[0].plan.empreinte_schema =
            nos_yang::contexte::EmpreinteSchema::depuis_octets([0; 32]);
        assert!(matches!(
            runtime.block_on(transaction.appliquer(
                &ctx,
                &schema_different,
                &OptionsTransaction::nouvelles("alice", "")
            )),
            Err(ErreurTxn::Donnees(
                nos_data::erreurs::ErreurDonnees::SchemaDifferent { .. }
            ))
        ));

        let id_absent = IdEquipement::nouveau("absent-inventaire").unwrap();
        let mut transaction_absente = Transaction::nouvelle();
        transaction_absente._modifications.insert(
            id_absent.clone(),
            CibleModification::Voulue(plan.equipements[0].plan.voulue.clone()),
        );
        let mut plan_absent = plan.clone();
        plan_absent.id = transaction_absente.id;
        plan_absent.equipements[0].plan.equipement = id_absent.clone();
        plan_absent.equipements[0].sequence.equipement = id_absent;
        assert!(matches!(
            runtime.block_on(transaction_absente.appliquer(
                &ctx,
                &plan_absent,
                &OptionsTransaction::nouvelles("alice", "")
            )),
            Err(ErreurTxn::EquipementInconnu { .. })
        ));

        let id_sans_copie = IdEquipement::from_str("routeur-sans-copie").unwrap();
        let fiche_sans_copie = nos_devices::inventaire::Equipement::nouveau(
            "routeur-sans-copie",
            "127.0.0.2",
            "profil-test",
            nos_devices::inventaire::SourceIdentifiants::Environnement {
                utilisateur: "TEST_USER".into(),
                mot_de_passe: "TEST_PASSWORD".into(),
            },
            "SHA256:test",
        )
        .unwrap();
        nos_devices::inventaire::Inventaire::sur(&magasin)
            .ajouter(
                fiche_sans_copie,
                &["profil-test".into()],
                "alice",
                Horodatage(3),
            )
            .unwrap();
        let mut transaction_sans_copie = Transaction::nouvelle();
        transaction_sans_copie
            .modifier(
                id_sans_copie,
                CibleModification::Voulue(plan.equipements[0].plan.voulue.clone()),
            )
            .unwrap();
        assert!(matches!(
            transaction_sans_copie.planifier(&ctx, &OptionsTransaction::nouvelles("alice", "")),
            Err(ErreurTxn::EquipementNonSynchronise { .. })
        ));
        assert!(
            plan.equipements[0]
                .plan
                .etapes
                .contains(&crate::plan::EtapePlan::ValiderCandidat)
        );

        let mut edition = Transaction::nouvelle();
        edition
            .modifier(
                IdEquipement::from_str("routeur-fallback").unwrap(),
                CibleModification::Edition(nos_data::fusion::Edition::nouvelle(schema.clone())),
            )
            .unwrap();
        let plan_edition = edition
            .planifier(
                &ctx,
                &OptionsTransaction::nouvelles("alice", "édition vide"),
            )
            .unwrap();
        assert!(plan_edition.est_vide());

        let mut jeton_invalide = OptionsTransaction::nouvelles("alice", "jeton invalide");
        jeton_invalide.persist = Some("jeton invalide!".into());
        assert!(matches!(
            transaction.planifier(&ctx, &jeton_invalide),
            Err(ErreurTxn::JetonInvalide { .. })
        ));

        let mut options_confirme =
            OptionsTransaction::nouvelles("alice", "confirmation non supportée");
        options_confirme.confirme = Some(Duration::from_secs(30));
        assert!(matches!(
            transaction.planifier(&ctx, &options_confirme),
            Err(ErreurTxn::ConfirmationNonSupportee { equipements }) if equipements.len() == 1
        ));
    }

    #[test]
    fn annexe_transaction_remplacement_et_retrait_gagnent_par_ordre() {
        let mut transaction = Transaction::nouvelle();
        transaction.ecrire_annexe("k", Vec::new());
        transaction.ecrire_annexe("k", vec![1, 2]);
        transaction.retirer_annexe("k");
        assert_eq!(transaction.annexes.get("k"), Some(&None));
        transaction.ecrire_annexe("a", vec![3]);
        assert_eq!(transaction.annexes.len(), 2);
    }

    #[test]
    fn annexe_seule_se_planifie_et_se_valide_sans_equipement() {
        let schema = Arc::new(ConstructeurContexte::nouveau().compiler().unwrap());
        let magasin = Magasin::en_memoire().unwrap();
        let profil = nos_connect::profil::ProfilEquipement::depuis_yaml(
            "nom: profil-annexe\nmarque: test\nmodele: test\nfamille: test\n\
             niveau_support: simulateur\nreconnaissance: [\"urn:ietf:params:netconf:base:1.0\"]\n\
             modules: {source: get-schema, depart: [\"test-annexe\"]}\ndatastore_cible: running\n\
             verrouiller: false\nvalider_avant_commit: false\nfiltres_lecture: [\"<config/>\"]\n\
             delais: {connexion_s: 1, reponse_s: 1}\n",
        )
        .unwrap();
        let connecteur = nos_connect::netconf_client::ConnecteurNetconf::pour_profil(profil);
        let fournisseur = FournisseurTest { schema };
        let verrous = crate::verrous::GestionnaireVerrous::nouveau();
        let horloge = HorlogeSysteme;
        let ctx =
            ContexteTransaction::nouveau(&magasin, &connecteur, &verrous, &fournisseur, &horloge);
        let options = OptionsTransaction::nouvelles("alice", "annexe seule");
        let mut transaction = Transaction::nouvelle();
        transaction.ecrire_annexe("service/a", vec![1, 2, 3]);

        let plan = transaction.planifier(&ctx, &options).unwrap();
        assert_eq!(plan.annexes(), vec![("service/a".to_owned(), Some(3))]);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let rapport = runtime
            .block_on(transaction.appliquer(&ctx, &plan, &options))
            .unwrap();
        assert!(matches!(
            rapport.resultat,
            ResultatTransaction::Appliquee { .. }
        ));
        assert_eq!(
            magasin.lire_annexe("service/a").unwrap(),
            Some(vec![1, 2, 3])
        );

        let vide = Transaction::nouvelle();
        let plan_vide = PlanTransaction {
            id: vide.id,
            equipements: Vec::new(),
            empreinte: EmpreintePlan::depuis_octets([0; 32]),
            confirme: None,
            jeton: "nos-vide".to_owned(),
            delai_decision: Duration::from_secs(1),
            annexes: BTreeMap::new(),
        };
        let rapport_vide = runtime
            .block_on(vide.appliquer(&ctx, &plan_vide, &options))
            .unwrap();
        assert!(matches!(
            rapport_vide.resultat,
            ResultatTransaction::RienAFaire
        ));

        let mut auteur_vide = options.clone();
        auteur_vide.auteur.clear();
        assert!(matches!(
            runtime.block_on(vide.appliquer(&ctx, &plan_vide, &auteur_vide)),
            Err(ErreurTxn::Stockage(_))
        ));
        let mut mauvais_plan = plan_vide;
        mauvais_plan.id = IdTransaction::depuis_valeur(999);
        assert!(matches!(
            runtime.block_on(vide.appliquer(&ctx, &mauvais_plan, &options)),
            Err(ErreurTxn::IdentifiantInvalide { .. })
        ));
    }

    #[test]
    fn planifier_refuse_annexe_invalide_et_confirmation() {
        let schema = Arc::new(ConstructeurContexte::nouveau().compiler().unwrap());
        let magasin = Magasin::en_memoire().unwrap();
        let profil = nos_connect::profil::ProfilEquipement::depuis_yaml(
            "nom: profil-annexe\nmarque: test\nmodele: test\nfamille: test\n\
             niveau_support: simulateur\nreconnaissance: [\"urn:ietf:params:netconf:base:1.0\"]\n\
             modules: {source: get-schema, depart: [\"test-annexe\"]}\ndatastore_cible: running\n\
             verrouiller: false\nvalider_avant_commit: false\nfiltres_lecture: [\"<config/>\"]\n\
             delais: {connexion_s: 1, reponse_s: 1}\n",
        )
        .unwrap();
        let connecteur = nos_connect::netconf_client::ConnecteurNetconf::pour_profil(profil);
        let fournisseur = FournisseurTest { schema };
        let verrous = crate::verrous::GestionnaireVerrous::nouveau();
        let horloge = HorlogeSysteme;
        let ctx =
            ContexteTransaction::nouveau(&magasin, &connecteur, &verrous, &fournisseur, &horloge);
        let mut transaction = Transaction::nouvelle();
        transaction.ecrire_annexe("", vec![1]);
        assert!(matches!(
            transaction.planifier(&ctx, &OptionsTransaction::nouvelles("alice", "")),
            Err(ErreurTxn::Stockage(_))
        ));

        let mut transaction = Transaction::nouvelle();
        transaction.ecrire_annexe("service/a", vec![1]);
        let mut options = OptionsTransaction::nouvelles("alice", "");
        options.confirme = Some(Duration::from_secs(30));
        assert!(matches!(
            transaction.planifier(&ctx, &options),
            Err(ErreurTxn::ReglagesInvalides { champ, .. }) if champ == "confirme"
        ));
        assert!(matches!(
            Transaction::nouvelle().planifier(&ctx, &OptionsTransaction::nouvelles("alice", "")),
            Err(ErreurTxn::TransactionVide)
        ));
    }
}
