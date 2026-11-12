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

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use nos_connect::netconf_client::Connecteur;
use nos_connect::profil::ReglagesEffectifs;
use nos_data::arbre::IdDatastore;
use nos_devices::identifiants::CleMaitresse;
use nos_devices::inventaire::{Equipement, Inventaire};
use nos_store::moteur::{Horodatage, IdEquipement, Magasin, NumeroCommit};
use nos_yang::contexte::ContexteYang;

use crate::application::MessageEnvoye;
use crate::erreurs::{EffetSurEquipement, ErreurTxn};
use crate::plan::{CibleModification, EmpreintePlan, Plan};
use crate::suivi::{Chronologie, IdTransaction, TransactionInachevee};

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
        unimplemented!("WP216")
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
        unimplemented!("WP216")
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
        }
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
    fn fmt(&self, _f: &mut fmt::Formatter<'_>) -> fmt::Result {
        unimplemented!("WP216")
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
        _source: &nos_connect::erreurs::ErreurConnexion,
        _rollback_on_error: bool,
    ) -> EffetSurEquipement {
        unimplemented!("WP216")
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
        unimplemented!("WP216")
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
        unimplemented!("WP216")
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
        unimplemented!("WP216")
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
        _equipement: IdEquipement,
        _cible: CibleModification,
    ) -> Result<(), ErreurTxn> {
        unimplemented!("WP216")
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
    pub fn modifier_retour(&mut self, _cible: CibleRetour) -> Result<(), ErreurTxn> {
        unimplemented!("WP216")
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
        _ctx: &ContexteTransaction<'_, C>,
        _options: &OptionsTransaction,
    ) -> Result<PlanTransaction, ErreurTxn> {
        unimplemented!("WP216")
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
        _ctx: &ContexteTransaction<'_, C>,
        _plan: &PlanTransaction,
        _options: &OptionsTransaction,
    ) -> Result<RapportTransaction, ErreurTxn> {
        unimplemented!("WP216")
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
    _id: IdTransaction,
    _equipement: &IdEquipement,
    _effet: EffetSurEquipement,
) -> String {
    unimplemented!("WP216")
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
    _id: IdTransaction,
    _equipement: &IdEquipement,
    _raison: &str,
) -> String {
    unimplemented!("WP216")
}

/// Relit l'un des deux formats ci-dessus dans la **dernière ligne** d'un message (comme
/// `analyser_message`) ; `None` pour tout autre texte, sans jamais paniquer.
///
/// ```no_run
/// assert!(nos_txn::transaction::analyser_message_equipement("transaction 0000000000000001").is_none());
/// ```
pub fn analyser_message_equipement(_message: &str) -> Option<MarqueEquipement> {
    unimplemented!("WP216")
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
    _magasin: &Magasin,
) -> Result<Vec<TransactionInachevee>, ErreurTxn> {
    unimplemented!("WP216")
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
pub fn mode_protection(_equipement: &Equipement, _reglages: &ReglagesEffectifs) -> ModeProtection {
    unimplemented!("WP216")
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
    _id: IdTransaction,
    _equipement: &IdEquipement,
    _empreinte_plan: &EmpreintePlan,
    _cible: &EmpreintePlan,
) -> String {
    unimplemented!("WP216")
}

/// Relit le hachage `cible` de la première ligne d'un message de début de J2 ; `None` pour un message de
/// début de J1 (sans cette ligne) ou tout autre texte.
///
/// ```no_run
/// assert!(nos_txn::transaction::cible_du_message("transaction 0000000000000001").is_none());
/// ```
pub fn cible_du_message(_message: &str) -> Option<EmpreintePlan> {
    unimplemented!("WP216")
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
    _ctx: &ContexteTransaction<'_, C>,
    _auteur: &str,
    _ecraser: bool,
) -> Result<RapportReprise, ErreurTxn> {
    unimplemented!("WP216")
}
