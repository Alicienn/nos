//! Transactions tout ou rien sur plusieurs équipements (contrat J2 de WP203, corps de WP216).
//!
//! Une [`Transaction`] regroupe **une modification par équipement** ; [`Transaction::schedule`]
//! calcule, sans connexion, un [`PlanTransaction`] (un [`Plan`] de J1 par équipement, plus la
//! séquence J2 de chacun) ; [`Transaction::apply`] l'exécute : soit **tous** les équipements
//! prennent la nouvelle config et le magasin reçoit **un** commit de config, soit aucun équipement
//! ne change et le magasin ne reçoit aucun commit de config (seulement des marqueurs). Seule
//! exception : [`TxnError::IncompleteAbandon`].
//!
//! Le déroulé exact (12 temps), les messages NETCONF par type d'équipement, les états et les
//! pannes sont dans la proposition `agentwork/proposals/contrats/WP203-contrat-j2-txn-devices.md`
//! (§2 à §5). Règles de fond : **équipement d'abord, magasin ensuite** ; un marqueur de début par
//! équipement ; clôture explicite, jamais devinée ; en cas de doute, **retour à la copie**.
//!
//! ```no_run
//! use nos_connect::netconf_client::Connector;
//! use nos_store::engine::DeviceId;
//! use nos_txn::plan::ModificationTarget;
//! use nos_txn::transaction::{TransactionContext, OptionsTransaction, Transaction};
//!
//! # async fn exemple<C: Connector>(ctx: &TransactionContext<'_, C>, e1: ModificationTarget, e2: ModificationTarget)
//! #     -> Result<(), Box<dyn std::error::Error>> {
//! let mut t = Transaction::new_value();
//! t.modify(DeviceId::new("r1")?, e1)?;
//! t.modify(DeviceId::new("r2")?, e2)?;
//! let options = OptionsTransaction::new_items("alice", "deploy 1");
//! let plan = t.schedule(ctx, &options)?;
//! println!("{}", plan.display());
//! let report = t.apply(ctx, &plan, &options).await?;
//! println!("{:?}", report.outcome);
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

async fn join_everything<F: Future>(futures: Vec<F>) -> Vec<F::Output> {
    let mut in_progress: Vec<Option<Pin<Box<F>>>> =
        futures.into_iter().map(|f| Some(Box::pin(f))).collect();
    let mut outputs: Vec<Option<F::Output>> = (0..in_progress.len()).map(|_| None).collect();
    std::future::poll_fn(|cx| {
        let mut remaining = 0;
        for (i, future) in in_progress.iter_mut().enumerate() {
            if let Some(f) = future.as_mut() {
                match f.as_mut().poll(cx) {
                    std::task::Poll::Ready(value) => {
                        outputs[i] = Some(value);
                        *future = None;
                    }
                    std::task::Poll::Pending => remaining += 1,
                }
            }
        }
        if remaining == 0 {
            std::task::Poll::Ready(std::mem::take(&mut outputs).into_iter().flatten().collect())
        } else {
            std::task::Poll::Pending
        }
    })
    .await
}

fn rpc_no_operation_pending(error: &nos_connect::errors::ConnectionError) -> bool {
    let nos_connect::errors::ConnectionError::Rpc { errors, .. } = error else {
        return false;
    };
    errors.iter().any(|rpc| {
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

fn mark_failure_unchanged(
    store: &Store,
    author: &str,
    id: IdTransaction,
    device: &DeviceId,
    timestamp: nos_store::engine::Timestamp,
) -> Result<nos_store::engine::CommitNumber, nos_store::errors::StorageError> {
    store.validate_commit(nos_store::engine::NewCommit {
        author: author.to_owned(),
        message: device_failure_message(id, device, EffectOnDevice::Unchanged),
        timestamp,
        changes: Vec::new(),
    })
}

fn commit_transaction_event(
    author: &str,
    timestamp: nos_store::engine::Timestamp,
    id: IdTransaction,
    devices: &[DevicePlan],
) -> Result<nos_store::audit::AuditEvent, nos_store::errors::AuditError> {
    use nos_data::diff::ChangeKind;
    use nos_store::audit::{
        TouchPath, AuditEvent, EventKind, ActorIdentity, OperationPath, EntryListener,
    };
    let actor = ActorIdentity::new_value(author, EntryListener::Internal)?;
    let mut event_item = AuditEvent::new(timestamp, actor, EventKind::Commit);
    event_item.transaction = Some(id.to_string());
    for pe in devices {
        for change in pe.plan.difference.changes() {
            if event_item.paths.len() >= 10_000 {
                return Err(nos_store::errors::AuditError::LimitExceeded {
                    field: "chemins".to_owned(),
                    maximum: 10_000,
                });
            }
            let operation = match change.kind {
                ChangeKind::Created { .. } => OperationPath::Create,
                ChangeKind::Deleted { .. } => OperationPath::Delete,
                _ => OperationPath::Modify,
            };
            event_item.paths.push(TouchPath {
                device: Some(pe.plan.device.clone()),
                path: change.path.to_string(),
                operation,
                value: None,
            });
        }
    }
    Ok(event_item)
}

fn read_current_copy_or_keep(
    reading: Result<Option<nos_store::engine::ConfigStored>, nos_store::errors::StorageError>,
    copy_to: &mut nos_store::engine::ConfigStored,
) -> bool {
    match reading {
        Ok(Some(current_entry)) => {
            *copy_to = current_entry;
            false
        }
        Ok(None) | Err(_) => true,
    }
}

type DeviceLine = (
    DevicePlan,
    nos_devices::inventory::Device,
    nos_connect::netconf_transport::SshTarget,
    nos_store::engine::ConfigStored,
    Arc<YangContext>,
    EffectiveSettings,
);

struct TransactionInterruptionGuard {
    id: IdTransaction,
    devices: Vec<DeviceId>,
    active: bool,
}

impl Drop for TransactionInterruptionGuard {
    fn drop(&mut self) {
        if self.active {
            tracing::error!(
                transaction_id = %self.id,
                devices = self.devices.len(),
                effect = "incertain",
                "transaction interrompue avant sa clôture"
            );
        }
    }
}

async fn cancel_or_resume<C: Connector>(
    ctx: &TransactionContext<'_, C>,
    mut ready: crate::application::DeviceReady<C::Session>,
    params: &crate::application::DeviceParameters<'_>,
    timeout: Duration,
) -> Result<(), TxnError> {
    if ready.state == crate::application::DeviceState::ProvisionalCommit
        && matches!(
            params.sequence.mode,
            ModeProtection::ConfirmedCandidate {
                with_persist: false
            }
        )
    {
        // confirmed-commit 1.0 revient à l'état précédent à la fermeture de la session ; il ne
        // possède ni persist-id ni cancel-commit intersession.
        let _ = ready.session.close().await;
        let target = Inventory::ssh_target(params.device)
            .map_err(|e| TxnError::Device(Box::new(e)))?;
        let resumption = crate::application::ResumptionParameters {
            device: params.device,
            target: &target,
            copy: params.copy,
            schema: params.schema,
            settings: params.settings,
            token: params.token,
            mode: params.sequence.mode,
            hash_target: Some(crate::application::fingerprint_local_configuration(
                &params.plan.desired,
                params.plan.defaults_mode,
            )),
            overwrite: false,
            timeout,
        };
        let _ = crate::confirmed::clear_candidate(ctx, params.device).await;
        return crate::application::return_to_copy(ctx.connector, &resumption)
            .await
            .map(|_| ());
    }
    if ready.session.is_usable() {
        let outcome = crate::application::cancel_device(&mut ready, params).await;
        let _ = ready.session.close().await;
        return outcome;
    }

    let target =
        Inventory::ssh_target(params.device).map_err(|e| TxnError::Device(Box::new(e)))?;
    let resumption = crate::application::ResumptionParameters {
        device: params.device,
        target: &target,
        copy: params.copy,
        schema: params.schema,
        settings: params.settings,
        token: params.token,
        mode: params.sequence.mode,
        hash_target: Some(crate::application::fingerprint_local_configuration(
            &params.plan.desired,
            params.plan.defaults_mode,
        )),
        overwrite: false,
        timeout,
    };
    crate::application::return_to_copy(ctx.connector, &resumption)
        .await
        .map(|_| ())
}
type DevicePrepare<S> = (
    DevicePlan,
    nos_devices::inventory::Device,
    nos_connect::netconf_transport::SshTarget,
    nos_store::engine::ConfigStored,
    Arc<YangContext>,
    EffectiveSettings,
    crate::application::DeviceReady<S>,
);

use nos_connect::netconf_client::{Connector, DeviceSession};
use nos_connect::profile::EffectiveSettings;
use nos_data::tree::IdDatastore;
use nos_devices::identifiers::MasterKey;
use nos_devices::inventory::{Device, Inventory};
use nos_store::history_log::LogFilter;
use nos_store::engine::{Timestamp, DeviceId, Store, CommitNumber};
use nos_yang::context::YangContext;

use crate::application::SentMessage;
use crate::errors::{EffectOnDevice, TxnError};
use crate::plan::{ModificationTarget, PlanFingerprint, Plan, prepare_plan};
use crate::tracked::{
    Chronology, TransactionState, BrandKind, IdTransaction, UnfinishedTransaction,
    parse_message, start_message,
};

/// Étendue de suivi : calcul du plan de transaction (sans connexion).
pub const SCHEDULING_SCOPE: &str = "planification";
/// Étendue de suivi : acquisition des verrous fins.
pub const LOCKS_ENDS_SCOPE: &str = "verrous_fins";
/// Étendue de suivi : tout ce qui concerne un équipement (champ `device`) ; parent des étapes.
pub const DEVICE_SCOPE: &str = "equipement";
/// Étendue de suivi : confirmation d'un commit confirmé (`commit` avec `persist-id`).
pub const CONFIRMATION_SCOPE: &str = "confirmation";
/// Étendue de suivi : `cancel-commit` ou `discard-changes` d'abandon.
pub const CANCEL_SCOPE: &str = "annulation";
/// Étendue de suivi : restauration de la copie par plan inverse.
pub const RESTORATION_SCOPE: &str = "restauration";

/// Réglages d'une transaction. Valeurs par défaut (`Default`) : voir chaque champ.
///
/// `verify` contrôle les bornes (tous les délais ≥ 1 ms et ≤ 24 h, `parallelism` de 1 à 1024,
/// `decision_timeout` ≥ 2 × `prepare_timeout` + `decision_step_timeout`) ; sinon
/// [`TxnError::InvalidSettings`]. Pour N équipements, `schedule` **calcule** le délai de décision
/// effectif : `max(delai_decision, (⌈N / parallelisme⌉ + 1) × delai_preparation + ⌈N / parallelisme⌉ ×
/// delai_etape_decision)` (le dernier lot prêt attend toute la préparation, puis chaque lot de décision) ; il est
/// figé dans [`PlanTransaction::decision_timeout`] et dans l'empreinte.
///
/// ```
/// use std::time::Duration;
/// use nos_txn::transaction::TransactionSettings;
///
/// let r = TransactionSettings::default();
/// assert_eq!(r.decision_timeout, Duration::from_secs(120));
/// assert_eq!(r.parallelism, 16);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransactionSettings {
    /// Délai maximal de **préparation d'un équipement** (connexion jusqu'à « prêt »). Défaut 30 s.
    pub prepare_timeout: Duration,
    /// Délai de décision : `<confirm-timeout>` du commit confirmé provisoire quand l'utilisateur ne
    /// demande pas `--confirmed`. Défaut 120 s (`NSO-TXN-CONFIRME-05`).
    pub decision_timeout: Duration,
    /// Délai d'obtention des verrous fins ; `None` : attente sans limite. Défaut `Some(30 s)`.
    pub lock_timeout: Option<Duration>,
    /// Nombre maximal d'équipements préparés en même temps. Défaut 16.
    pub parallelism: usize,
    /// Délai de confirmation quand `--confirmed` est donné sans valeur. Défaut 600 s
    /// (`RFC6241-8.4.1-MUST-1`).
    pub confirmation_timeout: Duration,
    /// Délai maximal d'**une étape de décision** (`commit` simple, confirmation, relecture) d'un équipement.
    /// Défaut 10 s. Entre dans le calcul du délai de décision effectif (voir `schedule`).
    pub decision_step_timeout: Duration,
}

impl Default for TransactionSettings {
    fn default() -> TransactionSettings {
        TransactionSettings {
            prepare_timeout: Duration::from_secs(30),
            decision_timeout: Duration::from_secs(120),
            lock_timeout: Some(Duration::from_secs(30)),
            parallelism: 16,
            confirmation_timeout: Duration::from_secs(600),
            decision_step_timeout: Duration::from_secs(10),
        }
    }
}

impl TransactionSettings {
    /// Contrôle les bornes (voir le type).
    ///
    /// # Erreurs
    ///
    /// [`TxnError::InvalidSettings`] qui nomme le champ.
    ///
    /// ```no_run
    /// use nos_txn::transaction::TransactionSettings;
    ///
    /// assert!(TransactionSettings::default().verify().is_ok());
    /// ```
    pub fn verify(&self) -> Result<(), TxnError> {
        let max = Duration::from_secs(24 * 60 * 60);
        for (field, value) in [
            ("delai_preparation", self.prepare_timeout),
            ("delai_decision", self.decision_timeout),
            ("delai_etape_decision", self.decision_step_timeout),
            ("delai_confirmation", self.confirmation_timeout),
        ] {
            let min = if field == "delai_confirmation" {
                Duration::from_secs(1)
            } else {
                Duration::from_millis(1)
            };
            if value < min || value > max {
                return Err(TxnError::InvalidSettings {
                    field: field.to_owned(),
                    reason: format!("doit être entre {min:?} et {max:?}"),
                });
            }
        }
        if let Some(timeout) = self.lock_timeout
            && (timeout < Duration::from_millis(1) || timeout > max)
        {
            return Err(TxnError::InvalidSettings {
                field: "delai_verrou".to_owned(),
                reason: "doit être entre 1 ms et 24 h".to_owned(),
            });
        }
        if !(1..=1024).contains(&self.parallelism) {
            return Err(TxnError::InvalidSettings {
                field: "parallelisme".to_owned(),
                reason: "doit être entre 1 et 1024".to_owned(),
            });
        }
        if self.decision_timeout
            < self
                .prepare_timeout
                .saturating_mul(2)
                .saturating_add(self.decision_step_timeout)
        {
            return Err(TxnError::InvalidSettings {
                field: "delai_decision".to_owned(),
                reason: "doit couvrir deux préparations et une étape de décision".to_owned(),
            });
        }
        Ok(())
    }
}

/// Source de l'heure. **Jamais lue ailleurs** : les tests fournissent une horloge réglable.
pub trait Clock: Send + Sync {
    /// Millisecondes Unix UTC.
    fn now(&self) -> Timestamp;
}

/// Horloge du système (UTC).
///
/// ```no_run
/// use nos_txn::transaction::{Clock, SystemClock};
///
/// let _h = SystemClock.now();
/// ```
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Timestamp {
        let ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        Timestamp(ms.min(u64::MAX as u128) as u64)
    }
}

/// Fournit, **sans connexion**, les modèles et les réglages d'un équipement. L'implémentation du
/// serveur (WP221) s'appuie sur le cache de modèles et sur `Device::offline_settings`.
pub trait DeviceProvider: Send + Sync {
    /// Modèles YANG de l'équipement (déjà chargés). Erreur : `TxnError::Device` (par exemple
    /// `IncompatibleProfile`, « lancer charger-modeles »).
    fn schema(&self, device: &Device) -> Result<Arc<YangContext>, TxnError>;

    /// Réglages effectifs de l'équipement calculés hors ligne (`UnknownCapabilities` rangée dans
    /// `TxnError::Device` si aucun `<hello>` n'a été mémorisé).
    fn settings(&self, device: &Device) -> Result<EffectiveSettings, TxnError>;
}

/// Tout ce dont une transaction a besoin. Se construit avec [`TransactionContext::new`] puis les
/// méthodes `avec_*`. Les champs sont publics (lecture seule en pratique).
pub struct TransactionContext<'a, C: Connector> {
    /// Magasin (copie des configs, journal, marqueurs).
    pub store: &'a Store,
    /// Inventaire (fiches des équipements) ; construit par `Inventory::on(store)`.
    pub inventory: Inventory<'a>,
    /// Ouvre les sessions NETCONF.
    pub connector: &'a C,
    /// Verrous fins.
    pub locks: &'a crate::locks::LockManager,
    /// Modèles et réglages par équipement.
    pub provider: &'a dyn DeviceProvider,
    /// Horloge (échéances, horodatage des commits).
    pub clock: &'a dyn Clock,
    /// Clé maîtresse pour les identifiants chiffrés (`None` : variables d'environnement seulement).
    pub master_key: Option<&'a MasterKey>,
    /// Vérificateur de fraîcheur des retours (`None` : `modify_rollback` refusé à l'application).
    pub returned: Option<&'a dyn ReturnVerifier>,
    /// Réglages (délais, parallélisme).
    pub settings: TransactionSettings,
    /// Registre et contexte explicites des règles J7.
    pub rules: Option<(
        Arc<crate::rules::RuleRegistry>,
        crate::rules::RuleContext<'a>,
    )>,
    /// Journal d'audit atomique facultatif des commits M4.
    ///
    /// Quand il est configuré avec [`TransactionContext::with_audit`], chaque commit de
    /// configuration passe par `AuditLog::validate_commit_audited` : un échec d'audit refuse
    /// aussi le commit. Sans journal, les appels historiques gardent leur comportement actuel.
    pub audit: Option<&'a nos_store::audit::AuditLog>,
}

impl<'a, C: Connector> TransactionContext<'a, C> {
    /// Contexte avec réglages par défaut et sans clé maîtresse.
    ///
    /// ```no_run
    /// # use nos_connect::netconf_client::Connector;
    /// # use nos_store::engine::Store;
    /// # use nos_txn::transaction::*;
    /// # use nos_txn::locks::LockManager;
    /// # fn exemple<C: Connector>(m: &Store, c: &C, v: &LockManager, f: &dyn DeviceProvider, h: &dyn Clock) {
    /// let _ctx = TransactionContext::new(m, c, v, f, h);
    /// # }
    /// ```
    pub fn new(
        store: &'a Store,
        connector: &'a C,
        locks: &'a crate::locks::LockManager,
        provider: &'a dyn DeviceProvider,
        clock: &'a dyn Clock,
    ) -> TransactionContext<'a, C> {
        TransactionContext {
            store,
            inventory: Inventory::on(store),
            connector,
            locks,
            provider,
            clock,
            master_key: None,
            returned: None,
            settings: TransactionSettings::default(),
            rules: None,
            audit: None,
        }
    }

    /// Installe un registre de règles et son contexte d'évaluation pour les applications.
    pub fn with_rules(
        mut self,
        registry: Arc<crate::rules::RuleRegistry>,
        context: crate::rules::RuleContext<'a>,
    ) -> Self {
        self.rules = Some((registry, context));
        self
    }

    /// Installe le journal qui écrit les commits et leurs événements dans une transaction atomique.
    ///
    /// Les commits de cette transaction échouent fermés si l'audit échoue. Le serveur doit fournir
    /// le journal dans son câblage (WP722) pour que cette garantie s'applique en production.
    pub fn with_audit(mut self, audit: &'a nos_store::audit::AuditLog) -> Self {
        self.audit = Some(audit);
        self
    }

    fn verify_rules(&self, plan: &PlanTransaction) -> Result<(), TxnError> {
        if let Some((registry, context)) = &self.rules {
            if self.audit.is_none() {
                return Err(TxnError::Audit(Box::new(
                    nos_store::errors::AuditError::InvalidFormat {
                        reason: "journal requis pour appliquer des règles de sécurité".to_owned(),
                    },
                )));
            }
            let set = registry.active();
            let verdicts = set.evaluate(plan, context).map_err(TxnError::Rules)?;
            let blocking_items = crate::rules::blocking_rules(&verdicts);
            if !blocking_items.is_empty() {
                return Err(TxnError::BlockedPlan { rules: blocking_items });
            }
        }
        Ok(())
    }

    /// Remplace les réglages.
    ///
    /// ```no_run
    /// # fn exemple<C: nos_connect::netconf_client::Connector>(ctx: nos_txn::transaction::TransactionContext<'_, C>) {
    /// let _ctx = ctx.with_settings(nos_txn::transaction::TransactionSettings::default());
    /// # }
    /// ```
    pub fn with_settings(mut self, settings: TransactionSettings) -> Self {
        self.settings = settings;
        self
    }

    /// Fournit le vérificateur de fraîcheur des retours.
    ///
    /// ```no_run
    /// # fn exemple<C: nos_connect::netconf_client::Connector>(ctx: nos_txn::transaction::TransactionContext<'_, C>, v: &dyn nos_txn::transaction::ReturnVerifier) {
    /// let _ctx = ctx.with_return_verifier(v);
    /// # }
    /// ```
    pub fn with_return_verifier(mut self, verifier: &'a dyn ReturnVerifier) -> Self {
        self.returned = Some(verifier);
        self
    }

    /// Fournit la clé maîtresse (identifiants chiffrés).
    ///
    /// ```no_run
    /// # fn exemple<C: nos_connect::netconf_client::Connector>(ctx: nos_txn::transaction::TransactionContext<'_, C>, key: &nos_devices::identifiers::MasterKey) {
    /// let _ctx = ctx.with_master_key(key);
    /// # }
    /// ```
    pub fn with_master_key(mut self, key: &'a MasterKey) -> Self {
        self.master_key = Some(key);
        self
    }
}

/// Façon dont un équipement est protégé pendant la transaction (choisie à la planification d'après
/// ses capacités ; le détail des messages est dans la proposition, §2.3).
///
/// ```
/// use nos_txn::transaction::ModeProtection;
///
/// assert!(ModeProtection::ConfirmedCandidate { with_persist: true }.guard_after_session());
/// assert!(!ModeProtection::RunningOnly.guard_after_session());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ModeProtection {
    /// `candidate` et `:confirmed-commit` : commit confirmé provisoire. `with_persist` : `1.1`
    /// (jeton `persist`, retour automatique même si la session ou le serveur disparaît) ; faux :
    /// `1.0` (retour à la fin de la session, confirmation sur la **même** session).
    ConfirmedCandidate {
        /// `true` pour `:confirmed-commit:1.1`.
        with_persist: bool,
    },
    /// `candidate` sans `:confirmed-commit` : `commit` simple à la décision ; après lui, le retour
    /// passe par la restauration de la copie.
    CandidateSimple,
    /// `running` seul : `edit-config` direct ; le retour passe par la restauration de la copie.
    RunningOnly,
}

impl ModeProtection {
    /// `true` si l'équipement garde son retour automatique après la fin de la session (`1.1` avec
    /// `persist`) : condition de `--confirmed`.
    ///
    /// ```
    /// use nos_txn::transaction::ModeProtection;
    ///
    /// assert!(!ModeProtection::ConfirmedCandidate { with_persist: false }.guard_after_session());
    /// ```
    pub fn guard_after_session(&self) -> bool {
        matches!(
            self,
            ModeProtection::ConfirmedCandidate { with_persist: true }
        )
    }
}

/// Une étape de la séquence J2 d'un équipement, ou une action d'abandon. `Display` : voir la
/// proposition (§2.4), exemple `lock candidate`, `commit confirmé 120 s (persist)`.
///
/// ```no_run
/// use nos_txn::transaction::TransactionStep;
///
/// assert_eq!(TransactionStep::CheckSync.to_string(), "get-config running");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransactionStep {
    /// `lock` du datastore.
    LockAction(IdDatastore),
    /// `get-config` de contrôle de synchro (`OutOfSync` si écart ; jamais de contournement).
    CheckSync,
    /// `edit-config` avec **exactement** `Plan::load` (`error-option rollback-on-error` si l'équipement
    /// l'annonce).
    Edit(IdDatastore),
    /// `validate` (si annoncée).
    Validate(IdDatastore),
    /// `commit` confirmé provisoire : `<confirmed/>`, `<confirm-timeout>`, et `<persist>` si
    /// `with_persist`.
    CommitConfirmed {
        /// Délai de retour automatique.
        timeout: Duration,
        /// Avec jeton `persist`.
        with_persist: bool,
    },
    /// `commit` simple (équipement `candidate` sans commit confirmé).
    CommitSimple,
    /// Confirmation : `commit` (avec `<persist-id>` si `with_persist`).
    Confirm {
        /// Avec `persist-id`.
        with_persist: bool,
    },
    /// Relecture `get-config` de `running` (racines du profil), comparée à la config voulue.
    Reread,
    /// `unlock` du datastore.
    Unlock(IdDatastore),
    /// Abandon : `cancel-commit` (avec `persist-id` si `with_persist`).
    Cancel {
        /// Avec `persist-id`.
        with_persist: bool,
    },
    /// Abandon : `discard-changes`.
    Abandon,
    /// Abandon : `edit-config` du plan inverse (de la relecture vers la copie) : `restore_copy`.
    Restore,
}

impl fmt::Display for TransactionStep {
    /// Texte de la ligne `étapes` de l'affichage du plan (proposition §2.4).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::LockAction(ds) => format!("lock {}", ds.name()),
            Self::CheckSync => "get-config running".to_owned(),
            Self::Edit(ds) => format!("edit-config {}", ds.name()),
            Self::Validate(ds) => format!("validate {}", ds.name()),
            Self::CommitConfirmed {
                timeout,
                with_persist,
            } => format!(
                "commit confirmé {} s{}",
                timeout.as_secs(),
                if *with_persist { " (persist)" } else { "" }
            ),
            Self::CommitSimple => "commit".to_owned(),
            Self::Confirm { with_persist: true } => "commit (persist-id)".to_owned(),
            Self::Confirm {
                with_persist: false,
            } => "commit".to_owned(),
            Self::Reread => "get-config running".to_owned(),
            Self::Unlock(ds) => format!("unlock {}", ds.name()),
            Self::Cancel { with_persist: true } => "cancel-commit persist-id".to_owned(),
            Self::Cancel {
                with_persist: false,
            } => "fermer la session".to_owned(),
            Self::Abandon => "discard-changes".to_owned(),
            Self::Restore => "edit-config plan inverse".to_owned(),
        };
        f.write_str(&text)
    }
}

impl TransactionStep {
    /// Effet sur `running` si cette étape échoue avec `source` (fonction pure ; table de la
    /// proposition, §9) : `rpc-error` à un `commit` ou un `lock` : `Unchanged` ; coupure ou délai à
    /// `CommitConfirmed`, `CommitSimple`, `Confirm` ou `Cancel` : `Uncertain` ; `Edit(Running)` :
    /// `Uncertain` (sauf `rpc-error` avec `rollback-on-error` : `Unchanged`) ; toute étape après le
    /// point d'effet : `Modified`.
    ///
    /// ```no_run
    /// use nos_connect::errors::ConnectionError;
    /// use nos_txn::transaction::TransactionStep;
    ///
    /// let e = TransactionStep::CommitSimple.effect_after_failure(&ConnectionError::ClosedSession, false);
    /// let _ = e;
    /// ```
    pub fn effect_after_failure(
        &self,
        source: &nos_connect::errors::ConnectionError,
        rollback_on_error: bool,
    ) -> EffectOnDevice {
        use nos_connect::errors::ConnectionError as EC;
        match self {
            Self::Edit(IdDatastore::Running) => {
                if matches!(source.cause(), EC::Rpc { .. }) && rollback_on_error {
                    EffectOnDevice::Unchanged
                } else {
                    EffectOnDevice::Uncertain
                }
            }
            Self::CommitConfirmed { .. }
            | Self::CommitSimple
            | Self::Confirm { .. }
            | Self::Cancel { .. } => {
                if matches!(
                    source.cause(),
                    EC::Rpc { .. } | EC::AbsentCapability { .. } | EC::DeniedOperation { .. }
                ) {
                    EffectOnDevice::Unchanged
                } else {
                    EffectOnDevice::Uncertain
                }
            }
            _ => EffectOnDevice::Unchanged,
        }
    }
}

/// Séquence J2 d'un équipement, en trois phases (voir la proposition §2.3 pour les trois types).
///
/// - `preparation` : jusqu'à « prêt » (types A et B : `LockAction(Candidate)`, `LockAction(Running)`, puis
///   `Abandon` (`discard-changes`) tout de suite après les verrous ; type C : `LockAction(Running)` ;
///   puis contrôle de synchro, édition, validation, commit confirmé provisoire et relecture quand il y
///   en a un) ;
/// - `decision` : après que **tous** les équipements sont prêts (`CommitSimple` puis `Reread` pour
///   `CandidateSimple` ; `Confirm` pour `ConfirmedCandidate`) ; suspendue avec `--confirmed` ;
/// - `end` : déverrouillage (`running` puis `candidate`).
///
/// ```
/// use nos_txn::transaction::DeviceSequence;
///
/// # fn exemple(s: &DeviceSequence) {
/// assert_eq!(s.steps().len(), s.preparation.len() + s.decision.len() + s.end.len());
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceSequence {
    /// Équipement.
    pub device: DeviceId,
    /// Protection retenue.
    pub mode: ModeProtection,
    /// Étapes de préparation.
    pub preparation: Vec<TransactionStep>,
    /// Étapes de décision.
    pub decision: Vec<TransactionStep>,
    /// Étapes de fin.
    pub end: Vec<TransactionStep>,
}

impl DeviceSequence {
    /// Toutes les étapes dans l'ordre : préparation, décision, fin.
    ///
    /// ```
    /// # fn exemple(s: &nos_txn::transaction::DeviceSequence) {
    /// let _toutes = s.steps();
    /// # }
    /// ```
    pub fn steps(&self) -> Vec<TransactionStep> {
        self.preparation
            .iter()
            .chain(&self.decision)
            .chain(&self.end)
            .copied()
            .collect()
    }
}

/// Le plan d'**un** équipement dans une transaction : le plan de J1 (`load`, `difference`,
/// `desired`…) et la séquence J2.
///
/// `plan.id` vaut l'identifiant de la **transaction** (champ public remplacé à la planification) ;
/// `plan.steps` (J1) n'est pas exécuté en J2 : c'est `sequence` qui l'est.
#[derive(Clone)]
pub struct DevicePlan {
    /// Plan de J1 (calculé par `prepare_plan` après `validate_complete`).
    pub plan: Plan,
    /// Séquence J2.
    pub sequence: DeviceSequence,
}

impl fmt::Debug for DevicePlan {
    /// Tailles seulement (jamais de configuration) : équipement, mode, nombre d'étapes.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PlanEquipement")
            .field("equipement", &self.sequence.device)
            .field("mode", &self.sequence.mode)
            .field("etapes", &self.sequence.steps().len())
            .finish()
    }
}

impl DevicePlan {
    /// Affichage de la section de cet équipement : celui de `Plan::display` (WP106 §2.6) où la ligne
    /// `étapes :` est remplacée par la séquence J2 (étapes de `sequence`, séparées par `, `).
    ///
    /// ```no_run
    /// # fn exemple(p: &nos_txn::transaction::DevicePlan) {
    /// println!("{}", p.display());
    /// # }
    /// ```
    pub fn display(&self) -> String {
        let mut text = self.plan.display();
        let steps = if self.sequence.steps().is_empty() {
            "aucune".to_owned()
        } else {
            self.sequence
                .steps()
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        };
        if let Some(line) = text.lines().find(|l| l.starts_with("étapes :")) {
            text = text.replacen(line, &format!("étapes : {steps}"), 1);
        }
        text
    }
}

/// Le plan d'une transaction : un [`DevicePlan`] par équipement, **trié par nom d'équipement**,
/// avec une empreinte de l'ensemble.
///
/// L'empreinte (`PlanFingerprint`, SHA-256) couvre, dans l'ordre : le préfixe `"nos-txn-plan-multi-v1"`,
/// le nombre d'équipements, puis pour chacun `lp(name)`, l'empreinte de son `Plan` de J1, le mode
/// (u8), les étapes de sa séquence (genre u8, délai en millisecondes u64 LE si présent) et le
/// drapeau `confirmed` (+ délai de confirmation). Elle ne couvre pas `id` ni le jeton.
#[derive(Clone)]
pub struct PlanTransaction {
    /// Identifiant de la transaction.
    pub id: IdTransaction,
    /// Plans par équipement, triés par nom.
    pub devices: Vec<DevicePlan>,
    /// Empreinte de l'ensemble.
    pub fingerprint: PlanFingerprint,
    /// `--confirmed` : délai demandé (`None` : pas de commit confirmé de l'utilisateur).
    pub confirmed: Option<Duration>,
    /// Jeton `persist` des commits confirmés : `nos-<id en 16 digits hexadécimaux>` ou celui de
    /// l'utilisateur.
    pub token: String,
    /// Délai de décision **effectif** (`<confirm-timeout>` du commit confirmé de sécurité) calculé par
    /// `schedule` d'après le nombre d'équipements (voir `TransactionSettings`).
    pub decision_timeout: Duration,
    /// Annexes à écrire avec le commit final, par clé (`None` : annexe retirée), reprises de la
    /// [`Transaction`] par `schedule` (clés déjà validées). Public comme les autres champs : un
    /// plan construit à la main (tests, prévisualisation) les fixe lui-même, en général vides.
    pub annexes: BTreeMap<String, Option<Vec<u8>>>,
}

impl fmt::Debug for PlanTransaction {
    /// Tailles seulement.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PlanTransaction")
            .field("id", &self.id)
            .field("equipements", &self.devices.len())
            .field("confirme", &self.confirmed)
            .finish()
    }
}

impl PlanTransaction {
    /// `true` si **tous** les plans de J1 sont vides (rien à envoyer : `NothingToDo`).
    ///
    /// ```
    /// # fn exemple(p: &nos_txn::transaction::PlanTransaction) {
    /// let _vide = p.is_empty();
    /// # }
    /// ```
    pub fn is_empty(&self) -> bool {
        self.devices.iter().all(|e| e.plan.is_empty())
    }

    /// Les annexes que la transaction écrira : une ligne par clé, **triée par clé**, avec la taille en
    /// octets (`Some`) ou `None` pour un retrait. N'entre ni dans [`PlanTransaction::is_empty`] ni
    /// dans l'empreinte du plan.
    ///
    /// ```no_run
    /// # fn exemple(p: &nos_txn::transaction::PlanTransaction) {
    /// for (key, size) in p.annexes() {
    ///     println!("{cle} : {taille:?}");
    /// }
    /// # }
    /// ```
    pub fn annexes(&self) -> Vec<(String, Option<usize>)> {
        self.annexes
            .iter()
            .map(|(key, bytes)| (key.clone(), bytes.as_ref().map(Vec::len)))
            .collect()
    }

    /// Le plan d'un équipement.
    ///
    /// ```
    /// # fn exemple(p: &nos_txn::transaction::PlanTransaction, id: &nos_store::engine::DeviceId) {
    /// let _ = p.plan_of(id);
    /// # }
    /// ```
    pub fn plan_of(&self, device: &DeviceId) -> Option<&DevicePlan> {
        self.devices
            .iter()
            .find(|e| &e.sequence.device == device)
    }

    /// Résumé : les lignes de `Plan::summary` de chaque équipement, préfixées de `<équipement> : `
    /// (un équipement sans changement : `<équipement> : none change`).
    ///
    /// ```no_run
    /// # fn exemple(p: &nos_txn::transaction::PlanTransaction) {
    /// print!("{}", p.summary());
    /// # }
    /// ```
    pub fn summary(&self) -> String {
        let mut s = String::new();
        for e in &self.devices {
            for line in e.plan.summary().lines() {
                s.push_str(&format!("{} : {line}\n", e.sequence.device));
            }
        }
        s
    }

    /// Affichage complet (format exact : proposition §7.2) : `transaction : <n> équipement(s)`,
    /// `fingerprint : <64 hex>`, une ligne vide, puis pour chaque équipement `--- <name>` et
    /// [`DevicePlan::display`], sections séparées par une ligne vide.
    ///
    /// ```no_run
    /// # fn exemple(p: &nos_txn::transaction::PlanTransaction) {
    /// print!("{}", p.display());
    /// # }
    /// ```
    pub fn display(&self) -> String {
        let mut s = format!(
            "transaction : {} équipement(s)\nempreinte : {}\n",
            self.devices.len(),
            self.fingerprint
        );
        for e in &self.devices {
            s.push_str(&format!(
                "\n--- {}\n{}",
                e.sequence.device,
                e.display()
            ));
        }
        s
    }
}

/// Options d'une transaction. `confirmed` et `persist` sont lues par `schedule` et **figées dans le
/// plan** ; `apply` ne lit que `author`, `message` et `fingerprint_expected`.
///
/// ```
/// use nos_txn::transaction::OptionsTransaction;
///
/// let o = OptionsTransaction::new_items("alice", "deploy 1");
/// assert!(o.confirmed.is_none() && o.persist.is_none() && o.fingerprint_expected.is_none());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptionsTransaction {
    /// Auteur du commit final et des marqueurs ; non vide.
    pub author: String,
    /// Message du commit final (l'identifiant de transaction y est ajouté).
    pub message: String,
    /// Empreinte vue par l'utilisateur : différente de celle du plan → `DifferentFingerprint`, aucune
    /// connexion.
    pub fingerprint_expected: Option<PlanFingerprint>,
    /// `--confirmed` : délai du commit confirmé de l'utilisateur ; `Some(Duration::ZERO)` n'existe pas
    /// (la commande refuse 0) ; le délai par défaut vient de `TransactionSettings::confirmation_timeout`.
    pub confirmed: Option<Duration>,
    /// `--persist` : jeton choisi par l'utilisateur (`[A-Za-z0-9._-]`, 1 à 64 caractères).
    pub persist: Option<String>,
}

impl OptionsTransaction {
    /// Options sans empreinte attendue, sans commit confirmé, jeton par défaut.
    ///
    /// ```
    /// use nos_txn::transaction::OptionsTransaction;
    ///
    /// assert_eq!(OptionsTransaction::new_items("bob", "").author, "bob");
    /// ```
    pub fn new_items(author: &str, message: &str) -> OptionsTransaction {
        OptionsTransaction {
            author: author.to_owned(),
            message: message.to_owned(),
            fingerprint_expected: None,
            confirmed: None,
            persist: None,
        }
    }
}

/// Issue d'une transaction réussie.
///
/// ```
/// use nos_store::engine::CommitNumber;
/// use nos_txn::transaction::TransactionResult;
///
/// assert_ne!(TransactionResult::NothingToDo, TransactionResult::WasApplied { version: CommitNumber(3) });
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransactionResult {
    /// Plan vide partout : aucune connexion, aucun commit (pas même un marqueur).
    NothingToDo,
    /// Tous les équipements ont la nouvelle config ; `version` est le numéro du **commit final
    /// unique** du magasin.
    WasApplied {
        /// Numéro du commit final.
        version: CommitNumber,
    },
    /// `--confirmed` : les équipements ont la config provisoire ; rien n'est dans le magasin que des
    /// marqueurs. `confirm` ou `cancel` termine ; sinon les équipements reviennent seuls.
    Waiting {
        /// Échéance (millisecondes Unix UTC) : instant de lancement + délai (borne **basse** de
        /// l'échéance réelle de chaque équipement).
        until: Timestamp,
        /// Jeton `persist` à donner à `confirm`.
        persist_id: String,
    },
}

/// Une cible de **retour** (même forme que `ReturnTarget` de WP202) : `base` = la version de la copie
/// **trouvée**, `target` = la config à écrire, calculée depuis **cette** config trouvée (elle garde donc une
/// écriture faite ailleurs). Au moment de l'application, **sous les verrous**, `apply` appelle
/// [`ReturnVerifier::verify_freshness`] (`verify_freshness` de WP202 : accepte si les empreintes de
/// toutes les branches touchées sont inchangées, sinon `TransactionConflict`), reçoit les `ReturnTarget`
/// **recalculées**, puis **recalcule le plan** de chaque équipement avec `ModificationTarget::Wanted(target)` ;
/// la version attendue du plan est `base`. Écrire la cible **périmée** de la préparation est interdit (elle
/// perdrait l'écriture concurrente).
///
/// ```
/// # fn exemple(c: &nos_txn::transaction::ReturnTarget) {
/// let _ = (&c.device, c.base);
/// # }
/// ```
#[derive(Clone)]
pub struct ReturnTarget {
    /// Équipement.
    pub device: DeviceId,
    /// Config à écrire (recalculée depuis la config trouvée quand la version a bougé).
    pub target: nos_data::tree::DataTree,
    /// Version de la copie trouvée : la version attendue de la transaction.
    pub base: CommitNumber,
}

impl fmt::Debug for ReturnTarget {
    /// Taille seulement.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CibleRetour")
            .field("equipement", &self.device)
            .field("base", &self.base)
            .field("noeuds", &self.target.size())
            .finish()
    }
}

/// Vérifie la fraîcheur d'un retour **sous les verrous** (implémenté par le serveur au-dessus de
/// `PrepareReturn::verify_freshness` de WP202).
pub trait ReturnVerifier: Send + Sync {
    /// Rend une `ReturnTarget` **recalculée** par équipement de `returns`, dans le même ordre (`base` = version
    /// trouvée, `target` = config trouvée + retour) si, pour chaque cible, les empreintes de toutes les
    /// branches touchées sont inchangées. L'implémenteur range `VersionConflict` de WP202 dans
    /// `TxnError::TransactionConflict` (équipement, `base`, version trouvée, branches), `RollbackImpossible`
    /// et les autres erreurs du magasin dans `TxnError::Storage`.
    fn verify_freshness(&self, returns: &[ReturnTarget]) -> Result<Vec<ReturnTarget>, TxnError>;
}

/// Rapport d'une transaction réussie. `Debug` : tailles seulement.
#[derive(Clone)]
pub struct TransactionReport {
    /// Identifiant de la transaction.
    pub id: IdTransaction,
    /// Issue.
    pub outcome: TransactionResult,
    /// Équipements concernés, triés.
    pub devices: Vec<DeviceId>,
    /// Messages envoyés à chaque équipement (`<hello>` compris).
    pub sent: BTreeMap<DeviceId, Vec<SentMessage>>,
    /// Étapes communes (planification, verrous, enregistrement).
    pub chronology: Chronology,
    /// Étapes par équipement.
    pub chronologies: BTreeMap<DeviceId, Chronology>,
    /// Avertissements (par exemple `unlock` refusé après un succès).
    pub warnings: Vec<String>,
}

impl fmt::Debug for TransactionReport {
    /// Tailles seulement.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RapportTransaction")
            .field("id", &self.id)
            .field("resultat", &self.outcome)
            .field("equipements", &self.devices.len())
            .finish()
    }
}

/// Une transaction : une modification par équipement.
///
/// ```
/// use nos_txn::transaction::Transaction;
///
/// let t = Transaction::new_value();
/// assert_eq!(t.id(), t.id());
/// ```
pub struct Transaction {
    id: IdTransaction,
    _modifications: BTreeMap<DeviceId, ModificationTarget>,
    _returns: BTreeMap<DeviceId, ReturnTarget>,
    annexes: BTreeMap<String, Option<Vec<u8>>>,
}

impl Transaction {
    /// Transaction vide avec un identifiant neuf (`IdTransaction::new`).
    ///
    /// ```
    /// use nos_txn::transaction::Transaction;
    ///
    /// assert_ne!(Transaction::new_value().id(), Transaction::new_value().id());
    /// ```
    pub fn new_value() -> Transaction {
        Transaction {
            id: IdTransaction::new(),
            _modifications: BTreeMap::new(),
            _returns: BTreeMap::new(),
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
    /// [`TxnError::DeviceAlreadyModified`] si l'équipement a déjà une modification.
    ///
    /// ```no_run
    /// # fn exemple(t: &mut nos_txn::transaction::Transaction, e: nos_store::engine::DeviceId, c: nos_txn::plan::ModificationTarget) -> Result<(), nos_txn::errors::TxnError> {
    /// t.modify(e, c)?;
    /// # Ok(()) }
    /// ```
    pub fn modify(
        &mut self,
        device: DeviceId,
        target: ModificationTarget,
    ) -> Result<(), TxnError> {
        if self._modifications.contains_key(&device) {
            return Err(TxnError::DeviceAlreadyModified { device });
        }
        self._modifications.insert(device, target);
        Ok(())
    }

    /// Ajoute la cible d'un **retour** (WP202) pour un équipement : comme [`Transaction::modify`] avec
    /// `ModificationTarget::Wanted(target.target)`, et garde `base` pour la vérification de fraîcheur de
    /// `apply` (sous les verrous, avec `ReturnVerifier`, puis recalcul du plan).
    ///
    /// # Erreurs
    ///
    /// [`TxnError::DeviceAlreadyModified`].
    ///
    /// ```no_run
    /// # fn exemple(t: &mut nos_txn::transaction::Transaction, c: nos_txn::transaction::ReturnTarget) -> Result<(), nos_txn::errors::TxnError> {
    /// t.modify_rollback(c)?;
    /// # Ok(()) }
    /// ```
    pub fn modify_rollback(&mut self, target: ReturnTarget) -> Result<(), TxnError> {
        let device = target.device.clone();
        self.modify(
            device.clone(),
            ModificationTarget::Wanted(target.target.clone()),
        )?;
        self._returns.insert(device, target);
        Ok(())
    }

    /// Demande d'écrire l'**annexe** `key` (octets opaques, par exemple la mémoire d'un service) dans
    /// le **commit final** de la transaction, après les configs (WP325T, contrat WP302 §12).
    /// Plusieurs annexes sont permises ; pour une même clé, **le dernier appel gagne** (écriture ou
    /// retrait, voir [`Transaction::remove_annex`]).
    ///
    /// Écart avec la spec de WP325T (`OptionsTransaction::avec_annexe`) : `OptionsTransaction` est
    /// construite par un littéral de structure dans `nos-server` (`assembly.rs`), qui casserait avec
    /// un champ de plus ; la `Transaction`, elle, est opaque. `Transaction::schedule` reçoit donc les
    /// annexes dès la planification (clés validées, `confirmed` refusé, `PlanTransaction::annexes`).
    ///
    /// Règles de `schedule` et `apply` (WP325) : clé refusée par
    /// `nos_store::engine::validate_annex_key` → `TxnError::Storage(InvalidIdentifier)`, avant
    /// toute connexion ; annexe avec `OptionsTransaction::confirmed` à `Some(_)` →
    /// `TxnError::InvalidSettings { field: "confirmed", .. }` (écart : la spec prévoyait une variante
    /// `AnnexeEtConfirmation`, impossible sans casser le `match` exhaustif de `nos-north`), avant
    /// toute connexion ; l'empreinte du plan ne dépend pas des annexes ; les annexes sont écrites
    /// **uniquement** dans le commit final (jamais dans un marqueur), après tous les `Config`, dans
    /// l'ordre croissant des clés ; sur tout chemin d'abandon rien n'est écrit ; les annexes ne sont
    /// jamais envoyées à un équipement. Une transaction **sans modification d'équipement** mais avec
    /// annexes est acceptée : aucune connexion, aucun marqueur, un commit qui ne contient que les
    /// annexes, `WasApplied { version }`. Sans modification ni annexe : `EmptyTransaction` (planifier).
    ///
    /// ```no_run
    /// # fn exemple(t: &mut nos_txn::transaction::Transaction) {
    /// t.write_annex("service_memoire/a", b"octets".to_vec());
    /// # }
    /// ```
    pub fn write_annex(&mut self, key: &str, bytes: Vec<u8>) {
        self.annexes.insert(key.to_owned(), Some(bytes));
    }

    /// Demande de **retirer** l'annexe `key` dans le commit final (retirer une annexe absente est
    /// permis). Mêmes règles que [`Transaction::write_annex`].
    ///
    /// ```no_run
    /// # fn exemple(t: &mut nos_txn::transaction::Transaction) {
    /// t.remove_annex("service_memoire/a");
    /// # }
    /// ```
    pub fn remove_annex(&mut self, key: &str) {
        self.annexes.insert(key.to_owned(), None);
    }

    /// **Planification, sans aucune connexion** (temps 1 du déroulé). Dans l'ordre : transaction non
    /// vide ; jeton valide ; `--confirmed` seulement si tous les équipements ont `ModeProtection::
    /// CandidateConfirme { avec_persist: true }` (`ConfirmationNonSupportee`) ; pour chaque équipement :
    /// fiche (`UnknownDevice`), copie (`DeviceNotSynchronized`), modèles et réglages du
    /// fournisseur, config voulue, `validate_complete` de `nos-data` (`ValidationDenied` **nomme
    /// l'équipement**), puis `prepare_plan` de J1 ; `plan.id` est remplacé par l'identifiant de la
    /// transaction ; séquence J2 ; tri par nom ; empreinte.
    ///
    /// # Erreurs
    ///
    /// `EmptyTransaction`, `InvalidToken`, `UnsupportedConfirmation`, `UnknownDevice`,
    /// `DeviceNotSynchronized`, `DeviceValidationDenied`, `Data`, `Device`, `Storage`,
    /// `InvalidSettings`. Aucune ne laisse de trace dans le magasin.
    ///
    /// ```no_run
    /// # fn exemple<C: nos_connect::netconf_client::Connector>(t: &nos_txn::transaction::Transaction, ctx: &nos_txn::transaction::TransactionContext<'_, C>) -> Result<(), nos_txn::errors::TxnError> {
    /// let plan = t.schedule(ctx, &nos_txn::transaction::OptionsTransaction::new_items("alice", ""))?;
    /// println!("{}", plan.summary());
    /// # Ok(()) }
    /// ```
    pub fn schedule<C: Connector>(
        &self,
        ctx: &TransactionContext<'_, C>,
        options: &OptionsTransaction,
    ) -> Result<PlanTransaction, TxnError> {
        use crate::plan::ModificationTarget as CM;
        use nos_data::validation::{OptionsValidationComplete, Scope, validate_complete};
        if self._modifications.is_empty() && self.annexes.is_empty() {
            return Err(TxnError::EmptyTransaction);
        }
        for key in self.annexes.keys() {
            nos_store::engine::validate_annex_key(key).map_err(TxnError::Storage)?;
        }
        if options.confirmed.is_some() && !self.annexes.is_empty() {
            return Err(TxnError::InvalidSettings {
                field: "confirme".to_owned(),
                reason: "un commit confirmé ne peut pas inclure une annexe".to_owned(),
            });
        }
        ctx.settings.verify()?;
        let token = options
            .persist
            .clone()
            .unwrap_or_else(|| format!("nos-{}", self.id));
        if token.is_empty()
            || token.len() > 64
            || !token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        {
            return Err(TxnError::InvalidToken {
                transaction: Some(self.id),
                reason: "format attendu : 1 à 64 caractères ASCII [A-Za-z0-9._-]".to_owned(),
            });
        }
        let mut results = Vec::new();
        for (id, target) in &self._modifications {
            let eq = ctx
                .inventory
                .obtain(id)
                .map_err(|e| TxnError::Device(Box::new(e)))?
                .ok_or_else(|| TxnError::UnknownDevice {
                    device: id.clone(),
                })?;
            let schema = ctx.provider.schema(&eq)?;
            let settings = ctx.provider.settings(&eq)?;
            let copy = ctx
                .store
                .read_config(id, &schema)
                .map_err(TxnError::Storage)?
                .ok_or_else(|| TxnError::DeviceNotSynchronized {
                    device: id.clone(),
                })?;
            let desired = match target {
                CM::Wanted(a) => a.clone(),
                CM::Edition(ed) => {
                    let mut a = copy.tree.clone();
                    nos_data::merge::apply_edition(
                        &mut a,
                        ed,
                        nos_data::merge::DefaultOperation::Merge,
                    )
                    .map_err(TxnError::Data)?;
                    a
                }
            };
            if let Err(mut report) = validate_complete(
                &desired,
                &OptionsValidationComplete {
                    scope: Scope::Config,
                    ..Default::default()
                },
            ) {
                // Les obligations sous un conteneur optionnel ne s'appliquent que lorsque ce
                // conteneur est explicitement présent dans l'arbre demandé. L'arbre normalisé du
                // validateur matérialise certains ancêtres virtuels ; ne les confondons pas avec
                // une demande explicite de conteneur vide.
                let presents: std::collections::BTreeSet<String> = desired
                    .browse()
                    .map(|(path, _)| path.to_string())
                    .collect();
                report.errors.retain(|error| {
                    !matches!(
                        error.kind,
                        nos_data::errors::ValidationKind::MissingMandatory { .. }
                    ) || presents.contains(&error.path.to_string())
                });
                if !report.errors.is_empty() {
                    return Err(TxnError::DeviceValidationDenied {
                        device: id.clone(),
                        report,
                    });
                }
            }
            let mut plan = match prepare_plan(
                id,
                CM::Wanted(desired.clone()),
                &ctx.inventory,
                ctx.store,
                &schema,
                &settings,
            ) {
                Ok(p) => p,
                Err(TxnError::ValidationDenied(_)) => {
                    // J1 et la validation complète de J2 n'interprètent pas de la même façon
                    // les obligations sous un conteneur optionnel absent. Recalculer le plan sans
                    // réexécuter cette validation partielle, déjà faite ci-dessus.
                    use nos_data::defaults::{DefaultMode, explicit_form, reduced_form};
                    let (a, b) = if settings.defaults_mode == DefaultMode::Explicit {
                        (explicit_form(&copy.tree), explicit_form(&desired))
                    } else {
                        (reduced_form(&copy.tree), reduced_form(&desired))
                    };
                    let difference = nos_data::diff::diff(&a, &b).map_err(TxnError::Data)?;
                    let revision_sent = difference.in_revision(settings.deletion);
                    let load = nos_data::codec_xml::encoder_edition_xml(
                        &revision_sent,
                        &nos_data::codec_xml::EncodingOptions::default(),
                    )
                    .map_err(TxnError::Data)?
                    .into_bytes();
                    let mut steps = Vec::new();
                    if !difference.is_empty() {
                        if settings.acquire_lock {
                            steps.push(crate::plan::PlanStep::LockAction(settings.target));
                        }
                        steps.push(crate::plan::PlanStep::CheckSync);
                        steps.push(crate::plan::PlanStep::Edit(settings.target));
                        if settings.target == IdDatastore::Candidate {
                            if settings.validate {
                                steps.push(crate::plan::PlanStep::Validate(settings.target));
                            }
                            steps.push(crate::plan::PlanStep::ValidateCandidate);
                        }
                        if settings.acquire_lock {
                            steps.push(crate::plan::PlanStep::Unlock(settings.target));
                        }
                    }
                    let mut ph = Sha256::new();
                    ph.update(b"nos-txn-j2-fallback-plan");
                    ph.update(id.as_str());
                    ph.update(copy.version.0.to_le_bytes());
                    ph.update(&load);
                    Plan {
                        id: self.id,
                        device: id.clone(),
                        version_base: copy.version,
                        target: settings.target,
                        difference,
                        desired: desired.clone(),
                        revision_sent,
                        load,
                        steps,
                        fingerprint: PlanFingerprint::from_bytes(ph.finalize().into()),
                        default_operation: settings.default_operation,
                        fingerprint_schema: copy.fingerprint_schema,
                        defaults_mode: settings.defaults_mode,
                    }
                }
                Err(e) => return Err(e),
            };
            plan.id = self.id;
            let mode = mode_protection(&eq, &settings);
            let mut preparation = Vec::new();
            let mut decision = Vec::new();
            let end = match mode {
                ModeProtection::ConfirmedCandidate { with_persist } => {
                    preparation.extend([
                        TransactionStep::LockAction(IdDatastore::Candidate),
                        TransactionStep::LockAction(IdDatastore::Running),
                        TransactionStep::Abandon,
                        TransactionStep::CheckSync,
                        TransactionStep::Edit(IdDatastore::Candidate),
                    ]);
                    if eq.capabilities.iter().any(|c| c.contains(":validate:")) {
                        preparation.push(TransactionStep::Validate(IdDatastore::Candidate));
                    }
                    preparation.push(TransactionStep::CommitConfirmed {
                        timeout: ctx.settings.decision_timeout,
                        with_persist,
                    });
                    preparation.push(TransactionStep::Reread);
                    decision.push(TransactionStep::Confirm { with_persist });
                    vec![
                        TransactionStep::Unlock(IdDatastore::Running),
                        TransactionStep::Unlock(IdDatastore::Candidate),
                    ]
                }
                ModeProtection::CandidateSimple => {
                    preparation.extend([
                        TransactionStep::LockAction(IdDatastore::Candidate),
                        TransactionStep::LockAction(IdDatastore::Running),
                        TransactionStep::Abandon,
                        TransactionStep::CheckSync,
                        TransactionStep::Edit(IdDatastore::Candidate),
                    ]);
                    if eq.capabilities.iter().any(|c| c.contains(":validate:")) {
                        preparation.push(TransactionStep::Validate(IdDatastore::Candidate));
                    }
                    decision.extend([TransactionStep::CommitSimple, TransactionStep::Reread]);
                    vec![
                        TransactionStep::Unlock(IdDatastore::Running),
                        TransactionStep::Unlock(IdDatastore::Candidate),
                    ]
                }
                ModeProtection::RunningOnly => {
                    preparation.extend([
                        TransactionStep::LockAction(IdDatastore::Running),
                        TransactionStep::CheckSync,
                        TransactionStep::Edit(IdDatastore::Running),
                        TransactionStep::Reread,
                    ]);
                    vec![TransactionStep::Unlock(IdDatastore::Running)]
                }
            };
            results.push(DevicePlan {
                plan,
                sequence: DeviceSequence {
                    device: id.clone(),
                    mode,
                    preparation,
                    decision,
                    end,
                },
            });
        }
        if options.confirmed.is_some()
            && results.iter().any(|p| {
                !matches!(
                    p.sequence.mode,
                    ModeProtection::ConfirmedCandidate { with_persist: true }
                )
            })
        {
            return Err(TxnError::UnsupportedConfirmation {
                devices: results
                    .iter()
                    .filter(|p| {
                        !matches!(
                            p.sequence.mode,
                            ModeProtection::ConfirmedCandidate { with_persist: true }
                        )
                    })
                    .map(|p| p.sequence.device.clone())
                    .collect(),
            });
        }
        let n = results.len();
        let batches = n.div_ceil(ctx.settings.parallelism);
        let effective = ctx
            .settings
            .prepare_timeout
            .saturating_mul((batches + 1) as u32)
            .saturating_add(
                ctx.settings
                    .decision_step_timeout
                    .saturating_mul(batches as u32),
            )
            .max(ctx.settings.decision_timeout);
        for device in &mut results {
            for step in &mut device.sequence.preparation {
                if matches!(step, TransactionStep::CommitConfirmed { .. }) {
                    *step = TransactionStep::CommitConfirmed {
                        timeout: options.confirmed.unwrap_or(effective),
                        with_persist: matches!(
                            device.sequence.mode,
                            ModeProtection::ConfirmedCandidate { with_persist: true }
                        ),
                    };
                }
            }
        }
        let mut h = Sha256::new();
        h.update(b"nos-txn-plan-multi-v1");
        h.update((n as u32).to_le_bytes());
        for e in &results {
            h.update((e.sequence.device.as_str().len() as u32).to_le_bytes());
            h.update(e.sequence.device.as_str().as_bytes());
            h.update(e.plan.fingerprint.bytes());
            h.update([match e.sequence.mode {
                ModeProtection::ConfirmedCandidate { .. } => 1,
                ModeProtection::CandidateSimple => 2,
                ModeProtection::RunningOnly => 3,
            }]);
            for step in e.sequence.steps() {
                h.update(format!("{step:?}").as_bytes());
            }
        }
        h.update([u8::from(options.confirmed.is_some())]);
        if let Some(d) = options.confirmed {
            h.update(d.as_millis().to_le_bytes());
        }
        let fingerprint = PlanFingerprint::from_bytes(h.finalize().into());
        Ok(PlanTransaction {
            id: self.id,
            devices: results,
            fingerprint,
            confirmed: options.confirmed,
            token,
            decision_timeout: effective,
            annexes: self.annexes.clone(),
        })
    }

    /// **Exécute le plan** (temps 2 à 10 du déroulé, proposition §2). Contrôles sans connexion
    /// d'abord (`DifferentFingerprint`, auteur, plan vide → `NothingToDo`), puis verrous fins, contrôles
    /// sous verrou (`TransactionConflict`, `UnfinishedTransaction`), marqueurs de début, préparation en
    /// parallèle, décision tout ou rien, relecture, commit final unique, ou abandon.
    ///
    /// Les verrous fins sont rendus sur **tous** les chemins (succès, erreur, annulation du futur).
    ///
    /// # Erreurs
    ///
    /// Toutes celles de la table du §9 de la proposition ; `IncompleteAbandon` quand un équipement n'a
    /// pas pu être ramené à la copie.
    ///
    /// ```no_run
    /// # async fn exemple<C: nos_connect::netconf_client::Connector>(t: &nos_txn::transaction::Transaction, ctx: &nos_txn::transaction::TransactionContext<'_, C>, plan: &nos_txn::transaction::PlanTransaction, o: &nos_txn::transaction::OptionsTransaction) -> Result<(), nos_txn::errors::TxnError> {
    /// let report = t.apply(ctx, plan, o).await?;
    /// println!("{:?}", report.outcome);
    /// # Ok(()) }
    /// ```
    pub async fn apply<C: Connector>(
        &self,
        ctx: &TransactionContext<'_, C>,
        plan: &PlanTransaction,
        options: &OptionsTransaction,
    ) -> Result<TransactionReport, TxnError> {
        use crate::application::{
            DeviceReady, DeviceParameters, confirm_device, prepare_device,
        };
        use crate::confirmed::{MarkWait, wait_message};
        use nos_data::diff::diff;
        use nos_store::engine::{DeviceChange, NewCommit};
        use std::collections::BTreeSet;
        let mut plan = plan.clone();
        if let Some(expected_value) = options.fingerprint_expected
            && expected_value != plan.fingerprint
        {
            return Err(TxnError::DifferentFingerprint {
                expected_value,
                computed: plan.fingerprint,
            });
        }
        if options.author.is_empty() {
            return Err(TxnError::Storage(
                nos_store::errors::StorageError::InvalidIdentifier {
                    value: String::new(),
                    reason: "l'auteur ne doit pas être vide".into(),
                },
            ));
        }
        if plan.id != self.id {
            return Err(TxnError::InvalidIdentifier {
                text: plan.id.to_string(),
                reason: "le plan ne correspond pas à la transaction".into(),
            });
        }
        ctx.verify_rules(&plan)?;
        if plan.is_empty() && plan.annexes.is_empty() {
            return Ok(TransactionReport {
                id: plan.id,
                outcome: TransactionResult::NothingToDo,
                devices: plan
                    .devices
                    .iter()
                    .map(|e| e.sequence.device.clone())
                    .collect(),
                sent: BTreeMap::new(),
                chronology: Chronology(Vec::new()),
                chronologies: BTreeMap::new(),
                warnings: Vec::new(),
            });
        }
        if plan.is_empty() {
            let changes = plan
                .annexes
                .iter()
                .map(|(key, bytes)| DeviceChange::Annex {
                    key: key.clone(),
                    bytes: bytes.clone(),
                })
                .collect();
            let timestamp = ctx.clock.now();
            let commit = NewCommit {
                author: options.author.clone(),
                message: crate::tracked::commit_message(&options.message, plan.id),
                timestamp,
                changes,
            };
            let version = if let Some(audit) = ctx.audit {
                let event_item = commit_transaction_event(&options.author, timestamp, plan.id, &[])
                    .map_err(|e| TxnError::Audit(Box::new(e)))?;
                audit
                    .validate_commit_audited(commit, &[event_item])
                    .map(|(n, _)| n)
                    .map_err(|e| TxnError::Audit(Box::new(e)))?
            } else {
                ctx.store
                    .validate_commit(commit)
                    .map_err(TxnError::Storage)?
            };
            return Ok(TransactionReport {
                id: plan.id,
                outcome: TransactionResult::WasApplied { version },
                devices: Vec::new(),
                sent: BTreeMap::new(),
                chronology: Chronology(Vec::new()),
                chronologies: BTreeMap::new(),
                warnings: Vec::new(),
            });
        }
        let mut lines: Vec<DeviceLine> = Vec::new();
        let mut ids = BTreeSet::new();
        for pe in plan.devices.iter().filter(|e| !e.plan.is_empty()) {
            let id = &pe.sequence.device;
            if !self._modifications.contains_key(id) {
                return Err(TxnError::DifferentDevice {
                    plan: id.clone(),
                    provided: id.clone(),
                });
            }
            let eq = ctx
                .inventory
                .obtain(id)
                .map_err(|e| TxnError::Device(Box::new(e)))?
                .ok_or_else(|| TxnError::UnknownDevice {
                    device: id.clone(),
                })?;
            let schema = ctx.provider.schema(&eq)?;
            let settings = ctx.provider.settings(&eq)?;
            if schema.fingerprint() != pe.plan.fingerprint_schema {
                return Err(TxnError::Data(
                    nos_data::errors::DataError::SchemaDifferent {
                        expected: pe.plan.fingerprint_schema,
                        found: schema.fingerprint(),
                    },
                ));
            }
            let copy = ctx
                .store
                .read_config(id, &schema)
                .map_err(TxnError::Storage)?
                .ok_or_else(|| TxnError::ExpiredPlan {
                    device: id.clone(),
                    base: pe.plan.version_base,
                    present: None,
                })?;
            if copy.version != pe.plan.version_base && !self._returns.contains_key(id) {
                let former = ctx
                    .store
                    .read_version(id, pe.plan.version_base, &schema)
                    .map_err(TxnError::Storage)?;
                let branches = former
                    .and_then(|a| diff(&a, &copy.tree).ok())
                    .map(|d| d.changes().iter().map(|c| c.path.clone()).collect())
                    .unwrap_or_default();
                return Err(TxnError::TransactionConflict {
                    device: id.clone(),
                    base: pe.plan.version_base,
                    present: Some(copy.version),
                    branches,
                });
            }
            let target = if let Some(key) = ctx.master_key {
                Inventory::ssh_target_with(&eq, key)
                    .map_err(|e| TxnError::Device(Box::new(e)))?
            } else {
                Inventory::ssh_target(&eq).map_err(|e| TxnError::Device(Box::new(e)))?
            };
            ids.insert(id.clone());
            lines.push((pe.clone(), eq, target, copy, schema, settings));
        }
        let span_root = tracing::info_span!("transaction", transaction_id = %plan.id, fingerprint_plan = %plan.fingerprint);
        let _guard = ctx
            .locks
            .acquire(&ids, plan.id, ctx.settings.lock_timeout)
            .instrument(span_root.clone())
            .await?;
        // Recheck all versions and markers while the complete lock set is held.
        let open_transactions = multiple_unfinished_transactions(ctx.store)?;
        for (pe, _, _, copy, schema, settings) in &mut lines {
            let current = ctx
                .store
                .read_config(&pe.plan.device, schema)
                .map_err(TxnError::Storage)?
                .ok_or_else(|| TxnError::ExpiredPlan {
                    device: pe.plan.device.clone(),
                    base: pe.plan.version_base,
                    present: None,
                })?;
            if current.version != pe.plan.version_base {
                if let Some(returned) = self._returns.get(&pe.plan.device) {
                    let Some(verifier) = ctx.returned else {
                        return Err(TxnError::TransactionConflict {
                            device: pe.plan.device.clone(),
                            base: returned.base,
                            present: Some(current.version),
                            branches: Vec::new(),
                        });
                    };
                    let recalculated_items =
                        verifier.verify_freshness(std::slice::from_ref(returned))?;
                    let Some(recalculated) = recalculated_items.into_iter().next() else {
                        return Err(TxnError::TransactionConflict {
                            device: pe.plan.device.clone(),
                            base: returned.base,
                            present: Some(current.version),
                            branches: Vec::new(),
                        });
                    };
                    let mut new = crate::plan::prepare_plan(
                        &pe.plan.device,
                        ModificationTarget::Wanted(recalculated.target),
                        &ctx.inventory,
                        ctx.store,
                        schema,
                        settings,
                    )?;
                    new.id = plan.id;
                    pe.plan = new;
                    *copy = current;
                    if let Some(dans_plan) = plan
                        .devices
                        .iter_mut()
                        .find(|p| p.sequence.device == pe.sequence.device)
                    {
                        dans_plan.plan = pe.plan.clone();
                    }
                } else {
                    return Err(TxnError::TransactionConflict {
                        device: pe.plan.device.clone(),
                        base: pe.plan.version_base,
                        present: Some(current.version),
                        branches: Vec::new(),
                    });
                }
            }
            if let Some(t) = open_transactions
                .iter()
                .find(|t| t.device == pe.plan.device)
            {
                return Err(TxnError::UnfinishedTransaction {
                    device: pe.plan.device.clone(),
                    transaction: t.id,
                    commit: t.commit,
                });
            }
        }
        let mut markers_set = Vec::new();
        for (pe, _, _, _, _, _) in &lines {
            let msg = start_target_message(
                plan.id,
                &pe.plan.device,
                &pe.plan.fingerprint,
                &crate::application::fingerprint_local_configuration(
                    &pe.plan.desired,
                    pe.plan.defaults_mode,
                ),
            );
            if let Err(e) = ctx.store.validate_commit(NewCommit {
                author: options.author.clone(),
                message: msg,
                timestamp: ctx.clock.now(),
                changes: Vec::new(),
            }) {
                for deja_pose in markers_set {
                    let _ = mark_failure_unchanged(
                        ctx.store,
                        &options.author,
                        plan.id,
                        &deja_pose,
                        ctx.clock.now(),
                    );
                }
                return Err(TxnError::Storage(e));
            }
            markers_set.push(pe.plan.device.clone());
        }
        let mut guard_interruption = TransactionInterruptionGuard {
            id: plan.id,
            devices: lines.iter().map(|l| l.0.plan.device.clone()).collect(),
            active: true,
        };
        let waiting_confirmation = if let Some(timeout) = plan.confirmed {
            let now = ctx.clock.now();
            let until = Timestamp(
                now
                    .0
                    .saturating_add(timeout.as_millis().min(u64::MAX as u128) as u64),
            );
            let mut devices: Vec<_> = lines
                .iter()
                .map(|line| line.0.plan.device.clone())
                .collect();
            devices.sort();
            let brand = MarkWait {
                id: plan.id,
                until,
                token: plan.token.clone(),
                devices,
                message: options.message.clone(),
            };
            ctx.store
                .validate_commit(NewCommit {
                    author: options.author.clone(),
                    message: wait_message(&brand),
                    timestamp: now,
                    changes: Vec::new(),
                })
                .map_err(TxnError::Storage)?;
            Some((until, plan.token.clone()))
        } else {
            None
        };
        let mut prepared_list: Vec<DevicePrepare<C::Session>> = Vec::new();
        let mut abandon_failures = BTreeSet::new();
        let sync_control = Arc::new(
            crate::application::TransactionSyncControl::with_parallelism(
                lines.len(),
                ctx.settings.parallelism,
            ),
        );
        let tasks = join_everything(
            lines
                .iter()
                .map(|(pe, eq, target, copy, schema, settings)| {
                  let parent = span_root.clone();
                  let token = plan.token.clone();
                  let sync_control = Arc::clone(&sync_control);
                  async move {
                    let span = tracing::info_span!(parent: &parent, "equipement", transaction_id = %plan.id, device = %pe.plan.device);
                    let connection = tracing::info_span!(parent: &span, "connexion", transaction_id = %plan.id, device = %pe.plan.device);
                    let _lock = tracing::info_span!(parent: &span, "verrou", transaction_id = %plan.id, device = %pe.plan.device);
                    let send = tracing::info_span!(parent: &span, "envoi", transaction_id = %plan.id, device = %pe.plan.device);
                    let params = DeviceParameters {
                        device: eq,
                        target,
                        plan: &pe.plan,
                        sequence: &pe.sequence,
                        copy,
                        schema,
                        settings,
                        token: &token,
                        prepare_timeout: ctx.settings.prepare_timeout,
                        sync_control: Some(sync_control),
                    };
                    let future = prepare_device(ctx.connector, &params).instrument(send);
                    future.instrument(connection).instrument(span).await
                  }
                })
                .collect(),
        )
        .await;
        let mut cause: Option<TxnError> = None;
        for ((pe, eq, target, copy, schema, settings), outcome) in lines.iter().zip(tasks) {
            match outcome {
                Ok(ready) => {
                    prepared_list.push((
                        pe.clone(),
                        eq.clone(),
                        target.clone(),
                        copy.clone(),
                        schema.clone(),
                        settings.clone(),
                        ready,
                    ));
                }
                Err(e) => {
                    let crate::application::DeviceOperationFailure {
                        error,
                        state,
                        session,
                        sent: _,
                        cancelled_by_control,
                    } = *e;
                    if !cancelled_by_control && cause.is_none() {
                        cause = Some(error);
                    }
                    if let Some(session) = session {
                        let ready = DeviceReady {
                            device: pe.plan.device.clone(),
                            session,
                            state,
                            reread_entry: None,
                            sent: Vec::new(),
                            chronology: Vec::new(),
                        };
                        let params = DeviceParameters {
                            device: eq,
                            target,
                            plan: &pe.plan,
                            sequence: &pe.sequence,
                            copy,
                            schema,
                            settings,
                            token: &plan.token,
                            prepare_timeout: ctx.settings.prepare_timeout,
                            sync_control: None,
                        };
                        let modifying_start = state != crate::application::DeviceState::Intact;
                        if cancel_or_resume(ctx, ready, &params, ctx.settings.prepare_timeout)
                            .await
                            .is_err()
                            && modifying_start
                        {
                            abandon_failures.insert(pe.plan.device.clone());
                        }
                    }
                }
            }
        }
        if cause.is_none() {
            let decisions_simples = join_everything(
                prepared_list
                    .iter_mut()
                    .filter(|(pe, ..)| {
                        pe.sequence.mode == ModeProtection::CandidateSimple
                            || pe.sequence.mode == ModeProtection::RunningOnly
                    })
                    .map(|(pe, eq, target, copy, schema, settings, ready)| {
                        let token = plan.token.clone();
                        async move {
                            let params = DeviceParameters {
                                device: eq,
                                target,
                                plan: &pe.plan,
                                sequence: &pe.sequence,
                                copy,
                                schema,
                                settings,
                                token: &token,
                                prepare_timeout: ctx.settings.decision_step_timeout,
                                sync_control: None,
                            };
                            let mut outcome = confirm_device(ready, &params).await;
                            if outcome.is_err()
                                && let Ok(mut session) = ctx.connector.open(target, None).await
                            {
                                let cancelable = session.cancel_commit(Some(params.token)).await;
                                if cancelable.is_err()
                                    && let Ok(reread_entry) =
                                        crate::application::reread_device(&mut session, &params)
                                            .await
                                {
                                    let corresponds = nos_devices::drifts::compare(
                                        &pe.plan.desired,
                                        &reread_entry,
                                        pe.plan.defaults_mode,
                                    )
                                    .is_ok_and(|d| d.is_empty());
                                    if corresponds {
                                        ready.state = crate::application::DeviceState::Confirmed;
                                        ready.reread_entry = Some(reread_entry);
                                        outcome = Ok(());
                                    }
                                }
                                let _ = session.close().await;
                            }
                            (pe.plan.device.clone(), outcome)
                        }
                    })
                    .collect(),
            )
            .await;
            cause = decisions_simples
                .into_iter()
                .find_map(|(_, outcome)| outcome.err());
            if cause.is_none() && waiting_confirmation.is_none() {
                let confirmed_decisions = join_everything(
                    prepared_list
                        .iter_mut()
                        .filter(|(pe, ..)| {
                            matches!(pe.sequence.mode, ModeProtection::ConfirmedCandidate { .. })
                        })
                        .map(|(pe, eq, target, copy, schema, settings, ready)| {
                            let token = plan.token.clone();
                            async move {
                                let params = DeviceParameters {
                                    device: eq,
                                    target,
                                    plan: &pe.plan,
                                    sequence: &pe.sequence,
                                    copy,
                                    schema,
                                    settings,
                                    token: &token,
                                    prepare_timeout: ctx.settings.decision_step_timeout,
                                    sync_control: None,
                                };
                                let mut outcome = confirm_device(ready, &params).await;
                                if outcome.is_err()
                                    && matches!(
                                        pe.sequence.mode,
                                        ModeProtection::ConfirmedCandidate { with_persist: true }
                                    )
                                    && let Ok(mut session) =
                                        ctx.connector.open(target, None).await
                                {
                                    let cancellation =
                                        session.cancel_commit(Some(params.token)).await;
                                    if cancellation
                                        .as_ref()
                                        .is_err_and(|e| rpc_no_operation_pending(e.cause()))
                                        && let Ok(reread_entry) = crate::application::reread_device(
                                            &mut session,
                                            &params,
                                        )
                                        .await
                                    {
                                        let corresponds = nos_devices::drifts::compare(
                                            &pe.plan.desired,
                                            &reread_entry,
                                            pe.plan.defaults_mode,
                                        )
                                        .is_ok_and(|d| d.is_empty());
                                        if corresponds {
                                            ready.state =
                                                crate::application::DeviceState::Confirmed;
                                            ready.reread_entry = Some(reread_entry);
                                            outcome = Ok(());
                                        }
                                    }
                                    let _ = session.close().await;
                                }
                                (pe.plan.device.clone(), outcome)
                            }
                        })
                        .collect(),
                )
                .await;
                cause = confirmed_decisions
                    .into_iter()
                    .find_map(|(_, outcome)| outcome.err());
            }
        }
        if let Some(cause) = cause {
            for (pe, eq, target, copy, schema, settings, ready) in prepared_list {
                let params = DeviceParameters {
                    device: &eq,
                    target: &target,
                    plan: &pe.plan,
                    sequence: &pe.sequence,
                    copy: &copy,
                    schema: &schema,
                    settings: &settings,
                    token: &plan.token,
                    prepare_timeout: ctx.settings.prepare_timeout,
                    sync_control: None,
                };
                if cancel_or_resume(ctx, ready, &params, ctx.settings.prepare_timeout)
                    .await
                    .is_err()
                {
                    abandon_failures.insert(pe.plan.device.clone());
                }
            }
            for pe in plan.devices.iter().filter(|p| !p.plan.is_empty()) {
                let effect = if abandon_failures.contains(&pe.plan.device) {
                    match cause.effect_on_device() {
                        EffectOnDevice::Unchanged => EffectOnDevice::Uncertain,
                        effect => effect,
                    }
                } else {
                    EffectOnDevice::Unchanged
                };
                let _ = ctx.store.validate_commit(NewCommit {
                    author: options.author.clone(),
                    message: device_failure_message(plan.id, &pe.plan.device, effect),
                    timestamp: ctx.clock.now(),
                    changes: Vec::new(),
                });
            }
            if !abandon_failures.is_empty() {
                guard_interruption.active = false;
                return Err(TxnError::IncompleteAbandon {
                    transaction: plan.id,
                    devices: abandon_failures.into_iter().collect(),
                    cause: Box::new(cause),
                });
            }
            guard_interruption.active = false;
            return Err(cause);
        }
        if let Some((until, persist_id)) = waiting_confirmation {
            for (pe, _, _, _, _, _, mut ready) in prepared_list {
                // Le commit provisoire applique running, mais certains équipements laissent encore
                // candidate marqué comme modifié. Le vider avant fermeture permet à la reprise de
                // reprendre son verrou et d'annuler proprement la confirmation.
                let _ = ready.session.abandon().await;
                for step in &pe.sequence.end {
                    if let TransactionStep::Unlock(ds) = step {
                        let _ = ready.session.unlock(*ds).await;
                    }
                }
                let _ = ready.session.close().await;
            }
            span_root.in_scope(|| drop(_guard));
            guard_interruption.active = false;
            return Ok(TransactionReport {
                id: plan.id,
                outcome: TransactionResult::Waiting {
                    until,
                    persist_id,
                },
                devices: plan
                    .devices
                    .iter()
                    .map(|e| e.sequence.device.clone())
                    .collect(),
                sent: BTreeMap::new(),
                chronology: Chronology(Vec::new()),
                chronologies: BTreeMap::new(),
                warnings: Vec::new(),
            });
        }
        let mut changes = Vec::new();
        let mut sent = BTreeMap::new();
        for (pe, _, _, copy, _, _, ready) in &prepared_list {
            let reread_entry = ready
                .reread_entry
                .as_ref()
                .ok_or_else(|| TxnError::UnverifiedApplication {
                    device: pe.plan.device.clone(),
                    source: Box::new(nos_devices::errors::DeviceError::InventoryInvalid {
                        reason: "relecture absente".into(),
                    }),
                })?;
            let d = diff(&copy.tree, reread_entry).map_err(TxnError::Data)?;
            changes.push(DeviceChange::Config {
                device: pe.plan.device.clone(),
                base: Some(pe.plan.version_base),
                difference: d,
            });
            sent.insert(pe.plan.device.clone(), ready.sent.clone());
        }
        for (key, bytes) in &plan.annexes {
            changes.push(DeviceChange::Annex {
                key: key.clone(),
                bytes: bytes.clone(),
            });
        }
        let new_commit = NewCommit {
            author: options.author.clone(),
            message: crate::tracked::commit_message(&options.message, plan.id),
            timestamp: ctx.clock.now(),
            changes,
        };
        let commit = if let Some(audit) = ctx.audit {
            let event = commit_transaction_event(
                &options.author,
                new_commit.timestamp,
                plan.id,
                &plan.devices,
            )
            .map_err(|e| TxnError::Audit(Box::new(e)))?;
            audit
                .validate_commit_audited(new_commit, &[event])
                .map(|(n, _)| n)
                .map_err(|e| TxnError::Audit(Box::new(e)))
        } else {
            ctx.store
                .validate_commit(new_commit)
                .map_err(TxnError::Storage)
        };
        let version = match commit {
            Ok(v) => v,
            Err(TxnError::Storage(e)) => {
                let first = plan
                    .devices
                    .iter()
                    .find(|p| !p.plan.is_empty())
                    .map(|p| (p.plan.device.clone(), p.plan.version_base));
                let Some((device, base)) = first else {
                    return Err(TxnError::Storage(e));
                };
                let cause = if matches!(
                    &e,
                    nos_store::errors::StorageError::BaseObsolete { .. }
                        | nos_store::errors::StorageError::Data(_)
                        | nos_store::errors::StorageError::SchemaIncompatible { .. }
                ) {
                    TxnError::Storage(e)
                } else {
                    TxnError::UnrecordedCopy {
                        device,
                        base,
                        source: Box::new(e),
                    }
                };
                if !cause.copy_certainly_unchanged() {
                    for (_, _, _, _, _, _, ready) in prepared_list {
                        let _ = ready.session.close().await;
                    }
                    for pe in plan.devices.iter().filter(|p| !p.plan.is_empty()) {
                        let _ = ctx.store.validate_commit(NewCommit {
                            author: options.author.clone(),
                            message: device_failure_message(
                                plan.id,
                                &pe.plan.device,
                                EffectOnDevice::Modified,
                            ),
                            timestamp: ctx.clock.now(),
                            changes: Vec::new(),
                        });
                    }
                    guard_interruption.active = false;
                    return Err(cause);
                }
                let mut failed_items = BTreeSet::new();
                for (pe, eq, target, mut copy, schema, settings, ready) in prepared_list {
                    let reading_invalid = read_current_copy_or_keep(
                        ctx.store.read_config(&pe.plan.device, &schema),
                        &mut copy,
                    );
                    if reading_invalid {
                        failed_items.insert(pe.plan.device.clone());
                    }
                    let params = DeviceParameters {
                        device: &eq,
                        target: &target,
                        plan: &pe.plan,
                        sequence: &pe.sequence,
                        copy: &copy,
                        schema: &schema,
                        settings: &settings,
                        token: &plan.token,
                        prepare_timeout: ctx.settings.prepare_timeout,
                        sync_control: None,
                    };
                    if cancel_or_resume(ctx, ready, &params, ctx.settings.prepare_timeout)
                        .await
                        .is_err()
                    {
                        failed_items.insert(pe.plan.device.clone());
                    }
                }
                for pe in plan.devices.iter().filter(|p| !p.plan.is_empty()) {
                    let effect = if failed_items.contains(&pe.plan.device) {
                        match cause.effect_on_device() {
                            EffectOnDevice::Unchanged => EffectOnDevice::Uncertain,
                            effect => effect,
                        }
                    } else {
                        EffectOnDevice::Unchanged
                    };
                    let _ = ctx.store.validate_commit(NewCommit {
                        author: options.author.clone(),
                        message: device_failure_message(plan.id, &pe.plan.device, effect),
                        timestamp: ctx.clock.now(),
                        changes: Vec::new(),
                    });
                }
                if !failed_items.is_empty() {
                    guard_interruption.active = false;
                    return Err(TxnError::IncompleteAbandon {
                        transaction: plan.id,
                        devices: failed_items.into_iter().collect(),
                        cause: Box::new(cause),
                    });
                }
                guard_interruption.active = false;
                return Err(cause);
            }
            Err(e) => return Err(e),
        };
        for (pe, _, _, _, _, _, mut ready) in prepared_list {
            for step in &pe.sequence.end {
                if let TransactionStep::Unlock(ds) = step {
                    let _ = ready.session.unlock(*ds).await;
                }
            }
            let _ = ready.session.close().await;
        }
        let outcome = TransactionResult::WasApplied { version };
        span_root.in_scope(|| drop(_guard));
        guard_interruption.active = false;
        Ok(TransactionReport {
            id: plan.id,
            outcome,
            devices: plan
                .devices
                .iter()
                .map(|e| e.sequence.device.clone())
                .collect(),
            sent,
            chronology: Chronology(Vec::new()),
            chronologies: BTreeMap::new(),
            warnings: Vec::new(),
        })
    }
}

/// Nature d'une fin par équipement (formats J2, proposition § 5.2).
///
/// ```
/// use nos_txn::transaction::DeviceBrandKind;
///
/// assert_ne!(
///     DeviceBrandKind::Closure { reason: "annulée".to_owned() },
///     DeviceBrandKind::Failure { effect: "inchange".to_owned() }
/// );
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceBrandKind {
    /// `échec (effect <unchanged|uncertain|modified>)`.
    Failure {
        /// Étiquette de l'effet (`EffectOnDevice::label`).
        effect: String,
    },
    /// `clusterôture (<reason>)`.
    Closure {
        /// Raison, sur une ligne.
        reason: String,
    },
}

/// Une fin par équipement lue dans un message de commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceMark {
    /// Transaction.
    pub id: IdTransaction,
    /// Équipement.
    pub device: DeviceId,
    /// Échec ou clôture.
    pub kind: DeviceBrandKind,
}

/// `transaction <id> : équipement <eq> : échec (effect <étiquette>)` (une ligne). `parse_message` de
/// J1 ne le reconnaît pas.
///
/// ```no_run
/// # fn exemple(id: nos_txn::tracked::IdTransaction, r1: &nos_store::engine::DeviceId) {
/// let m = nos_txn::transaction::device_failure_message(id, r1, nos_txn::errors::EffectOnDevice::Unchanged);
/// assert!(m.ends_with(" : échec (effet inchange)"));
/// # }
/// ```
pub fn device_failure_message(
    id: IdTransaction,
    device: &DeviceId,
    effect: EffectOnDevice,
) -> String {
    format!(
        "transaction {id} : équipement {device} : échec (effet {})",
        effect.label()
    )
}

/// `transaction <id> : équipement <eq> : clusterôture (<reason>)` (une ligne ; les sauts de ligne de
/// `reason` deviennent des espaces).
///
/// ```no_run
/// # fn exemple(id: nos_txn::tracked::IdTransaction, r1: &nos_store::engine::DeviceId) {
/// let m = nos_txn::transaction::closure_device_message(id, r1, "annulée");
/// assert!(m.ends_with(" : clôture (annulée)"));
/// # }
/// ```
pub fn closure_device_message(
    id: IdTransaction,
    device: &DeviceId,
    reason: &str,
) -> String {
    format!(
        "transaction {id} : équipement {device} : clôture ({})",
        reason.replace(['\n', '\r'], " ")
    )
}

/// Relit l'un des deux formats ci-dessus dans la **dernière ligne** d'un message (comme
/// `parse_message`) ; `None` pour tout autre texte, sans jamais paniquer.
///
/// ```no_run
/// assert!(nos_txn::transaction::parse_device_message("transaction 0000000000000001").is_none());
/// ```
pub fn parse_device_message(message: &str) -> Option<DeviceMark> {
    let line = message.trim_end_matches(['\n', '\r']).rsplit('\n').next()?;
    let (prefix, rest) = line.split_once(" : équipement ")?;
    let id = prefix.strip_prefix("transaction ")?.parse().ok()?;
    let (eq, kind) = rest.split_once(" : ")?;
    let device = DeviceId::new(eq).ok()?;
    let kind = if let Some(s) = kind
        .strip_prefix("échec (effet ")
        .and_then(|s| s.strip_suffix(')'))
    {
        DeviceBrandKind::Failure {
            effect: s.to_owned(),
        }
    } else {
        let s = kind
            .strip_prefix("clôture (")
            .and_then(|s| s.strip_suffix(')'))?;
        DeviceBrandKind::Closure {
            reason: s.to_owned(),
        }
    };
    Some(DeviceMark {
        id,
        device,
        kind,
    })
}

/// Toutes les lignes de vie à résoudre, **par couple (transaction, équipement)**, du plus récent au
/// plus ancien (`Store::log`). Contrairement à `unfinished_transactions` de J1 (qui ne voit que
/// le début le plus récent d'un identifiant), celle-ci rend **chaque** équipement d'une transaction à
/// plusieurs équipements. Règles : proposition §5.2. Une transaction `Waiting` est rendue
/// (état `Opened`) : elle bloque ses équipements ; `confirmations_state` la distingue.
///
/// # Erreurs
///
/// [`TxnError::Storage`] (lecture du journal).
///
/// ```no_run
/// # fn exemple(m: &nos_store::engine::Store) -> Result<(), nos_txn::errors::TxnError> {
/// for t in nos_txn::transaction::multiple_unfinished_transactions(m)? {
///     println!("{} sur {} : {:?}", t.id, t.device, t.state);
/// }
/// # Ok(()) }
/// ```
pub fn multiple_unfinished_transactions(
    store: &Store,
) -> Result<Vec<UnfinishedTransaction>, TxnError> {
    let lines = store
        .log(&LogFilter::default())
        .map_err(TxnError::Storage)?;
    let mut resolved_items = std::collections::BTreeSet::new();
    let mut terminated_items = std::collections::BTreeSet::new();
    let mut effects_transaction = BTreeMap::new();
    let mut effects: BTreeMap<(IdTransaction, DeviceId), String> = BTreeMap::new();
    let mut starts: BTreeMap<(IdTransaction, DeviceId), UnfinishedTransaction> = BTreeMap::new();
    for c in &lines {
        if let Some(m) = parse_message(&c.message) {
            match m.kind {
                BrandKind::Success | BrandKind::Closure { .. } => {
                    terminated_items.insert(m.id);
                }
                BrandKind::Failure { effect } => {
                    // J1 writes a transaction-wide ending; apply it to every matching open start.
                    if effect == "inchange" {
                        terminated_items.insert(m.id);
                        for key in starts.keys() {
                            if key.0 == m.id {
                                resolved_items.insert(key.clone());
                            }
                        }
                    } else {
                        effects_transaction.insert(m.id, effect.clone());
                        for key in starts.keys() {
                            if key.0 == m.id {
                                effects.insert(key.clone(), effect.clone());
                            }
                        }
                    }
                }
                BrandKind::Begin {
                    device,
                    fingerprint,
                } => {
                    if let Ok(eq) = DeviceId::new(&device) {
                        let key = (m.id, eq.clone());
                        if !resolved_items.contains(&key) {
                            let fingerprint = fingerprint
                                .parse()
                                .unwrap_or(PlanFingerprint::from_bytes([0; 32]));
                            let mut start = UnfinishedTransaction {
                                id: m.id,
                                device: eq,
                                fingerprint,
                                commit: c.number_value,
                                author: c.author.clone(),
                                timestamp: c.timestamp,
                                state: TransactionState::Opened,
                            };
                            if let Some(effect) = effects_transaction.get(&m.id) {
                                start.state = if effect == "modifie" {
                                    TransactionState::ModifiedFailure
                                } else {
                                    TransactionState::UncertainFailure
                                };
                            }
                            starts.entry(key.clone()).or_insert(start);
                        }
                    }
                }
            }
        }
        if let Some(m) = parse_device_message(&c.message) {
            let key = (m.id, m.device);
            match m.kind {
                DeviceBrandKind::Failure { effect } if effect != "inchange" => {
                    effects.insert(key, effect);
                }
                _ => {
                    resolved_items.insert(key);
                }
            }
        }
    }
    let mut out = Vec::new();
    for (key, mut start) in starts {
        if !terminated_items.contains(&key.0) && !resolved_items.contains(&key) {
            if effects.get(&key).is_some_and(|e| e == "modifie") {
                start.state = TransactionState::ModifiedFailure;
            } else if effects.get(&key).is_some_and(|e| e == "incertain") {
                start.state = TransactionState::UncertainFailure;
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
/// use nos_txn::transaction::IssueResumption;
///
/// assert_ne!(IssueResumption::AlreadyCopied, IssueResumption::Restored);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssueResumption {
    /// `running` était déjà égal à la copie (retour automatique fait, ou rien d'appliqué).
    AlreadyCopied,
    /// `cancel-commit` avec `persist-id` a ramené l'équipement à la copie (vérifié par relecture).
    WasCancelled,
    /// `running` différait de la copie : plan inverse envoyé (`restore_copy`), vérifié.
    Restored,
    /// Équipement injoignable ou refus : il reste « à résoudre ».
    ToResolve,
}

/// Résultat de la reprise d'une transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransactionResumption {
    /// Transaction.
    pub id: IdTransaction,
    /// Issue par équipement, triée par nom.
    pub devices: Vec<(DeviceId, IssueResumption)>,
    /// Raison écrite dans les clôtures (`resumption : returned à current copy` ou `expirée`).
    pub reason: String,
    /// Commits de clôture écrits (un par équipement résolu).
    pub closures: Vec<CommitNumber>,
}

/// Rapport de [`resume_transactions`].
#[derive(Debug, Clone, Default)]
pub struct ResumptionReport {
    /// Transactions traitées, de la plus récente à la plus ancienne.
    pub transactions: Vec<TransactionResumption>,
    /// Transactions en attente dont l'échéance n'est pas passée : **non reprises**.
    pub waiting: Vec<IdTransaction>,
    /// Équipements dont la reprise a **refusé d'écraser** un changement manuel : transaction, équipement et
    /// différence (copie → relecture).
    pub manual_changes: Vec<(IdTransaction, DeviceId, nos_data::diff::Difference)>,
}

/// Mode de protection d'un équipement d'après ses capacités mémorisées (`Device::capabilities`) et ses
/// réglages : `ConfirmedCandidate { with_persist: true }` si `candidate` et `confirmed-commit:1.1` ;
/// `{ with_persist: false }` si `candidate` et `confirmed-commit:1.0` seul ; `CandidateSimple` si
/// `candidate` sans commit confirmé ; sinon `RunningOnly`. Sert à `schedule`, à l'abandon et à la reprise
/// (jamais de `cancel-commit` vers un équipement sans `1.1`).
///
/// ```no_run
/// # fn exemple(e: &nos_devices::inventory::Device, r: &nos_connect::profile::EffectiveSettings) {
/// let _mode = nos_txn::transaction::mode_protection(e, r);
/// # }
/// ```
pub fn mode_protection(device: &Device, settings: &EffectiveSettings) -> ModeProtection {
    if settings.target == IdDatastore::Running
        || !device
            .capabilities
            .iter()
            .any(|c| c.starts_with("urn:ietf:params:netconf:capability:candidate:"))
    {
        return ModeProtection::RunningOnly;
    }
    let cc11 = device
        .capabilities
        .iter()
        .any(|c| c.starts_with("urn:ietf:params:netconf:capability:confirmed-commit:1.1"));
    let cc10 = device
        .capabilities
        .iter()
        .any(|c| c.starts_with("urn:ietf:params:netconf:capability:confirmed-commit:1.0"));
    if cc11 || cc10 {
        ModeProtection::ConfirmedCandidate { with_persist: cc11 }
    } else {
        ModeProtection::CandidateSimple
    }
}

/// Message du commit de **début** de J2 : une première ligne `target <64 hex>` (hachage de la config
/// voulue de l'équipement, voir `confirmed::empreinte_configuration`) puis, en **dernière** ligne, le
/// marqueur de début de J1 (`start_message`), que `parse_message` de J1 lit inchangé. Aucun commit de
/// plus.
///
/// ```no_run
/// # fn exemple(id: nos_txn::tracked::IdTransaction, e: &nos_store::engine::DeviceId, p: &nos_txn::plan::PlanFingerprint, c: &nos_txn::plan::PlanFingerprint) {
/// let m = nos_txn::transaction::start_target_message(id, e, p, c);
/// assert!(m.starts_with("cible "));
/// # }
/// ```
pub fn start_target_message(
    id: IdTransaction,
    device: &DeviceId,
    fingerprint_plan: &PlanFingerprint,
    target: &PlanFingerprint,
) -> String {
    format!(
        "cible {target}\n{}",
        start_message(id, device, fingerprint_plan)
    )
}

/// Relit le hachage `target` de la première ligne d'un message de début de J2 ; `None` pour un message de
/// début de J1 (sans cette ligne) ou tout autre texte.
///
/// ```no_run
/// assert!(nos_txn::transaction::message_target("transaction 0000000000000001").is_none());
/// ```
pub fn message_target(message: &str) -> Option<PlanFingerprint> {
    message.lines().next()?.strip_prefix("cible ")?.parse().ok()
}

/// Reprend les transactions interrompues ou expirées : **toujours revenir à la copie, jamais finir**
/// (proposition §5). Lit le journal une fois (`multiple_unfinished_transactions` et
/// `confirmations_state`), laisse intactes les attentes non échues, et pour chaque équipement de
/// chaque autre transaction à résoudre : verrou fin, connexion, `cancel-commit` avec `persist-id =
/// nos-<id>` (« none_one opération en waiting » ignoré), `discard-changes`, relecture, restauration si
/// `running` ≠ copie, `unlock`, puis clôture par équipement. Idempotente : sans transaction à
/// reprendre, aucun message, aucun commit.
///
/// **Changement manuel** : si, après `cancel-commit` (ou le retour automatique), la config relue diffère
/// de la copie **et** n'est pas la cible de la transaction (hachage `target` du marqueur de début), la
/// reprise **refuse de l'écraser** : l'équipement reste `ToResolve` et figure dans
/// `ResumptionReport::manual_changes` avec sa différence, sauf si `overwrite` est vrai (`--overwrite`) :
/// alors retour à la copie.
///
/// # Erreurs
///
/// [`TxnError::Storage`] ; un équipement injoignable ou à changement manuel n'est **pas** une erreur
/// (issue `ToResolve`).
///
/// ```no_run
/// # async fn exemple<C: nos_connect::netconf_client::Connector>(ctx: &nos_txn::transaction::TransactionContext<'_, C>) -> Result<(), nos_txn::errors::TxnError> {
/// let report = nos_txn::transaction::resume_transactions(ctx, "alice", false).await?;
/// println!("{} transaction(s) reprise(s)", report.transactions.len());
/// # Ok(()) }
/// ```
pub async fn resume_transactions<C: Connector>(
    ctx: &TransactionContext<'_, C>,
    author: &str,
    overwrite: bool,
) -> Result<ResumptionReport, TxnError> {
    use crate::application::ResumptionParameters;
    use nos_store::engine::NewCommit;
    let confirmation_states =
        crate::confirmed::confirmations_state(ctx.store, ctx.clock.now())?;
    let opened_items = multiple_unfinished_transactions(ctx.store)?;
    if opened_items.is_empty() {
        return Ok(ResumptionReport {
            waiting: confirmation_states
                .into_iter()
                .filter(|state| state.state == crate::confirmed::ConfirmationState::Waiting)
                .map(|state| state.brand.id)
                .collect(),
            ..ResumptionReport::default()
        });
    }
    let log = ctx
        .store
        .log(&LogFilter::default())
        .map_err(TxnError::Storage)?;
    let mut groups: BTreeMap<IdTransaction, Vec<UnfinishedTransaction>> = BTreeMap::new();
    for t in opened_items {
        groups.entry(t.id).or_default().push(t);
    }
    let mut report = ResumptionReport::default();
    for (id, targets) in groups.into_iter().rev() {
        if confirmation_states.iter().any(|state| {
            state.brand.id == id && state.state == crate::confirmed::ConfirmationState::Waiting
        }) {
            report.waiting.push(id);
            continue;
        }
        let mut results = Vec::new();
        let mut closures = Vec::new();
        let mut reason = if confirmation_states.iter().any(|state| {
            state.brand.id == id && state.state == crate::confirmed::ConfirmationState::Expired
        }) {
            "expirée".to_owned()
        } else {
            "reprise : retour à la copie".to_owned()
        };
        for t in targets {
            let eq = match ctx
                .inventory
                .obtain(&t.device)
                .map_err(|e| TxnError::Device(Box::new(e)))?
            {
                Some(e) => e,
                None => {
                    results.push((t.device, IssueResumption::ToResolve));
                    continue;
                }
            };
            let schema = match ctx.provider.schema(&eq) {
                Ok(s) => s,
                Err(_) => {
                    results.push((t.device, IssueResumption::ToResolve));
                    continue;
                }
            };
            let settings = match ctx.provider.settings(&eq) {
                Ok(r) => r,
                Err(_) => {
                    results.push((t.device, IssueResumption::ToResolve));
                    continue;
                }
            };
            let copy = match ctx
                .store
                .read_config(&t.device, &schema)
                .map_err(TxnError::Storage)?
            {
                Some(c) => c,
                None => {
                    results.push((t.device, IssueResumption::ToResolve));
                    continue;
                }
            };
            let mode = mode_protection(&eq, &settings);
            let target_hash = log
                .iter()
                .find(|c| {
                    message_target(&c.message).is_some()
                        && parse_message(&c.message).is_some_and(|m| {
                            m.id == id
                                && matches!(
                                    m.kind,
                                    BrandKind::Begin { ref device, .. }
                                        if device == t.device.as_str()
                                )
                        })
                })
                .and_then(|c| message_target(&c.message));
            let mut keys = std::collections::BTreeSet::new();
            keys.insert(t.device.clone());
            let _guard = match ctx
                .locks
                .acquire(&keys, id, ctx.settings.lock_timeout)
                .await
            {
                Ok(g) => g,
                Err(_) => {
                    results.push((t.device, IssueResumption::ToResolve));
                    continue;
                }
            };
            let target = nos_devices::inventory::Inventory::ssh_target(&eq)
                .map_err(|e| TxnError::Device(Box::new(e)))?;
            let token = token_resumption(&confirmation_states, id);
            let pr = ResumptionParameters {
                device: &eq,
                target: &target,
                copy: &copy,
                schema: &schema,
                settings: &settings,
                token: &token,
                mode,
                hash_target: target_hash,
                overwrite,
                timeout: ctx.settings.prepare_timeout,
            };
            if !matches!(mode, ModeProtection::RunningOnly)
                && !crate::confirmed::clear_candidate(ctx, &eq).await
            {
                results.push((t.device, IssueResumption::ToResolve));
                continue;
            }
            match crate::application::return_to_copy(ctx.connector, &pr).await {
                Ok(crate::application::IssueDevice::AlreadyCopied) => {
                    let no = ctx
                        .store
                        .validate_commit(NewCommit {
                            author: author.to_owned(),
                            message: closure_device_message(id, &t.device, &reason),
                            timestamp: ctx.clock.now(),
                            changes: Vec::new(),
                        })
                        .map_err(TxnError::Storage)?;
                    closures.push(no);
                    results.push((t.device, IssueResumption::AlreadyCopied));
                }
                Ok(crate::application::IssueDevice::WasCancelled) => {
                    let no = ctx
                        .store
                        .validate_commit(NewCommit {
                            author: author.to_owned(),
                            message: closure_device_message(id, &t.device, &reason),
                            timestamp: ctx.clock.now(),
                            changes: Vec::new(),
                        })
                        .map_err(TxnError::Storage)?;
                    closures.push(no);
                    results.push((t.device, IssueResumption::WasCancelled));
                }
                Ok(_) => {
                    let no = ctx
                        .store
                        .validate_commit(NewCommit {
                            author: author.to_owned(),
                            message: closure_device_message(id, &t.device, &reason),
                            timestamp: ctx.clock.now(),
                            changes: Vec::new(),
                        })
                        .map_err(TxnError::Storage)?;
                    closures.push(no);
                    results.push((t.device, IssueResumption::Restored));
                }
                Err(TxnError::ManualChangeDetected {
                    device,
                    difference,
                }) => {
                    reason = "changement manuel détecté".to_owned();
                    report
                        .manual_changes
                        .push((id, device.clone(), difference));
                    results.push((device, IssueResumption::ToResolve));
                }
                Err(_) => results.push((t.device, IssueResumption::ToResolve)),
            }
        }
        results.sort_by(|a, b| a.0.cmp(&b.0));
        report.transactions.push(TransactionResumption {
            id,
            devices: results,
            reason,
            closures,
        });
    }
    Ok(report)
}

fn token_resumption(states: &[crate::confirmed::ConfirmationInProgress], id: IdTransaction) -> String {
    states
        .iter()
        .find(|state| state.brand.id == id)
        .map(|state| state.brand.token.clone())
        .unwrap_or_else(|| format!("nos-{id}"))
}

#[cfg(test)]
mod tests_resumption_wp217 {
    use super::*;

    // exigence: RFC6241-8.4.4.1-MUST-2
    #[test]
    fn resumption_keeps_persist_token_of_marker() {
        let id = IdTransaction::from_value(217);
        let confirmation = crate::confirmed::ConfirmationInProgress {
            brand: crate::confirmed::MarkWait {
                id,
                until: Timestamp(1),
                token: "mon-jeton-x".to_owned(),
                devices: vec![DeviceId::new("r1").expect("id valide")],
                message: String::new(),
            },
            author: "alice".to_owned(),
            commit: CommitNumber(1),
            state: crate::confirmed::ConfirmationState::Expired,
        };

        assert_eq!(token_resumption(&[confirmation], id), "mon-jeton-x");
        assert_eq!(token_resumption(&[], id), format!("nos-{id}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_connect::errors::ConnectionError;
    use nos_connect::profile::EffectiveSettings;
    use nos_store::engine::NewCommit;
    use nos_yang::context::{ContextBuilder, FormatSource};

    // exigence: NSO-TXN-CONFIRME-05
    #[test]
    fn settings_accept_minima_and_refuse_lock_above_maximum() {
        let minimums = TransactionSettings {
            prepare_timeout: Duration::from_millis(1),
            decision_timeout: Duration::from_millis(3),
            lock_timeout: Some(Duration::from_millis(1)),
            parallelism: 1,
            confirmation_timeout: Duration::from_secs(1),
            decision_step_timeout: Duration::from_millis(1),
        };
        assert!(minimums.verify().is_ok());

        let lock_too_long = TransactionSettings {
            lock_timeout: Some(Duration::from_secs(24 * 60 * 60 + 1)),
            ..TransactionSettings::default()
        };
        assert!(matches!(
            lock_too_long.verify(),
            Err(TxnError::InvalidSettings { field, .. }) if field == "delai_verrou"
        ));
    }

    // exigence: NSO-TXN-CONFIRME-02, NSO-TXN-ATOMIQUE-01
    #[test]
    fn catch_up_confirmation_recognizes_only_rpc_no_wait() {
        use nos_connect::errors::{RpcError, RpcLabel, RpcSeverity, RpcErrorType};
        let rpc = |message: &str| ConnectionError::Rpc {
            device: "r1".into(),
            errors: vec![RpcError {
                error_type: RpcErrorType::Application,
                label: RpcLabel::OperationFailed,
                severity: RpcSeverity::Error,
                label_app: None,
                path: None,
                message: Some(message.into()),
                info: Vec::new(),
            }],
        };
        assert!(rpc_no_operation_pending(&rpc(
            "aucune opération en attente"
        )));
        assert!(!rpc_no_operation_pending(&rpc("permission denied")));
        assert!(!rpc_no_operation_pending(
            &ConnectionError::ClosedSession
        ));
    }

    // exigence: NSO-TXN-ATOMIQUE-01
    #[test]
    fn next_marker_failure_closes_already_written_markers() {
        let store = Store::in_memory().unwrap();
        let id = IdTransaction::from_value(219);
        let device = DeviceId::new("r1").unwrap();
        let plan = PlanFingerprint::from_bytes([1; 32]);
        let target = PlanFingerprint::from_bytes([2; 32]);
        store
            .validate_commit(NewCommit {
                author: "alice".into(),
                message: start_target_message(id, &device, &plan, &target),
                timestamp: nos_store::engine::Timestamp(1),
                changes: Vec::new(),
            })
            .unwrap();
        mark_failure_unchanged(
            &store,
            "alice",
            id,
            &device,
            nos_store::engine::Timestamp(2),
        )
        .unwrap();
        assert!(
            multiple_unfinished_transactions(&store)
                .unwrap()
                .is_empty()
        );
    }

    // exigence: NSO-TXN-ATOMIQUE-01
    #[test]
    fn reread_failure_preserves_copy_and_signals_device() {
        let schema = Arc::new(ContextBuilder::new().compile().unwrap());
        let mut copy_to = nos_store::engine::ConfigStored {
            tree: nos_data::tree::DataTree::new(schema.clone()),
            version: nos_store::engine::CommitNumber(7),
            fingerprint_schema: schema.fingerprint(),
        };
        let outcome = read_current_copy_or_keep(
            Err(nos_store::errors::StorageError::Io {
                path: std::path::PathBuf::from("store"),
                message: "lecture impossible".into(),
            }),
            &mut copy_to,
        );
        assert!(outcome);
        assert_eq!(copy_to.version, nos_store::engine::CommitNumber(7));
    }

    struct TestProvider {
        schema: Arc<nos_yang::context::YangContext>,
    }

    impl DeviceProvider for TestProvider {
        fn schema(
            &self,
            _device: &nos_devices::inventory::Device,
        ) -> Result<Arc<nos_yang::context::YangContext>, TxnError> {
            Ok(Arc::clone(&self.schema))
        }

        fn settings(
            &self,
            _device: &nos_devices::inventory::Device,
        ) -> Result<EffectiveSettings, TxnError> {
            Ok(EffectiveSettings {
                target: IdDatastore::Running,
                acquire_lock: false,
                validate: false,
                deletion: nos_data::merge::Deletion::Delete,
                default_operation: nos_data::merge::DefaultOperation::Merge,
                defaults_mode: nos_data::defaults::DefaultMode::Explicit,
                read_filters: vec![],
            })
        }
    }

    // exigence: BRIEF-TEST-1
    // (le test vérifie le stockage de la cible de retour ; aucune exigence NSO-TXN-ROLLBACK précise ne le prouve)
    #[test]
    fn modify_rollback_preserves_device_base_and_target() {
        let schema = Arc::new(ContextBuilder::new().compile().unwrap());
        let device = DeviceId::new("retour").unwrap();
        let target = nos_data::tree::DataTree::new(schema);
        let mut transaction = Transaction::new_value();
        transaction
            .modify_rollback(ReturnTarget {
                device: device.clone(),
                target: target.clone(),
                base: CommitNumber(8),
            })
            .unwrap();
        assert_eq!(transaction._returns[&device].base, CommitNumber(8));
        assert_eq!(transaction._returns[&device].target, target);
    }

    // exigence: NSO-TXN-ATOMIQUE-09
    #[test]
    fn resumption_keeps_pending_confirmations_and_signals_absent_devices() {
        let schema = Arc::new(ContextBuilder::new().compile().unwrap());
        let store = Store::in_memory().unwrap();
        let profile = nos_connect::profile::DeviceProfile::from_yaml(
            "name: profil-reprise\nbrand: test\nmodel: test\nfamily: test\n\
             support_level: simulateur\nrecognition: [\"urn:ietf:params:netconf:base:1.0\"]\n\
             modules: {source: get-schema, departure: [test]}\ntarget_datastore: running\n\
             acquire_lock: false\nvalidate_before_commit: false\nread_filters: [\"<config/>\"]\n\
             timeouts: {connection_s: 1, response_s: 1}\n",
        )
        .unwrap();
        let connector = nos_connect::netconf_client::NetconfConnector::per_profile(profile);
        let provider = TestProvider {
            schema: Arc::clone(&schema),
        };
        let locks = crate::locks::LockManager::new();
        let clock = SystemClock;
        let ctx =
            TransactionContext::new(&store, &connector, &locks, &provider, &clock);

        let id_wait = IdTransaction::from_value(701);
        let dev_wait = DeviceId::new("attente-absent").unwrap();
        let fingerprint = PlanFingerprint::from_bytes([1; 32]);
        let target = PlanFingerprint::from_bytes([2; 32]);
        store
            .validate_commit(NewCommit {
                author: "alice".into(),
                message: start_target_message(id_wait, &dev_wait, &fingerprint, &target),
                timestamp: Timestamp(1),
                changes: Vec::new(),
            })
            .unwrap();
        store
            .validate_commit(NewCommit {
                author: "alice".into(),
                message: crate::confirmed::wait_message(&crate::confirmed::MarkWait {
                    id: id_wait,
                    until: Timestamp(u64::MAX),
                    token: "persist-701".into(),
                    devices: vec![dev_wait],
                    message: "confirmation en attente".into(),
                }),
                timestamp: Timestamp(2),
                changes: Vec::new(),
            })
            .unwrap();

        let id_absent = IdTransaction::from_value(702);
        let dev_absent = DeviceId::new("equipement-absent").unwrap();
        store
            .validate_commit(NewCommit {
                author: "alice".into(),
                message: start_target_message(id_absent, &dev_absent, &fingerprint, &target),
                timestamp: Timestamp(3),
                changes: Vec::new(),
            })
            .unwrap();

        let dev_without_copy = DeviceId::new("reprise-sans-copie").unwrap();
        let record_without_copy = nos_devices::inventory::Device::new(
            dev_without_copy.as_str(),
            "127.0.0.3",
            "profil-reprise",
            nos_devices::inventory::CredentialsSource::Environment {
                user: "REPRISE_USER".into(),
                password: "REPRISE_PASSWORD".into(),
            },
            "SHA256:test",
        )
        .unwrap();
        nos_devices::inventory::Inventory::on(&store)
            .add(
                record_without_copy,
                &["profil-reprise".into()],
                "alice",
                Timestamp(4),
            )
            .unwrap();
        let id_without_copy = IdTransaction::from_value(703);
        store
            .validate_commit(NewCommit {
                author: "alice".into(),
                message: start_target_message(id_without_copy, &dev_without_copy, &fingerprint, &target),
                timestamp: Timestamp(5),
                changes: Vec::new(),
            })
            .unwrap();

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let report = runtime
            .block_on(resume_transactions(&ctx, "alice", false))
            .unwrap();
        assert_eq!(report.waiting, vec![id_wait]);
        assert_eq!(report.transactions.len(), 2);
        assert_eq!(report.transactions[0].id, id_without_copy);
        assert!(matches!(
            report.transactions[0].devices[0].1,
            IssueResumption::ToResolve
        ));
        assert_eq!(report.transactions[1].id, id_absent);
        assert!(matches!(
            report.transactions[1].devices[0].1,
            IssueResumption::ToResolve
        ));
    }

    // exigence: NSO-TXN-ATOMIQUE-06
    #[test]
    fn effect_after_failure_distinguishes_running_and_steps_without_effect() {
        let rpc = ConnectionError::Rpc {
            device: "r1".into(),
            errors: vec![nos_connect::errors::RpcError {
                error_type: nos_connect::errors::RpcErrorType::Application,
                label: nos_connect::errors::RpcLabel::OperationFailed,
                severity: nos_connect::errors::RpcSeverity::Error,
                label_app: None,
                path: None,
                message: Some("refusé".into()),
                info: vec![],
            }],
        };
        let timeout = ConnectionError::TimeoutExceeded {
            operation: "edit-config".into(),
            duration: Duration::from_secs(1),
        };

        assert_eq!(
            TransactionStep::Edit(IdDatastore::Running).effect_after_failure(&rpc, true),
            EffectOnDevice::Unchanged
        );
        assert_eq!(
            TransactionStep::Edit(IdDatastore::Running).effect_after_failure(&rpc, false),
            EffectOnDevice::Uncertain
        );
        assert_eq!(
            TransactionStep::Edit(IdDatastore::Running).effect_after_failure(&timeout, true),
            EffectOnDevice::Uncertain
        );
        assert_eq!(
            TransactionStep::CheckSync.effect_after_failure(&timeout, false),
            EffectOnDevice::Unchanged
        );

        let settings = TransactionSettings {
            lock_timeout: Some(Duration::ZERO),
            ..TransactionSettings::default()
        };
        assert!(matches!(
            settings.verify(),
            Err(TxnError::InvalidSettings { field, .. }) if field == "delai_verrou"
        ));
        assert!(SystemClock.now().0 > 0);
    }

    // exigence: NSO-TXN-ATOMIQUE-01
    #[test]
    fn displays_targets_steps_and_report_do_not_disclose_configuration() {
        let device = DeviceId::new("routeur-test").unwrap();
        let schema = Arc::new(
            nos_yang::context::ContextBuilder::new()
                .compile()
                .unwrap(),
        );
        let difference =
            nos_data::diff::Difference::from_changes(schema.clone(), vec![]).unwrap();
        let target = ReturnTarget {
            device: device.clone(),
            target: nos_data::tree::DataTree::new(schema.clone()),
            base: CommitNumber(2),
        };
        assert!(format!("{target:?}").contains("noeuds"));
        assert!(
            TransactionStep::CommitConfirmed {
                timeout: Duration::from_secs(30),
                with_persist: true
            }
            .to_string()
            .contains("persist")
        );
        let displays = [
            (
                TransactionStep::LockAction(IdDatastore::Running),
                "lock running",
            ),
            (TransactionStep::CheckSync, "get-config running"),
            (
                TransactionStep::Edit(IdDatastore::Candidate),
                "edit-config candidate",
            ),
            (
                TransactionStep::Validate(IdDatastore::Candidate),
                "validate candidate",
            ),
            (TransactionStep::CommitSimple, "commit"),
            (
                TransactionStep::Confirm {
                    with_persist: false,
                },
                "commit",
            ),
            (
                TransactionStep::Cancel { with_persist: true },
                "persist-id",
            ),
            (
                TransactionStep::Cancel {
                    with_persist: false,
                },
                "fermer la session",
            ),
            (TransactionStep::Reread, "get-config running"),
            (
                TransactionStep::Unlock(IdDatastore::Running),
                "unlock running",
            ),
            (TransactionStep::Abandon, "discard-changes"),
            (TransactionStep::Restore, "plan inverse"),
        ];
        for (step, expected) in displays {
            assert!(step.to_string().contains(expected));
        }

        let plan = Plan {
            id: IdTransaction::from_value(1),
            device: device.clone(),
            version_base: CommitNumber(2),
            target: IdDatastore::Running,
            difference,
            desired: nos_data::tree::DataTree::new(schema.clone()),
            revision_sent: nos_data::merge::Edition::new_value(schema.clone()),
            load: vec![],
            steps: vec![],
            fingerprint: PlanFingerprint::from_bytes([3; 32]),
            default_operation: nos_data::merge::DefaultOperation::Merge,
            fingerprint_schema: schema.fingerprint(),
            defaults_mode: nos_data::defaults::DefaultMode::Explicit,
        };
        let device_plan = DevicePlan {
            plan,
            sequence: DeviceSequence {
                device: device.clone(),
                mode: ModeProtection::CandidateSimple,
                preparation: vec![],
                decision: vec![],
                end: vec![],
            },
        };
        assert!(format!("{device_plan:?}").contains("PlanEquipement"));
        assert!(device_plan.display().contains("étapes : aucune"));
        let plan_transaction = PlanTransaction {
            id: IdTransaction::from_value(1),
            devices: vec![device_plan],
            fingerprint: PlanFingerprint::from_bytes([3; 32]),
            confirmed: None,
            token: "nos-test".into(),
            decision_timeout: Duration::from_secs(60),
            annexes: BTreeMap::new(),
        };
        assert!(plan_transaction.is_empty());
        assert!(plan_transaction.plan_of(&device).is_some());
        assert!(
            plan_transaction
                .summary()
                .contains("routeur-test : aucun changement")
        );
        assert!(
            plan_transaction
                .display()
                .contains("transaction : 1 équipement(s)")
        );
        assert!(format!("{plan_transaction:?}").contains("devices: 1"));

        let report = TransactionReport {
            id: IdTransaction::from_value(1),
            outcome: TransactionResult::WasApplied {
                version: CommitNumber(4),
            },
            devices: vec![device],
            sent: BTreeMap::new(),
            chronology: Chronology::default(),
            chronologies: BTreeMap::new(),
            warnings: vec![],
        };
        let debug = format!("{report:?}");
        assert!(debug.contains("RapportTransaction"));
        assert!(!debug.contains("secret"));
    }

    // exigence: NSO-TXN-VALIDATION-01, RFC7950-8.3.3-MUST-1
    #[test]
    fn scheduling_does_not_reject_missing_optional_subcontainer() {
        use std::str::FromStr;

        let schema = Arc::new(
            ContextBuilder::new()
                .add_module_text(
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
                .compile()
                .unwrap(),
        );
        let tree_wanted = nos_data::codec_xml::decoder_xml(
            &schema,
            br#"<conf xmlns="urn:test-plan-fallback"><nom>routeur</nom></conf>"#,
            &nos_data::codec_xml::DecodingOptions::default(),
        )
        .unwrap();
        let device = DeviceId::from_str("routeur-fallback").unwrap();
        let record = nos_devices::inventory::Device::new(
            "routeur-fallback",
            "127.0.0.1",
            "profil-test",
            nos_devices::inventory::CredentialsSource::Environment {
                user: "TEST_USER".into(),
                password: "TEST_PASSWORD".into(),
            },
            "SHA256:test",
        )
        .unwrap();
        let store = Store::in_memory().unwrap();
        nos_devices::inventory::Inventory::on(&store)
            .add(record, &["profil-test".into()], "alice", Timestamp(1))
            .unwrap();
        store
            .validate_commit(NewCommit {
                author: "alice".into(),
                message: "initialisation de la copie".into(),
                timestamp: Timestamp(2),
                changes: vec![nos_store::engine::DeviceChange::Config {
                    device: device.clone(),
                    base: None,
                    difference: nos_data::diff::Difference::from_changes(
                        schema.clone(),
                        vec![],
                    )
                    .unwrap(),
                }],
            })
            .unwrap();

        let profile = nos_connect::profile::DeviceProfile::from_yaml(
            "name: profil-test\nbrand: test\nmodel: test\nfamily: test\n\
             support_level: simulateur\nrecognition: [\"urn:ietf:params:netconf:base:1.0\"]\n\
             modules: {source: get-schema, departure: [\"test-plan-fallback\"]}\n\
             target_datastore: candidate\nacquire_lock: true\nvalidate_before_commit: true\ndefaults_mode: trim\n\
             read_filters: [\"<conf xmlns=\\\"urn:test-plan-fallback\\\"/>\"]\n\
             timeouts: {connection_s: 1, response_s: 1}\n",
        )
        .unwrap();
        let connector = nos_connect::netconf_client::NetconfConnector::per_profile(profile);
        struct FallbackProvider {
            schema: Arc<nos_yang::context::YangContext>,
        }
        impl DeviceProvider for FallbackProvider {
            fn schema(
                &self,
                _device: &nos_devices::inventory::Device,
            ) -> Result<Arc<nos_yang::context::YangContext>, TxnError> {
                Ok(Arc::clone(&self.schema))
            }

            fn settings(
                &self,
                _device: &nos_devices::inventory::Device,
            ) -> Result<EffectiveSettings, TxnError> {
                Ok(EffectiveSettings {
                    target: IdDatastore::Candidate,
                    acquire_lock: true,
                    validate: true,
                    deletion: nos_data::merge::Deletion::Delete,
                    default_operation: nos_data::merge::DefaultOperation::Merge,
                    defaults_mode: nos_data::defaults::DefaultMode::Reduce,
                    read_filters: Vec::new(),
                })
            }
        }
        let provider = FallbackProvider {
            schema: schema.clone(),
        };
        let locks = crate::locks::LockManager::new();
        let clock = SystemClock;
        let ctx =
            TransactionContext::new(&store, &connector, &locks, &provider, &clock);
        let master_key = nos_devices::identifiers::MasterKey::from_bytes([7; 32]);
        let encrypted_context =
            TransactionContext::new(&store, &connector, &locks, &provider, &clock)
                .with_master_key(&master_key);
        assert!(encrypted_context.master_key.is_some());
        let mut transaction = Transaction::new_value();
        transaction
            .modify(device, ModificationTarget::Wanted(tree_wanted))
            .unwrap();
        let plan = transaction
            .schedule(&ctx, &OptionsTransaction::new_items("alice", "test"))
            .unwrap();

        assert_eq!(plan.devices.len(), 1);
        assert!(!plan.devices[0].plan.load.is_empty());
        assert!(
            plan.devices[0]
                .sequence
                .steps()
                .contains(&TransactionStep::CheckSync)
        );

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let mut different_device = plan.clone();
        different_device.devices[0].sequence.device =
            DeviceId::new("autre-routeur").unwrap();
        assert!(matches!(
            runtime.block_on(transaction.apply(
                &ctx,
                &different_device,
                &OptionsTransaction::new_items("alice", "")
            )),
            Err(TxnError::DifferentDevice { .. })
        ));

        let mut schema_different = plan.clone();
        schema_different.devices[0].plan.fingerprint_schema =
            nos_yang::context::SchemaFingerprint::from_bytes([0; 32]);
        assert!(matches!(
            runtime.block_on(transaction.apply(
                &ctx,
                &schema_different,
                &OptionsTransaction::new_items("alice", "")
            )),
            Err(TxnError::Data(
                nos_data::errors::DataError::SchemaDifferent { .. }
            ))
        ));

        let id_absent = DeviceId::new("absent-inventaire").unwrap();
        let mut transaction_absent = Transaction::new_value();
        transaction_absent._modifications.insert(
            id_absent.clone(),
            ModificationTarget::Wanted(plan.devices[0].plan.desired.clone()),
        );
        let mut plan_absent = plan.clone();
        plan_absent.id = transaction_absent.id;
        plan_absent.devices[0].plan.device = id_absent.clone();
        plan_absent.devices[0].sequence.device = id_absent;
        assert!(matches!(
            runtime.block_on(transaction_absent.apply(
                &ctx,
                &plan_absent,
                &OptionsTransaction::new_items("alice", "")
            )),
            Err(TxnError::UnknownDevice { .. })
        ));

        let id_without_copy = DeviceId::from_str("routeur-sans-copie").unwrap();
        let record_without_copy = nos_devices::inventory::Device::new(
            "routeur-sans-copie",
            "127.0.0.2",
            "profil-test",
            nos_devices::inventory::CredentialsSource::Environment {
                user: "TEST_USER".into(),
                password: "TEST_PASSWORD".into(),
            },
            "SHA256:test",
        )
        .unwrap();
        nos_devices::inventory::Inventory::on(&store)
            .add(
                record_without_copy,
                &["profil-test".into()],
                "alice",
                Timestamp(3),
            )
            .unwrap();
        let mut transaction_without_copy = Transaction::new_value();
        transaction_without_copy
            .modify(
                id_without_copy,
                ModificationTarget::Wanted(plan.devices[0].plan.desired.clone()),
            )
            .unwrap();
        assert!(matches!(
            transaction_without_copy.schedule(&ctx, &OptionsTransaction::new_items("alice", "")),
            Err(TxnError::DeviceNotSynchronized { .. })
        ));
        assert!(
            plan.devices[0]
                .plan
                .steps
                .contains(&crate::plan::PlanStep::ValidateCandidate)
        );

        let mut edition = Transaction::new_value();
        edition
            .modify(
                DeviceId::from_str("routeur-fallback").unwrap(),
                ModificationTarget::Edition(nos_data::merge::Edition::new_value(schema.clone())),
            )
            .unwrap();
        let plan_edition = edition
            .schedule(
                &ctx,
                &OptionsTransaction::new_items("alice", "édition vide"),
            )
            .unwrap();
        assert!(plan_edition.is_empty());

        let mut invalid_token = OptionsTransaction::new_items("alice", "jeton invalide");
        invalid_token.persist = Some("jeton invalide!".into());
        assert!(matches!(
            transaction.schedule(&ctx, &invalid_token),
            Err(TxnError::InvalidToken { .. })
        ));

        let mut options_confirmed =
            OptionsTransaction::new_items("alice", "confirmation non supportée");
        options_confirmed.confirmed = Some(Duration::from_secs(30));
        assert!(matches!(
            transaction.schedule(&ctx, &options_confirmed),
            Err(TxnError::UnsupportedConfirmation { devices }) if devices.len() == 1
        ));
    }

    #[test]
    fn annex_transaction_replacement_and_removal_win_by_order() {
        let mut transaction = Transaction::new_value();
        transaction.write_annex("k", Vec::new());
        transaction.write_annex("k", vec![1, 2]);
        transaction.remove_annex("k");
        assert_eq!(transaction.annexes.get("k"), Some(&None));
        transaction.write_annex("a", vec![3]);
        assert_eq!(transaction.annexes.len(), 2);
    }

    #[test]
    fn annex_only_is_planned_and_validated_without_device() {
        let schema = Arc::new(ContextBuilder::new().compile().unwrap());
        let store = Store::in_memory().unwrap();
        let profile = nos_connect::profile::DeviceProfile::from_yaml(
            "name: profil-annexe\nbrand: test\nmodel: test\nfamily: test\n\
             support_level: simulateur\nrecognition: [\"urn:ietf:params:netconf:base:1.0\"]\n\
             modules: {source: get-schema, departure: [\"test-annexe\"]}\ntarget_datastore: running\n\
             acquire_lock: false\nvalidate_before_commit: false\nread_filters: [\"<config/>\"]\n\
             timeouts: {connection_s: 1, response_s: 1}\n",
        )
        .unwrap();
        let connector = nos_connect::netconf_client::NetconfConnector::per_profile(profile);
        let provider = TestProvider { schema };
        let locks = crate::locks::LockManager::new();
        let clock = SystemClock;
        let ctx =
            TransactionContext::new(&store, &connector, &locks, &provider, &clock);
        let options = OptionsTransaction::new_items("alice", "annexe seule");
        let mut transaction = Transaction::new_value();
        transaction.write_annex("service/a", vec![1, 2, 3]);

        let plan = transaction.schedule(&ctx, &options).unwrap();
        assert_eq!(plan.annexes(), vec![("service/a".to_owned(), Some(3))]);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let report = runtime
            .block_on(transaction.apply(&ctx, &plan, &options))
            .unwrap();
        assert!(matches!(
            report.outcome,
            TransactionResult::WasApplied { .. }
        ));
        assert_eq!(
            store.read_annex("service/a").unwrap(),
            Some(vec![1, 2, 3])
        );

        let empty = Transaction::new_value();
        let plan_empty = PlanTransaction {
            id: empty.id,
            devices: Vec::new(),
            fingerprint: PlanFingerprint::from_bytes([0; 32]),
            confirmed: None,
            token: "nos-vide".to_owned(),
            decision_timeout: Duration::from_secs(1),
            annexes: BTreeMap::new(),
        };
        let empty_report = runtime
            .block_on(empty.apply(&ctx, &plan_empty, &options))
            .unwrap();
        assert!(matches!(
            empty_report.outcome,
            TransactionResult::NothingToDo
        ));

        let mut author_empty = options.clone();
        author_empty.author.clear();
        assert!(matches!(
            runtime.block_on(empty.apply(&ctx, &plan_empty, &author_empty)),
            Err(TxnError::Storage(_))
        ));
        let mut bad_plan = plan_empty;
        bad_plan.id = IdTransaction::from_value(999);
        assert!(matches!(
            runtime.block_on(empty.apply(&ctx, &bad_plan, &options)),
            Err(TxnError::InvalidIdentifier { .. })
        ));
    }

    #[test]
    fn schedule_rejects_invalid_annex_and_confirmation() {
        let schema = Arc::new(ContextBuilder::new().compile().unwrap());
        let store = Store::in_memory().unwrap();
        let profile = nos_connect::profile::DeviceProfile::from_yaml(
            "name: profil-annexe\nbrand: test\nmodel: test\nfamily: test\n\
             support_level: simulateur\nrecognition: [\"urn:ietf:params:netconf:base:1.0\"]\n\
             modules: {source: get-schema, departure: [\"test-annexe\"]}\ntarget_datastore: running\n\
             acquire_lock: false\nvalidate_before_commit: false\nread_filters: [\"<config/>\"]\n\
             timeouts: {connection_s: 1, response_s: 1}\n",
        )
        .unwrap();
        let connector = nos_connect::netconf_client::NetconfConnector::per_profile(profile);
        let provider = TestProvider { schema };
        let locks = crate::locks::LockManager::new();
        let clock = SystemClock;
        let ctx =
            TransactionContext::new(&store, &connector, &locks, &provider, &clock);
        let mut transaction = Transaction::new_value();
        transaction.write_annex("", vec![1]);
        assert!(matches!(
            transaction.schedule(&ctx, &OptionsTransaction::new_items("alice", "")),
            Err(TxnError::Storage(_))
        ));

        let mut transaction = Transaction::new_value();
        transaction.write_annex("service/a", vec![1]);
        let mut options = OptionsTransaction::new_items("alice", "");
        options.confirmed = Some(Duration::from_secs(30));
        assert!(matches!(
            transaction.schedule(&ctx, &options),
            Err(TxnError::InvalidSettings { field, .. }) if field == "confirme"
        ));
        assert!(matches!(
            Transaction::new_value().schedule(&ctx, &OptionsTransaction::new_items("alice", "")),
            Err(TxnError::EmptyTransaction)
        ));
    }
}
