//! All-or-nothing transactions over several devices (WP203 J2 contract, WP216 body).
//!
//! A [`Transaction`] groups **one change per device**; [`Transaction::schedule`] computes,
//! without connection, a [`PlanTransaction`] (one J1 [`Plan`] per device, plus each
//! device's J2 sequence); [`Transaction::apply`] executes it: either **all**
//! devices take the new config and the store receives **one**
//! config commit, or no device changes and the store receives
//! no config commit (only markers). Only exception: [`TxnError::IncompleteAbandon`].
//!
//! The exact sequence (12 steps), the NETCONF messages per device type, the
//! states and the failures are in the proposal `agentwork/proposals/contrats/WP203-contrat-j2-txn-devices.md` (§2 to §5). Core rules:
//! **device first, store next**; one start marker per device; explicit
//! close, never guessed; when in doubt, **return to the copy**.
//!
//! ```no_run
//! use nos_connect::netconf_client::Connector;
//! use nos_store::engine::DeviceId;
//! use nos_txn::plan::ModificationTarget;
//! use nos_txn::transaction::{TransactionContext, OptionsTransaction, Transaction};
//!
//! # async fn example<C: Connector>(ctx: &TransactionContext<'_, C>, e1: ModificationTarget, e2: ModificationTarget)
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

pub(crate) async fn join_everything<F: Future>(futures: Vec<F>) -> Vec<F::Output> {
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
                || message.contains("persist-id given without a pending confirmation")
                || message.contains("no confirmed commit is pending")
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
        ActorIdentity, AuditEvent, EntryListener, EventKind, OperationPath, TouchPath,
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
                "transaction interrupted before its closure"
            );
        }
    }
}

/// Rolls every prepared device back **concurrently**, at most `parallelism` at a time (like the
/// preparation), each under its own deadline: a silent device only delays itself, never the
/// others (T10), and is reported as failed. With `refresh_copy`, the copy of each device is first
/// re-read from the store (the final commit may have been refused after a concurrent write).
/// Returns the devices that could not be brought back.
async fn rollback_prepared<C: Connector>(
    ctx: &TransactionContext<'_, C>,
    token: &str,
    prepared: Vec<DevicePrepare<C::Session>>,
    refresh_copy: bool,
) -> std::collections::BTreeSet<DeviceId> {
    let semaphore = tokio::sync::Semaphore::new(ctx.settings.parallelism.max(1));
    let bound = ctx.settings.decision_timeout;
    let outcomes = join_everything(
        prepared
            .into_iter()
            .map(|(pe, eq, target, mut copy, schema, settings, ready)| {
                let semaphore = &semaphore;
                async move {
                    let device = pe.plan.device.clone();
                    let mut failed = false;
                    if refresh_copy
                        && read_current_copy_or_keep(
                            ctx.store.read_config(&device, &schema),
                            &mut copy,
                        )
                    {
                        failed = true;
                    }
                    let Ok(_permit) = semaphore.acquire().await else {
                        return (device, true);
                    };
                    let params = crate::application::DeviceParameters {
                        device: &eq,
                        target: &target,
                        plan: &pe.plan,
                        sequence: &pe.sequence,
                        copy: &copy,
                        schema: &schema,
                        settings: &settings,
                        token,
                        prepare_timeout: ctx.settings.prepare_timeout,
                        sync_control: None,
                    };
                    let outcome = tokio::time::timeout(
                        bound,
                        cancel_or_resume(ctx, ready, &params, ctx.settings.prepare_timeout),
                    )
                    .await;
                    if !matches!(outcome, Ok(Ok(()))) {
                        failed = true;
                    }
                    (device, failed)
                }
            })
            .collect(),
    )
    .await;
    outcomes
        .into_iter()
        .filter_map(|(device, failed)| failed.then_some(device))
        .collect()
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
        // confirmed-commit 1.0 reverts to the previous state at session close;
        // it has neither persist-id nor cancel-commit cross-session.
        let _ = ready.session.close().await;
        let target = ctx.ssh_target(params.device)?;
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

    let _ = ready.session.close().await;
    let target = ctx.ssh_target(params.device)?;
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
    if !matches!(params.sequence.mode, ModeProtection::RunningOnly) {
        let _ = crate::confirmed::clear_candidate(ctx, params.device).await;
    }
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
use nos_store::engine::{CommitNumber, DeviceId, Store, Timestamp};
use nos_store::history_log::LogFilter;
use nos_yang::context::YangContext;

use crate::application::SentMessage;
use crate::errors::{EffectOnDevice, TxnError};
use crate::plan::{ModificationTarget, Plan, PlanFingerprint, prepare_plan};
use crate::tracked::{
    BrandKind, Chronology, IdTransaction, TransactionState, UnfinishedTransaction, parse_message,
    start_message,
};

/// Tracking scope: transaction plan computation (without connection).
pub const SCHEDULING_SCOPE: &str = "planification";
/// Tracking scope: acquisition of the fine-grained locks.
pub const LOCKS_ENDS_SCOPE: &str = "verrous_fins";
/// Tracking scope: everything concerning a device (field `device`); parent of the steps.
pub const DEVICE_SCOPE: &str = "equipement";
/// Tracking scope: confirmation of a confirmed commit (`commit` with `persist-id`).
pub const CONFIRMATION_SCOPE: &str = "confirmation";
/// Tracking scope: `cancel-commit` or `discard-changes` abort.
pub const CANCEL_SCOPE: &str = "annulation";
/// Tracking scope: restoration of the copy by inverse plan.
pub const RESTORATION_SCOPE: &str = "restauration";

/// Settings of a transaction. Default values (`Default`): see each field.
///
/// `verify` checks the bounds (all timeouts ≥ 1 ms and ≤ 24 h, `parallelism` from 1 to 1024,
/// `decision_timeout` ≥ 2 × `prepare_timeout` + `decision_step_timeout`); otherwise [`TxnError::InvalidSettings`]. For N devices, `schedule` **computes** the
/// effective decision timeout: `max(delai_decision, (⌈N / parallelisme⌉ + 1) ×
/// delai_preparation + ⌈N / parallelisme⌉ × delai_etape_decision)` (the last
/// ready batch waits for all the preparation, then each decision batch); it is
/// frozen in [`PlanTransaction::decision_timeout`] and in the fingerprint.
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
    /// Maximum timeout for **preparing a device** (connection until "ready"). Default 30 s.
    pub prepare_timeout: Duration,
    /// Decision timeout: `<confirm-timeout>` of the provisional confirmed commit
    /// when the user does not request `--confirmed`. Default 120 s (`NSO-TXN-CONFIRME-05`).
    pub decision_timeout: Duration,
    /// Timeout for obtaining the fine-grained locks; `None`: wait without limit. Default `Some(30 s)`.
    pub lock_timeout: Option<Duration>,
    /// Maximum number of devices prepared at the same time. Default 16.
    pub parallelism: usize,
    /// Confirmation timeout when `--confirmed` is given
    /// without a value. Default 600 s (`RFC6241-8.4.1-MUST-1`).
    pub confirmation_timeout: Duration,
    /// Maximum timeout for **one decision step** (`commit` simple, confirmation, re-read) of a device.
    /// Default 10 s. Enters the calculation of the effective decision timeout (see `schedule`).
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
    /// Checks the bounds (see the type).
    ///
    /// # Errors
    ///
    /// [`TxnError::InvalidSettings`] naming the field.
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
                    reason: format!("must be between {min:?} and {max:?}"),
                });
            }
        }
        if let Some(timeout) = self.lock_timeout
            && (timeout < Duration::from_millis(1) || timeout > max)
        {
            return Err(TxnError::InvalidSettings {
                field: "delai_verrou".to_owned(),
                reason: "must be between 1 ms and 24 h".to_owned(),
            });
        }
        if !(1..=1024).contains(&self.parallelism) {
            return Err(TxnError::InvalidSettings {
                field: "parallelisme".to_owned(),
                reason: "must be between 1 and 1024".to_owned(),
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
                reason: "must cover two preparations and one decision step".to_owned(),
            });
        }
        Ok(())
    }
}

/// Time source. **Never read elsewhere**: tests provide an adjustable clock.
pub trait Clock: Send + Sync {
    /// Unix UTC milliseconds.
    fn now(&self) -> Timestamp;
}

/// System clock (UTC).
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

/// Provides, **without connection**, the models and settings of a device.
/// The server implementation (WP221) relies on the model cache and on `Device::offline_settings`.
pub trait DeviceProvider: Send + Sync {
    /// YANG models of the device (already loaded). Error:
    /// `TxnError::Device` (for example `IncompatibleProfile`, « run charger-modeles »).
    fn schema(&self, device: &Device) -> Result<Arc<YangContext>, TxnError>;

    /// Effective settings of the device computed offline
    /// (`UnknownCapabilities` stored in `TxnError::Device` if no `<hello>` has been memorized).
    fn settings(&self, device: &Device) -> Result<EffectiveSettings, TxnError>;
}

/// Everything a transaction needs. Built with [`TransactionContext::new`], then the
/// methods `avec_*`. The fields are public (read-only in practice).
pub struct TransactionContext<'a, C: Connector> {
    /// Store (copy of the configs, log, markers).
    pub store: &'a Store,
    /// Inventory (device records); built by `Inventory::on(store)`.
    pub inventory: Inventory<'a>,
    /// Opens the NETCONF sessions.
    pub connector: &'a C,
    /// Fine-grained locks.
    pub locks: &'a crate::locks::LockManager,
    /// Models and settings per device.
    pub provider: &'a dyn DeviceProvider,
    /// Clock (deadlines, commit timestamps).
    pub clock: &'a dyn Clock,
    /// Master key for encrypted identifiers (`None`: environment variables only).
    pub master_key: Option<&'a MasterKey>,
    /// Freshness checker for returns (`None`: `modify_rollback` refused on apply).
    pub returned: Option<&'a dyn ReturnVerifier>,
    /// Settings (timeouts, parallelism).
    pub settings: TransactionSettings,
    /// Explicit registry and context of the J7 rules.
    pub rules: Option<(
        Arc<crate::rules::RuleRegistry>,
        crate::rules::RuleContext<'a>,
    )>,
    /// Optional atomic audit log of the M4 commits.
    ///
    /// When configured with [`TransactionContext::with_audit`], each config commit goes through
    /// `AuditLog::validate_commit_audited`: an audit failure also refuses the commit. Without a
    /// log, the historical calls keep their current behavior.
    pub audit: Option<&'a nos_store::audit::AuditLog>,
    /// Optional registry of external participants (devices managed through an adapter, J11).
    pub participants: Option<Arc<dyn crate::participant::ParticipantRegistry>>,
}

impl<'a, C: Connector> TransactionContext<'a, C> {
    /// Context with default settings and without master key.
    ///
    /// ```no_run
    /// # use nos_connect::netconf_client::Connector;
    /// # use nos_store::engine::Store;
    /// # use nos_txn::transaction::*;
    /// # use nos_txn::locks::LockManager;
    /// # fn example<C: Connector>(m: &Store, c: &C, v: &LockManager, f: &dyn DeviceProvider, h: &dyn Clock) {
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
            participants: None,
        }
    }

    /// Installs a registry of external participants for non-NETCONF devices (J11).
    pub fn with_participants(
        mut self,
        participants: Arc<dyn crate::participant::ParticipantRegistry>,
    ) -> Self {
        self.participants = Some(participants);
        self
    }

    /// Installs a rule registry and its evaluation context for applications.
    pub fn with_rules(
        mut self,
        registry: Arc<crate::rules::RuleRegistry>,
        context: crate::rules::RuleContext<'a>,
    ) -> Self {
        self.rules = Some((registry, context));
        self
    }

    /// Installs the log that writes the commits and their events in an atomic transaction.
    ///
    /// The commits of this transaction fail closed if the audit fails. The server must
    /// provide the log in its wiring (WP722) for this guarantee to apply in production.
    pub fn with_audit(mut self, audit: &'a nos_store::audit::AuditLog) -> Self {
        self.audit = Some(audit);
        self
    }

    fn verify_rules(&self, plan: &PlanTransaction) -> Result<(), TxnError> {
        if let Some((registry, context)) = &self.rules {
            if self.audit.is_none() {
                return Err(TxnError::Audit(Box::new(
                    nos_store::errors::AuditError::InvalidFormat {
                        reason: "journal required to apply security rules".to_owned(),
                    },
                )));
            }
            let set = registry.active();
            let verdicts = set.evaluate(plan, context).map_err(TxnError::Rules)?;
            let blocking_items = crate::rules::blocking_rules(&verdicts);
            if !blocking_items.is_empty() {
                return Err(TxnError::BlockedPlan {
                    rules: blocking_items,
                });
            }
        }
        Ok(())
    }

    /// Replaces the settings.
    ///
    /// ```no_run
    /// # fn example<C: nos_connect::netconf_client::Connector>(ctx: nos_txn::transaction::TransactionContext<'_, C>) {
    /// let _ctx = ctx.with_settings(nos_txn::transaction::TransactionSettings::default());
    /// # }
    /// ```
    pub fn with_settings(mut self, settings: TransactionSettings) -> Self {
        self.settings = settings;
        self
    }

    /// Provides the freshness checker for returns.
    ///
    /// ```no_run
    /// # fn example<C: nos_connect::netconf_client::Connector>(ctx: nos_txn::transaction::TransactionContext<'_, C>, v: &dyn nos_txn::transaction::ReturnVerifier) {
    /// let _ctx = ctx.with_return_verifier(v);
    /// # }
    /// ```
    pub fn with_return_verifier(mut self, verifier: &'a dyn ReturnVerifier) -> Self {
        self.returned = Some(verifier);
        self
    }

    /// Provides the master key (encrypted identifiers).
    ///
    /// ```no_run
    /// # fn example<C: nos_connect::netconf_client::Connector>(ctx: nos_txn::transaction::TransactionContext<'_, C>, key: &nos_devices::identifiers::MasterKey) {
    /// let _ctx = ctx.with_master_key(key);
    /// # }
    /// ```
    pub fn with_master_key(mut self, key: &'a MasterKey) -> Self {
        self.master_key = Some(key);
        self
    }

    /// SSH target of a device, honouring the master key and authgroups of the context: encrypted
    /// credentials and authgroups work on every path (apply, crash resume, confirmed-commit
    /// follow-up), not only on the nominal one.
    ///
    /// # Errors
    ///
    /// `TxnError::Device` wrapping the credentials error.
    pub fn ssh_target(
        &self,
        device: &Device,
    ) -> Result<nos_connect::netconf_transport::SshTarget, TxnError> {
        self.ssh_target_for_user(device, None)
    }

    /// SSH target of a device resolved for an optional northbound user (`umap` -> `default-map`).
    ///
    /// # Errors
    ///
    /// `TxnError::Device` wrapping the credentials error.
    pub fn ssh_target_for_user(
        &self,
        device: &Device,
        northbound_user: Option<&str>,
    ) -> Result<nos_connect::netconf_transport::SshTarget, TxnError> {
        self.inventory
            .resolve_ssh_target(device, self.master_key, northbound_user)
            .map_err(|e| TxnError::Device(Box::new(e)))
    }
}

/// How a device is protected during the transaction (chosen at planning from
/// its capabilities; the detail of the messages is in the proposal, §2.3).
///
/// ```
/// use nos_txn::transaction::ModeProtection;
///
/// assert!(ModeProtection::ConfirmedCandidate { with_persist: true }.guard_after_session());
/// assert!(!ModeProtection::RunningOnly.guard_after_session());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ModeProtection {
    /// `candidate` and `:confirmed-commit`: provisional confirmed commit. `with_persist`: `1.1` (token `persist`, automatic
    /// rollback even if the session or the server disappears); false: `1.0`
    /// (rollback at end of session, confirmation on the **same** session).
    ConfirmedCandidate {
        /// `true` for `:confirmed-commit:1.1`.
        with_persist: bool,
    },
    /// `candidate` without `:confirmed-commit`: simple `commit` at decision; after it,
    /// the return goes through the restoration of the copy.
    CandidateSimple,
    /// `running` alone: direct `edit-config`; the return goes through the restoration of the copy.
    RunningOnly,
}

impl ModeProtection {
    /// `true` if the device keeps its automatic rollback after the
    /// end of the session (`1.1` with `persist`): condition of `--confirmed`.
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

/// One step of a device's J2 sequence, or an abort action.
/// `Display`: see the proposal (§2.4), example `lock candidate`, `commit confirmé 120 s (persist)`.
///
/// ```no_run
/// use nos_txn::transaction::TransactionStep;
///
/// assert_eq!(TransactionStep::CheckSync.to_string(), "get-config running");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransactionStep {
    /// `lock` of the datastore.
    LockAction(IdDatastore),
    /// `get-config` of the sync check (`OutOfSync` if drift; never a bypass).
    CheckSync,
    /// `edit-config` with **exactly** `Plan::load` (`error-option rollback-on-error` if the device
    /// announces it).
    Edit(IdDatastore),
    /// `validate` (if announced).
    Validate(IdDatastore),
    /// `commit` provisionally confirmed: `<confirmed/>`, `<confirm-timeout>`, and `<persist>` if
    /// `with_persist`.
    CommitConfirmed {
        /// Automatic rollback timeout.
        timeout: Duration,
        /// With token `persist`.
        with_persist: bool,
    },
    /// `commit` simple (device `candidate` without confirmed commit).
    CommitSimple,
    /// Confirmation: `commit` (with `<persist-id>` if `with_persist`).
    Confirm {
        /// With `persist-id`.
        with_persist: bool,
    },
    /// `get-config` re-read of `running` (profile roots), compared with the desired config.
    Reread,
    /// `unlock` of the datastore.
    Unlock(IdDatastore),
    /// Abort: `cancel-commit` (with `persist-id` if `with_persist`).
    Cancel {
        /// With `persist-id`.
        with_persist: bool,
    },
    /// Abandon : `discard-changes`.
    Abandon,
    /// Abort: `edit-config` of the inverse plan (from the re-read back to the copy): `restore_copy`.
    Restore,
}

impl fmt::Display for TransactionStep {
    /// Text of line `étapes` of the plan display (proposal §2.4).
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
            } => "close the session".to_owned(),
            Self::Abandon => "discard-changes".to_owned(),
            Self::Restore => "edit-config plan inverse".to_owned(),
        };
        f.write_str(&text)
    }
}

impl TransactionStep {
    /// Effect on `running` if this step fails with `source` (pure
    /// function; table of the proposal, §9): `rpc-error` at a `commit`
    /// or a `lock`: `Unchanged`; cut or timeout at `CommitConfirmed`, `CommitSimple`, `Confirm` or
    /// `Cancel`: `Uncertain`; `Edit(Running)`: `Uncertain` (except `rpc-error` with `rollback-on-error`:
    /// `Unchanged`); any step after the effect point: `Modified`.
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

/// J2 sequence of a device, in three phases (see proposal §2.3 for the three types).
///
/// - `preparation`: up to "ready" (types A and B: `LockAction(Candidate)`, `LockAction(Running)`, then
///   `Abandon` (`discard-changes`) right after the locks; type C: `LockAction(Running)`; then
///   sync check, edit, validation, provisionally confirmed
///   commit and re-read when there is one);
/// - `decision`: after **all** devices are ready (`CommitSimple` then `Reread` for
///   `CandidateSimple`; `Confirm` for `ConfirmedCandidate`); suspended with `--confirmed`;
/// - `end`: unlocking (`running` then `candidate`).
///
/// ```
/// use nos_txn::transaction::DeviceSequence;
///
/// # fn example(s: &DeviceSequence) {
/// assert_eq!(s.steps().len(), s.preparation.len() + s.decision.len() + s.end.len());
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceSequence {
    /// Device.
    pub device: DeviceId,
    /// Protection retained.
    pub mode: ModeProtection,
    /// Preparation steps.
    pub preparation: Vec<TransactionStep>,
    /// Decision steps.
    pub decision: Vec<TransactionStep>,
    /// End steps.
    pub end: Vec<TransactionStep>,
}

impl DeviceSequence {
    /// All steps in order: preparation, decision, end.
    ///
    /// ```
    /// # fn example(s: &nos_txn::transaction::DeviceSequence) {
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

/// The plan of **one** device in a transaction: the J1 plan (`load`, `difference`,
/// `desired`…) and the J2 sequence.
///
/// `plan.id` equals the identifier of the **transaction** (public field replaced at planning);
/// `plan.steps` (J1) is not executed in J2: it is `sequence` that is.
#[derive(Clone)]
pub struct DevicePlan {
    /// J1 plan (computed by `prepare_plan` after `validate_complete`).
    pub plan: Plan,
    /// J2 sequence.
    pub sequence: DeviceSequence,
}

impl fmt::Debug for DevicePlan {
    /// Sizes only (never configuration): device, mode, number of steps.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PlanEquipement")
            .field("equipement", &self.sequence.device)
            .field("mode", &self.sequence.mode)
            .field("etapes", &self.sequence.steps().len())
            .finish()
    }
}

impl DevicePlan {
    /// Display of this device's section: that of `Plan::display` (WP106 §2.6) where the line
    /// `steps:` is replaced by the J2 sequence (steps of `sequence`, separated by `, `).
    ///
    /// ```no_run
    /// # fn example(p: &nos_txn::transaction::DevicePlan) {
    /// println!("{}", p.display());
    /// # }
    /// ```
    pub fn display(&self) -> String {
        let mut text = self.plan.display();
        let steps = if self.sequence.steps().is_empty() {
            "none".to_owned()
        } else {
            self.sequence
                .steps()
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        };
        if let Some(line) = text.lines().find(|l| l.starts_with("steps:")) {
            text = text.replacen(line, &format!("steps: {steps}"), 1);
        }
        text
    }
}

/// The plan of a transaction: one [`DevicePlan`] per device, **sorted by device name**,
/// with a fingerprint of the set.
///
/// The fingerprint (`PlanFingerprint`, SHA-256) covers, in order: the prefix `"nos-txn-plan-multi-v1"`, the number of
/// devices, then for each `lp(name)`, the fingerprint of its `Plan` of J1, the mode (u8), the
/// steps of its sequence (kind u8, delay in milliseconds u64 LE if present) and the
/// flag `confirmed` (+ confirmation delay). It does not cover `id` nor the token.
#[derive(Clone)]
pub struct PlanTransaction {
    /// Transaction identifier.
    pub id: IdTransaction,
    /// Per-device plans, sorted by name.
    pub devices: Vec<DevicePlan>,
    /// Fingerprint of the set.
    pub fingerprint: PlanFingerprint,
    /// `--confirmed`: requested timeout (`None`: no user confirmed commit).
    pub confirmed: Option<Duration>,
    /// `persist` token for confirmed
    /// commits: `nos-<id in 16 hexadecimal digits>` or the user's.
    pub token: String,
    /// **Effective** decision timeout (`<confirm-timeout>` of the security confirmed commit) computed by
    /// `schedule` from the number of devices (see `TransactionSettings`).
    pub decision_timeout: Duration,
    /// Annexes to write with the final commit, by key (`None`: annex removed), taken over from the
    /// [`Transaction`] by `schedule` (keys already validated). Public like the other fields: a
    /// plan built by hand (tests, preview) sets them itself, usually empty.
    pub annexes: BTreeMap<String, Option<Vec<u8>>>,
}

impl fmt::Debug for PlanTransaction {
    /// Sizes only.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PlanTransaction")
            .field("id", &self.id)
            .field("equipements", &self.devices.len())
            .field("confirme", &self.confirmed)
            .finish()
    }
}

impl PlanTransaction {
    /// `true` if **all** J1 plans are empty (nothing to send: `NothingToDo`).
    ///
    /// ```
    /// # fn example(p: &nos_txn::transaction::PlanTransaction) {
    /// let _vide = p.is_empty();
    /// # }
    /// ```
    pub fn is_empty(&self) -> bool {
        self.devices.iter().all(|e| e.plan.is_empty())
    }

    /// The annexes that the transaction will write: one line per key,
    /// **sorted by key**, with the size in bytes (`Some`) or `None` for a
    /// removal. Does not enter [`PlanTransaction::is_empty`] nor the fingerprint of the plan.
    ///
    /// ```no_run
    /// # fn example(p: &nos_txn::transaction::PlanTransaction) {
    /// for (key, size) in p.annexes() {
    ///     println!("{key} : {size:?}");
    /// }
    /// # }
    /// ```
    pub fn annexes(&self) -> Vec<(String, Option<usize>)> {
        self.annexes
            .iter()
            .map(|(key, bytes)| (key.clone(), bytes.as_ref().map(Vec::len)))
            .collect()
    }

    /// The plan of a device.
    ///
    /// ```
    /// # fn example(p: &nos_txn::transaction::PlanTransaction, id: &nos_store::engine::DeviceId) {
    /// let _ = p.plan_of(id);
    /// # }
    /// ```
    pub fn plan_of(&self, device: &DeviceId) -> Option<&DevicePlan> {
        self.devices.iter().find(|e| &e.sequence.device == device)
    }

    /// Summary: the lines of `Plan::summary` for each device, prefixed by `<équipement> : `
    /// (a device with no change: `<équipement> : none change`).
    ///
    /// ```no_run
    /// # fn example(p: &nos_txn::transaction::PlanTransaction) {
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

    /// Full display (exact format: proposal §7.2): `transaction: <n> device(s)`,
    /// `fingerprint : <64 hex>`, a blank line, then for each device `--- <name>` and
    /// [`DevicePlan::display`], sections separated by a blank line.
    ///
    /// ```no_run
    /// # fn example(p: &nos_txn::transaction::PlanTransaction) {
    /// print!("{}", p.display());
    /// # }
    /// ```
    pub fn display(&self) -> String {
        let mut s = format!(
            "transaction: {} device(s)\nfingerprint: {}\n",
            self.devices.len(),
            self.fingerprint
        );
        for e in &self.devices {
            s.push_str(&format!("\n--- {}\n{}", e.sequence.device, e.display()));
        }
        s
    }
}

/// Options of a transaction. `confirmed` and `persist` are read by `schedule` and
/// **frozen in the plan**; `apply` reads only `author`, `message` and `fingerprint_expected`.
///
/// ```
/// use nos_txn::transaction::OptionsTransaction;
///
/// let o = OptionsTransaction::new_items("alice", "deploy 1");
/// assert!(o.confirmed.is_none() && o.persist.is_none() && o.fingerprint_expected.is_none());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptionsTransaction {
    /// Author of the final commit and of the markers; non-empty.
    pub author: String,
    /// Message of the final commit (the transaction identifier is added to it).
    pub message: String,
    /// Fingerprint seen by the user: different from
    /// that of the plan → `DifferentFingerprint`, no connection.
    pub fingerprint_expected: Option<PlanFingerprint>,
    /// `--confirmed`: user confirmed commit timeout; `Some(Duration::ZERO)` does not exist (the
    /// command refuses 0); the default timeout comes from `TransactionSettings::confirmation_timeout`.
    pub confirmed: Option<Duration>,
    /// `--persist`: token chosen by the user (`[A-Za-z0-9._-]`, 1 to 64 characters).
    pub persist: Option<String>,
}

impl OptionsTransaction {
    /// Options without expected fingerprint, without confirmed commit, default token.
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

/// Outcome of a successful transaction.
///
/// ```
/// use nos_store::engine::CommitNumber;
/// use nos_txn::transaction::TransactionResult;
///
/// assert_ne!(TransactionResult::NothingToDo, TransactionResult::WasApplied { version: CommitNumber(3) });
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransactionResult {
    /// Plan empty everywhere: no connection, no commit (not even a marker).
    NothingToDo,
    /// All devices have the new config; `version` is the number
    /// of the **single final commit** of the store.
    WasApplied {
        /// Number of the final commit.
        version: CommitNumber,
    },
    /// `--confirmed`: devices have the provisional config; nothing in the store but
    /// markers. `confirm` or `cancel` ends it; otherwise the devices revert on their own.
    Waiting {
        /// Deadline (Unix milliseconds UTC): launch instant + timeout
        /// (**lower** bound of the actual deadline of each device).
        until: Timestamp,
        /// `persist` token to give to `confirm`.
        persist_id: String,
    },
}

/// A **rollback** target (same form as `ReturnTarget` of WP202): `base` = the version of the
/// copy **found**, `target` = the config to write, computed from **this** found
/// config (so it keeps a write made elsewhere). At application time, **under
/// the locks**, `apply` calls [`ReturnVerifier::verify_freshness`] (`verify_freshness` of WP202: accepts if the fingerprints of
/// all touched branches are unchanged, otherwise `TransactionConflict`), receives the
/// **recomputed** `ReturnTarget`, then **recomputes the plan** of each device with `ModificationTarget::Wanted(target)`;
/// the expected version of the plan is `base`. Writing the **stale** target from
/// preparation is forbidden (it would lose the concurrent write).
///
/// ```
/// # fn example(c: &nos_txn::transaction::ReturnTarget) {
/// let _ = (&c.device, c.base);
/// # }
/// ```
#[derive(Clone)]
pub struct ReturnTarget {
    /// Device.
    pub device: DeviceId,
    /// Config to write (recomputed from the found config when the version has changed).
    pub target: nos_data::tree::DataTree,
    /// Version of the copy found: the expected version of the transaction.
    pub base: CommitNumber,
}

impl fmt::Debug for ReturnTarget {
    /// Size only.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CibleRetour")
            .field("equipement", &self.device)
            .field("base", &self.base)
            .field("noeuds", &self.target.size())
            .finish()
    }
}

/// Checks the freshness of a rollback **under the locks**
/// (implemented by the server on top of `PrepareReturn::verify_freshness` of WP202).
pub trait ReturnVerifier: Send + Sync {
    /// Returns a **recomputed** `ReturnTarget` per device of `returns`, in the same order
    /// (`base` = version found, `target` = config found + rollback) if, for each
    /// target, the fingerprints of all touched branches are unchanged. The
    /// implementer puts `VersionConflict` of WP202 into `TxnError::TransactionConflict` (device, `base`, version found,
    /// branches), `RollbackImpossible` and the other store errors into `TxnError::Storage`.
    fn verify_freshness(&self, returns: &[ReturnTarget]) -> Result<Vec<ReturnTarget>, TxnError>;
}

/// Report of a successful transaction. `Debug`: sizes only.
#[derive(Clone)]
pub struct TransactionReport {
    /// Transaction identifier.
    pub id: IdTransaction,
    /// Issue.
    pub outcome: TransactionResult,
    /// Devices concerned, sorted.
    pub devices: Vec<DeviceId>,
    /// Messages sent to each device (`<hello>` included).
    pub sent: BTreeMap<DeviceId, Vec<SentMessage>>,
    /// Common steps (planning, locks, recording).
    pub chronology: Chronology,
    /// Per-device steps.
    pub chronologies: BTreeMap<DeviceId, Chronology>,
    /// Warnings (for example `unlock` refused after a success).
    pub warnings: Vec<String>,
}

impl fmt::Debug for TransactionReport {
    /// Sizes only.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RapportTransaction")
            .field("id", &self.id)
            .field("resultat", &self.outcome)
            .field("equipements", &self.devices.len())
            .finish()
    }
}

/// A transaction: one change per device.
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
    allow_best_effort: bool,
}

impl Transaction {
    /// Empty transaction with a new identifier (`IdTransaction::new`).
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
            allow_best_effort: false,
        }
    }

    /// Allows (or forbids, the default) external participants whose guarantee is
    /// [`Guarantee::BestEffort`](crate::participant::Guarantee::BestEffort): they cannot be
    /// undone and always commit last.
    ///
    /// ```
    /// use nos_txn::transaction::Transaction;
    ///
    /// let t = Transaction::new_value().avec_allow_best_effort(true);
    /// let _ = t.id();
    /// ```
    pub fn avec_allow_best_effort(mut self, allow: bool) -> Transaction {
        self.allow_best_effort = allow;
        self
    }

    /// Transaction identifier (the same in the markers, the message
    /// of the final commit and the traces of all devices).
    ///
    /// ```
    /// # fn example(t: &nos_txn::transaction::Transaction) {
    /// let _id = t.id();
    /// # }
    /// ```
    pub fn id(&self) -> IdTransaction {
        self.id
    }

    /// Adds the change of a device.
    ///
    /// # Errors
    ///
    /// [`TxnError::DeviceAlreadyModified`] if the device already has a change.
    ///
    /// ```no_run
    /// # fn example(t: &mut nos_txn::transaction::Transaction, e: nos_store::engine::DeviceId, c: nos_txn::plan::ModificationTarget) -> Result<(), nos_txn::errors::TxnError> {
    /// t.modify(e, c)?;
    /// # Ok(()) }
    /// ```
    pub fn modify(&mut self, device: DeviceId, target: ModificationTarget) -> Result<(), TxnError> {
        if self._modifications.contains_key(&device) {
            return Err(TxnError::DeviceAlreadyModified { device });
        }
        self._modifications.insert(device, target);
        Ok(())
    }

    /// Adds the target of a **rollback** (WP202) for a device: like
    /// [`Transaction::modify`] with `ModificationTarget::Wanted(target.target)`, and keeps `base` for the freshness check of `apply`
    /// (under the locks, with `ReturnVerifier`, then plan recomputation).
    ///
    /// # Errors
    ///
    /// [`TxnError::DeviceAlreadyModified`].
    ///
    /// ```no_run
    /// # fn example(t: &mut nos_txn::transaction::Transaction, c: nos_txn::transaction::ReturnTarget) -> Result<(), nos_txn::errors::TxnError> {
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

    /// Request to write the **annex** `key` (opaque bytes, for example the memory
    /// of a service) into the **final commit** of the transaction, after the
    /// configs (WP325T, contract WP302 §12). Several annexes are allowed; for the
    /// same key, **the last call wins** (write or removal, see [`Transaction::remove_annex`]).
    ///
    /// Deviation from the WP325T spec (`OptionsTransaction::avec_annexe`): `OptionsTransaction` is
    /// built by a structure literal in `nos-server` (`assembly.rs`), which would break with
    /// one more field; the `Transaction`, for its part, is opaque. `Transaction::schedule` therefore receives the
    /// annexes at planning time (validated keys, `confirmed` refused, `PlanTransaction::annexes`).
    ///
    /// Rules of `schedule` and `apply` (WP325): key refused by
    /// `nos_store::engine::validate_annex_key` → `TxnError::Storage(InvalidIdentifier)`, before
    /// any connection; annex with `OptionsTransaction::confirmed` to `Some(_)` →
    /// `TxnError::InvalidSettings { field: "confirmed", .. }` (deviation: the spec foresaw a variant
    /// `AnnexeEtConfirmation`, impossible without breaking the exhaustive `match` of `nos-north`), before
    /// any connection; the plan fingerprint does not depend on annexes; annexes are written
    /// **only** in the final commit (never in a marker), after all `Config`, in
    /// increasing key order; on any abort path nothing is written; annexes are
    /// never sent to a device. A transaction **with no device change** but with
    /// annexes is accepted: no connection, no marker, a commit that contains only the
    /// annexes, `WasApplied { version }`. Without change nor annex: `EmptyTransaction` (planning).
    ///
    /// ```no_run
    /// # fn example(t: &mut nos_txn::transaction::Transaction) {
    /// t.write_annex("service_memoire/a", b"octets".to_vec());
    /// # }
    /// ```
    pub fn write_annex(&mut self, key: &str, bytes: Vec<u8>) {
        self.annexes.insert(key.to_owned(), Some(bytes));
    }

    /// Request to **remove** the annex `key` in the final commit
    /// (removing an absent annex is allowed). Same rules as [`Transaction::write_annex`].
    ///
    /// ```no_run
    /// # fn example(t: &mut nos_txn::transaction::Transaction) {
    /// t.remove_annex("service_memoire/a");
    /// # }
    /// ```
    pub fn remove_annex(&mut self, key: &str) {
        self.annexes.insert(key.to_owned(), None);
    }

    /// **Planning, with no connection** (time 1 of the sequence). In order:
    /// transaction not empty; token valid; `--confirmed` only if all devices have
    /// `ModeProtection:: CandidateConfirme { avec_persist: true
    /// }` (`ConfirmationNonSupportee`); for each device: record (`UnknownDevice`), copy
    /// (`DeviceNotSynchronized`), models and vendor settings, desired config, `validate_complete` of `nos-data` (`ValidationDenied`
    /// **names the device**), then `prepare_plan` of J1; `plan.id` is replaced by the
    /// transaction identifier; J2 sequence; sort by name; fingerprint.
    ///
    /// # Errors
    ///
    /// `EmptyTransaction`, `InvalidToken`, `UnsupportedConfirmation`, `UnknownDevice`,
    /// `DeviceNotSynchronized`, `DeviceValidationDenied`, `Data`, `Device`, `Storage`,
    /// `InvalidSettings`. None leaves any trace in the store.
    ///
    /// ```no_run
    /// # fn example<C: nos_connect::netconf_client::Connector>(t: &nos_txn::transaction::Transaction, ctx: &nos_txn::transaction::TransactionContext<'_, C>) -> Result<(), nos_txn::errors::TxnError> {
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
                reason: "a confirmed commit cannot include an annex".to_owned(),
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
                reason: "expected format: 1 to 64 ASCII characters [A-Za-z0-9._-]".to_owned(),
            });
        }
        let mut results = Vec::new();
        for (id, target) in &self._modifications {
            let eq = ctx
                .inventory
                .obtain(id)
                .map_err(|e| TxnError::Device(Box::new(e)))?
                .ok_or_else(|| TxnError::UnknownDevice { device: id.clone() })?;
            let participant = ctx
                .participants
                .as_ref()
                .and_then(|registry| registry.participant_for(id));
            if participant.is_none() && ctx.participants.is_some() {
                crate::participant::require_ssh_host_key(&eq)?;
            }
            let schema = ctx.provider.schema(&eq)?;
            let settings = ctx.provider.settings(&eq)?;
            let copy = ctx
                .store
                .read_config(id, &schema)
                .map_err(TxnError::Storage)?
                .ok_or_else(|| TxnError::DeviceNotSynchronized { device: id.clone() })?;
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
                // RFC 7950 §7.6.5 / §7.5.1: a mandatory node below a NON-presence container is
                // required whether or not the container node appears in the data (a
                // non-presence container exists as soon as its parent does), while nothing is
                // required below an absent presence container or list entry. The validator
                // already walks the schema with exactly these rules, so its MissingMandatory
                // errors are all genuine and none is dropped here. Violations that were already
                // in the synchronized configuration are tolerated further down (baseline).
                if !report.errors.is_empty() {
                    // A violation already present in the synchronized configuration (the
                    // device itself accepted it) and left alone by this transaction does not
                    // block the commit: the device decides on what the transaction does not
                    // touch. Only the violations the transaction introduces (or changes) are
                    // refused. The baseline is validated only when the desired tree fails.
                    let baseline: std::collections::BTreeSet<(String, String)> =
                        match validate_complete(
                            &copy.tree,
                            &OptionsValidationComplete {
                                scope: Scope::Config,
                                ..Default::default()
                            },
                        ) {
                            Ok(()) => std::collections::BTreeSet::new(),
                            Err(old) => old
                                .errors
                                .iter()
                                .map(|e| (e.path.to_string(), e.message.clone()))
                                .collect(),
                        };
                    report.errors.retain(|error| {
                        let existing =
                            baseline.contains(&(error.path.to_string(), error.message.clone()));
                        if existing {
                            tracing::warn!(
                                device = %id,
                                path = %error.path,
                                "model violation already present in the synced configuration, not touched by the transaction: ignored"
                            );
                        }
                        !existing
                    });
                    if !report.errors.is_empty() {
                        return Err(TxnError::DeviceValidationDenied {
                            device: id.clone(),
                            report,
                        });
                    }
                }
            }
            if let Some(participant) = &participant {
                results.push(crate::participant::plan_external(
                    &crate::participant::ExternalRequest {
                        participant,
                        device: id,
                        transaction: self.id,
                        allow_best_effort: self.allow_best_effort,
                        copy: &copy,
                        desired: &desired,
                        settings: &settings,
                        timeout: ctx.settings.prepare_timeout,
                    },
                )?);
                continue;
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
                    // J1 and the full validation of J2 do not interpret in the same way
                    // the obligations under an absent optional container. Recompute the plan without
                    // re-running this partial validation, already done above.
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
                    // The same fingerprint as a regular plan: what the user reads, approves and
                    // passes back (`--fingerprint`) is computed from the same fields.
                    let fingerprint =
                        crate::plan::fingerprint_plan(id, &copy, &settings, &steps, &load);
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
                        fingerprint,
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
                    if settings.validate {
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
                    if settings.validate {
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

    /// **Executes the plan** (times 2 to 10 of the sequence, proposal §2). Checks
    /// without connection first (`DifferentFingerprint`, author, empty plan → `NothingToDo`), then fine locks,
    /// checks under lock (`TransactionConflict`, `UnfinishedTransaction`), start markers, preparation in parallel,
    /// all-or-nothing decision, re-read, single final commit, or abort.
    ///
    /// The fine locks are released on **all** paths (success, error, cancellation of the future).
    ///
    /// # Errors
    ///
    /// All those of the table in §9 of the proposal; `IncompleteAbandon` when a device could not be
    /// brought back to the copy.
    ///
    /// ```no_run
    /// # async fn example<C: nos_connect::netconf_client::Connector>(t: &nos_txn::transaction::Transaction, ctx: &nos_txn::transaction::TransactionContext<'_, C>, plan: &nos_txn::transaction::PlanTransaction, o: &nos_txn::transaction::OptionsTransaction) -> Result<(), nos_txn::errors::TxnError> {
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
        use crate::application::{DeviceParameters, DeviceReady, confirm_device, prepare_device};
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
                    reason: "the author must not be empty".into(),
                },
            ));
        }
        if plan.id != self.id {
            return Err(TxnError::InvalidIdentifier {
                text: plan.id.to_string(),
                reason: "the plan does not match the transaction".into(),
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
        let mut external_lines: Vec<crate::participant::ExternalLine> = Vec::new();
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
                .ok_or_else(|| TxnError::UnknownDevice { device: id.clone() })?;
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
            if crate::participant::is_external_plan(pe) {
                let participant = ctx
                    .participants
                    .as_ref()
                    .and_then(|registry| registry.participant_for(id))
                    .ok_or_else(|| crate::participant::missing_participant(id))?;
                let guarantee = participant.guarantee();
                if guarantee == crate::participant::Guarantee::BestEffort && !self.allow_best_effort
                {
                    return Err(crate::errors::ExternalTxnError::BestEffortRefused {
                        device: id.clone(),
                        guarantee: guarantee.report_label(),
                    }
                    .into_txn_error());
                }
                if plan.confirmed.is_some() {
                    return Err(TxnError::UnsupportedConfirmation {
                        devices: vec![id.clone()],
                    });
                }
                ids.insert(id.clone());
                external_lines.push(crate::participant::ExternalLine {
                    plan: pe.clone(),
                    participant,
                    copy,
                    schema,
                });
                continue;
            }
            let target = ctx.ssh_target_for_user(
                &eq,
                (!options.author.is_empty()).then_some(options.author.as_str()),
            )?;
            ids.insert(id.clone());
            lines.push((pe.clone(), eq, target, copy, schema, settings));
        }
        let span_root = tracing::info_span!("transaction", transaction_id = %plan.id, empreinte_plan = %plan.fingerprint);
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
        lines.retain(|(pe, ..)| !pe.plan.is_empty());
        for line in &mut external_lines {
            let device = line.plan.plan.device.clone();
            let current = ctx
                .store
                .read_config(&device, &line.schema)
                .map_err(TxnError::Storage)?
                .ok_or_else(|| TxnError::ExpiredPlan {
                    device: device.clone(),
                    base: line.plan.plan.version_base,
                    present: None,
                })?;
            if current.version != line.plan.plan.version_base {
                if let Some(returned) = self._returns.get(&device) {
                    let Some(verifier) = ctx.returned else {
                        return Err(TxnError::TransactionConflict {
                            device: device.clone(),
                            base: returned.base,
                            present: Some(current.version),
                            branches: Vec::new(),
                        });
                    };
                    let recalculated_items =
                        verifier.verify_freshness(std::slice::from_ref(returned))?;
                    let Some(recalculated) = recalculated_items.into_iter().next() else {
                        return Err(TxnError::TransactionConflict {
                            device: device.clone(),
                            base: returned.base,
                            present: Some(current.version),
                            branches: Vec::new(),
                        });
                    };
                    let eq = ctx
                        .inventory
                        .obtain(&device)
                        .map_err(|e| TxnError::Device(Box::new(e)))?
                        .ok_or_else(|| TxnError::UnknownDevice {
                            device: device.clone(),
                        })?;
                    let settings = ctx.provider.settings(&eq)?;
                    let new_dev_plan =
                        crate::participant::plan_external(&crate::participant::ExternalRequest {
                            participant: &line.participant,
                            device: &device,
                            transaction: plan.id,
                            allow_best_effort: self.allow_best_effort,
                            copy: &current,
                            desired: &recalculated.target,
                            settings: &settings,
                            timeout: ctx.settings.prepare_timeout,
                        })?;
                    line.plan = new_dev_plan.clone();
                    line.copy = current;
                    if let Some(in_plan) = plan
                        .devices
                        .iter_mut()
                        .find(|p| p.sequence.device == device)
                    {
                        *in_plan = new_dev_plan;
                    }
                } else {
                    return Err(TxnError::TransactionConflict {
                        device: device.clone(),
                        base: line.plan.plan.version_base,
                        present: Some(current.version),
                        branches: Vec::new(),
                    });
                }
            }
            if let Some(t) = open_transactions.iter().find(|t| t.device == device) {
                return Err(TxnError::UnfinishedTransaction {
                    device: device.clone(),
                    transaction: t.id,
                    commit: t.commit,
                });
            }
        }
        external_lines.retain(|line| !line.plan.plan.is_empty());
        if lines.is_empty() && external_lines.is_empty() {
            if plan.annexes.is_empty() {
                span_root.in_scope(|| drop(_guard));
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
            span_root.in_scope(|| drop(_guard));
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
        crate::participant::check_externals_in_sync(&external_lines, ctx.settings.prepare_timeout)
            .await?;
        let mut markers_set = Vec::new();
        for pe in plan.devices.iter().filter(|p| !p.plan.is_empty()) {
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
            devices: plan
                .devices
                .iter()
                .filter(|p| !p.plan.is_empty())
                .map(|p| p.plan.device.clone())
                .collect(),
            active: true,
        };
        let waiting_confirmation = if let Some(timeout) = plan.confirmed {
            let now = ctx.clock.now();
            let until = Timestamp(
                now.0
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
            if let Err(e) = ctx.store.validate_commit(NewCommit {
                author: options.author.clone(),
                message: wait_message(&brand),
                timestamp: now,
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
                guard_interruption.active = false;
                return Err(TxnError::Storage(e));
            }
            Some((until, plan.token.clone()))
        } else {
            None
        };
        let book = crate::participant::ExternalBook::new_value(plan.id);
        let mut prepared_list: Vec<DevicePrepare<C::Session>> = Vec::new();
        let mut abandon_failures = BTreeSet::new();
        let sync_control = Arc::new(
            crate::application::TransactionSyncControl::with_parallelism(
                lines.len(),
                ctx.settings.parallelism,
            ),
        );
        let netconf_tasks = join_everything(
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
        );
        let (tasks, external_outcomes) = tokio::join!(
            netconf_tasks,
            crate::participant::prepare_externals(
                &book,
                &external_lines,
                ctx.settings.prepare_timeout
            )
        );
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
        for outcome in external_outcomes {
            if let Err(error) = outcome
                && cause.is_none()
            {
                cause = Some(error.into_txn_error());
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
                                if let Ok(reread_entry) =
                                    crate::application::reread_device(&mut session, &params).await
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
                                    && let Ok(mut session) = ctx.connector.open(target, None).await
                                {
                                    let cancellation =
                                        session.cancel_commit(Some(params.token)).await;
                                    if cancellation
                                        .as_ref()
                                        .is_err_and(|e| rpc_no_operation_pending(e.cause()))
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
        if cause.is_none()
            && !external_lines.is_empty()
            && let Err(error) = crate::participant::commit_externals(
                &book,
                &external_lines,
                ctx.settings.decision_timeout,
            )
            .await
        {
            cause = Some(error.into_txn_error());
        }
        if let Some(cause) = cause {
            for device in
                crate::participant::rollback_externals(&book, ctx.settings.prepare_timeout).await
            {
                abandon_failures.insert(device);
            }
            abandon_failures
                .extend(rollback_prepared(ctx, &plan.token, prepared_list, false).await);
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
                // The provisional commit applies running, but some devices still leave
                // candidate marked as modified. Clearing it before closing lets the
                // recovery take its lock back and cleanly cancel the confirmation.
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
                outcome: TransactionResult::Waiting { until, persist_id },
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
            let reread_entry =
                ready
                    .reread_entry
                    .as_ref()
                    .ok_or_else(|| TxnError::UnverifiedApplication {
                        device: pe.plan.device.clone(),
                        source: Box::new(nos_devices::errors::DeviceError::InventoryInvalid {
                            reason: "read-back missing".into(),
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
        let (external_changes, external_annexes) =
            crate::participant::external_changes(&book, &external_lines)?;
        changes.extend(external_changes);
        let mut annexes = plan.annexes.clone();
        for (key, bytes) in external_annexes {
            annexes.entry(key).or_insert(Some(bytes));
        }
        for (key, bytes) in &annexes {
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
            match commit_transaction_event(
                &options.author,
                new_commit.timestamp,
                plan.id,
                &plan.devices,
            ) {
                Ok(event) => audit
                    .validate_commit_audited(new_commit, &[event])
                    .map(|(n, _)| n)
                    .map_err(|e| TxnError::Audit(Box::new(e))),
                Err(e) => Err(TxnError::Audit(Box::new(e))),
            }
        } else {
            ctx.store
                .validate_commit(new_commit)
                .map_err(TxnError::Storage)
        };
        let version = match commit {
            Ok(v) => v,
            Err(commit_err) => {
                let first = plan
                    .devices
                    .iter()
                    .find(|p| !p.plan.is_empty())
                    .map(|p| (p.plan.device.clone(), p.plan.version_base));
                let cause = match commit_err {
                    TxnError::Storage(e) => {
                        let Some((device, base)) = first else {
                            guard_interruption.active = false;
                            return Err(TxnError::Storage(e));
                        };
                        if matches!(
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
                        }
                    }
                    other => other,
                };
                if !cause.copy_certainly_unchanged() {
                    book.release();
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
                failed_items.extend(
                    crate::participant::rollback_externals(&book, ctx.settings.prepare_timeout)
                        .await,
                );
                failed_items.extend(rollback_prepared(ctx, &plan.token, prepared_list, true).await);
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
        };
        for (pe, _, _, _, _, _, mut ready) in prepared_list {
            for step in &pe.sequence.end {
                if let TransactionStep::Unlock(ds) = step {
                    let _ = ready.session.unlock(*ds).await;
                }
            }
            let _ = ready.session.close().await;
        }
        book.release();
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

/// Nature of an end per device (J2 formats, proposal § 5.2).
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
        /// Label of the effect (`EffectOnDevice::label`).
        effect: String,
    },
    /// `clusterôture (<reason>)`.
    Closure {
        /// Reason, on one line.
        reason: String,
    },
}

/// One end per device read from a commit message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceMark {
    /// Transaction.
    pub id: IdTransaction,
    /// Device.
    pub device: DeviceId,
    /// Failure or closure.
    pub kind: DeviceBrandKind,
}

/// `transaction <id> : équipement <eq> : échec (effect <label>)` (one line). `parse_message` of J1
/// does not recognize it.
///
/// ```no_run
/// # fn example(id: nos_txn::tracked::IdTransaction, r1: &nos_store::engine::DeviceId) {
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

/// `transaction <id> : équipement <eq> : clusterôture (<reason>)` (one line; the line breaks
/// of `reason` become spaces).
///
/// ```no_run
/// # fn example(id: nos_txn::tracked::IdTransaction, r1: &nos_store::engine::DeviceId) {
/// let m = nos_txn::transaction::closure_device_message(id, r1, "annulée");
/// assert!(m.ends_with(" : clôture (annulée)"));
/// # }
/// ```
pub fn closure_device_message(id: IdTransaction, device: &DeviceId, reason: &str) -> String {
    format!(
        "transaction {id} : équipement {device} : clôture ({})",
        reason.replace(['\n', '\r'], " ")
    )
}

/// Reads back one of the two formats above from the **last line** of a
/// message (like `parse_message`); `None` for any other text, without ever panicking.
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
    Some(DeviceMark { id, device, kind })
}

/// All lifelines to resolve, **per (transaction, device) pair**, from
/// newest to oldest (`Store::log`). Unlike `unfinished_transactions` of J1 (which only sees the most
/// recent start of an identifier), this one returns **each** device of a
/// multi-device transaction. Rules: proposal §5.2. A transaction `Waiting` is
/// returned (state `Opened`): it blocks its devices; `confirmations_state` distinguishes it.
///
/// # Errors
///
/// [`TxnError::Storage`] (journal read).
///
/// ```no_run
/// # fn example(m: &nos_store::engine::Store) -> Result<(), nos_txn::errors::TxnError> {
/// for t in nos_txn::transaction::multiple_unfinished_transactions(m)? {
///     println!("{} on {} : {:?}", t.id, t.device, t.state);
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

/// What the recovery did for a device.
///
/// ```
/// use nos_txn::transaction::IssueResumption;
///
/// assert_ne!(IssueResumption::AlreadyCopied, IssueResumption::Restored);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssueResumption {
    /// `running` was already equal to the copy (automatic rollback done, or nothing applied).
    AlreadyCopied,
    /// `cancel-commit` with `persist-id` brought the device back to the copy (verified by re-read).
    WasCancelled,
    /// `running` differed from the copy: inverse plan sent (`restore_copy`), verified.
    Restored,
    /// Device unreachable or refused: it stays "to resolve".
    ToResolve,
}

/// Result of the recovery of a transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransactionResumption {
    /// Transaction.
    pub id: IdTransaction,
    /// Outcome per device, sorted by name.
    pub devices: Vec<(DeviceId, IssueResumption)>,
    /// Reason written into the closures (`resumption : returned à current copy` or `expirée`).
    pub reason: String,
    /// End commits written (one per resolved device).
    pub closures: Vec<CommitNumber>,
}

/// Report of [`resume_transactions`].
#[derive(Debug, Clone, Default)]
pub struct ResumptionReport {
    /// Transactions processed, from newest to oldest.
    pub transactions: Vec<TransactionResumption>,
    /// Pending transactions whose deadline has not passed: **not recovered**.
    pub waiting: Vec<IdTransaction>,
    /// Devices whose recovery **refused to overwrite** a manual
    /// change: transaction, device and difference (copy → re-read).
    pub manual_changes: Vec<(IdTransaction, DeviceId, nos_data::diff::Difference)>,
}

/// Protection mode of a device from its stored capabilities
/// (`Device::capabilities`) and its settings: `ConfirmedCandidate { with_persist: true }` if `candidate` and `confirmed-commit:1.1`; `{ with_persist: false }` if `candidate`
/// and `confirmed-commit:1.0` alone; `CandidateSimple` if `candidate` without confirmed commit;
/// otherwise `RunningOnly`. Used for `schedule`, for abort and for recovery
/// (never `cancel-commit` toward a device without `1.1`).
///
/// ```no_run
/// # fn example(e: &nos_devices::inventory::Device, r: &nos_connect::profile::EffectiveSettings) {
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

/// Message of the **start** commit of J2: a first line `target <64 hex>`
/// (hash of the desired config of the device, see `confirmed::empreinte_configuration`) then,
/// on the **last** line, the start marker of J1 (`start_message`), which
/// `parse_message` of J1 reads unchanged. No further commit.
///
/// ```no_run
/// # fn example(id: nos_txn::tracked::IdTransaction, e: &nos_store::engine::DeviceId, p: &nos_txn::plan::PlanFingerprint, c: &nos_txn::plan::PlanFingerprint) {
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

/// Reads back the hash `target` from the first line of a J2 start message;
/// `None` for a J1 start message (without this line) or any other text.
///
/// ```no_run
/// assert!(nos_txn::transaction::message_target("transaction 0000000000000001").is_none());
/// ```
pub fn message_target(message: &str) -> Option<PlanFingerprint> {
    message.lines().next()?.strip_prefix("cible ")?.parse().ok()
}

/// Resumes interrupted or expired transactions: **always go back to the
/// copy, never finish** (proposal §5). Reads the log once (`multiple_unfinished_transactions` and `confirmations_state`),
/// leaves untouched the pending waits that are not due, and for each
/// device of each other transaction to resolve: fine lock, connection,
/// `cancel-commit` with `persist-id = nos-<id>` ('none_one operation in waiting' ignored), `discard-changes`, re-read,
/// restoration if `running` ≠ copy, `unlock`, then closure per device. Idempotent:
/// without a transaction to resume, no message, no commit.
///
/// **Manual change**: if, after `cancel-commit` (or the automatic rollback), the re-read config differs
/// from the copy **and** is not the target of the transaction (hash `target` of the start marker), the
/// recovery **refuses to overwrite it**: the device stays `ToResolve` and appears in
/// `ResumptionReport::manual_changes` with its difference, unless `overwrite` is true (`--overwrite`):
/// then back to the copy.
///
/// # Errors
///
/// [`TxnError::Storage`]; a device unreachable or with a manual
/// change is **not** an error (outcome `ToResolve`).
///
/// ```no_run
/// # async fn example<C: nos_connect::netconf_client::Connector>(ctx: &nos_txn::transaction::TransactionContext<'_, C>) -> Result<(), nos_txn::errors::TxnError> {
/// let report = nos_txn::transaction::resume_transactions(ctx, "alice", false).await?;
/// println!("{} transaction(s) resumed", report.transactions.len());
/// # Ok(()) }
/// ```
pub async fn resume_transactions<C: Connector>(
    ctx: &TransactionContext<'_, C>,
    author: &str,
    overwrite: bool,
) -> Result<ResumptionReport, TxnError> {
    use crate::application::ResumptionParameters;
    use nos_store::engine::NewCommit;
    let confirmation_states = crate::confirmed::confirmations_state(ctx.store, ctx.clock.now())?;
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
            // A device managed by an adapter has no NETCONF session: read it through its participant
            // and never guess (J11 contract, section 8.2.3).
            if let Some(participant) = ctx
                .participants
                .as_ref()
                .and_then(|registry| registry.participant_for(&t.device))
            {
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
                if external_device_is_unchanged(ctx.store, &*participant, &t.device, &schema).await
                {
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
                } else {
                    // Differs, unreadable or no reference: the marker stays open (`sync-from` or acknowledgement).
                    results.push((t.device, IssueResumption::ToResolve));
                }
                continue;
            }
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
            // One device whose credentials cannot be read must not abort the resume of the other
            // transactions: it stays "to resolve" and the cause is logged (never a secret).
            let target = match ctx.ssh_target(&eq) {
                Ok(target) => target,
                Err(error) => {
                    tracing::warn!(
                        transaction_id = %id,
                        device = %t.device,
                        error = %error,
                        "crash resume: SSH target unavailable, device left to resolve"
                    );
                    results.push((t.device, IssueResumption::ToResolve));
                    continue;
                }
            };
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
                Err(TxnError::ManualChangeDetected { device, difference }) => {
                    reason = "changement manuel détecté".to_owned();
                    report.manual_changes.push((id, device.clone(), difference));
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

/// Reads an adapter device back through its participant and tells whether it still equals the
/// stored state. Fingerprint first (compared with the `adapter/fingerprint/<device>` annex), the
/// whole configuration (compared with the stored copy) when the adapter has no fingerprint.
/// Any error, missing reference or difference answers `false`: the device is never written and
/// never guessed to be fine.
async fn external_device_is_unchanged(
    store: &Store,
    participant: &dyn crate::participant::ExternalParticipant,
    device: &DeviceId,
    schema: &Arc<YangContext>,
) -> bool {
    match participant.read_fingerprint().await {
        Ok(Some(live)) => {
            let key = format!("adapter/fingerprint/{device}");
            matches!(store.read_annex(&key), Ok(Some(stored)) if stored == live.as_bytes())
        }
        Ok(None) => {
            let Ok(Some(live)) = participant.read_config(schema).await else {
                return false;
            };
            let Ok(Some(copy)) = store.read_config(device, schema) else {
                return false;
            };
            nos_devices::drifts::compare(&copy.tree, &live, nos_data::defaults::DefaultMode::Reduce)
                .is_ok_and(|difference| difference.is_empty())
        }
        Err(_) => false,
    }
}

fn token_resumption(
    states: &[crate::confirmed::ConfirmationInProgress],
    id: IdTransaction,
) -> String {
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
                devices: vec![DeviceId::new("r1").expect("valid id")],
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
        use nos_connect::errors::{RpcError, RpcErrorType, RpcLabel, RpcSeverity};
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
        assert!(!rpc_no_operation_pending(&ConnectionError::ClosedSession));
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
        assert!(multiple_unfinished_transactions(&store).unwrap().is_empty());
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
                message: "read not possible".into(),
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
                strict_read_schema: false,
            })
        }
    }

    // exigence: BRIEF-TEST-1
    // (the test checks the storage of the rollback target; no precise NSO-TXN-ROLLBACK requirement proves it)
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
        let ctx = TransactionContext::new(&store, &connector, &locks, &provider, &clock);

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
                message: start_target_message(
                    id_without_copy,
                    &dev_without_copy,
                    &fingerprint,
                    &target,
                ),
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

    fn encrypted_device(name: &str, key: &MasterKey) -> nos_devices::inventory::Device {
        let id = DeviceId::new(name).unwrap();
        let digits = nos_devices::identifiers::encrypt("admin", "secret", key, &id).unwrap();
        nos_devices::inventory::Device::new(
            name,
            "127.0.0.4",
            "profil-reprise",
            nos_devices::inventory::CredentialsSource::Digits(digits),
            "SHA256:test",
        )
        .unwrap()
    }

    // exigence: NSO-TXN-ATOMIQUE-09
    #[test]
    fn context_ssh_target_reads_encrypted_credentials_only_with_the_master_key() {
        let schema = Arc::new(ContextBuilder::new().compile().unwrap());
        let store = Store::in_memory().unwrap();
        let connector = nos_connect::netconf_client::NetconfConnector::new();
        let provider = TestProvider { schema };
        let locks = crate::locks::LockManager::new();
        let clock = SystemClock;
        let key = MasterKey::from_bytes([9; 32]);
        let device = encrypted_device("chiffre", &key);

        let without = TransactionContext::new(&store, &connector, &locks, &provider, &clock);
        assert!(matches!(
            without.ssh_target(&device),
            Err(TxnError::Device(error))
                if matches!(*error, nos_devices::errors::DeviceError::AbsentMasterKey { .. })
        ));
        let with = TransactionContext::new(&store, &connector, &locks, &provider, &clock)
            .with_master_key(&key);
        let target = with.ssh_target(&device).expect("decrypted target");
        assert_eq!(target.host, "127.0.0.4");
    }

    // exigence: NSO-TXN-ATOMIQUE-09
    #[test]
    fn resumption_with_unreadable_credentials_leaves_the_device_to_resolve() {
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
        // No master key in the context: the encrypted credentials cannot be read.
        let ctx = TransactionContext::new(&store, &connector, &locks, &provider, &clock);
        let key = MasterKey::from_bytes([9; 32]);
        let device = encrypted_device("reprise-chiffre", &key);
        let id_device = device.id.clone();
        nos_devices::inventory::Inventory::on(&store)
            .add(device, &["profil-reprise".into()], "alice", Timestamp(1))
            .unwrap();
        let mut tx = store.writing().unwrap();
        tx.add(nos_store::engine::DeviceChange::Config {
            device: id_device.clone(),
            base: None,
            difference: nos_data::diff::Difference::empty(Arc::clone(&schema)),
        })
        .unwrap();
        tx.validate("alice".into(), "sync".into(), Timestamp(2))
            .unwrap();
        let id = IdTransaction::from_value(801);
        store
            .validate_commit(NewCommit {
                author: "alice".into(),
                message: start_target_message(
                    id,
                    &id_device,
                    &PlanFingerprint::from_bytes([1; 32]),
                    &PlanFingerprint::from_bytes([2; 32]),
                ),
                timestamp: Timestamp(3),
                changes: Vec::new(),
            })
            .unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        // The credentials error used to abort the whole resume with `?`.
        let report = runtime
            .block_on(resume_transactions(&ctx, "alice", false))
            .expect("one unreadable device does not abort the resume");
        assert_eq!(report.transactions.len(), 1);
        assert_eq!(report.transactions[0].id, id);
        assert!(matches!(
            report.transactions[0].devices[0].1,
            IssueResumption::ToResolve
        ));
    }

    /// Session whose `discard-changes` takes `delay` (`None`: never answers).
    struct SlowSession {
        delay: Option<Duration>,
        capabilities: nos_connect::netconf_client::Capabilities,
    }

    impl DeviceSession for SlowSession {
        fn capabilities(&self) -> &nos_connect::netconf_client::Capabilities {
            &self.capabilities
        }
        fn is_usable(&self) -> bool {
            true
        }
        fn settings(&self) -> Option<&EffectiveSettings> {
            None
        }
        async fn read_config(
            &mut self,
            _source: IdDatastore,
            _filter: Option<&nos_connect::netconf_client::Filter>,
        ) -> Result<Vec<u8>, ConnectionError> {
            Ok(Vec::new())
        }
        async fn read_state(
            &mut self,
            _filter: Option<&nos_connect::netconf_client::Filter>,
        ) -> Result<Vec<u8>, ConnectionError> {
            Ok(Vec::new())
        }
        async fn obtain_schema(
            &mut self,
            _identifier: &str,
            _version: Option<&str>,
            _format: &str,
        ) -> Result<String, ConnectionError> {
            Ok(String::new())
        }
        async fn edit(
            &mut self,
            _target: IdDatastore,
            _config: &[u8],
            _options: &nos_connect::netconf_client::OptionsEdition,
        ) -> Result<(), ConnectionError> {
            Ok(())
        }
        async fn acquire_lock(&mut self, _target: IdDatastore) -> Result<(), ConnectionError> {
            Ok(())
        }
        async fn unlock(&mut self, _target: IdDatastore) -> Result<(), ConnectionError> {
            Ok(())
        }
        async fn validate(&mut self, _source: IdDatastore) -> Result<(), ConnectionError> {
            Ok(())
        }
        async fn validate_candidate(&mut self) -> Result<(), ConnectionError> {
            Ok(())
        }
        async fn confirmed_commit(
            &mut self,
            _timeout: Duration,
            _persist: Option<&str>,
        ) -> Result<(), ConnectionError> {
            Ok(())
        }
        async fn confirm_commit(
            &mut self,
            _persist_id: Option<&str>,
        ) -> Result<(), ConnectionError> {
            Ok(())
        }
        async fn cancel_commit(
            &mut self,
            _persist_id: Option<&str>,
        ) -> Result<(), ConnectionError> {
            Ok(())
        }
        async fn commit_confirmed_extended(
            &mut self,
            _timeout: Duration,
            _persist_id: &str,
            _new_token: Option<&str>,
        ) -> Result<(), ConnectionError> {
            Ok(())
        }
        async fn abandon(&mut self) -> Result<(), ConnectionError> {
            match self.delay {
                Some(delay) => tokio::time::sleep(delay).await,
                None => std::future::pending::<()>().await,
            }
            Ok(())
        }
        async fn close(self) -> Result<(), ConnectionError> {
            Ok(())
        }
    }

    struct SlowConnector;

    impl Connector for SlowConnector {
        type Session = SlowSession;

        async fn open(
            &self,
            _target: &nos_connect::netconf_transport::SshTarget,
            _observer: Option<Arc<dyn nos_connect::netconf_client::ExchangeObserver>>,
        ) -> Result<Self::Session, ConnectionError> {
            Err(ConnectionError::ClosedSession)
        }
    }

    // exigence: RFC7950-7.6.5-MUST-1
    #[test]
    fn mandatory_leaf_below_an_absent_non_presence_container_is_required() {
        const YANG: &str = "module m-np { yang-version 1.1; namespace \"urn:nos:test:np\"; prefix n;\
            container c { leaf x { type string; } }\
            container np { leaf must { type string; mandatory true; } }\
            container pres { presence \"p\"; leaf must2 { type string; mandatory true; } } }";
        let schema = Arc::new(
            ContextBuilder::new()
                .add_module_text(YANG, FormatSource::Yang)
                .unwrap()
                .compile()
                .unwrap(),
        );
        let store = Store::in_memory().unwrap();
        let device = DeviceId::new("np1").unwrap();
        nos_devices::inventory::Inventory::on(&store)
            .add(
                nos_devices::inventory::Device::new(
                    "np1",
                    "127.0.0.9",
                    "profil-np",
                    nos_devices::inventory::CredentialsSource::Environment {
                        user: "U".into(),
                        password: "P".into(),
                    },
                    "SHA256:test",
                )
                .unwrap(),
                &["profil-np".into()],
                "alice",
                Timestamp(1),
            )
            .unwrap();
        let path = |text: &str| nos_data::path::DataPath::parse(text).unwrap();
        let mut synced = nos_data::tree::DataTree::new(Arc::clone(&schema));
        synced.define_text(&path("/m-np:np/must"), "a").unwrap();
        let difference =
            nos_data::diff::diff(&nos_data::tree::DataTree::new(Arc::clone(&schema)), &synced)
                .unwrap();
        let mut tx = store.writing().unwrap();
        tx.add(nos_store::engine::DeviceChange::Config {
            device: device.clone(),
            base: None,
            difference,
        })
        .unwrap();
        tx.validate("alice".into(), "sync".into(), Timestamp(2))
            .unwrap();

        let connector = SlowConnector;
        let provider = TestProvider {
            schema: Arc::clone(&schema),
        };
        let locks = crate::locks::LockManager::new();
        let clock = SystemClock;
        let ctx = TransactionContext::new(&store, &connector, &locks, &provider, &clock);

        // The change drops the whole non-presence container `np`: its mandatory leaf is still
        // required (the container exists as soon as its parent does) and the transaction
        // introduces the violation.
        let mut wanted = nos_data::tree::DataTree::new(Arc::clone(&schema));
        wanted.define_text(&path("/m-np:c/x"), "1").unwrap();
        let mut transaction = Transaction::new_value();
        transaction
            .modify(device.clone(), ModificationTarget::Wanted(wanted))
            .unwrap();
        match transaction.schedule(&ctx, &OptionsTransaction::new_items("alice", "t")) {
            Err(TxnError::DeviceValidationDenied { report, .. }) => assert!(
                report.errors.iter().any(|e| matches!(
                    &e.kind,
                    nos_data::errors::ValidationKind::MissingMandatory { name } if name == "must"
                )),
                "{report:?}"
            ),
            other => panic!("the missing mandatory leaf must be refused, got {other:?}"),
        }

        // Nothing is required below an absent presence container.
        let mut valid = nos_data::tree::DataTree::new(Arc::clone(&schema));
        valid.define_text(&path("/m-np:np/must"), "b").unwrap();
        let mut transaction = Transaction::new_value();
        transaction
            .modify(device, ModificationTarget::Wanted(valid))
            .unwrap();
        transaction
            .schedule(&ctx, &OptionsTransaction::new_items("alice", "t"))
            .expect("a tree without the presence container is valid");
    }

    // exigence: NSO-TXN-ATOMIQUE-01
    #[test]
    fn plan_computed_with_a_tolerated_baseline_violation_has_the_regular_fingerprint() {
        const YANG: &str = "module m-fp { yang-version 1.1; namespace \"urn:nos:test:fp\"; prefix f;\
            container c { leaf x { type string; } }\
            container np { leaf must { type string; mandatory true; } } }";
        let schema = Arc::new(
            ContextBuilder::new()
                .add_module_text(YANG, FormatSource::Yang)
                .unwrap()
                .compile()
                .unwrap(),
        );
        let store = Store::in_memory().unwrap();
        let device = DeviceId::new("fp1").unwrap();
        nos_devices::inventory::Inventory::on(&store)
            .add(
                nos_devices::inventory::Device::new(
                    "fp1",
                    "127.0.0.9",
                    "profil-fp",
                    nos_devices::inventory::CredentialsSource::Environment {
                        user: "U".into(),
                        password: "P".into(),
                    },
                    "SHA256:test",
                )
                .unwrap(),
                &["profil-fp".into()],
                "alice",
                Timestamp(1),
            )
            .unwrap();
        let path = |text: &str| nos_data::path::DataPath::parse(text).unwrap();
        // The synchronized configuration already violates the model (`np/must` missing): the
        // device accepted it and the transaction does not touch it.
        let mut synced = nos_data::tree::DataTree::new(Arc::clone(&schema));
        synced.define_text(&path("/m-fp:c/x"), "0").unwrap();
        let difference =
            nos_data::diff::diff(&nos_data::tree::DataTree::new(Arc::clone(&schema)), &synced)
                .unwrap();
        let mut tx = store.writing().unwrap();
        tx.add(nos_store::engine::DeviceChange::Config {
            device: device.clone(),
            base: None,
            difference,
        })
        .unwrap();
        tx.validate("alice".into(), "sync".into(), Timestamp(2))
            .unwrap();
        let connector = SlowConnector;
        let provider = TestProvider {
            schema: Arc::clone(&schema),
        };
        let locks = crate::locks::LockManager::new();
        let clock = SystemClock;
        let ctx = TransactionContext::new(&store, &connector, &locks, &provider, &clock);
        let mut wanted = nos_data::tree::DataTree::new(Arc::clone(&schema));
        wanted.define_text(&path("/m-fp:c/x"), "1").unwrap();
        let mut transaction = Transaction::new_value();
        transaction
            .modify(device.clone(), ModificationTarget::Wanted(wanted))
            .unwrap();
        let plan = transaction
            .schedule(&ctx, &OptionsTransaction::new_items("alice", "t"))
            .expect("the baseline violation is tolerated");
        let device_plan = &plan.devices[0].plan;
        let copy = store.read_config(&device, &schema).unwrap().unwrap();
        let settings = provider
            .settings(
                &nos_devices::inventory::Inventory::on(&store)
                    .obtain(&device)
                    .unwrap()
                    .unwrap(),
            )
            .unwrap();
        assert_eq!(
            device_plan.fingerprint,
            crate::plan::fingerprint_plan(
                &device,
                &copy,
                &settings,
                &device_plan.steps,
                &device_plan.load
            ),
            "the fallback plan carries the regular plan fingerprint"
        );
    }

    // exigence: NSO-TXN-ATOMIQUE-06
    #[tokio::test]
    async fn rollback_runs_concurrently_and_a_silent_device_does_not_block_the_others() {
        let schema = Arc::new(ContextBuilder::new().compile().unwrap());
        let store = Store::in_memory().unwrap();
        let connector = SlowConnector;
        let provider = TestProvider {
            schema: Arc::clone(&schema),
        };
        let locks = crate::locks::LockManager::new();
        let clock = SystemClock;
        let mut ctx = TransactionContext::new(&store, &connector, &locks, &provider, &clock);
        ctx.settings.decision_timeout = Duration::from_millis(800);
        ctx.settings.parallelism = 8;
        let make = |name: &str, delay: Option<Duration>| -> DevicePrepare<SlowSession> {
            let id = DeviceId::new(name).unwrap();
            let difference =
                nos_data::diff::Difference::from_changes(Arc::clone(&schema), vec![]).unwrap();
            let plan = Plan {
                id: IdTransaction::from_value(900),
                device: id.clone(),
                version_base: CommitNumber(1),
                target: IdDatastore::Candidate,
                revision_sent: difference.in_revision(nos_data::merge::Deletion::Delete),
                difference,
                desired: nos_data::tree::DataTree::new(Arc::clone(&schema)),
                load: vec![1],
                steps: vec![],
                fingerprint: PlanFingerprint::from_bytes([1; 32]),
                default_operation: nos_data::merge::DefaultOperation::Merge,
                fingerprint_schema: schema.fingerprint(),
                defaults_mode: nos_data::defaults::DefaultMode::Explicit,
            };
            let sequence = DeviceSequence {
                device: id.clone(),
                mode: ModeProtection::CandidateSimple,
                preparation: vec![],
                decision: vec![],
                end: vec![],
            };
            let device = Device::new(
                name,
                "127.0.0.1",
                "profil",
                nos_devices::inventory::CredentialsSource::Environment {
                    user: "U".into(),
                    password: "P".into(),
                },
                "SHA256:abc",
            )
            .unwrap();
            let target = nos_connect::netconf_transport::SshTarget::new_value(
                "127.0.0.1",
                "u",
                nos_connect::netconf_transport::Authentication::Password(
                    nos_connect::netconf_transport::Secret::new("p".into()),
                ),
                nos_connect::netconf_transport::HostVerification::Fingerprint("SHA256:x".into()),
            );
            let copy = nos_store::engine::ConfigStored {
                tree: nos_data::tree::DataTree::new(Arc::clone(&schema)),
                version: CommitNumber(1),
                fingerprint_schema: schema.fingerprint(),
            };
            let ready = crate::application::DeviceReady {
                device: id,
                session: SlowSession {
                    delay,
                    capabilities: nos_connect::netconf_client::Capabilities::default(),
                },
                state: crate::application::DeviceState::EditedCandidate,
                reread_entry: None,
                sent: Vec::new(),
                chronology: Vec::new(),
            };
            (
                DevicePlan { plan, sequence },
                device,
                target,
                copy,
                Arc::clone(&schema),
                TestProvider {
                    schema: Arc::clone(&schema),
                }
                .settings(
                    &Device::new(
                        "x",
                        "127.0.0.1",
                        "profil",
                        nos_devices::inventory::CredentialsSource::Environment {
                            user: "U".into(),
                            password: "P".into(),
                        },
                        "SHA256:abc",
                    )
                    .unwrap(),
                )
                .unwrap(),
                ready,
            )
        };
        let prepared = vec![
            make("muet", None),
            make("lent-a", Some(Duration::from_millis(300))),
            make("lent-b", Some(Duration::from_millis(300))),
        ];
        let started = std::time::Instant::now();
        let failed = rollback_prepared(&ctx, "nos-test", prepared, false).await;
        let elapsed = started.elapsed();
        assert_eq!(
            failed
                .into_iter()
                .map(|d| d.to_string())
                .collect::<Vec<_>>(),
            ["muet"],
            "only the silent device fails"
        );
        // Sequentially this would take the 800 ms bound of the silent device plus 2 x 300 ms.
        assert!(elapsed < Duration::from_millis(1250), "{elapsed:?}");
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
                message: Some("refused".into()),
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
        let schema = Arc::new(nos_yang::context::ContextBuilder::new().compile().unwrap());
        let difference = nos_data::diff::Difference::from_changes(schema.clone(), vec![]).unwrap();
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
            (TransactionStep::Cancel { with_persist: true }, "persist-id"),
            (
                TransactionStep::Cancel {
                    with_persist: false,
                },
                "close the session",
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
        assert!(device_plan.display().contains("steps: none"));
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
                .contains("routeur-test : no change")
        );
        assert!(
            plan_transaction
                .display()
                .contains("transaction: 1 device(s)")
        );
        assert!(format!("{plan_transaction:?}").contains("equipements: 1"));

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
                message: "copy initialization".into(),
                timestamp: Timestamp(2),
                changes: vec![nos_store::engine::DeviceChange::Config {
                    device: device.clone(),
                    base: None,
                    difference: nos_data::diff::Difference::from_changes(schema.clone(), vec![])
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
                    strict_read_schema: false,
                })
            }
        }
        let provider = FallbackProvider {
            schema: schema.clone(),
        };
        let locks = crate::locks::LockManager::new();
        let clock = SystemClock;
        let ctx = TransactionContext::new(&store, &connector, &locks, &provider, &clock);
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
        different_device.devices[0].sequence.device = DeviceId::new("autre-routeur").unwrap();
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
            .schedule(&ctx, &OptionsTransaction::new_items("alice", "empty edit"))
            .unwrap();
        assert!(plan_edition.is_empty());

        let mut invalid_token = OptionsTransaction::new_items("alice", "invalid token");
        invalid_token.persist = Some("invalid token!".into());
        assert!(matches!(
            transaction.schedule(&ctx, &invalid_token),
            Err(TxnError::InvalidToken { .. })
        ));

        let mut options_confirmed =
            OptionsTransaction::new_items("alice", "confirmation not supported");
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
        let ctx = TransactionContext::new(&store, &connector, &locks, &provider, &clock);
        let options = OptionsTransaction::new_items("alice", "annex only");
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
        assert_eq!(store.read_annex("service/a").unwrap(), Some(vec![1, 2, 3]));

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
        let ctx = TransactionContext::new(&store, &connector, &locks, &provider, &clock);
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

#[cfg(test)]
mod tests_external_resumption {
    use super::*;
    use crate::errors::ExternalTxnError;
    use crate::participant::{
        CommitExternal, ExternalParticipant, Guarantee, ParticipantFuture, PreparedExternal,
    };
    use nos_data::diff::Difference;
    use nos_data::tree::DataTree;
    use nos_store::engine::DeviceChange;
    use nos_yang::context::ContextBuilder;

    /// Participant that only answers the two read calls; every write call is refused.
    struct ReadOnly {
        device: DeviceId,
        fingerprint: Result<Option<String>, ExternalTxnError>,
        config: Option<DataTree>,
    }

    fn refused(device: &DeviceId) -> ExternalTxnError {
        ExternalTxnError::ExternalOutOfSync {
            device: device.clone(),
            reason: "write call".into(),
        }
    }

    impl ExternalParticipant for ReadOnly {
        fn device(&self) -> &DeviceId {
            &self.device
        }
        fn guarantee(&self) -> Guarantee {
            Guarantee::TwoPhase
        }
        fn check_in_sync(&self) -> ParticipantFuture<'_, Result<bool, ExternalTxnError>> {
            Box::pin(async { Err(refused(&self.device)) })
        }
        fn prepare<'a>(
            &'a self,
            _tx_id: IdTransaction,
            _desired: &'a DataTree,
            _diff: &'a Difference,
            _dry_run: bool,
        ) -> ParticipantFuture<'a, Result<PreparedExternal, ExternalTxnError>> {
            Box::pin(async { Err(refused(&self.device)) })
        }
        fn commit<'a>(
            &'a self,
            _tx_id: IdTransaction,
            _prepared: &'a PreparedExternal,
        ) -> ParticipantFuture<'a, Result<CommitExternal, ExternalTxnError>> {
            Box::pin(async { Err(refused(&self.device)) })
        }
        fn abort<'a>(
            &'a self,
            _tx_id: IdTransaction,
            _prepared: &'a PreparedExternal,
        ) -> ParticipantFuture<'a, Result<(), ExternalTxnError>> {
            Box::pin(async { Err(refused(&self.device)) })
        }
        fn revert<'a>(
            &'a self,
            _tx_id: IdTransaction,
            _committed: &'a CommitExternal,
        ) -> ParticipantFuture<'a, Result<(), ExternalTxnError>> {
            Box::pin(async { Err(refused(&self.device)) })
        }
        fn read_config<'a>(
            &'a self,
            _schema: &'a Arc<YangContext>,
        ) -> ParticipantFuture<'a, Result<Option<DataTree>, ExternalTxnError>> {
            Box::pin(async { Ok(self.config.clone()) })
        }
        fn read_fingerprint(
            &self,
        ) -> ParticipantFuture<'_, Result<Option<String>, ExternalTxnError>> {
            Box::pin(async { self.fingerprint.clone() })
        }
    }

    fn store_with_annex(device: &DeviceId, annex: &str) -> Store {
        let store = Store::in_memory().unwrap();
        let mut tx = store.writing().unwrap();
        tx.add(DeviceChange::Annex {
            key: format!("adapter/fingerprint/{device}"),
            bytes: Some(annex.as_bytes().to_vec()),
        })
        .unwrap();
        tx.validate("alice".to_owned(), "annex".to_owned(), Timestamp(1))
            .unwrap();
        store
    }

    fn participant(
        device: &DeviceId,
        fingerprint: Result<Option<String>, ExternalTxnError>,
    ) -> ReadOnly {
        ReadOnly {
            device: device.clone(),
            fingerprint,
            config: None,
        }
    }

    // exigence: NSO-TXN-ATOMIQUE-09
    #[tokio::test]
    async fn external_device_is_resolved_only_when_its_fingerprint_equals_the_stored_one() {
        let schema = Arc::new(ContextBuilder::new().compile().unwrap());
        let device = DeviceId::new("ext").unwrap();
        let store = store_with_annex(&device, "abc");
        let same = participant(&device, Ok(Some("abc".into())));
        assert!(external_device_is_unchanged(&store, &same, &device, &schema).await);
        let other = participant(&device, Ok(Some("abd".into())));
        assert!(!external_device_is_unchanged(&store, &other, &device, &schema).await);
    }

    // exigence: NSO-TXN-ATOMIQUE-09
    #[tokio::test]
    async fn external_device_is_never_guessed_without_reference_or_on_error() {
        let schema = Arc::new(ContextBuilder::new().compile().unwrap());
        let device = DeviceId::new("ext").unwrap();
        // No stored annex: a fingerprint alone proves nothing.
        let empty = Store::in_memory().unwrap();
        let fingerprint = participant(&device, Ok(Some("abc".into())));
        assert!(!external_device_is_unchanged(&empty, &fingerprint, &device, &schema).await);
        // Read failure.
        let store = store_with_annex(&device, "abc");
        let failing = participant(&device, Err(refused(&device)));
        assert!(!external_device_is_unchanged(&store, &failing, &device, &schema).await);
        // No fingerprint and no readable configuration.
        let blind = participant(&device, Ok(None));
        assert!(!external_device_is_unchanged(&store, &blind, &device, &schema).await);
    }

    // exigence: NSO-TXN-ATOMIQUE-09
    #[tokio::test]
    async fn external_device_without_fingerprint_is_compared_with_the_stored_copy() {
        let schema = Arc::new(ContextBuilder::new().compile().unwrap());
        let device = DeviceId::new("ext").unwrap();
        let store = Store::in_memory().unwrap();
        let mut tx = store.writing().unwrap();
        tx.add(DeviceChange::Record {
            device: device.clone(),
            record: Some(b"record".to_vec()),
        })
        .unwrap();
        tx.add(DeviceChange::Config {
            device: device.clone(),
            base: None,
            difference: nos_data::diff::diff(
                &DataTree::new(Arc::clone(&schema)),
                &DataTree::new(Arc::clone(&schema)),
            )
            .unwrap(),
        })
        .unwrap();
        tx.validate("alice".to_owned(), "copy".to_owned(), Timestamp(1))
            .unwrap();
        let live = ReadOnly {
            device: device.clone(),
            fingerprint: Ok(None),
            config: Some(DataTree::new(Arc::clone(&schema))),
        };
        assert!(external_device_is_unchanged(&store, &live, &device, &schema).await);
    }

    #[tokio::test]
    async fn audit_quota_failure_rolls_back_external_participant_and_closes_markers() {
        use std::sync::atomic::{AtomicBool, Ordering};
        struct ReversibleExternal {
            device: DeviceId,
            reverted: Arc<AtomicBool>,
        }
        impl crate::participant::ExternalParticipant for ReversibleExternal {
            fn device(&self) -> &DeviceId {
                &self.device
            }
            fn guarantee(&self) -> crate::participant::Guarantee {
                crate::participant::Guarantee::TwoPhase
            }
            fn check_in_sync(
                &self,
            ) -> crate::participant::ParticipantFuture<'_, Result<bool, ExternalTxnError>>
            {
                Box::pin(async { Ok(true) })
            }
            fn prepare<'a>(
                &'a self,
                _tx_id: IdTransaction,
                _desired: &'a DataTree,
                _diff: &'a nos_data::diff::Difference,
                _dry_run: bool,
            ) -> crate::participant::ParticipantFuture<
                'a,
                Result<crate::participant::PreparedExternal, ExternalTxnError>,
            > {
                Box::pin(async move {
                    Ok(crate::participant::PreparedExternal {
                        device: self.device.clone(),
                        token: "t1".to_owned(),
                        native_plan: vec![crate::participant::NativeStep {
                            text: "set hostname".to_owned(),
                            sensitive: false,
                        }],
                        nothing_to_do: false,
                        warnings: Vec::new(),
                    })
                })
            }
            fn commit<'a>(
                &'a self,
                _tx_id: IdTransaction,
                _prepared: &'a crate::participant::PreparedExternal,
            ) -> crate::participant::ParticipantFuture<
                'a,
                Result<crate::participant::CommitExternal, ExternalTxnError>,
            > {
                Box::pin(async move {
                    Ok(crate::participant::CommitExternal {
                        device: self.device.clone(),
                        revert_token: "rev1".to_owned(),
                        steps_applied: 1,
                        fingerprint: None,
                    })
                })
            }
            fn abort<'a>(
                &'a self,
                _tx_id: IdTransaction,
                _prepared: &'a crate::participant::PreparedExternal,
            ) -> crate::participant::ParticipantFuture<'a, Result<(), ExternalTxnError>>
            {
                Box::pin(async { Ok(()) })
            }
            fn revert<'a>(
                &'a self,
                _tx_id: IdTransaction,
                _committed: &'a crate::participant::CommitExternal,
            ) -> crate::participant::ParticipantFuture<'a, Result<(), ExternalTxnError>>
            {
                self.reverted.store(true, Ordering::SeqCst);
                Box::pin(async { Ok(()) })
            }
        }
        struct FixedClockTxn;
        impl Clock for FixedClockTxn {
            fn now(&self) -> Timestamp {
                Timestamp(1_800_000_000_000)
            }
        }
        struct FixedProvTxn(Arc<YangContext>, EffectiveSettings);
        impl DeviceProvider for FixedProvTxn {
            fn schema(&self, _device: &Device) -> Result<Arc<YangContext>, TxnError> {
                Ok(Arc::clone(&self.0))
            }
            fn settings(&self, _device: &Device) -> Result<EffectiveSettings, TxnError> {
                Ok(self.1.clone())
            }
        }
        struct IdentityVerifier;
        impl ReturnVerifier for IdentityVerifier {
            fn verify_freshness(
                &self,
                returns: &[ReturnTarget],
            ) -> Result<Vec<ReturnTarget>, TxnError> {
                Ok(returns.to_vec())
            }
        }

        let Ok(builder) = ContextBuilder::new().add_module_text(
            "module txn01 { yang-version 1.1; namespace \"urn:t:txn01\"; prefix t1; container c { leaf v { type string; } } }",
            nos_yang::context::FormatSource::Yang,
        ) else {
            panic!("yang module");
        };
        let Ok(compiled) = builder.compile() else {
            panic!("compiled yang");
        };
        let schema = Arc::new(compiled);
        let Ok(store_raw) = Store::in_memory() else {
            panic!("store");
        };
        let store = Arc::new(store_raw);
        let audit_cfg = nos_store::audit::ConfigAudit {
            quota_bytes: Some(1), // Forces AuditError::FullDisk ("audit quota reached")
            ..Default::default()
        };
        let Ok(audit) = nos_store::audit::AuditLog::open(Arc::clone(&store), audit_cfg) else {
            panic!("audit");
        };
        let Ok(dev) = DeviceId::new("ext-t01") else {
            panic!("dev");
        };
        let Ok(device_rec) = Device::new(
            "ext-t01",
            "127.0.0.1",
            "prof-t01",
            nos_devices::inventory::CredentialsSource::Environment {
                user: "NOS_TEST_USER".to_owned(),
                password: "NOS_TEST_PASSWORD".to_owned(),
            },
            "SHA256:t01",
        ) else {
            panic!("device_rec");
        };
        let device_rec = device_rec.with_capabilities(vec![
            "urn:ietf:params:netconf:base:1.0".to_owned(),
            "urn:ietf:params:netconf:capability:writable-running:1.0".to_owned(),
        ]);
        assert!(
            Inventory::on(&store)
                .add(device_rec, &["prof-t01".to_owned()], "alice", Timestamp(1))
                .is_ok()
        );
        let empty = DataTree::new(Arc::clone(&schema));
        let Ok(init_diff) = nos_data::diff::diff(&empty, &empty) else {
            panic!("diff");
        };
        assert!(
            store
                .validate_commit(nos_store::engine::NewCommit {
                    author: "alice".to_owned(),
                    message: "init".to_owned(),
                    timestamp: Timestamp(2),
                    changes: vec![nos_store::engine::DeviceChange::Config {
                        device: dev.clone(),
                        base: None,
                        difference: init_diff,
                    }],
                })
                .is_ok()
        );
        let Ok(profile) = nos_connect::profile::DeviceProfile::from_yaml(
            "name: prof-t01\nbrand: ex\nmodel: m\nfamily: test\nsupport_level: simulateur\nrecognition:\n  - \"urn:ietf:params:netconf:base:1.0\"\nmodules:\n  source: get-schema\n  departure: [\"txn01\"]\ntarget_datastore: running\nread_filters:\n  - '<c xmlns=\"urn:t:txn01\"/>'\n",
        ) else {
            panic!("profile");
        };
        let Ok(caps) = nos_connect::netconf_client::Capabilities::from_uris(&[
            "urn:ietf:params:netconf:base:1.0".to_owned(),
            "urn:ietf:params:netconf:capability:writable-running:1.0".to_owned(),
        ]) else {
            panic!("caps");
        };
        let Ok(settings) = profile.effective_settings(&caps) else {
            panic!("settings");
        };

        let reverted = Arc::new(AtomicBool::new(false));
        let registry = Arc::new(crate::participant::InMemoryParticipantRegistry::new());
        registry.register(Arc::new(ReversibleExternal {
            device: dev.clone(),
            reverted: Arc::clone(&reverted),
        }));
        let provider = FixedProvTxn(Arc::clone(&schema), settings);
        let connector = nos_connect::netconf_client::NetconfConnector::new();
        let locks = crate::locks::LockManager::new();
        let clock = FixedClockTxn;
        let verifier = IdentityVerifier;
        let ctx = TransactionContext::new(&store, &connector, &locks, &provider, &clock)
            .with_participants(registry)
            .with_audit(&audit);

        let Ok(path) = nos_data::path::DataPath::parse("/txn01:c/v") else {
            panic!("path");
        };
        let mut desired = DataTree::new(Arc::clone(&schema));
        assert!(desired.define_text(&path, "next").is_ok());
        let mut txn = Transaction::new_value();
        assert!(
            txn.modify(dev.clone(), ModificationTarget::Wanted(desired.clone()))
                .is_ok()
        );
        let opts = OptionsTransaction::new_items("alice", "audit-fail");
        let Ok(plan) = txn.schedule(&ctx, &opts) else {
            panic!("schedule");
        };
        let res = txn.apply(&ctx, &plan, &opts).await;
        assert!(matches!(res, Err(TxnError::Audit(_))));
        assert!(
            reverted.load(Ordering::SeqCst),
            "TXN-01: Audit failure must revert committed external participant"
        );
        let Ok(unfinished) = multiple_unfinished_transactions(&store) else {
            panic!("unfinished");
        };
        assert!(
            unfinished.is_empty(),
            "TXN-01: Audit failure must close all open transaction markers"
        );

        // CARB-05: Rollback (`modify_rollback`) on external participant whose target already matches
        // concurrent store update must filter out empty recomputed plan and return NothingToDo.
        let mut ctx_no_audit =
            TransactionContext::new(&store, &connector, &locks, &provider, &clock)
                .with_participants(ctx.participants.clone().unwrap_or_else(|| {
                    Arc::new(crate::participant::InMemoryParticipantRegistry::new())
                }));
        ctx_no_audit.returned = Some(&verifier);
        // Advance store to `desired` first, then schedule rollback to `empty`, then concurrently advance store back to `empty`!
        let Ok(Some(cur_copy)) = store.read_config(&dev, &schema) else {
            panic!("cur_copy");
        };
        let Ok(d_to_desired) = nos_data::diff::diff(&empty, &desired) else {
            panic!("diff");
        };
        let Ok(v_desired) = store.validate_commit(nos_store::engine::NewCommit {
            author: "alice".to_owned(),
            message: "set desired".to_owned(),
            timestamp: Timestamp(3),
            changes: vec![nos_store::engine::DeviceChange::Config {
                device: dev.clone(),
                base: Some(cur_copy.version),
                difference: d_to_desired,
            }],
        }) else {
            panic!("v_desired");
        };
        let mut rb_txn = Transaction::new_value();
        assert!(
            rb_txn
                .modify_rollback(ReturnTarget {
                    device: dev.clone(),
                    target: empty.clone(),
                    base: v_desired,
                })
                .is_ok()
        );
        let rb_opts = OptionsTransaction::new_items("alice", "rollback");
        let Ok(rb_plan) = rb_txn.schedule(&ctx_no_audit, &rb_opts) else {
            panic!("rb_plan");
        };
        // Concurrently update store back to `empty` so recomputed rollback plan becomes empty!
        let Ok(d_to_empty) = nos_data::diff::diff(&desired, &empty) else {
            panic!("diff back");
        };
        assert!(
            store
                .validate_commit(nos_store::engine::NewCommit {
                    author: "bob".to_owned(),
                    message: "concurrent revert".to_owned(),
                    timestamp: Timestamp(4),
                    changes: vec![nos_store::engine::DeviceChange::Config {
                        device: dev,
                        base: Some(v_desired),
                        difference: d_to_empty,
                    }],
                })
                .is_ok()
        );
        let Ok(rb_rep) = rb_txn.apply(&ctx_no_audit, &rb_plan, &rb_opts).await else {
            panic!("CARB-05: rollback on external participant succeeds under freshness check");
        };
        assert_eq!(rb_rep.outcome, TransactionResult::NothingToDo);
    }

    #[test]
    fn schedule_respects_validate_before_commit_setting_in_device_sequence() {
        struct FixedClockValidate;
        impl Clock for FixedClockValidate {
            fn now(&self) -> Timestamp {
                Timestamp(1_800_000_000_000)
            }
        }
        struct FixedProvValidate(Arc<YangContext>, EffectiveSettings);
        impl DeviceProvider for FixedProvValidate {
            fn schema(&self, _device: &Device) -> Result<Arc<YangContext>, TxnError> {
                Ok(Arc::clone(&self.0))
            }
            fn settings(&self, _device: &Device) -> Result<EffectiveSettings, TxnError> {
                Ok(self.1.clone())
            }
        }

        let builder = ContextBuilder::new()
            .add_module_text(
                "module bug04 { yang-version 1.1; namespace \"urn:t:bug04\"; prefix b4; container c { leaf v { type string; } } }",
                nos_yang::context::FormatSource::Yang,
            )
            .expect("yang module");
        let schema = Arc::new(builder.compile().expect("compiled yang"));
        let path = nos_data::path::DataPath::parse("/bug04:c/v").expect("valid path");

        let build_plan_for = |with_confirmed: bool, validate_before_commit: bool| -> DevicePlan {
            let store = Store::in_memory().expect("store");
            let dev = DeviceId::new("pe-bug04").expect("dev");
            let mut uris = vec![
                "urn:ietf:params:netconf:base:1.0".to_owned(),
                "urn:ietf:params:netconf:capability:candidate:1.0".to_owned(),
                "urn:ietf:params:netconf:capability:validate:1.1".to_owned(),
            ];
            if with_confirmed {
                uris.push("urn:ietf:params:netconf:capability:confirmed-commit:1.1".to_owned());
            }
            let device_rec = Device::new(
                "pe-bug04",
                "127.0.0.1",
                "prof-bug04",
                nos_devices::inventory::CredentialsSource::Environment {
                    user: "NOS_TEST_USER".to_owned(),
                    password: "NOS_TEST_PASSWORD".to_owned(),
                },
                "SHA256:bug04",
            )
            .expect("device_rec")
            .with_capabilities(uris.clone());
            Inventory::on(&store)
                .add(
                    device_rec,
                    &["prof-bug04".to_owned()],
                    "alice",
                    Timestamp(1),
                )
                .expect("add device");

            let empty = DataTree::new(Arc::clone(&schema));
            let init_diff = nos_data::diff::diff(&empty, &empty).expect("diff");
            store
                .validate_commit(nos_store::engine::NewCommit {
                    author: "alice".to_owned(),
                    message: "init".to_owned(),
                    timestamp: Timestamp(2),
                    changes: vec![nos_store::engine::DeviceChange::Config {
                        device: dev.clone(),
                        base: None,
                        difference: init_diff,
                    }],
                })
                .expect("init commit");

            let profile_yaml = format!(
                "name: prof-bug04\nbrand: ex\nmodel: m\nfamily: test\nsupport_level: simulateur\nrecognition:\n  - \"urn:ietf:params:netconf:base:1.0\"\nmodules:\n  source: get-schema\n  departure: [\"bug04\"]\ntarget_datastore: candidate\nvalidate_before_commit: {validate_before_commit}\nread_filters:\n  - '<c xmlns=\"urn:t:bug04\"/>'\n"
            );
            let profile =
                nos_connect::profile::DeviceProfile::from_yaml(&profile_yaml).expect("profile");
            let caps =
                nos_connect::netconf_client::Capabilities::from_uris(&uris).expect("capabilities");
            let settings = profile.effective_settings(&caps).expect("settings");
            assert_eq!(settings.validate, validate_before_commit);

            let provider = FixedProvValidate(Arc::clone(&schema), settings);
            let connector = nos_connect::netconf_client::NetconfConnector::new();
            let locks = crate::locks::LockManager::new();
            let clock = FixedClockValidate;
            let ctx = TransactionContext::new(&store, &connector, &locks, &provider, &clock);

            let mut desired = DataTree::new(Arc::clone(&schema));
            desired.define_text(&path, "updated").expect("set leaf");
            let mut txn = Transaction::new_value();
            txn.modify(dev, ModificationTarget::Wanted(desired))
                .expect("modify");
            let opts = OptionsTransaction::new_items("alice", "bug04-check");
            let mut scheduled = txn.schedule(&ctx, &opts).expect("schedule");
            assert_eq!(scheduled.devices.len(), 1);
            scheduled.devices.remove(0)
        };

        // ConfirmedCandidate with validate_before_commit: false -> no Validate step
        let confirmed_off = build_plan_for(true, false);
        assert!(matches!(
            confirmed_off.sequence.mode,
            ModeProtection::ConfirmedCandidate { with_persist: true }
        ));
        assert!(
            !confirmed_off
                .sequence
                .preparation
                .contains(&TransactionStep::Validate(IdDatastore::Candidate))
        );

        // ConfirmedCandidate with validate_before_commit: true -> Validate step present
        let confirmed_on = build_plan_for(true, true);
        assert!(
            confirmed_on
                .sequence
                .preparation
                .contains(&TransactionStep::Validate(IdDatastore::Candidate))
        );

        // CandidateSimple with validate_before_commit: false -> no Validate step
        let simple_off = build_plan_for(false, false);
        assert_eq!(simple_off.sequence.mode, ModeProtection::CandidateSimple);
        assert!(
            !simple_off
                .sequence
                .preparation
                .contains(&TransactionStep::Validate(IdDatastore::Candidate))
        );

        // CandidateSimple with validate_before_commit: true -> Validate step present
        let simple_on = build_plan_for(false, true);
        assert!(
            simple_on
                .sequence
                .preparation
                .contains(&TransactionStep::Validate(IdDatastore::Candidate))
        );
    }
}
