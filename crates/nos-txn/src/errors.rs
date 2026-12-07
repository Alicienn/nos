//! Typed errors of `nos-txn` (contract of WP106; in J7, `RuleError`, `WavesError` and
//! `ProposalError` added by WP701).
//!
//! Any fallible function of M4 returns a [`TxnError`]. Each variant says **which device**,
//! **which step** and **why**, and [`TxnError::effect_on_device`] says **what the
//! device may have become**: this is what prevents the guarded copy and the device from diverging
//! without the caller knowing (`NSO-TXN-ATOMIQUE-02`, `NSO-TXN-ATOMIQUE-03`).
//!
//! | Variant | Returned when | Effect on the device |
//! |---|---|---|
//! | `ValidationDenied` | the wanted config violates the model; no plan | unchanged |
//! | `Data` | `nos-data` fails (different schemas, encoding, inapplicable edit) | unchanged |
//! | `DifferentFingerprint` | the expected fingerprint is not that of the plan; no connection | unchanged |
//! | `ExpiredPlan` | the copy is no longer at the base version; no connection | unchanged |
//! | `DifferentDevice` | the plan is not that of the device provided; no connection | unchanged |
//! | `OutOfSync` | the device no longer matches the copy (step `CheckSync`); nothing is sent | unchanged |
//! | `UnfinishedTransaction` | a previous transaction on this device is to be resolved (not closed); no connection | unchanged |
//! | `DeviceFailure` | a step failed (connection, lock, check, send, validation, commit) | according to field `effect` |
//! | `VerificationFailed` | the re-read differs from the wanted config | **modified** |
//! | `UnverifiedApplication` | the device confirmed, the re-read failed | **modified** |
//! | `UnrecordedCopy` | the device is modified and verified, the store refused | **modified** |
//! | `Storage` | the store fails before any contact with the device | unchanged |
//! | `Device` | `nos-devices` fails before any contact (credentials, profile) | unchanged |
//! | `UnknownDevice`, `DeviceNotSynchronized` | inventory or copy missing | unchanged |
//! | `InvalidFingerprint`, `InvalidIdentifier` | malformed text | unchanged |
//!
//! When the effect is not "unchanged", the remedy is the same: `check-sync` (WP122) to see the drift,
//! then `sync-from` (WP121) so that the copy takes the device's state. The `Display` of an effect
//! `Uncertain` or `Modified` says so.
//!
//! No automatic conversion (`From`) exists for `DataError`, `DeviceError` nor
//! `StorageError`: after the effect point, an error of these types must **never** become a
//! "before contact" variant. `apply_plan` files a `DataError` from the re-read into
//! `UnverifiedApplication` (via `DeviceError::Data`).
//!
//! ```
//! use nos_txn::errors::{EffectOnDevice, TxnError};
//! use nos_store::engine::DeviceId;
//!
//! # fn example() -> Result<(), nos_store::errors::StorageError> {
//! let e = TxnError::DeviceNotSynchronized { device: DeviceId::new("r1")? };
//! assert_eq!(e.effect_on_device(), EffectOnDevice::Unchanged);
//! # Ok(()) }
//! ```

use std::time::Duration;

use nos_connect::errors::ConnectionError;
use nos_data::diff::Difference;
use nos_data::errors::{DataError, ValidationReport};
use nos_data::path::DataPath;
use nos_devices::errors::DeviceError;
use nos_store::engine::{CommitNumber, DeviceId, Timestamp};
use nos_store::errors::{AuditError, GitError, StorageError};
use thiserror::Error;

use crate::plan::{PlanFingerprint, PlanStep};
use crate::tracked::IdTransaction;

/// What the device may have become when a transaction fails.
///
/// ```
/// use nos_txn::errors::EffectOnDevice;
///
/// assert_eq!(EffectOnDevice::Uncertain.label(), "incertain");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EffectOnDevice {
    /// The configuration in service (`running`) is certainly the earlier one.
    Unchanged,
    /// A request that modifies `running` was sent with no usable reply (timeout, cut,
    /// unreadable reply) or, on a `running` target, with a `<rpc-error>` (partial application
    /// possible in J1 because `error-option` is not written): `running` may or may not have changed.
    Uncertain,
    /// The device confirmed the change (or the re-read shows it): `running` has changed.
    Modified,
}

impl EffectOnDevice {
    /// Value of the tracking field `effect`: `unchanged`, `uncertain` or `modified`.
    ///
    /// ```
    /// use nos_txn::errors::EffectOnDevice;
    ///
    /// assert_eq!(EffectOnDevice::Modified.label(), "modifie");
    /// ```
    pub fn label(&self) -> &'static str {
        match self {
            EffectOnDevice::Unchanged => "inchange",
            EffectOnDevice::Uncertain => "incertain",
            EffectOnDevice::Modified => "modifie",
        }
    }

    /// Effect of a failure of step index `index_value` of `steps` with
    /// error `source` (pure function). The **effect point**
    /// is [`crate::plan::effect_point_index`] (`ValidateCandidate`, or `Edit` on `running`). Rule, in this order:
    ///
    /// 1. no effect point, or `index_value` outside `steps`: `Unchanged`;
    /// 2. `index_value` **after** the effect point: `Modified`, whatever the cause (a `unlock` that
    ///    follows a successful `commit` is never "unchanged");
    /// 3. `index_value` **before** the effect point: `Unchanged` (`running` is not touched; `candidate`
    ///    is cleaned up);
    /// 4. **at** the effect point: `Unchanged` if nothing was sent (`AbsentCapability`, `DeniedOperation`,
    ///    `ClosedSession` as cause) or, for `ValidateCandidate`, if the cause is a `<rpc-error>`
    ///    (`RFC6241-8.3.4.1-MUST-1`: `running` remains unchanged); otherwise `Uncertain` (timeout, cut,
    ///    unreadable reply; `Edit` on `running` with `<rpc-error>`, partial application
    ///    possible).
    ///
    /// ```no_run
    /// use nos_connect::errors::ConnectionError;
    /// use nos_data::tree::IdDatastore::Candidate;
    /// use nos_txn::errors::EffectOnDevice;
    /// use nos_txn::plan::PlanStep::*;
    ///
    /// let steps = [LockAction(Candidate), CheckSync, Edit(Candidate), ValidateCandidate, Unlock(Candidate)];
    /// // commit refused by item <rpc-error> : running unchanged
    /// let rpc = ConnectionError::Rpc { device: "r1".to_owned(), errors: Vec::new() };
    /// assert_eq!(EffectOnDevice::on_failure(&steps, 3, &rpc), EffectOnDevice::Unchanged);
    /// // unlock after the commit : modified
    /// assert_eq!(EffectOnDevice::on_failure(&steps, 4, &rpc), EffectOnDevice::Modified);
    /// ```
    pub fn on_failure(
        steps: &[PlanStep],
        index_value: usize,
        source: &ConnectionError,
    ) -> EffectOnDevice {
        let Some(point_effect) = crate::plan::effect_point_index(steps) else {
            return EffectOnDevice::Unchanged;
        };
        if index_value >= steps.len() {
            return EffectOnDevice::Unchanged;
        }
        if index_value > point_effect {
            return EffectOnDevice::Modified;
        }
        if index_value < point_effect {
            return EffectOnDevice::Unchanged;
        }
        match source.cause() {
            ConnectionError::AbsentCapability { .. }
            | ConnectionError::DeniedOperation { .. }
            | ConnectionError::ClosedSession => EffectOnDevice::Unchanged,
            ConnectionError::Rpc { .. } if steps[point_effect] == PlanStep::ValidateCandidate => {
                EffectOnDevice::Unchanged
            }
            _ => EffectOnDevice::Uncertain,
        }
    }
}

/// Error of module M4 (`nos-txn`). Its `Debug` is **manual**: the variants that carry a
/// difference (`OutOfSync`, `VerificationFailed`) only display the **number** of changes, never the
/// configuration values. Callers recognize the variants with `matches!`.
///
/// ```
/// use nos_txn::errors::TxnError;
///
/// let e = TxnError::InvalidFingerprint { text: "zz".to_owned(), reason: "64 digits expected".to_owned() };
/// assert!(e.to_string().contains("zz"));
/// ```
#[derive(Error)]
pub enum TxnError {
    /// The desired configuration violates the model (`validate`, scope `Config`); no plan is produced.
    /// The report gives all the faulty paths.
    #[error("desired configuration refused: {0}")]
    ValidationDenied(ValidationReport),

    /// The actual plan violates a security rule; no message has been sent.
    #[error("plan blocked by the security rules: {}", .rules.join(", "))]
    BlockedPlan {
        /// Identifiers of the blocking rules (without configuration value).
        rules: Vec<String>,
    },

    /// The security check could not evaluate the plan.
    #[error("rule evaluation impossible: {0}")]
    Rules(#[source] RuleError),

    /// The audit log refused the commit; no configuration commit is written.
    #[error("commit audit impossible: {0}")]
    Audit(#[source] Box<AuditError>),

    /// Error of `nos-data` **before any contact with the device** (no `From`: after the effect point,
    /// see `UnverifiedApplication`): different schemas (`SchemaDifferent`), edit not applicable
    /// (`apply_edition`), impossible encoding of `edit-config` (`InvalidAttribute`, because
    /// `encoder_edition_xml` returns a `Result`), difference not applicable.
    #[error("data: {0}")]
    Data(DataError),

    /// `fingerprint_expected` (the one the user saw) is not that of the plan. No connection.
    #[error("fingerprint of the plan: expected {expected_value}, computed {computed}")]
    DifferentFingerprint {
        /// Fingerprint announced to the user.
        expected_value: PlanFingerprint,
        /// Fingerprint of the plan presented to the application.
        computed: PlanFingerprint,
    },

    /// The guarded copy is no longer at the version the plan was computed
    /// on (new synchronization, other transaction). No connection. `NSO-TXN-HORSBANDE-01`.
    #[error(
        "device {device}: stale plan (computed on version {base}, the copy is at version {})",
        version_text(.present)
    )]
    ExpiredPlan {
        /// Device of the plan.
        device: DeviceId,
        /// Base version of the plan.
        base: CommitNumber,
        /// Current version of the copy; `None` if the copy no longer exists.
        present: Option<CommitNumber>,
    },

    /// A step failed on the device. `step` is the name of the tracking scope
    /// (constants `ETENDUE_*`: `connection`, `lock`, `sync_control`, `send`, `validation`, `commit`); `source` keeps the `<rpc-error>`;
    /// `effect` says whether `running` could have changed. The configuration copy
    /// is **unchanged** in all cases. `apply_plan` never produces `Modified` here
    /// (failures after the effect point are warnings or `UnverifiedApplication`).
    ///
    /// The text says, depending on the effect, `the device is unchanged`, or `the device state is
    /// unknown: run check-sync`, or `the device was modified: run check-sync`.
    #[error("device {device}: failure at step {step}: {source} ; {}", advice_effect(.effect))]
    DeviceFailure {
        /// Device concerned.
        device: DeviceId,
        /// Failing step (name of the tracking scope).
        step: String,
        /// Error of `nos-connect`.
        source: Box<ConnectionError>,
        /// Possible effect on `running` ([`EffectOnDevice::on_failure`]).
        effect: EffectOnDevice,
    },

    /// Steps succeeded but the re-read differs from the desired configuration. The device **is
    /// modified**; the copy and history are unchanged. `difference` goes from the desired configuration to
    /// the re-read (`+`: on the device only).
    #[error("device {device}: verification failed, the re-read differs from the wanted config ({} change(s)); the device was modified, the copy is unchanged", .difference.changes().len())]
    VerificationFailed {
        /// Device concerned.
        device: DeviceId,
        /// Difference between the desired configuration and the re-read.
        difference: Difference,
    },

    /// Store error before any contact with the device (reading
    /// the copy, empty author, incompatible schema).
    #[error("storage: {0}")]
    Storage(#[source] StorageError),

    /// Error of `nos-devices` before any contact with the device (missing credentials,
    /// incompatible profile, unreadable inventory). No `From`: build with `Box::new`.
    #[error("{0}")]
    Device(Box<DeviceError>),

    /// WP106 contract addition (step `CheckSync`): the device read before sending
    /// differs from the guarded copy (change made outside the tool, `NSO-TXN-HORSBANDE-01`). Nothing
    /// was sent; the usual cleanup (`unlock`) took place. `difference` goes from the copy to
    /// the device (`+`: on the device only). Remedy: `sync-from`, then recompute the plan.
    #[error("device {device}: out of sync, the device differs from the copy ({} change(s)); nothing was sent, run sync-from then recompute the plan", .difference.changes().len())]
    OutOfSync {
        /// Device concerned.
        device: DeviceId,
        /// Difference between the copy and the device read.
        difference: Difference,
    },

    /// WP106 contract addition (intent marker): a previous transaction on this device
    /// must be resolved (start without end, or `uncertain` / `modified` failure: see
    /// `unfinished_transactions`). No connection. Remedy: `check-sync`, then `sync-from` (which
    /// closes it explicitly) or `device <id> acknowledge`.
    #[error(
        "device {device}: transaction {transaction} (commit {commit}) is not closed; run check-sync then sync-from"
    )]
    UnfinishedTransaction {
        /// Device concerned.
        device: DeviceId,
        /// Unclosed transaction.
        transaction: IdTransaction,
        /// Commit of its start marker.
        commit: CommitNumber,
    },

    /// The device is not in the inventory.
    #[error("device {device}: unknown in the inventory")]
    UnknownDevice {
        /// Requested name.
        device: DeviceId,
    },

    /// The device has no guarded copy: first do `sync-from`.
    #[error("device {device}: no configuration copy, synchronize first")]
    DeviceNotSynchronized {
        /// Device concerned.
        device: DeviceId,
    },

    /// WP106 contract addition: the plan is that of a device other than `eq`. No connection.
    #[error("the plan is that of the device {plan}, not of {provided}")]
    DifferentDevice {
        /// Device of the plan.
        plan: DeviceId,
        /// Device provided to `apply_plan`.
        provided: DeviceId,
    },

    /// WP106 contract addition: the device confirmed the steps (at least `commit`, or
    /// `edit-config` on target `running`) but the re-read failed (connection cut, unreadable XML,
    /// element outside schema). The device **is modified**, unverified; the copy is unchanged.
    #[error("device {device}: change applied but not verified: {source}")]
    UnverifiedApplication {
        /// Device concerned.
        device: DeviceId,
        /// Error of the re-read.
        source: Box<DeviceError>,
    },

    /// WP106 contract addition: the device is modified **and** verified, but the store refused the
    /// commit (`BaseObsolete` if another write went through, `Engine` "to reopen", disk full…).
    /// The copy did not take the change (see [`TxnError::copy_certainly_unchanged`]).
    #[error(
        "device {device}: change applied and verified on the device, but the copy was not recorded (base {base}): {source}"
    )]
    UnrecordedCopy {
        /// Device concerned.
        device: DeviceId,
        /// Base version of the plan.
        base: CommitNumber,
        /// Store error.
        source: Box<StorageError>,
    },

    /// WP106 contract addition: malformed fingerprint text (`FromStr` of `PlanFingerprint`).
    #[error("fingerprint {text:?} invalid: {reason}")]
    InvalidFingerprint {
        /// Text received.
        text: String,
        /// Rule not respected.
        reason: String,
    },

    /// WP106 contract addition: malformed transaction identifier text.
    #[error("transaction identifier {text:?} invalid: {reason}")]
    InvalidIdentifier {
        /// Text received.
        text: String,
        /// Rule not respected.
        reason: String,
    },

    // ------------------------------------------------------------------------------------------
    // Variants added by the J2 contract (WP203): multi-device transactions, fine locks, confirmed commit.
    // They are at the **end** of the enumeration (J1 intact).
    // ------------------------------------------------------------------------------------------
    /// J2: the fine lock of a device was not obtained within the time
    /// limit (`LockManager::acquire`). Names the device that blocks, the transaction that
    /// **holds** it (if held) and the transaction **ahead** in the
    /// queue (if the request waits behind another). No connection, no
    /// commit: `Unchanged`. Remedy: retry later.
    #[error(
        "device {device}: lock not obtained within {} ms (holder: {}, ahead in the queue: {}); nothing was sent, retry later",
        .timeout.as_millis(),
        transaction_text(.holder),
        transaction_text(.ahead)
    )]
    LockNotObtained {
        /// Device whose lock is refused (the first, in name order, that blocks).
        device: DeviceId,
        /// Transaction holding this lock, if held.
        holder: Option<IdTransaction>,
        /// First pending transaction ahead of this request for this lock, if any.
        ahead: Option<IdTransaction>,
        /// Expected delay before giving up (zero: immediate retry).
        timeout: Duration,
    },

    /// J2: the owner requests a lock it already holds. Locks are not
    /// re-entrant (waiting for oneself would be a deadlock):
    /// **immediate** refusal. Programming error of the caller; `Unchanged`.
    #[error(
        "device {device}: transaction {owner} already holds this lock (locks are not re-entrant)"
    )]
    LockAlreadyHeld {
        /// Device whose lock is already held by the same owner.
        device: DeviceId,
        /// Owner (the transaction requesting again).
        owner: IdTransaction,
    },

    /// J2: the version of a device's copy is no longer the one the plan was
    /// computed on (another transaction wrote in the meantime). Detected
    /// **under lock, before any sending** (`NSO-TXN-CONCURRENCE-02`). `branches` names the paths that
    /// changed between `base` and `present` (`branches_different` of M3, WP202); empty if the
    /// difference could not be computed. No automatic retry in J2. `Unchanged`.
    #[error(
        "device {device}: conflict, the copy went from version {base} to version {} ({} branch(es) changed); nothing was sent, recompute the plan",
        version_text(.present),
        .branches.len()
    )]
    TransactionConflict {
        /// Conflicting device (the first in name order).
        device: DeviceId,
        /// Base version of the plan.
        base: CommitNumber,
        /// Current version of the copy; `None` if the copy no longer exists.
        present: Option<CommitNumber>,
        /// Paths that changed between the two versions, sorted.
        branches: Vec<DataPath>,
    },

    /// J2: the transaction failed **and** rollback to the prior state could not be verified for
    /// some devices (reconnection impossible, `cancel-commit` without response, restoration
    /// refused). Only exception to "all or nothing": these devices remain "to resolve"
    /// (open start marker) until `transaction resume`, `device <id> sync-from` or
    /// `device <id> acknowledge`. `cause` is the error that triggered the abort. Effect:
    /// `Uncertain`.
    #[error(
        "transaction {transaction} aborted, but the state of {} is not safe: run transaction reprendre or equipement <id> sync-from (cause of the abort: {cause})",
        devices_text(.devices)
    )]
    IncompleteAbandon {
        /// Aborted transaction.
        transaction: IdTransaction,
        /// Devices whose state is not safe, sorted.
        devices: Vec<DeviceId>,
        /// Error that caused the abort.
        cause: Box<TxnError>,
    },

    /// J2: `--confirmed` requested for devices that cannot keep a confirmed commit
    /// **after the end of the session** (`:confirmed-commit:1.1`, hence `persist`, absent: no
    /// `candidate`, or only `1.0`). Refused **before any connection**. `Unchanged`.
    #[error(
        "device(s) {}: persistent confirmed commit (:confirmed-commit:1.1) not announced; nothing was sent",
        devices_text(.devices)
    )]
    UnsupportedConfirmation {
        /// Incapable devices, sorted.
        devices: Vec<DeviceId>,
    },

    /// J2: no pending confirmation carries this identifier
    /// (unknown, already confirmed, cancelled, or already observed
    /// expired), or none exists (`transaction` absent). Nothing is sent.
    #[error("{}", unknown_confirmation_text(.transaction))]
    UnknownConfirmation {
        /// Requested identifier, if one was given.
        transaction: Option<IdTransaction>,
    },

    /// J2: several confirmations are pending and
    /// no identifier was given. Nothing is sent.
    #[error(
        "several confirmations pending ({}): give the transaction identifier",
        transactions_text(.waiting)
    )]
    AmbiguousConfirmation {
        /// Pending transactions, from nearest to furthest deadline.
        waiting: Vec<IdTransaction>,
    },

    /// J2: the confirmation deadline has passed; the devices
    /// have returned (or will return) on their own (`RFC6241-8.4.1-MUST-1`).
    /// Nothing is sent: run `transaction resume` to observe it and close.
    #[error(
        "transaction {transaction}: the confirmation expired (deadline {until} ms UTC); run transaction reprendre"
    )]
    ConfirmationExpired {
        /// Transaction concerned.
        transaction: IdTransaction,
        /// Recorded deadline, in Unix UTC milliseconds.
        until: Timestamp,
    },

    /// J2: the token `persist` / `persist-id` is refused: invalid form (outside `[A-Za-z0-9._-]`, empty
    /// or more than 64 characters) or different from that of the pending transaction. The token is
    /// **not copied** into the message. Nothing is sent; the wait remains valid.
    #[error("confirmation token refused: {reason}")]
    InvalidToken {
        /// Target transaction, if known.
        transaction: Option<IdTransaction>,
        /// Rule not respected, without the token value.
        reason: String,
    },

    /// J2: the same transaction contains two changes
    /// for the same device (`Transaction::modify`). Nothing is computed.
    #[error("device {device}: already changed in this transaction (one change per device only)")]
    DeviceAlreadyModified {
        /// Device given twice.
        device: DeviceId,
    },

    /// J2: the transaction contains no change. Nothing is computed or written.
    #[error("empty transaction: no device change")]
    EmptyTransaction,

    /// J2: inconsistent transaction settings (`TransactionSettings::verify`). Nothing is sent.
    #[error("invalid transaction settings: {field}: {reason}")]
    InvalidSettings {
        /// Faulty field.
        field: String,
        /// Rule not respected.
        reason: String,
    },

    /// J2: the desired configuration of **a device in a transaction** violates the model (`validate_complete`,
    /// time 1 of `schedule`). Unlike `ValidationDenied` of J1 (single-field variant, which locked J1 tests
    /// build and which is therefore not changed), this one **names the device**.
    /// No connection, no commit. Effect `Unchanged`; code 7.
    #[error("device {device}: wanted configuration refused: {report}")]
    DeviceValidationDenied {
        /// Device whose desired configuration is refused (the first in name order).
        device: DeviceId,
        /// All violations of this device.
        report: ValidationReport,
    },

    /// J2 (resume): after automatic return, the re-read configuration of the
    /// device differs **both** from the copy and from the transaction target (hash
    /// `target` of the start marker): a **manual** change occurred after the stop.
    /// Resume **refuses to overwrite it** unless explicit option (`--overwrite`). `difference` goes
    /// from the copy to the re-read; the marker stays open. Effect: `Uncertain`.
    #[error(
        "device {device}: manual change detected after the stop ({} change(s) relative to the copy); nothing was overwritten, run transaction reprendre --overwrite to return to the copy",
        .difference.changes().len()
    )]
    ManualChangeDetected {
        /// Device concerned.
        device: DeviceId,
        /// Difference between the copy and the re-read.
        difference: Difference,
    },
}

/// Errors specific to J8 queue operations. They remain separate from [`TxnError`] so that
/// adding queue commands does not break the exhaustive `match` of M4 consumers.
/// Errors from the existing transactional path are kept in [`Self::Transaction`].
#[derive(Error)]
pub enum CommitQueueError {
    /// A queue number designates no item.
    #[error("queue item {id} unknown")]
    UnknownItem {
        /// Identifier sought.
        id: crate::commit_queue::IdElement,
    },
    /// The item is locked and cannot be resumed.
    #[error("queue item {id} locked")]
    LockedItem {
        /// Item identifier.
        id: crate::commit_queue::IdElement,
        /// Cause of the lock.
        reason: String,
    },
    /// The item cannot be modified during its sending.
    #[error("queue item {id} being sent")]
    InProgressItem {
        /// Item identifier.
        id: crate::commit_queue::IdElement,
    },
    /// A send failed for the indicated device.
    #[error("queue item: sending to {device} failed")]
    SendFailed {
        /// Targeted device.
        device: DeviceId,
        /// Step and cause, without configuration data.
        reason: String,
    },
    /// The return of a finished item could not be prepared.
    #[error("queue item {id}: rollback impossible for {} device(s)", .devices.len())]
    QueueRollbackFailed {
        /// Identifier to reverse.
        id: crate::commit_queue::IdElement,
        /// Failed devices.
        devices: Vec<DeviceId>,
    },
    /// The timeout has expired; the item may continue in the background.
    #[error("queue item {id}: timeout exceeded")]
    TimeoutExceeded {
        /// Expected identifier.
        id: crate::commit_queue::IdElement,
    },
    /// The persistent state of the queue is inconsistent or unreadable.
    #[error("commit queue corrupted")]
    CorruptQueue {
        /// Short cause, without sensitive data.
        reason: String,
    },
    /// Error of the existing M4 transactional path.
    #[error("transaction: processing failed")]
    Transaction(#[source] Box<TxnError>),
    /// Active capacity exceeded; no bytes were written and no sending started.
    #[error("commit queue full: admission capacity exceeded")]
    FullQueue {
        /// Observed active items.
        elements: usize,
        /// Active item limit.
        limit_items: usize,
        /// Observed active bytes.
        bytes: usize,
        /// Active bytes limit.
        limit_bytes: usize,
    },
    /// A bypass commit overlaps an item that is already queued.
    #[error("commit queue bypass conflicts with active item {id}")]
    BypassConflict {
        /// Earlier item that touches a device in the bypass request.
        id: crate::commit_queue::IdElement,
    },
    /// A device connection failure is retryable after the configured delay.
    #[error("commit queue cannot currently reach device {device}")]
    TransientSendFailed {
        /// Device whose configuration has not yet been applied.
        device: DeviceId,
        /// Sanitized cause shown in the queue's transient error view.
        reason: String,
    },
    /// Zero setting or deadline not representable by the clock.
    #[error("invalid queue settings")]
    InvalidSettings,
}

impl std::fmt::Debug for CommitQueueError {
    /// Returns only variants and identifiers, never a remote cause or a payload.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownItem { id } => f.debug_tuple("ElementInconnu").field(id).finish(),
            Self::LockedItem { id, .. } => f.debug_tuple("ElementVerrouille").field(id).finish(),
            Self::InProgressItem { id } => f.debug_tuple("ElementEnCours").field(id).finish(),
            Self::SendFailed { device, .. } => f.debug_tuple("EnvoiEchoue").field(device).finish(),
            Self::QueueRollbackFailed { id, devices } => f
                .debug_struct("RetourFileEchoue")
                .field("id", id)
                .field("equipements", devices)
                .finish(),
            Self::TimeoutExceeded { id } => f.debug_tuple("DelaiDepasse").field(id).finish(),
            Self::CorruptQueue { .. } => f.write_str("FileCorrompue([cause redacted])"),
            Self::Transaction(_) => f.write_str("Transaction([details redacted])"),
            Self::FullQueue {
                elements,
                limit_items,
                bytes,
                limit_bytes,
            } => f
                .debug_struct("FilePleine")
                .field("elements", elements)
                .field("limite_elements", limit_items)
                .field("octets", bytes)
                .field("limite_octets", limit_bytes)
                .finish(),
            Self::BypassConflict { id } => {
                f.debug_tuple("ContournementEnConflit").field(id).finish()
            }
            Self::TransientSendFailed { device, .. } => {
                f.debug_tuple("EnvoiPassagerEchoue").field(device).finish()
            }
            Self::InvalidSettings => f.write_str("ReglagesInvalides"),
        }
    }
}

impl std::fmt::Debug for TxnError {
    /// Like a derived `Debug`, except `OutOfSync` and `VerificationFailed`: `changes` (a number) instead
    /// of the difference, which contains configuration values.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TxnError::ValidationDenied(r) => f.debug_tuple("ValidationRefusee").field(r).finish(),
            TxnError::BlockedPlan { rules } => {
                f.debug_struct("PlanBloque").field("regles", rules).finish()
            }
            TxnError::Rules(e) => f.debug_tuple("Regles").field(e).finish(),
            TxnError::Audit(e) => f.debug_tuple("Audit").field(e).finish(),
            TxnError::Data(e) => f.debug_tuple("Donnees").field(e).finish(),
            TxnError::DifferentFingerprint {
                expected_value,
                computed,
            } => f
                .debug_struct("EmpreinteDifferente")
                .field("attendue", expected_value)
                .field("calculee", computed)
                .finish(),
            TxnError::ExpiredPlan {
                device,
                base,
                present,
            } => f
                .debug_struct("PlanPerime")
                .field("equipement", device)
                .field("base", base)
                .field("actuelle", present)
                .finish(),
            TxnError::DeviceFailure {
                device,
                step,
                source,
                effect,
            } => f
                .debug_struct("EchecEquipement")
                .field("equipement", device)
                .field("etape", step)
                .field("source", source)
                .field("effet", effect)
                .finish(),
            TxnError::VerificationFailed { device, difference } => f
                .debug_struct("VerificationEchouee")
                .field("equipement", device)
                .field("changements", &difference.changes().len())
                .finish(),
            TxnError::Storage(e) => f.debug_tuple("Stockage").field(e).finish(),
            TxnError::Device(e) => f.debug_tuple("Equipement").field(e).finish(),
            TxnError::UnknownDevice { device } => f
                .debug_struct("EquipementInconnu")
                .field("equipement", device)
                .finish(),
            TxnError::DeviceNotSynchronized { device } => f
                .debug_struct("EquipementNonSynchronise")
                .field("equipement", device)
                .finish(),
            TxnError::OutOfSync { device, difference } => f
                .debug_struct("HorsSynchro")
                .field("equipement", device)
                .field("changements", &difference.changes().len())
                .finish(),
            TxnError::UnfinishedTransaction {
                device,
                transaction,
                commit,
            } => f
                .debug_struct("TransactionInachevee")
                .field("equipement", device)
                .field("transaction", transaction)
                .field("commit", commit)
                .finish(),
            TxnError::DifferentDevice { plan, provided } => f
                .debug_struct("EquipementDifferent")
                .field("plan", plan)
                .field("fourni", provided)
                .finish(),
            TxnError::UnverifiedApplication { device, source } => f
                .debug_struct("ApplicationNonVerifiee")
                .field("equipement", device)
                .field("source", source)
                .finish(),
            TxnError::UnrecordedCopy {
                device,
                base,
                source,
            } => f
                .debug_struct("CopieNonEnregistree")
                .field("equipement", device)
                .field("base", base)
                .field("source", source)
                .finish(),
            TxnError::InvalidFingerprint { text, reason } => f
                .debug_struct("EmpreinteInvalide")
                .field("texte", text)
                .field("raison", reason)
                .finish(),
            TxnError::InvalidIdentifier { text, reason } => f
                .debug_struct("IdentifiantInvalide")
                .field("texte", text)
                .field("raison", reason)
                .finish(),
            TxnError::LockNotObtained {
                device,
                holder,
                ahead,
                timeout,
            } => f
                .debug_struct("VerrouNonObtenu")
                .field("equipement", device)
                .field("detenteur", holder)
                .field("devant", ahead)
                .field("delai", timeout)
                .finish(),
            TxnError::LockAlreadyHeld { device, owner } => f
                .debug_struct("VerrouDejaTenu")
                .field("equipement", device)
                .field("proprietaire", owner)
                .finish(),
            TxnError::TransactionConflict {
                device,
                base,
                present,
                branches,
            } => f
                .debug_struct("ConflitTransaction")
                .field("equipement", device)
                .field("base", base)
                .field("actuelle", present)
                .field("branches", &branches.len())
                .finish(),
            TxnError::IncompleteAbandon {
                transaction,
                devices,
                cause,
            } => f
                .debug_struct("AbandonIncomplet")
                .field("transaction", transaction)
                .field("equipements", devices)
                .field("cause", cause)
                .finish(),
            TxnError::UnsupportedConfirmation { devices } => f
                .debug_struct("ConfirmationNonSupportee")
                .field("equipements", devices)
                .finish(),
            TxnError::UnknownConfirmation { transaction } => f
                .debug_struct("ConfirmationInconnue")
                .field("transaction", transaction)
                .finish(),
            TxnError::AmbiguousConfirmation { waiting } => f
                .debug_struct("ConfirmationAmbigue")
                .field("en_attente", waiting)
                .finish(),
            TxnError::ConfirmationExpired { transaction, until } => f
                .debug_struct("ConfirmationExpiree")
                .field("transaction", transaction)
                .field("jusqu_a", until)
                .finish(),
            // The token is never written: only the transaction and the rule.
            TxnError::InvalidToken {
                transaction,
                reason,
            } => f
                .debug_struct("JetonInvalide")
                .field("transaction", transaction)
                .field("raison", reason)
                .finish(),
            TxnError::DeviceAlreadyModified { device } => f
                .debug_struct("EquipementDejaModifie")
                .field("equipement", device)
                .finish(),
            TxnError::EmptyTransaction => f.write_str("TransactionVide"),
            TxnError::InvalidSettings { field, reason } => f
                .debug_struct("ReglagesInvalides")
                .field("champ", field)
                .field("raison", reason)
                .finish(),
            TxnError::DeviceValidationDenied { device, report } => f
                .debug_struct("ValidationRefuseeEquipement")
                .field("equipement", device)
                .field("rapport", report)
                .finish(),
            TxnError::ManualChangeDetected { device, difference } => f
                .debug_struct("ChangementManuelDetecte")
                .field("equipement", device)
                .field("changements", &difference.changes().len())
                .finish(),
        }
    }
}

fn advice_effect(effect: &EffectOnDevice) -> &'static str {
    match effect {
        EffectOnDevice::Unchanged => "the device is unchanged",
        EffectOnDevice::Uncertain => "the state of the device is unknown: run check-sync",
        EffectOnDevice::Modified => "the device was modified: run check-sync",
    }
}

fn version_text(v: &Option<CommitNumber>) -> String {
    match v {
        Some(n) => n.to_string(),
        None => "none".to_owned(),
    }
}

fn transaction_text(t: &Option<IdTransaction>) -> String {
    match t {
        Some(id) => id.to_string(),
        None => "none".to_owned(),
    }
}

fn transactions_text(ts: &[IdTransaction]) -> String {
    ts.iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

fn devices_text(es: &[DeviceId]) -> String {
    es.iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

fn unknown_confirmation_text(t: &Option<IdTransaction>) -> String {
    match t {
        Some(id) => format!("transaction {id}: no pending confirmation with this identifier"),
        None => "no pending confirmation".to_owned(),
    }
}

impl TxnError {
    /// What the device may have become (the "Effect" column of the module table): `Unchanged` for
    /// all pre-contact variants (including `OutOfSync` and `UnfinishedTransaction`); the field
    /// `effect` for `DeviceFailure`; `Modified` for
    /// `VerificationFailed`, `UnverifiedApplication` and `UnrecordedCopy`.
    ///
    /// ```
    /// use nos_txn::errors::{EffectOnDevice, TxnError};
    /// use nos_store::engine::{DeviceId, CommitNumber};
    ///
    /// # fn example() -> Result<(), nos_store::errors::StorageError> {
    /// let e = TxnError::ExpiredPlan {
    ///     device: DeviceId::new("r1")?,
    ///     base: CommitNumber(3),
    ///     present: Some(CommitNumber(4)),
    /// };
    /// assert_eq!(e.effect_on_device(), EffectOnDevice::Unchanged);
    /// # Ok(()) }
    /// ```
    pub fn effect_on_device(&self) -> EffectOnDevice {
        match self {
            TxnError::ValidationDenied(_)
            | TxnError::BlockedPlan { .. }
            | TxnError::Rules(_)
            | TxnError::Data(_)
            | TxnError::DifferentFingerprint { .. }
            | TxnError::ExpiredPlan { .. }
            | TxnError::Storage(_)
            | TxnError::Device(_)
            | TxnError::OutOfSync { .. }
            | TxnError::UnfinishedTransaction { .. }
            | TxnError::UnknownDevice { .. }
            | TxnError::DeviceNotSynchronized { .. }
            | TxnError::DifferentDevice { .. }
            | TxnError::InvalidFingerprint { .. }
            | TxnError::InvalidIdentifier { .. }
            | TxnError::LockNotObtained { .. }
            | TxnError::LockAlreadyHeld { .. }
            | TxnError::TransactionConflict { .. }
            | TxnError::UnsupportedConfirmation { .. }
            | TxnError::UnknownConfirmation { .. }
            | TxnError::AmbiguousConfirmation { .. }
            | TxnError::ConfirmationExpired { .. }
            | TxnError::InvalidToken { .. }
            | TxnError::DeviceAlreadyModified { .. }
            | TxnError::EmptyTransaction
            | TxnError::DeviceValidationDenied { .. }
            | TxnError::InvalidSettings { .. } => EffectOnDevice::Unchanged,
            TxnError::IncompleteAbandon { .. } | TxnError::ManualChangeDetected { .. } => {
                EffectOnDevice::Uncertain
            }
            TxnError::DeviceFailure { effect, .. } => *effect,
            TxnError::VerificationFailed { .. }
            | TxnError::UnverifiedApplication { .. }
            | TxnError::UnrecordedCopy { .. }
            | TxnError::Audit(_) => EffectOnDevice::Modified,
        }
    }

    /// `true` if the guarded copy is **certainly** that from before the transaction: all
    /// variants except `UnrecordedCopy` whose cause is `Io`, `Engine`, `Corrupted` or
    /// `InsufficientSpace` (the commit may have become durable just before the error; after reopening
    /// the store, the copy is either the old or the new one, never an intermediate state).
    /// `BaseObsolete`, `UnknownDevice`, `Data`, `SchemaIncompatible`, `InvalidIdentifier` and
    /// the other refusals before write give `true`.
    ///
    /// ```
    /// use nos_txn::errors::TxnError;
    ///
    /// # fn example(e: &TxnError) {
    /// if !e.copy_certainly_unchanged() {
    ///     println!("reopen the store then re-read the copy");
    /// }
    /// # }
    /// ```
    pub fn copy_certainly_unchanged(&self) -> bool {
        match self {
            TxnError::UnrecordedCopy { source, .. } => !matches!(
                source.as_ref(),
                StorageError::Io { .. }
                    | StorageError::Engine { .. }
                    | StorageError::Corrupted { .. }
                    | StorageError::InsufficientSpace { .. }
            ),
            TxnError::Audit(audit_err) => match audit_err.as_ref() {
                AuditError::Write { .. } => false,
                AuditError::FullDisk { message } => message == "audit quota reached",
                AuditError::Storage(source) => !matches!(
                    source,
                    StorageError::Io { .. }
                        | StorageError::Engine { .. }
                        | StorageError::Corrupted { .. }
                        | StorageError::InsufficientSpace { .. }
                ),
                _ => true,
            },
            _ => true,
        }
    }

    /// `error-tag` of the first `<rpc-error>` of severity `error` carried by the error (cause of a
    /// `DeviceFailure`, `Rpc` under the wrapper `Operation` included); `None` otherwise. It is the value
    /// of the tracking field `error_tag`.
    ///
    /// ```
    /// use nos_txn::errors::TxnError;
    ///
    /// # fn example(e: &TxnError) {
    /// assert!(e.rpc_label().is_none() || e.to_string().contains("rpc"));
    /// # }
    /// ```
    pub fn rpc_label(&self) -> Option<&str> {
        match self {
            TxnError::DeviceFailure { source, .. } => match source.cause() {
                ConnectionError::Rpc { errors, .. } => errors
                    .iter()
                    .find(|e| e.severity == nos_connect::errors::RpcSeverity::Error)
                    .map(|e| e.label.as_text()),
                _ => None,
            },
            _ => None,
        }
    }
}

/// Error of the security rules engine (J7, contract WP701 §4.6; body WP717).
///
/// No message contains a configuration
/// value (only rule names and paths).
///
/// ```
/// use nos_txn::errors::RuleError;
///
/// let e = RuleError::DuplicateRule { rule: "aaa-protege".to_owned() };
/// assert_eq!(e.to_string(), "rule aaa-protege defined twice");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RuleError {
    /// Invalid pattern or definition; the set is not loaded.
    #[error("rule {rule}: invalid expression ({reason})")]
    InvalidExpression {
        /// Faulty rule.
        rule: String,
        /// What is wrong.
        reason: String,
    },
    /// A device of the plan has no context.
    #[error("device {device}: rules context missing")]
    AbsentContext {
        /// Device without context.
        device: DeviceId,
    },
    /// Two rules bear the same name.
    #[error("rule {rule} defined twice")]
    DuplicateRule {
        /// Duplicate name.
        rule: String,
    },
    /// Rule cited (exemption) but absent from the set.
    #[error("unknown rule {rule}")]
    UnknownRule {
        /// Cited name.
        rule: String,
    },
    /// Empty, too long or forbidden-character exemption justification.
    #[error("waiver: justification missing or invalid")]
    JustificationAbsent,
    /// The author of the plan attempts to lift their own block.
    #[error("the plan author cannot waive their own block")]
    ForbiddenWaiverPlanAuthor,
    /// The actor does not have the requested right.
    #[error("user {user}: right {permission} missing")]
    InsufficientPermissions {
        /// User.
        user: String,
        /// Requested right.
        permission: String,
    },
    /// Exemption that does not target this plan (fingerprint) or is inconsistent.
    #[error("waiver for {rule} invalid: {reason}")]
    InvalidWaiver {
        /// Targeted rule.
        rule: String,
        /// What is wrong.
        reason: String,
    },
    /// Too many rules in the set.
    #[error("{count} rules: at most {max}")]
    TooManyRules {
        /// Number given.
        count: usize,
        /// Maximum.
        max: usize,
    },
}

/// Error of a wave-based deployment (J7, contract WP701 §5.5; body WP718).
///
/// Derives only `Debug` (it carries errors from M3 and M4).
///
/// ```
/// use nos_txn::errors::WavesError;
///
/// let e = WavesError::Cancelled { wave: 2 };
/// assert_eq!(e.to_string(), "deployment cancelled during wave 2");
/// ```
#[derive(Debug, Error)]
pub enum WavesError {
    /// Strategy or option out of bounds; nothing is sent.
    #[error("invalid wave strategy: {field}: {reason}")]
    InvalidStrategy {
        /// Faulty field.
        field: String,
        /// Rule not respected.
        reason: String,
    },
    /// Device of a group absent from the target.
    #[error("device {device}: missing from the deployment target")]
    UnknownTarget {
        /// Unknown device.
        device: DeviceId,
    },
    /// The application of a wave fails (after return, depending on policy).
    #[error("wave {wave}: application impossible: {source}")]
    Application {
        /// Wave number.
        wave: usize,
        /// Error of M4.
        #[source]
        source: Box<TxnError>,
    },
    /// Negative health check; the return succeeded.
    #[error(
        "wave {wave}: negative health check ({}); rollback done",
        devices_text(.devices)
    )]
    HealthFailure {
        /// Wave number.
        wave: usize,
        /// Sick devices, sorted.
        devices: Vec<DeviceId>,
    },
    /// The return of a wave failed on M4.
    #[error("wave {wave}: rollback impossible: {source}")]
    Rollback {
        /// Wave number.
        wave: usize,
        /// Error of M4.
        #[source]
        source: Box<TxnError>,
    },
    /// Critical error: some devices could not be restored to their initial state.
    #[error(
        "ALERT: rollback failed on {}; intervention required",
        devices_text(.devices)
    )]
    RollbackFailed {
        /// Devices in an unknown state, sorted.
        devices: Vec<DeviceId>,
    },
    /// The encoded inverse plan exceeds the contractual ceiling; no network message was sent.
    #[error("inverse plan too large ({bytes_size} bytes, maximum {maximum})")]
    InversePlanTooBig {
        /// Total size computed without copy allocation.
        bytes_size: usize,
        /// Per-wave ceiling.
        maximum: usize,
    },
    /// The deployment state could not be persisted; nothing is sent for this step.
    #[error("deployment state persistence impossible: {0}")]
    Persistence(#[source] Box<StorageError>),
    /// A security rule blocks the plan of a wave.
    #[error("wave {wave}: plan blocked by the rules {}", .rules.join(", "))]
    Rule {
        /// Wave number.
        wave: usize,
        /// Rules at issue.
        rules: Vec<String>,
    },
    /// The operator cancelled the deployment.
    #[error("deployment cancelled during wave {wave}")]
    Cancelled {
        /// Wave in progress.
        wave: usize,
    },
    /// The rules engine failed (context absent…).
    #[error("rules: {0}")]
    Rules(#[source] RuleError),
    /// The audit could not be written (fail-closed).
    #[error("audit impossible: {0}")]
    Audit(#[source] Box<AuditError>),
    /// Replay of the inverse plan after stop restored only part of the devices.
    #[error("partial resumption of the deployment; state to examine for {} devices", .devices.len())]
    PartialResumption {
        /// Devices that were not restored with certainty.
        devices: Vec<DeviceId>,
    },
}

/// Error of the proposal workflow (J7, contract WP701 §6.3; body WP720).
///
/// ```
/// use nos_txn::errors::ProposalError;
///
/// let e = ProposalError::SelfApprovalForbidden;
/// assert_eq!(e.to_string(), "the author of a proposal cannot approve it");
/// ```
#[derive(Debug, Error)]
pub enum ProposalError {
    /// Empty or inconsistent content.
    #[error("invalid proposal: {reason}")]
    InvalidPlan {
        /// What is wrong.
        reason: String,
    },
    /// No actor identified.
    #[error("actor missing")]
    AbsentActor,
    /// Unknown proposal.
    #[error("proposal {id} not found")]
    Absent {
        /// Identifier sought.
        id: String,
    },
    /// Forbidden transition from the current state.
    #[error("forbidden transition: expected state {expected}, current state {current}")]
    InvalidState {
        /// Expected state(s), in plain words.
        expected: String,
        /// Current state.
        current: String,
    },
    /// The fingerprint presented by the reviewer differs from the current plan; no approval is created.
    #[error("fingerprint of the shown plan differs from the current fingerprint")]
    DifferentViewFingerprint {
        /// Fingerprint the reviewer saw and confirmed.
        view: PlanFingerprint,
        /// Fingerprint of the currently kept plan.
        current_entry: PlanFingerprint,
    },
    /// Four-eyes rule.
    #[error("the author of a proposal cannot approve it")]
    SelfApprovalForbidden,
    /// Missing NACM right.
    #[error("user {user}: right {permission} missing")]
    InsufficientPermissions {
        /// User.
        user: String,
        /// Requested right.
        permission: String,
    },
    /// Deployment of an unapproved proposal.
    #[error("proposal not approved (state {current})")]
    NotApproved {
        /// Current state.
        current: String,
    },
    /// The application failed.
    #[error("deployment impossible: {0}")]
    Application(#[source] Box<TxnError>),
    /// The recomputed plan differs from the approved plan; the proposal is stale.
    #[error(
        "plan changed since approval (approved {approved_one}, recomputed {recalculated}): proposal stale"
    )]
    PlanChange {
        /// Approved content fingerprint.
        approved_one: PlanFingerprint,
        /// Recomputed content fingerprint.
        recalculated: PlanFingerprint,
    },
    /// A non-exempted `Blocked` verdict prohibits the approval.
    #[error("blocked by the rules {}", .rules.join(", "))]
    BlockedByRule {
        /// Rules at issue.
        rules: Vec<String>,
    },
    /// Comment on a line that does not exist in the plan.
    #[error("unknown plan line")]
    UnknownLine,
    /// File of a branch outside `devices/` and `services/`.
    #[error("file outside the tree: {path}")]
    FileOutOfTree {
        /// Relative path.
        path: String,
    },
    /// A service file exists on the branch, but the J7
    /// proposal format only carries per-device changes.
    #[error("service file not supported by proposals: {path}")]
    ServiceNotTakenOver {
        /// Relative path of the file; no configuration value.
        path: String,
    },
    /// Repeated concurrent writes during deployment; the proposal remains approved.
    #[error("deployment abandoned: the configuration keeps changing (retry)")]
    Concurrency,
    /// The rules engine failed.
    #[error("rules: {0}")]
    Rules(#[source] RuleError),
    /// The audit could not be written (fail-closed).
    #[error("audit impossible: {0}")]
    Audit(#[source] Box<AuditError>),
    /// Store error.
    #[error("storage: {0}")]
    Storage(#[source] Box<StorageError>),
    /// Git repository error.
    #[error("Git: {0}")]
    Git(#[source] GitError),
    /// Wave-based deployment error.
    #[error("waves: {0}")]
    Waves(#[source] Box<WavesError>),
    /// Refused text (title, comment, pattern).
    #[error("invalid {field}: {reason}")]
    InvalidText {
        /// Field.
        field: String,
        /// Rule not respected.
        reason: String,
    },
    /// Invalid pagination limit; checked before any reservation or allocation.
    #[error("limit exceeded for {field} (maximum {maximum})")]
    LimitExceeded {
        /// Collection concerned.
        field: String,
        /// Maximum contractuel.
        maximum: usize,
    },
}

/// Typed errors for external transaction participants (J11, WP1101).
///
/// Kept separate from [`TxnError`] so exhaustive `match` arms on `TxnError` in `nos-north`
/// remain intact; [`ExternalTxnError::into_txn_error`] converts into [`TxnError`] for
/// transaction callers.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ExternalTxnError {
    /// External participant failed during `prepare`.
    #[error("device {device}: external prepare failed: {reason}")]
    ExternalPrepareFailed {
        /// Target device identifier.
        device: DeviceId,
        /// Sanitized failure reason.
        reason: String,
    },

    /// External participant failed during `commit`.
    #[error("device {device}: external commit failed: {reason}")]
    ExternalCommitFailed {
        /// Target device identifier.
        device: DeviceId,
        /// Sanitized failure reason.
        reason: String,
        /// Effect on device configuration.
        effect: EffectOnDevice,
    },

    /// External participant failed during `revert`.
    #[error("device {device}: external revert failed: {reason}")]
    ExternalRevertFailed {
        /// Target device identifier.
        device: DeviceId,
        /// Sanitized failure reason.
        reason: String,
        /// Effect on device configuration.
        effect: EffectOnDevice,
    },

    /// Participant offers only `BestEffort` guarantee and transaction does not allow it.
    #[error(
        "device {device}: best-effort guarantee ({guarantee}) refused unless allow_best_effort is set"
    )]
    BestEffortRefused {
        /// Target device identifier.
        device: DeviceId,
        /// Guarantee label.
        guarantee: String,
    },

    /// External device is out of sync with the stored copy.
    #[error("device {device}: external device is out of sync: {reason}")]
    ExternalOutOfSync {
        /// Target device identifier.
        device: DeviceId,
        /// Sanitized mismatch summary.
        reason: String,
    },

    /// Revert requested on a `BestEffort` participant that does not support rollback.
    #[error("device {device}: revert is not supported by this participant")]
    RevertUnsupported {
        /// Target device identifier.
        device: DeviceId,
    },
}

impl ExternalTxnError {
    /// Returns the effect of this external participant failure on the device configuration.
    ///
    /// ```
    /// use nos_store::engine::DeviceId;
    /// use nos_txn::errors::{EffectOnDevice, ExternalTxnError};
    ///
    /// # fn example() -> Result<(), nos_store::errors::StorageError> {
    /// let e = ExternalTxnError::BestEffortRefused {
    ///     device: DeviceId::new("r1")?,
    ///     guarantee: "best-effort".to_owned(),
    /// };
    /// assert_eq!(e.effect_on_device(), EffectOnDevice::Unchanged);
    /// # Ok(()) }
    /// ```
    pub fn effect_on_device(&self) -> EffectOnDevice {
        match self {
            Self::ExternalPrepareFailed { .. }
            | Self::BestEffortRefused { .. }
            | Self::ExternalOutOfSync { .. }
            | Self::RevertUnsupported { .. } => EffectOnDevice::Unchanged,
            Self::ExternalCommitFailed { effect, .. }
            | Self::ExternalRevertFailed { effect, .. } => *effect,
        }
    }

    /// Maps an [`ExternalTxnError`] into [`TxnError`] without changing existing variants.
    pub fn into_txn_error(self) -> TxnError {
        let effect = self.effect_on_device();
        match self {
            Self::ExternalPrepareFailed { device, reason } => TxnError::DeviceFailure {
                device,
                step: "prepare".to_owned(),
                source: Box::new(ConnectionError::DeniedOperation { reason }),
                effect,
            },
            Self::ExternalCommitFailed {
                device,
                reason,
                effect,
            } => TxnError::DeviceFailure {
                device,
                step: "commit".to_owned(),
                source: Box::new(ConnectionError::DeniedOperation { reason }),
                effect,
            },
            Self::ExternalRevertFailed {
                device,
                reason,
                effect,
            } => TxnError::DeviceFailure {
                device,
                step: "revert".to_owned(),
                source: Box::new(ConnectionError::DeniedOperation { reason }),
                effect,
            },
            Self::BestEffortRefused { device, guarantee } => TxnError::InvalidSettings {
                field: "allow_best_effort".to_owned(),
                reason: format!("device {device}: guarantee {guarantee} refused"),
            },
            Self::ExternalOutOfSync { device, reason } => TxnError::DeviceFailure {
                device,
                step: "check_sync".to_owned(),
                source: Box::new(ConnectionError::DeniedOperation { reason }),
                effect: EffectOnDevice::Unchanged,
            },
            Self::RevertUnsupported { device } => TxnError::DeviceFailure {
                device,
                step: "revert".to_owned(),
                source: Box::new(ConnectionError::DeniedOperation {
                    reason: "revert is not supported".to_owned(),
                }),
                effect: EffectOnDevice::Unchanged,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::PlanStep::*;
    use nos_connect::errors::{RpcError, RpcErrorType, RpcLabel, RpcSeverity};
    use nos_data::tree::IdDatastore::{Candidate, Running};
    use std::time::Duration;

    // exigence: NSO-TXN-CONFIRME-01
    #[test]
    fn confirmation_unknown_shows_exactly_the_absent_target() {
        let without_target = TxnError::UnknownConfirmation { transaction: None };
        assert_eq!(without_target.to_string(), "no pending confirmation");

        let id = IdTransaction::from_value(42);
        let with_target = TxnError::UnknownConfirmation {
            transaction: Some(id),
        };
        assert_eq!(
            with_target.to_string(),
            format!("transaction {id}: no pending confirmation with this identifier")
        );
    }

    // exigence: NSO-TXN-ATOMIQUE-02, RFC6241-8.3.4.1-MUST-1
    #[test]
    fn on_failure_table_complete() {
        let rpc = ConnectionError::Rpc {
            device: "r1".to_owned(),
            errors: vec![RpcError {
                error_type: RpcErrorType::Protocol,
                label: RpcLabel::InvalidValue,
                severity: RpcSeverity::Error,
                label_app: None,
                path: None,
                message: Some("error".to_owned()),
                info: Vec::new(),
            }],
        };
        let candidate = [
            LockAction(Candidate),
            CheckSync,
            Edit(Candidate),
            Validate(Candidate),
            ValidateCandidate,
            Unlock(Candidate),
        ];
        let on_running = [LockAction(Running), CheckSync, Edit(Running)];
        let without_effect = [CheckSync];
        let timeout = ConnectionError::TimeoutExceeded {
            operation: "commit".to_owned(),
            duration: Duration::from_secs(2),
        };
        let outage = ConnectionError::Network {
            host: "r1".to_owned(),
            message: "outage".to_owned(),
        };
        let capability = ConnectionError::AbsentCapability {
            capability: "candidate".to_owned(),
        };
        let denied = ConnectionError::DeniedOperation {
            reason: "refused".to_owned(),
        };
        let is_closed = ConnectionError::ClosedSession;

        // 1. index outside plan or no effect point
        assert_eq!(
            EffectOnDevice::on_failure(&candidate, 99, &rpc),
            EffectOnDevice::Unchanged
        );
        assert_eq!(
            EffectOnDevice::on_failure(&without_effect, 0, &outage),
            EffectOnDevice::Unchanged
        );

        // 2. before the effect point
        for i in 0..4 {
            assert_eq!(
                EffectOnDevice::on_failure(&candidate, i, &rpc),
                EffectOnDevice::Unchanged
            );
        }

        // 3. at the effect point: nothing was sent
        for cause in [&capability, &denied, &is_closed] {
            assert_eq!(
                EffectOnDevice::on_failure(&candidate, 4, cause),
                EffectOnDevice::Unchanged
            );
        }

        // 4. at the effect point: commit with rpc-error
        assert_eq!(
            EffectOnDevice::on_failure(&candidate, 4, &rpc),
            EffectOnDevice::Unchanged
        );

        // 5. at the effect point: timeout/cut
        assert_eq!(
            EffectOnDevice::on_failure(&candidate, 4, &timeout),
            EffectOnDevice::Uncertain
        );

        // 6. edit-config on running at the effect point
        assert_eq!(
            EffectOnDevice::on_failure(&on_running, 2, &rpc),
            EffectOnDevice::Uncertain
        );

        // 7. after the effect point
        assert_eq!(
            EffectOnDevice::on_failure(&candidate, 5, &rpc),
            EffectOnDevice::Modified
        );
    }

    // exigence: NSO-TXN-ATOMIQUE-02
    #[test]
    fn effect_on_device_variants() {
        let r1 = DeviceId::new("r1").unwrap();
        let e1 = TxnError::UnknownDevice { device: r1.clone() };
        assert_eq!(e1.effect_on_device(), EffectOnDevice::Unchanged);

        let e2 = TxnError::DeviceFailure {
            device: r1.clone(),
            step: "commit".to_owned(),
            source: Box::new(ConnectionError::ClosedSession),
            effect: EffectOnDevice::Uncertain,
        };
        assert_eq!(e2.effect_on_device(), EffectOnDevice::Uncertain);

        let e3 = TxnError::UnrecordedCopy {
            device: r1,
            base: CommitNumber(1),
            source: Box::new(StorageError::InvalidIdentifier {
                value: "".to_owned(),
                reason: "".to_owned(),
            }),
        };
        assert_eq!(e3.effect_on_device(), EffectOnDevice::Modified);
    }

    // exigence: NSO-TXN-ATOMIQUE-02
    #[test]
    fn copy_certainly_unchanged_variants() {
        let r1 = DeviceId::new("r1").unwrap();
        let e_base_observation = TxnError::UnrecordedCopy {
            device: r1.clone(),
            base: CommitNumber(1),
            source: Box::new(StorageError::BaseObsolete {
                device: r1.clone(),
                expected_value: Some(CommitNumber(1)),
                present: Some(CommitNumber(2)),
            }),
        };
        assert!(e_base_observation.copy_certainly_unchanged());

        let e_engine = TxnError::UnrecordedCopy {
            device: r1.clone(),
            base: CommitNumber(1),
            source: Box::new(StorageError::Engine {
                message: "error".to_owned(),
            }),
        };
        assert!(!e_engine.copy_certainly_unchanged());

        let e_other = TxnError::UnknownDevice { device: r1 };
        assert!(e_other.copy_certainly_unchanged());
    }

    // exigence: BRIEF-SIG-4
    #[test]
    fn rpc_extraction_label() {
        let r1 = DeviceId::new("r1").unwrap();
        let err_rpc = ConnectionError::Rpc {
            device: "r1".to_owned(),
            errors: vec![
                RpcError {
                    error_type: RpcErrorType::Protocol,
                    label: RpcLabel::InUse,
                    severity: RpcSeverity::Warning,
                    label_app: None,
                    path: None,
                    message: None,
                    info: Vec::new(),
                },
                RpcError {
                    error_type: RpcErrorType::Protocol,
                    label: RpcLabel::LockDenied,
                    severity: RpcSeverity::Error,
                    label_app: None,
                    path: None,
                    message: None,
                    info: Vec::new(),
                },
            ],
        };
        let e = TxnError::DeviceFailure {
            device: r1,
            step: "verrou".to_owned(),
            source: Box::new(err_rpc),
            effect: EffectOnDevice::Unchanged,
        };
        assert_eq!(e.rpc_label(), Some("lock-denied"));
    }

    // exigence: NSO-TXN-ATOMIQUE-02, BRIEF-SEC-5
    #[test]
    fn txn_error_debug_display_effect_and_copy_invariants_across_all_variants() {
        use crate::commit_queue::IdElement;
        use nos_data::diff::diff;
        use nos_data::tree::DataTree;
        use std::sync::Arc;

        let Ok(r1) = DeviceId::new("r1") else {
            panic!("valid device id");
        };
        let Ok(r2) = DeviceId::new("r2") else {
            panic!("valid device id");
        };
        let Ok(builder) = nos_yang::context::ContextBuilder::new().add_module_text(
            "module err-test { yang-version 1.1; namespace \"urn:err\"; prefix et; container sys { leaf secret { type string; } } }",
            nos_yang::context::FormatSource::Yang,
        ) else {
            panic!("valid yang");
        };
        let Ok(schema) = builder.compile() else {
            panic!("compiled yang");
        };
        let schema = Arc::new(schema);
        let t_empty = DataTree::new(Arc::clone(&schema));
        let mut t_secret = DataTree::new(Arc::clone(&schema));
        let Ok(p_secret) = DataPath::parse("/err-test:sys/secret") else {
            panic!("valid path");
        };
        assert!(
            t_secret
                .define_text(&p_secret, "SensitiveTokenValue")
                .is_ok()
        );
        let Ok(secret_diff) = diff(&t_empty, &t_secret) else {
            panic!("diff");
        };

        let fp_a = PlanFingerprint::from_bytes([1; 32]);
        let fp_b = PlanFingerprint::from_bytes([2; 32]);
        let tx1 = IdTransaction::from_value(10);
        let tx2 = IdTransaction::from_value(11);
        let report = ValidationReport { errors: Vec::new() };

        let all_txn_errors = vec![
            (
                TxnError::ValidationDenied(report.clone()),
                EffectOnDevice::Unchanged,
                true,
            ),
            (
                TxnError::BlockedPlan {
                    rules: vec!["r-acl".to_owned(), "r-mgmt".to_owned()],
                },
                EffectOnDevice::Unchanged,
                true,
            ),
            (
                TxnError::Rules(RuleError::JustificationAbsent),
                EffectOnDevice::Unchanged,
                true,
            ),
            (
                TxnError::Audit(Box::new(AuditError::Locked)),
                EffectOnDevice::Modified,
                true,
            ),
            (
                TxnError::Audit(Box::new(AuditError::Write {
                    message: "io".to_owned(),
                })),
                EffectOnDevice::Modified,
                false,
            ),
            (
                TxnError::Audit(Box::new(AuditError::FullDisk {
                    message: "audit quota reached".to_owned(),
                })),
                EffectOnDevice::Modified,
                true,
            ),
            (
                TxnError::Audit(Box::new(AuditError::FullDisk {
                    message: "disk full".to_owned(),
                })),
                EffectOnDevice::Modified,
                false,
            ),
            (
                TxnError::Audit(Box::new(AuditError::Storage(StorageError::Engine {
                    message: "engine".to_owned(),
                }))),
                EffectOnDevice::Modified,
                false,
            ),
            (
                TxnError::Audit(Box::new(AuditError::Storage(StorageError::UnknownCommit {
                    number_value: CommitNumber(1),
                }))),
                EffectOnDevice::Modified,
                true,
            ),
            (
                TxnError::Data(DataError::Conflict {
                    path: DataPath::root(),
                    reason: "conflict".to_owned(),
                }),
                EffectOnDevice::Unchanged,
                true,
            ),
            (
                TxnError::DifferentFingerprint {
                    expected_value: fp_a,
                    computed: fp_b,
                },
                EffectOnDevice::Unchanged,
                true,
            ),
            (
                TxnError::ExpiredPlan {
                    device: r1.clone(),
                    base: CommitNumber(2),
                    present: None,
                },
                EffectOnDevice::Unchanged,
                true,
            ),
            (
                TxnError::DeviceFailure {
                    device: r1.clone(),
                    step: "send".to_owned(),
                    source: Box::new(ConnectionError::ClosedSession),
                    effect: EffectOnDevice::Modified,
                },
                EffectOnDevice::Modified,
                true,
            ),
            (
                TxnError::VerificationFailed {
                    device: r1.clone(),
                    difference: secret_diff.clone(),
                },
                EffectOnDevice::Modified,
                true,
            ),
            (
                TxnError::Storage(StorageError::UnknownCommit {
                    number_value: CommitNumber(5),
                }),
                EffectOnDevice::Unchanged,
                true,
            ),
            (
                TxnError::Device(Box::new(DeviceError::InvalidName {
                    name: "bad".to_owned(),
                    reason: "space".to_owned(),
                })),
                EffectOnDevice::Unchanged,
                true,
            ),
            (
                TxnError::OutOfSync {
                    device: r1.clone(),
                    difference: secret_diff.clone(),
                },
                EffectOnDevice::Unchanged,
                true,
            ),
            (
                TxnError::UnfinishedTransaction {
                    device: r1.clone(),
                    transaction: tx1,
                    commit: CommitNumber(3),
                },
                EffectOnDevice::Unchanged,
                true,
            ),
            (
                TxnError::UnknownDevice { device: r1.clone() },
                EffectOnDevice::Unchanged,
                true,
            ),
            (
                TxnError::DeviceNotSynchronized { device: r1.clone() },
                EffectOnDevice::Unchanged,
                true,
            ),
            (
                TxnError::DifferentDevice {
                    plan: r1.clone(),
                    provided: r2.clone(),
                },
                EffectOnDevice::Unchanged,
                true,
            ),
            (
                TxnError::UnverifiedApplication {
                    device: r1.clone(),
                    source: Box::new(DeviceError::UnknownDevice { id: r1.clone() }),
                },
                EffectOnDevice::Modified,
                true,
            ),
            (
                TxnError::UnrecordedCopy {
                    device: r1.clone(),
                    base: CommitNumber(1),
                    source: Box::new(StorageError::InsufficientSpace {
                        message: "full".to_owned(),
                    }),
                },
                EffectOnDevice::Modified,
                false,
            ),
            (
                TxnError::InvalidFingerprint {
                    text: "abc".to_owned(),
                    reason: "short".to_owned(),
                },
                EffectOnDevice::Unchanged,
                true,
            ),
            (
                TxnError::InvalidIdentifier {
                    text: "bad id".to_owned(),
                    reason: "space".to_owned(),
                },
                EffectOnDevice::Unchanged,
                true,
            ),
            (
                TxnError::LockNotObtained {
                    device: r1.clone(),
                    holder: Some(tx1),
                    ahead: None,
                    timeout: Duration::from_millis(250),
                },
                EffectOnDevice::Unchanged,
                true,
            ),
            (
                TxnError::LockAlreadyHeld {
                    device: r1.clone(),
                    owner: tx1,
                },
                EffectOnDevice::Unchanged,
                true,
            ),
            (
                TxnError::TransactionConflict {
                    device: r1.clone(),
                    base: CommitNumber(1),
                    present: Some(CommitNumber(2)),
                    branches: vec![p_secret.clone()],
                },
                EffectOnDevice::Unchanged,
                true,
            ),
            (
                TxnError::IncompleteAbandon {
                    transaction: tx1,
                    devices: vec![r1.clone(), r2.clone()],
                    cause: Box::new(TxnError::EmptyTransaction),
                },
                EffectOnDevice::Uncertain,
                true,
            ),
            (
                TxnError::UnsupportedConfirmation {
                    devices: vec![r1.clone()],
                },
                EffectOnDevice::Unchanged,
                true,
            ),
            (
                TxnError::UnknownConfirmation { transaction: None },
                EffectOnDevice::Unchanged,
                true,
            ),
            (
                TxnError::AmbiguousConfirmation {
                    waiting: vec![tx1, tx2],
                },
                EffectOnDevice::Unchanged,
                true,
            ),
            (
                TxnError::ConfirmationExpired {
                    transaction: tx1,
                    until: Timestamp(5000),
                },
                EffectOnDevice::Unchanged,
                true,
            ),
            (
                TxnError::InvalidToken {
                    transaction: Some(tx1),
                    reason: "secret-never-copied".to_owned(),
                },
                EffectOnDevice::Unchanged,
                true,
            ),
            (
                TxnError::DeviceAlreadyModified { device: r1.clone() },
                EffectOnDevice::Unchanged,
                true,
            ),
            (TxnError::EmptyTransaction, EffectOnDevice::Unchanged, true),
            (
                TxnError::InvalidSettings {
                    field: "timeout".to_owned(),
                    reason: "zero".to_owned(),
                },
                EffectOnDevice::Unchanged,
                true,
            ),
            (
                TxnError::DeviceValidationDenied {
                    device: r1.clone(),
                    report,
                },
                EffectOnDevice::Unchanged,
                true,
            ),
            (
                TxnError::ManualChangeDetected {
                    device: r1.clone(),
                    difference: secret_diff,
                },
                EffectOnDevice::Uncertain,
                true,
            ),
        ];

        for (err, expected_effect, expected_copy_unchanged) in &all_txn_errors {
            let dbg = format!("{err:?}");
            let disp = err.to_string();
            assert!(!dbg.is_empty());
            assert!(!disp.is_empty());
            assert!(!dbg.contains("SensitiveTokenValue"));
            assert!(!disp.contains("SensitiveTokenValue"));
            assert_eq!(err.effect_on_device(), *expected_effect);
            assert_eq!(err.copy_certainly_unchanged(), *expected_copy_unchanged);
            assert_eq!(err.rpc_label(), None);
        }
        assert_eq!(EffectOnDevice::Unchanged.label(), "inchange");
        assert_eq!(EffectOnDevice::Uncertain.label(), "incertain");
        assert_eq!(EffectOnDevice::Modified.label(), "modifie");

        let queue_errors = [
            CommitQueueError::UnknownItem { id: IdElement(1) },
            CommitQueueError::LockedItem {
                id: IdElement(2),
                reason: "SensitiveQueueSecret".to_owned(),
            },
            CommitQueueError::InProgressItem { id: IdElement(3) },
            CommitQueueError::SendFailed {
                device: r1.clone(),
                reason: "SensitiveQueueSecret".to_owned(),
            },
            CommitQueueError::QueueRollbackFailed {
                id: IdElement(4),
                devices: vec![r1.clone()],
            },
            CommitQueueError::TimeoutExceeded { id: IdElement(5) },
            CommitQueueError::CorruptQueue {
                reason: "SensitiveQueueSecret".to_owned(),
            },
            CommitQueueError::Transaction(Box::new(TxnError::EmptyTransaction)),
            CommitQueueError::FullQueue {
                elements: 10,
                limit_items: 10,
                bytes: 100,
                limit_bytes: 100,
            },
            CommitQueueError::BypassConflict { id: IdElement(6) },
            CommitQueueError::TransientSendFailed {
                device: r1.clone(),
                reason: "SensitiveQueueSecret".to_owned(),
            },
            CommitQueueError::InvalidSettings,
        ];
        for qe in &queue_errors {
            let dbg = format!("{qe:?}");
            let disp = qe.to_string();
            assert!(!dbg.is_empty() && !disp.is_empty());
            assert!(!dbg.contains("SensitiveQueueSecret"));
            assert!(!disp.contains("SensitiveQueueSecret"));
        }

        let ext_errors = [
            (
                ExternalTxnError::ExternalPrepareFailed {
                    device: r1.clone(),
                    reason: "prep".to_owned(),
                },
                EffectOnDevice::Unchanged,
            ),
            (
                ExternalTxnError::ExternalCommitFailed {
                    device: r1.clone(),
                    reason: "commit".to_owned(),
                    effect: EffectOnDevice::Uncertain,
                },
                EffectOnDevice::Uncertain,
            ),
            (
                ExternalTxnError::ExternalRevertFailed {
                    device: r1.clone(),
                    reason: "revert".to_owned(),
                    effect: EffectOnDevice::Modified,
                },
                EffectOnDevice::Modified,
            ),
            (
                ExternalTxnError::BestEffortRefused {
                    device: r1.clone(),
                    guarantee: "best-effort".to_owned(),
                },
                EffectOnDevice::Unchanged,
            ),
            (
                ExternalTxnError::ExternalOutOfSync {
                    device: r1.clone(),
                    reason: "drift".to_owned(),
                },
                EffectOnDevice::Unchanged,
            ),
            (
                ExternalTxnError::RevertUnsupported { device: r1 },
                EffectOnDevice::Unchanged,
            ),
        ];
        for (ext, expected) in ext_errors {
            assert_eq!(ext.effect_on_device(), expected);
            assert!(!ext.to_string().is_empty());
            let mapped = ext.into_txn_error();
            assert_eq!(mapped.effect_on_device(), expected);
        }
    }
}
