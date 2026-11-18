//! End-to-end tracing of a transaction (contract of WP106, `BRIEF-SIG-4`).
//!
//! Each transaction carries a [`IdTransaction`] and leaves two traces:
//!
//! - **spans** `tracing`: a root span [`TRANSACTION_SCOPE`] (fields
//!   [`FIELD_TRANSACTION_ID`], [`FIELD_DEVICE`], [`FIELD_PLAN_FINGERPRINT`]) and, inside it, **one child span
//!   per step actually executed**, named by one of the constants `ETENDUE_*` below,
//!   opened and closed in execution order;
//! - a [`Chronology`] returned in the [`crate::application::ApplicationReport`]:
//!   the same sequence of steps, with start, duration and result.
//!
//! # Spans
//!
//! | Constant | Name | When |
//! |---|---|---|
//! | [`TRANSACTION_SCOPE`] | `transaction` | root, from the first check to the end |
//! | [`PLAN_CONTROL_SCOPE`] | `controle_plan` | expected fingerprint, plan and device matching, copy at base version, empty plan or not |
//! | [`CONNECTION_SCOPE`] | `connection` | session opening (SSH, `<hello>`) |
//! | [`LOCK_SCOPE`] | `lock` | step `LockAction` |
//! | [`SYNC_CONTROL_SCOPE`] | `sync_control` | step `CheckSync` (`get-config` control, compared to the copy) |
//! | [`SEND_SCOPE`] | `send` | step `Edit` (`edit-config`) |
//! | [`VALIDATION_SCOPE`] | `validation` | step `Validate` (`validate`) |
//! | [`COMMIT_SCOPE`] | `commit` | step `ValidateCandidate` (`commit`) |
//! | [`UNLOCK_SCOPE`] | `deverrouillage` | step `Unlock`, or `unlock` cleanup after a failure |
//! | [`SCOPE_ABANDON`] | `abandon` | `discard-changes` cleanup after a failure (addition of the WP106 contract) |
//! | [`REREAD_SCOPE`] | `rereading` | `get-config` verification |
//! | [`RECORDING_SCOPE`] | `recording` | store commit (M3), and start and closing markers |
//!
//! Plan computation ([`crate::plan::compute_plan`]) is pure: it opens no span.
//! Session closing (`close-session`) is done in the root span, with no span of its own;
//! it appears in [`ApplicationReport::sent`](crate::application::ApplicationReport::sent).
//!
//! # Failure
//!
//! A step that fails emits an event at level `ERROR`, **within the step's span**, with the
//! fields [`FIELD_DEVICE`], [`FIELD_STEP`] (the span name), [`FIELD_EFFECT`] (see
//! [`EffectOnDevice::label`](crate::errors::EffectOnDevice::label)) and
//! [`FIELD_ERROR_TAG`] when a `<rpc-error>` exists (`error-tag` of the first `<rpc-error>`
//! of severity `error`). A cleanup that fails (`discard-changes`, `unlock`) emits
//! a `WARN` event with the same fields; it never replaces the original error. At the end, the
//! root span receives the field [`FIELD_RESULT`]: [`RESULT_APPLIED`], [`RESULT_NOTHING_TO_DO`] or
//! [`RESULT_FAILURE`].
//!
//! # No secret
//!
//! No field or message `tracing` contains a password, user name,
//! configuration bytes or NETCONF message bytes: only identifiers,
//! step names, sizes (in bytes), fingerprints and error labels. `BRIEF-SEC-1`.
//!
//! # Identifier in history
//!
//! The store (M3) has no "transaction identifier" field: [`commit_message`] writes it
//! on the last line of the commit message (`transaction <16 digits hexadécimaux>`), and
//! [`IdTransaction::from_message`] reads it back. This is what links a version of the history to its
//! `tracing` spans (`BRIEF-SIG-3`, `BRIEF-SIG-4`).
//!
//! # Intent marker
//!
//! Before opening the connection, `apply_plan` writes a **change-free** commit whose message is
//! [`start_message`]; on each failure it writes at best a closing commit ([`failure_message`]);
//! the final success commit ([`commit_message`]) also closes. A transaction is **to be resolved**
//! (see [`unfinished_transactions`]) in three cases: its start has no end (abrupt stop, abandoned future);
//! it failed with an `uncertain` effect; it failed with an `modified` effect.
//! A transaction to be resolved blocks `apply_plan` (`UnfinishedTransaction`) and is flagged by
//! `check-sync`. The markers carry no config change.
//!
//! Resolution is **explicit**, never guessed from a text: [`close_transactions_unfinished`]
//! writes a [`closure_message`] commit per transaction to resolve. It is called by the
//! `sync-from` command of WP125 after a successful `sync_from`, **including "unchanged"**, and by the
//! manual acknowledgement command `device <id> acknowledge`. `check-sync` combined with
//! `unfinished_transactions` is done in `nos-north` (WP125), not in `nos-devices`. In
//! `history_log`, the marker commits (start, failure, closing) are hidden without `--device`, unless an
//! option is given; no test assumes that the next version is `n + 1`.
//!
//! ```
//! use nos_txn::tracked::{commit_message, IdTransaction};
//!
//! let id = IdTransaction::from_value(0x1a2b);
//! assert_eq!(id.to_string(), "0000000000001a2b");
//! let message = commit_message("add lo1", id);
//! assert_eq!(message, "add lo1\n\ntransaction 0000000000001a2b");
//! assert_eq!(IdTransaction::from_message(&message), Some(id));
//! ```

use std::fmt;
use std::str::FromStr;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nos_store::engine::{CommitNumber, DeviceId, Store, Timestamp};

use crate::errors::{EffectOnDevice, TxnError};
use crate::plan::PlanFingerprint;

/// Name of the root span of a transaction.
pub const TRANSACTION_SCOPE: &str = "transaction";
/// Span of the plan check before any connection.
pub const PLAN_CONTROL_SCOPE: &str = "controle_plan";
/// Span of session opening.
pub const CONNECTION_SCOPE: &str = "connexion";
/// Span of step `LockAction` (`lock`).
pub const LOCK_SCOPE: &str = "verrou";
/// Span of step `CheckSync`: `get-config` control before sending.
pub const SYNC_CONTROL_SCOPE: &str = "controle_synchro";
/// Span of step `Edit` (`edit-config`).
pub const SEND_SCOPE: &str = "envoi";
/// Span of step `Validate` (`validate`).
pub const VALIDATION_SCOPE: &str = "validation";
/// Span of step `ValidateCandidate` (`commit`).
pub const COMMIT_SCOPE: &str = "commit";
/// Span of step `Unlock` (`unlock`), including cleanup after a failure.
pub const UNLOCK_SCOPE: &str = "deverrouillage";
/// Span of the `discard-changes` cleanup after a failure. Addition of the WP106 contract: without it, a
/// cleanup would be invisible in tracing.
pub const SCOPE_ABANDON: &str = "abandon";
/// Span of the verification re-read (`get-config`).
pub const REREAD_SCOPE: &str = "relecture";
/// Span of recording the new config in the store.
pub const RECORDING_SCOPE: &str = "enregistrement";

/// Root span field: transaction identifier (16 hexadecimal digits).
pub const FIELD_TRANSACTION_ID: &str = "transaction_id";
/// Root span and events field: device name.
pub const FIELD_DEVICE: &str = "device";
/// Root span field: plan fingerprint (64 hexadecimal digits).
pub const FIELD_PLAN_FINGERPRINT: &str = "empreinte_plan";
/// Failure events field: step name (that of its span).
pub const FIELD_STEP: &str = "step";
/// Failure events field: `error-tag` of the first `<rpc-error>` of severity `error`.
pub const FIELD_ERROR_TAG: &str = "error_tag";
/// Failure events field: effect on the device (`unchanged`, `uncertain`, `modified`).
pub const FIELD_EFFECT: &str = "effect";
/// Root span field, filled at the end: transaction outcome.
pub const FIELD_RESULT: &str = "result";
/// Value of [`FIELD_RESULT`]: the plan was applied and the copy recorded.
pub const RESULT_APPLIED: &str = "applied";
/// Value of [`FIELD_RESULT`]: empty plan, nothing was sent or recorded.
pub const RESULT_NOTHING_TO_DO: &str = "nothing to do";
/// Value of [`FIELD_RESULT`]: the transaction failed (see the `ERROR` event).
pub const RESULT_FAILURE: &str = "failure";

/// Identifier of a transaction: a unique `u64` within the process.
///
/// `Display`: 16 lowercase hexadecimal digits, padded with leading zeros.
/// [`IdTransaction::new`] returns **strictly increasing** identifiers within a process; the value is
/// `(32 bits mixing the Unix nanoseconds of the first request and the process number) × 2^32 + counter`.
/// The **guaranteed** uniqueness is that of the process (counter); between two commands
/// launched within the same second, the nanoseconds and the pid tell them apart (collision
/// possible only if the mixed 32 bits coincide, about one chance in 4 billion).
/// The identifier is found in the store history, see [`commit_message`].
///
/// ```
/// use nos_txn::tracked::IdTransaction;
///
/// let a = IdTransaction::new();
/// let b = IdTransaction::new();
/// assert!(b > a);
/// assert_eq!(a.to_string().len(), 16);
/// assert_eq!(a.to_string().parse::<IdTransaction>().ok(), Some(a));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IdTransaction(u64);

impl IdTransaction {
    /// New identifier, strictly greater than all those already returned in this
    /// process (thread-safe). The only non-pure function in creating a plan (an atomic
    /// counter): `compute_plan` remains deterministic over `load`, `steps` and `fingerprint`, not over `id`.
    ///
    /// ```
    /// use nos_txn::tracked::IdTransaction;
    ///
    /// assert_ne!(IdTransaction::new(), IdTransaction::new());
    /// ```
    pub fn new() -> IdTransaction {
        static BASE: OnceLock<u64> = OnceLock::new();
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let base = *BASE.get_or_init(|| {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0);
            let pid = u64::from(std::process::id());
            let high = (nanos ^ pid.wrapping_mul(0x9E37_79B1)) & 0xFFFF_FFFF;
            high << 32
        });
        IdTransaction(base.wrapping_add(COUNTER.fetch_add(1, Ordering::Relaxed)))
    }

    /// Builds an identifier from its value (tests, history replay).
    ///
    /// ```
    /// use nos_txn::tracked::IdTransaction;
    ///
    /// assert_eq!(IdTransaction::from_value(255).value(), 255);
    /// ```
    pub fn from_value(value: u64) -> IdTransaction {
        IdTransaction(value)
    }

    /// The numeric value.
    ///
    /// ```
    /// use nos_txn::tracked::IdTransaction;
    ///
    /// assert_eq!(IdTransaction::from_value(7).value(), 7);
    /// ```
    pub fn value(&self) -> u64 {
        self.0
    }

    /// Reads back the identifier written by [`commit_message`] (success commit): the **last** line of
    /// the message, without trailing line breaks, must be exactly `transaction ` followed by 16
    /// hexadecimal digits (lower or upper case); otherwise `None`. No other line is
    /// examined. Does not recognize the start and failure markers: see [`parse_message`].
    ///
    /// ```
    /// use nos_txn::tracked::IdTransaction;
    ///
    /// assert_eq!(
    ///     IdTransaction::from_message("sync-from r1\n\ntransaction 00000000000000ff\n"),
    ///     Some(IdTransaction::from_value(255))
    /// );
    /// assert_eq!(IdTransaction::from_message("sans identifiant"), None);
    /// ```
    pub fn from_message(message: &str) -> Option<IdTransaction> {
        match parse_message(message)? {
            TransactionMark {
                id,
                kind: BrandKind::Success,
            } => Some(id),
            _ => None,
        }
    }
}

impl Default for IdTransaction {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for IdTransaction {
    /// 16 lowercase hexadecimal digits (`{:016x}`).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:016x}", self.0)
    }
}

impl FromStr for IdTransaction {
    type Err = TxnError;

    /// Reads exactly 16 hexadecimal digits (lower or upper case),
    /// without prefix or whitespace; round trip with `Display`.
    ///
    /// # Errors
    ///
    /// [`TxnError::InvalidIdentifier`] with the received text.
    fn from_str(text: &str) -> Result<IdTransaction, TxnError> {
        if text.len() != 16 || !text.bytes().all(|o| o.is_ascii_hexdigit()) {
            return Err(TxnError::InvalidIdentifier {
                text: text.to_owned(),
                reason: "16 chiffres hexadécimaux attendus".to_owned(),
            });
        }
        u64::from_str_radix(text, 16)
            .map(IdTransaction)
            .map_err(|e| TxnError::InvalidIdentifier {
                text: text.to_owned(),
                reason: e.to_string(),
            })
    }
}

/// Store commit message for a transaction: `message` (the user's one), an
/// empty line, then `transaction <id>`. If `message` is empty: `transaction <id>` alone. The user's
/// message is copied as is (no truncation). This is the only way to
/// find the transaction identifier of a history version (`BRIEF-SIG-3`).
///
/// ```
/// use nos_txn::tracked::{commit_message, IdTransaction};
///
/// let id = IdTransaction::from_value(1);
/// assert_eq!(commit_message("", id), "transaction 0000000000000001");
/// assert_eq!(commit_message("j1", id), "j1\n\ntransaction 0000000000000001");
/// ```
pub fn commit_message(message: &str, id: IdTransaction) -> String {
    if message.is_empty() {
        format!("transaction {id}")
    } else {
        format!("{message}\n\ntransaction {id}")
    }
}

/// Message of the **start** commit (intent marker):
/// `transaction <id>: start (device <équipement>, fingerprint <64 digits hexadécimaux>)`, a single line. Written before the connection
/// is opened, in a commit without change.
///
/// ```
/// use nos_store::engine::DeviceId;
/// use nos_txn::plan::PlanFingerprint;
/// use nos_txn::tracked::{start_message, IdTransaction};
///
/// # fn example() -> Result<(), nos_store::errors::StorageError> {
/// let m = start_message(
///     IdTransaction::from_value(1),
///     &DeviceId::new("r1")?,
///     &PlanFingerprint::from_bytes([0; 32]),
/// );
/// assert!(m.starts_with("transaction 0000000000000001: start (device r1, fingerprint 00"));
/// # Ok(()) }
/// ```
pub fn start_message(
    id: IdTransaction,
    device: &DeviceId,
    fingerprint: &PlanFingerprint,
) -> String {
    format!("transaction {id}: start (device {device}, fingerprint {fingerprint})")
}

/// Message of the **failure close** commit: `transaction <id>: failure (effect <étiquette>)`, where the label
/// is that of [`EffectOnDevice::label`]. Written on a best-effort basis (a write error
/// is a `WARN`, never a replacement of the original error).
///
/// ```
/// use nos_txn::errors::EffectOnDevice;
/// use nos_txn::tracked::{failure_message, IdTransaction};
///
/// assert_eq!(
///     failure_message(IdTransaction::from_value(1), EffectOnDevice::Uncertain),
///     "transaction 0000000000000001: failure (effect incertain)"
/// );
/// ```
pub fn failure_message(id: IdTransaction, effect: EffectOnDevice) -> String {
    format!("transaction {id}: failure (effect {})", effect.label())
}

/// Message of the **explicit close** commit:
/// `transaction <id> : closing (<reason>)`. `reason` fits on one line (line breaks are
/// replaced by a space). See [`close_transactions_unfinished`].
///
/// ```
/// use nos_txn::tracked::{closure_message, IdTransaction};
///
/// assert_eq!(
///     closure_message(IdTransaction::from_value(1), "sync-from r1"),
///     "transaction 0000000000000001: closed (sync-from r1)"
/// );
/// ```
pub fn closure_message(id: IdTransaction, reason: &str) -> String {
    format!(
        "transaction {id}: closed ({})",
        reason.replace(['\n', '\r'], " ")
    )
}

/// Nature of a commit message linked to a transaction.
///
/// ```
/// use nos_txn::tracked::BrandKind;
///
/// assert_ne!(BrandKind::Success, BrandKind::Failure { effect: "inchange".to_owned() });
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrandKind {
    /// Start marker ([`start_message`]).
    Begin {
        /// Targeted device (text, as written).
        device: String,
        /// Plan fingerprint (64 hexadecimal digits, as written).
        fingerprint: String,
    },
    /// Failure close ([`failure_message`]).
    Failure {
        /// Effect label (`unchanged`, `uncertain`, `modified`).
        effect: String,
    },
    /// Success commit ([`commit_message`]).
    Success,
    /// Explicit close ([`closure_message`]).
    Closure {
        /// Reason written by the caller.
        reason: String,
    },
}

/// A transaction recognized in a commit message.
///
/// ```
/// use nos_txn::tracked::{parse_message, BrandKind, IdTransaction};
///
/// let m = parse_message("transaction 0000000000000002: failure (effect modifie)");
/// assert_eq!(
///     m.map(|m| (m.id, m.kind)),
///     Some((IdTransaction::from_value(2), BrandKind::Failure { effect: "modifie".to_owned() }))
/// );
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransactionMark {
    /// Transaction identifier.
    pub id: IdTransaction,
    /// Start, failure or success.
    pub kind: BrandKind,
}

/// Recognizes, in the **last line** of a commit message (trailing line
/// breaks ignored), one of the four formats: `transaction <id>` (success), `transaction
/// <id> : début (device <eq>, empreinte <hex>)`, `transaction <id> :
/// échec (effet <effet>)`, `transaction <id>: closed (<raison>)`. All other text : `None`.
///
/// ```
/// use nos_txn::tracked::{parse_message, BrandKind};
///
/// assert!(parse_message("rien").is_none());
/// let m = parse_message("j1\n\ntransaction 0000000000000003");
/// assert_eq!(m.map(|m| m.kind), Some(BrandKind::Success));
/// ```
pub fn parse_message(message: &str) -> Option<TransactionMark> {
    let line = message.trim_end_matches(['\n', '\r']).rsplit('\n').next()?;
    let remains = line.strip_prefix("transaction ")?;
    if remains.len() < 16 || !remains.is_char_boundary(16) {
        return None;
    }
    let (hex, sequence) = remains.split_at(16);
    let id = hex.parse::<IdTransaction>().ok()?;
    let kind = if sequence.is_empty() {
        BrandKind::Success
    } else if let Some(body) = sequence
        .strip_prefix(": start (device ")
        .and_then(|s| s.strip_suffix(')'))
    {
        let (device, fingerprint) = body.split_once(", fingerprint ")?;
        BrandKind::Begin {
            device: device.to_owned(),
            fingerprint: fingerprint.to_owned(),
        }
    } else if let Some(reason) = sequence
        .strip_prefix(": closed (")
        .and_then(|s| s.strip_suffix(')'))
    {
        BrandKind::Closure {
            reason: reason.to_owned(),
        }
    } else {
        let effect = sequence
            .strip_prefix(": failure (effect ")
            .and_then(|s| s.strip_suffix(')'))?;
        BrandKind::Failure {
            effect: effect.to_owned(),
        }
    };
    Some(TransactionMark { id, kind })
}

/// Where a transaction to resolve stands.
///
/// ```
/// use nos_txn::tracked::TransactionState;
///
/// assert_ne!(TransactionState::Opened, TransactionState::ModifiedFailure);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransactionState {
    /// Start without end: abrupt stop or abandoned future.
    Opened,
    /// Failure with a `uncertain` effect on the device.
    UncertainFailure,
    /// Failure with a `modified` effect on the device.
    ModifiedFailure,
}

/// A transaction to resolve (start without end, or failure `uncertain` / `modified`, without close).
///
/// ```no_run
/// # fn example(t: nos_txn::tracked::UnfinishedTransaction) {
/// println!("{} on {} since commit {} : {:?}", t.id, t.device, t.commit, t.state);
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnfinishedTransaction {
    /// Identifier of the transaction.
    pub id: IdTransaction,
    /// Targeted device.
    pub device: DeviceId,
    /// Plan fingerprint announced at start.
    pub fingerprint: PlanFingerprint,
    /// Start marker commit.
    pub commit: CommitNumber,
    /// Author of the start marker.
    pub author: String,
    /// Time of the start marker.
    pub timestamp: Timestamp,
    /// Why it must be resolved.
    pub state: TransactionState,
}

/// The transactions to resolve, from newest to oldest, optionally limited to
/// one device. Reads the log (`Store::log`, from newest to oldest); changes nothing.
///
/// Walks from newest to oldest, over the messages recognized by [`parse_message`]: a
/// success, a close, or a `unchanged` effect failure **ends** a transaction; a `uncertain`
/// or `modified` effect failure marks it `UncertainFailure` / `ModifiedFailure` (unless a more recent close
/// has already ended it); its start marker (which gives the device and the
/// fingerprint) is returned if it is not ended. A start without any end is
/// `Opened`. No other cause closes a transaction (no reading of the text `sync-from`).
/// An unreadable message is ignored. `check-sync` signals the **first** state
/// entry `UncertainFailure` or `ModifiedFailure` (the last transaction with effect) and all the `Opened`.
/// Complexity `O(count de commits)` in J1 (open point: index).
///
/// # Errors
///
/// [`TxnError::Storage`] (log read).
///
/// ```no_run
/// use nos_store::engine::Store;
/// use nos_txn::tracked::unfinished_transactions;
///
/// # fn example(store: &Store) -> Result<(), nos_txn::errors::TxnError> {
/// for t in unfinished_transactions(store, None)? {
///     println!("transaction {} to resolve on {} ({:?})", t.id, t.device, t.state);
/// }
/// # Ok(()) }
/// ```
pub fn unfinished_transactions(
    store: &Store,
    device: Option<&DeviceId>,
) -> Result<Vec<UnfinishedTransaction>, TxnError> {
    let mut transactions = crate::transaction::multiple_unfinished_transactions(store)?;
    if let Some(device) = device {
        transactions.retain(|transaction| &transaction.device == device);
    }
    Ok(transactions)
}

/// **Explicitly** closes all transactions to resolve of `device`: a
/// commit without change `transaction <id> : closing (<reason>)` ([`closure_message`]) per transaction returned by
/// [`unfinished_transactions`] for this device. Returns the numbers of the commits
/// written (an empty list if there was nothing: no commit). The
/// commits have author `author` (non-empty) and time `timestamp`.
///
/// Called by command `sync-from` of WP125 after a successful `sync_from`
/// (including « unchanged »), and by command `device <id> acknowledge`. Idempotent: a
/// second call finds nothing more. Writes no config change.
///
/// # Errors
///
/// [`TxnError::Storage`] (read or write; commits already written stay written).
///
/// ```no_run
/// use nos_store::engine::{Timestamp, DeviceId, Store};
/// use nos_txn::tracked::close_transactions_unfinished;
///
/// # fn example(store: &Store, r1: &DeviceId) -> Result<(), nos_txn::errors::TxnError> {
/// let commits = close_transactions_unfinished(store, r1, "alice", Timestamp(1), "sync-from r1")?;
/// println!("{} transaction(s) close(s)", commits.len());
/// # Ok(()) }
/// ```
pub fn close_transactions_unfinished(
    store: &Store,
    device: &DeviceId,
    author: &str,
    timestamp: Timestamp,
    reason: &str,
) -> Result<Vec<CommitNumber>, TxnError> {
    let unfinished = unfinished_transactions(store, Some(device))?;
    if unfinished.is_empty() {
        return Ok(Vec::new());
    }

    let mut number_list = Vec::with_capacity(unfinished.len());
    let log = store
        .log(&nos_store::history_log::LogFilter::default())
        .map_err(TxnError::Storage)?;
    for t in unfinished {
        let is_j2 = log.iter().any(|c| {
            c.message.starts_with("cible ")
                && parse_message(&c.message).is_some_and(|m| m.id == t.id)
        });
        let msg = if is_j2 {
            crate::transaction::closure_device_message(t.id, device, reason)
        } else {
            closure_message(t.id, reason)
        };
        let commit = nos_store::engine::NewCommit {
            author: author.to_owned(),
            message: msg,
            timestamp,
            changes: Vec::new(),
        };
        let number = store.validate_commit(commit).map_err(TxnError::Storage)?;
        number_list.push(number);
    }

    Ok(number_list)
}

/// One step of the timeline.
///
/// `step` is the name of the scope (`connection`, `send`…). `start` is counted from
/// the start of the transaction (from the first check of `apply_plan`).
/// `outcome` is `Ok(())` or the error text (without configuration content).
///
/// ```
/// use std::time::Duration;
/// use nos_txn::tracked::TrackedEvent;
///
/// let e = TrackedEvent {
///     step: "envoi",
///     start: Duration::from_millis(3),
///     duration: Duration::from_millis(12),
///     outcome: Ok(()),
/// };
/// assert!(e.outcome.is_ok());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrackedEvent {
    /// Step name (one of the constants `ETENDUE_*`, except the root).
    pub step: &'static str,
    /// Start instant, from the start of the transaction.
    pub start: Duration,
    /// Duration of the step.
    pub duration: Duration,
    /// Outcome of the step: `Ok(())` or the error text.
    pub outcome: Result<(), String>,
}

/// The steps of a transaction, in the order they **started**.
///
/// Contains only the steps actually executed. Cleanups (`abandon`, `deverrouillage` after
/// a failure) are listed too; on failure the timeline is not returned
/// (the error is returned alone): it is then read in the scopes `tracing`.
///
/// ```
/// use nos_txn::tracked::Chronology;
///
/// let c = Chronology::default();
/// assert!(c.0.is_empty());
/// assert!(c.steps().is_empty());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Chronology(pub Vec<TrackedEvent>);

impl Chronology {
    /// The names of the steps, in order.
    ///
    /// ```
    /// use std::time::Duration;
    /// use nos_txn::tracked::{Chronology, TrackedEvent};
    ///
    /// let c = Chronology(vec![TrackedEvent {
    ///     step: "connexion",
    ///     start: Duration::ZERO,
    ///     duration: Duration::from_millis(1),
    ///     outcome: Ok(()),
    /// }]);
    /// assert_eq!(c.steps(), vec!["connexion"]);
    /// ```
    pub fn steps(&self) -> Vec<&'static str> {
        self.0.iter().map(|e| e.step).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_store::engine::NewCommit;

    // exigence-na: BRIEF-SIG-4 a writer and its reader must agree on the text of a marker
    #[test]
    fn markers_written_are_read_back() {
        let id = IdTransaction::new();
        let fingerprint = "ab".repeat(32);
        let start = start_message(
            id,
            &DeviceId::new("r1").unwrap(),
            &PlanFingerprint::from_bytes([0xab; 32]),
        );
        assert_eq!(
            parse_message(&start).map(|m| m.kind),
            Some(BrandKind::Begin {
                device: "r1".to_owned(),
                fingerprint: fingerprint.clone(),
            })
        );
        let failure = failure_message(id, EffectOnDevice::Uncertain);
        assert_eq!(
            parse_message(&failure).map(|m| m.kind),
            Some(BrandKind::Failure {
                effect: EffectOnDevice::Uncertain.label().to_owned(),
            })
        );
        let closure = closure_message(id, "sync-from r1");
        assert_eq!(
            parse_message(&closure).map(|m| m.kind),
            Some(BrandKind::Closure {
                reason: "sync-from r1".to_owned(),
            })
        );
    }

    // exigence: BRIEF-SIG-4
    #[test]
    fn uniqueness_ten_thousand_draws() {
        use std::collections::HashSet;
        let mut seen_items = HashSet::with_capacity(10_000);
        for _ in 0..10_000 {
            let id = IdTransaction::new();
            assert!(seen_items.insert(id));
        }
        assert_eq!(seen_items.len(), 10_000);
    }

    // exigence: NSO-TXN-ATOMIQUE-02, NSO-TXN-PROGRESSION-03
    #[test]
    fn tracked_unfinished_transactions_states_and_order() {
        let store = Store::in_memory().unwrap();
        let r1 = DeviceId::new("r1").unwrap();
        let fp = PlanFingerprint::from_bytes([0u8; 32]);

        // 1. Transaction 1: Start + Failure(Uncertain)
        let id1 = IdTransaction::new();
        store
            .validate_commit(NewCommit {
                author: "alice".to_owned(),
                message: start_message(id1, &r1, &fp),
                timestamp: Timestamp(1),
                changes: Vec::new(),
            })
            .unwrap();
        store
            .validate_commit(NewCommit {
                author: "alice".to_owned(),
                message: failure_message(id1, EffectOnDevice::Uncertain),
                timestamp: Timestamp(2),
                changes: Vec::new(),
            })
            .unwrap();

        // 2. Transaction 2: Start only (Open)
        let id2 = IdTransaction::new();
        store
            .validate_commit(NewCommit {
                author: "bob".to_owned(),
                message: start_message(id2, &r1, &fp),
                timestamp: Timestamp(3),
                changes: Vec::new(),
            })
            .unwrap();

        // 3. Transaction 3: Start + Failure(Modified)
        let id3 = IdTransaction::new();
        store
            .validate_commit(NewCommit {
                author: "charlie".to_owned(),
                message: start_message(id3, &r1, &fp),
                timestamp: Timestamp(4),
                changes: Vec::new(),
            })
            .unwrap();
        store
            .validate_commit(NewCommit {
                author: "charlie".to_owned(),
                message: failure_message(id3, EffectOnDevice::Modified),
                timestamp: Timestamp(5),
                changes: Vec::new(),
            })
            .unwrap();

        // 4. Transaction 4: Start + Failure(Unchanged) -> Ended
        let id4 = IdTransaction::new();
        store
            .validate_commit(NewCommit {
                author: "dave".to_owned(),
                message: start_message(id4, &r1, &fp),
                timestamp: Timestamp(6),
                changes: Vec::new(),
            })
            .unwrap();
        store
            .validate_commit(NewCommit {
                author: "dave".to_owned(),
                message: failure_message(id4, EffectOnDevice::Unchanged),
                timestamp: Timestamp(7),
                changes: Vec::new(),
            })
            .unwrap();

        // 5. Transaction 5: Start + Success -> Ended
        let id5 = IdTransaction::new();
        store
            .validate_commit(NewCommit {
                author: "eve".to_owned(),
                message: start_message(id5, &r1, &fp),
                timestamp: Timestamp(8),
                changes: Vec::new(),
            })
            .unwrap();
        store
            .validate_commit(NewCommit {
                author: "eve".to_owned(),
                message: commit_message("ok", id5),
                timestamp: Timestamp(9),
                changes: Vec::new(),
            })
            .unwrap();

        let unfinished = unfinished_transactions(&store, Some(&r1)).unwrap();
        // Must contain id3 (EchecModifie), id2 (Ouverte), id1 (EchecIncertain) in this order
        assert_eq!(unfinished.len(), 3);
        assert_eq!(unfinished[0].id, id3);
        assert_eq!(unfinished[0].state, TransactionState::ModifiedFailure);
        assert_eq!(unfinished[1].id, id2);
        assert_eq!(unfinished[1].state, TransactionState::Opened);
        assert_eq!(unfinished[2].id, id1);
        assert_eq!(unfinished[2].state, TransactionState::UncertainFailure);

        // Closing the transactions
        let closed =
            close_transactions_unfinished(&store, &r1, "admin", Timestamp(10), "cloture test")
                .unwrap();
        assert_eq!(closed.len(), 3);

        // Second idempotent call
        let clos2 =
            close_transactions_unfinished(&store, &r1, "admin", Timestamp(11), "cloture test")
                .unwrap();
        assert!(clos2.is_empty());
        assert!(
            unfinished_transactions(&store, Some(&r1))
                .unwrap()
                .is_empty()
        );
    }

    // exigence: NSO-TXN-ATOMIQUE-01
    #[test]
    fn tracked_unfinished_transaction_covers_all_devices() {
        let store = Store::in_memory().unwrap();
        let r1 = DeviceId::new("r1").unwrap();
        let r2 = DeviceId::new("r2").unwrap();
        let id = IdTransaction::new();
        let fingerprint = PlanFingerprint::from_bytes([7; 32]);
        for (index, device) in [(&r1, 1), (&r2, 2)] {
            store
                .validate_commit(NewCommit {
                    author: "alice".to_owned(),
                    message: start_message(id, index, &fingerprint),
                    timestamp: Timestamp(device),
                    changes: Vec::new(),
                })
                .unwrap();
        }

        let unfinished = unfinished_transactions(&store, None).unwrap();
        assert_eq!(unfinished.len(), 2);
        assert!(
            unfinished
                .iter()
                .all(|t| t.id == id && t.state == TransactionState::Opened)
        );
        assert!(unfinished.iter().any(|t| t.device == r1));
        assert!(unfinished.iter().any(|t| t.device == r2));
    }

    // exigence: NSO-TXN-ATOMIQUE-01, NSO-TXN-HORSBANDE-01
    #[test]
    fn tracked_filters_j2_markers_per_device_and_guards_effective_failures() {
        let store = Store::in_memory().unwrap();
        let r1 = DeviceId::new("r1").unwrap();
        let r2 = DeviceId::new("r2").unwrap();
        let id = IdTransaction::from_value(216);
        let fingerprint = PlanFingerprint::from_bytes([8; 32]);
        for (device, timestamp) in [(&r1, 1), (&r2, 2)] {
            store
                .validate_commit(NewCommit {
                    author: "alice".into(),
                    message: crate::transaction::start_target_message(
                        id,
                        device,
                        &fingerprint,
                        &fingerprint,
                    ),
                    timestamp: Timestamp(timestamp),
                    changes: Vec::new(),
                })
                .unwrap();
        }
        store
            .validate_commit(NewCommit {
                author: "alice".into(),
                message: crate::transaction::device_failure_message(
                    id,
                    &r1,
                    crate::errors::EffectOnDevice::Modified,
                ),
                timestamp: Timestamp(3),
                changes: Vec::new(),
            })
            .unwrap();

        let r1_unfinished = unfinished_transactions(&store, Some(&r1)).unwrap();
        assert_eq!(r1_unfinished.len(), 1);
        assert_eq!(r1_unfinished[0].state, TransactionState::ModifiedFailure);
        assert!(
            unfinished_transactions(&store, Some(&r2)).unwrap()[0].state
                == TransactionState::Opened
        );
    }

    // exigence: NSO-TXN-ATOMIQUE-01
    #[test]
    fn final_success_wins_over_newer_device_failure() {
        let store = Store::in_memory().unwrap();
        let r1 = DeviceId::new("r1").unwrap();
        let id = IdTransaction::from_value(217);
        let fingerprint = PlanFingerprint::from_bytes([9; 32]);
        store
            .validate_commit(NewCommit {
                author: "alice".into(),
                message: crate::transaction::start_target_message(
                    id,
                    &r1,
                    &fingerprint,
                    &fingerprint,
                ),
                timestamp: Timestamp(1),
                changes: Vec::new(),
            })
            .unwrap();
        store
            .validate_commit(NewCommit {
                author: "alice".into(),
                message: crate::tracked::commit_message("ok", id),
                timestamp: Timestamp(2),
                changes: Vec::new(),
            })
            .unwrap();
        store
            .validate_commit(NewCommit {
                author: "alice".into(),
                message: crate::transaction::device_failure_message(
                    id,
                    &r1,
                    crate::errors::EffectOnDevice::Uncertain,
                ),
                timestamp: Timestamp(3),
                changes: Vec::new(),
            })
            .unwrap();
        assert!(
            unfinished_transactions(&store, Some(&r1))
                .unwrap()
                .is_empty()
        );
    }

    // exigence: BRIEF-SIG-3, BRIEF-SIG-4
    #[test]
    fn test_transaction_id_methods_and_messages() {
        use std::str::FromStr;

        let id = IdTransaction::from_value(42);
        assert_eq!(id.value(), 42);
        assert_eq!(id.to_string(), "000000000000002a");

        let id_str = IdTransaction::from_str("000000000000002a").unwrap();
        assert_eq!(id_str, id);
        assert!(IdTransaction::from_str("invalide").is_err());

        let r1 = DeviceId::new("r1").unwrap();
        let fp = PlanFingerprint::from_bytes([1u8; 32]);

        let msg_start = start_message(id, &r1, &fp);
        assert_eq!(IdTransaction::from_message(&msg_start), None);

        let msg_com = commit_message("ok", id);
        assert_eq!(IdTransaction::from_message(&msg_com), Some(id));

        let msg_comment_empty = commit_message("", id);
        assert_eq!(msg_comment_empty, "transaction 000000000000002a");
        assert_eq!(IdTransaction::from_message(&msg_comment_empty), Some(id));

        let msg_failure = failure_message(id, EffectOnDevice::Unchanged);
        assert_eq!(IdTransaction::from_message(&msg_failure), None);

        let msg_closed = closure_message(id, "resolu");
        assert_eq!(IdTransaction::from_message(&msg_closed), None);

        assert_eq!(IdTransaction::from_message("message quelconque"), None);
    }

    // exigence: NSO-TXN-PROGRESSION-03
    #[test]
    fn chronology_preserves_order_and_outcome_without_returning_message_detail() {
        let chronology = Chronology(vec![
            TrackedEvent {
                step: "connexion",
                start: Duration::ZERO,
                duration: Duration::from_millis(2),
                outcome: Ok(()),
            },
            TrackedEvent {
                step: "envoi",
                start: Duration::from_millis(2),
                duration: Duration::from_millis(5),
                outcome: Err("edit-config refusé".into()),
            },
        ]);
        assert_eq!(chronology.steps(), vec!["connexion", "envoi"]);
        assert!(matches!(chronology.0[0].outcome, Ok(())));
        assert_eq!(chronology.0[1].duration, Duration::from_millis(5));
        assert!(
            chronology.0[1]
                .outcome
                .as_ref()
                .unwrap_err()
                .contains("refusé")
        );
    }
}
