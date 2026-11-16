//! Two-stage commit queue for Layered Service Architecture (LSA).
//!
//! Contract: `WP1001` §6. Implementation: `WP1015`. Tests: `WP1014T` (`tests/lsa_queue.rs`).
//!
//! A top-node [`LsaElement`] tracks one lower-node child per touched lower NOS node. The top node
//! submits `<edit-config>` + `commit-queued` over NETCONF (`LowerQueueClient`) outside any
//! critical section, waits for or polls `queue-item-status`, handles `continue`/`rollback`/`stop`
//! error options, persists state atomically in `nos-store`, and commits accepted changes to the
//! top store only after lower-node acceptance.

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use nos_devices::lsa::LowerNodeId;
use nos_store::moteur::{Horodatage, Magasin, NumeroCommit};
use thiserror::Error;

use crate::file_commits::{Envoi, IdElement, Mode, OptionErreur, SignalAlarmeFile};
use crate::plan::EmpreintePlan;
use crate::suivi::IdTransaction;
use crate::transaction::Horloge;

/// Maximum serialized byte size of a single two-stage queue element (16 MiB).
pub const LSA_ELEMENT_MAX_BYTES: usize = 16_777_216;

/// Maximum number of active two-stage queue elements.
pub const LSA_QUEUE_MAX_ACTIVE: usize = 10_000;

/// Maximum total serialized bytes of active two-stage queue elements (256 MiB).
pub const LSA_QUEUE_MAX_ACTIVE_BYTES: usize = 268_435_456;

/// Maximum sanitized byte length for remote failure reasons.
pub const LSA_REASON_MAX_BYTES: usize = 256;

/// Queue item identifier returned by a lower NOS node's `commit-queued` or `queue-item-rollback`.
///
/// ```
/// use nos_txn::lsa_queue::LowerItemId;
///
/// let id = LowerItemId(42);
/// assert_eq!(id.to_string(), "42");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LowerItemId(pub u64);

impl fmt::Display for LowerItemId {
    /// Formats the numeric item identifier in decimal.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Execution state reported by a lower node's `queue-item-status` RPC.
///
/// ```
/// use nos_txn::lsa_queue::LowerItemState;
///
/// assert_eq!(LowerItemState::Completed.as_str(), "completed");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LowerItemState {
    /// Waiting behind older queue items on the lower node (`waiting`).
    Waiting,
    /// Currently applying to devices on the lower node (`executing`).
    Executing,
    /// Locked on the lower node (`locked`).
    Locked,
    /// Applied and persisted on the lower node (`completed`).
    Completed,
    /// Failed on one or more devices on the lower node (`failed`).
    Failed,
}

impl LowerItemState {
    /// Returns the YANG enum string (`waiting`, `executing`, `locked`, `completed`, `failed`).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Waiting => "waiting",
            Self::Executing => "executing",
            Self::Locked => "locked",
            Self::Completed => "completed",
            Self::Failed => "failed",
        }
    }
}

/// Failure detail reported for one lower node (and optionally its failing lower device).
#[derive(Clone, PartialEq, Eq)]
pub struct LowerNodeFailure {
    /// Lower node that failed.
    pub lower_node: LowerNodeId,
    /// Failing device managed by that lower node, when reported by `queue-item-status`.
    pub device: Option<String>,
    /// Sanitized failure reason (bounded to [`LSA_REASON_MAX_BYTES`], no secrets).
    pub reason: String,
}

impl fmt::Debug for LowerNodeFailure {
    /// Redacts remote error text from debug output.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LowerNodeFailure")
            .field("lower_node", &self.lower_node)
            .field("device", &self.device)
            .field("reason", &"[redacted]")
            .finish()
    }
}

/// Detailed status response decoded from a lower node's `queue-item-status` RPC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LowerItemStatus {
    /// Item identifier queried.
    pub item_id: LowerItemId,
    /// Current state of the item on the lower node.
    pub state: LowerItemState,
    /// Older item IDs on that lower node blocking execution when `state == Waiting`.
    pub waiting_for: Vec<LowerItemId>,
    /// Failed lower devices reported when `state == Failed`.
    pub failed_devices: Vec<LowerFailedDevice>,
}

/// One failing device entry inside [`LowerItemStatus`].
#[derive(Clone, PartialEq, Eq)]
pub struct LowerFailedDevice {
    /// Original device name on the lower node.
    pub name: String,
    /// Sanitized reason reported by the lower node.
    pub reason: String,
}

impl fmt::Debug for LowerFailedDevice {
    /// Redacts remote error reason.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LowerFailedDevice")
            .field("name", &self.name)
            .field("reason", &"[redacted]")
            .finish()
    }
}

/// Request sent to a lower node to enqueue a configuration change via `commit-queued`.
#[derive(Clone, PartialEq, Eq)]
pub struct LowerCommitRequest {
    /// NETCONF `<config>` payload targeting the lower node's service models.
    pub payload_xml: String,
    /// Error policy forwarded to `commit-queued`.
    pub error_option: OptionErreur,
    /// Atomic flag forwarded to `commit-queued`.
    pub atomic: bool,
    /// Deterministic idempotency label for `(top_element_id, lower_node)`.
    pub label: String,
    /// Optional operator comment.
    pub comment: String,
    /// Calling top-node user identity propagated to the lower node (`BRIEF-TRACE-1`).
    pub author: String,
}

impl fmt::Debug for LowerCommitRequest {
    /// Never reveals configuration payloads or author metadata.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LowerCommitRequest")
            .field("payload_bytes", &self.payload_xml.len())
            .field("error_option", &self.error_option)
            .field("atomic", &self.atomic)
            .field("label", &self.label)
            .finish()
    }
}

/// Object-safe boundary used by [`LsaQueue`] to communicate with lower NOS nodes over NETCONF.
///
/// Implemented by `WP1018` over `ClientNetconf::rpc_brut` and by scripted doubles in `WP1014T`.
pub trait LowerQueueClient: Send + Sync + 'static {
    /// Edits `candidate` and invokes `commit-queued` on `node`, returning the lower `item-id`.
    fn submit_commit_queued<'a>(
        &'a self,
        node: &'a LowerNodeId,
        request: &'a LowerCommitRequest,
    ) -> Pin<Box<dyn Future<Output = Result<LowerItemId, LowerClientError>> + Send + 'a>>;

    /// Polls `queue-item-status` on `node` for `item_id`.
    fn queue_item_status<'a>(
        &'a self,
        node: &'a LowerNodeId,
        item_id: LowerItemId,
    ) -> Pin<Box<dyn Future<Output = Result<LowerItemStatus, LowerClientError>> + Send + 'a>>;

    /// Invokes `queue-item-rollback` on `node` for a completed `item_id`, returning the new `item-id`.
    fn queue_item_rollback<'a>(
        &'a self,
        node: &'a LowerNodeId,
        item_id: LowerItemId,
    ) -> Pin<Box<dyn Future<Output = Result<LowerItemId, LowerClientError>> + Send + 'a>>;
}

/// Errors returned by a [`LowerQueueClient`] implementation.
#[derive(Debug, Error)]
pub enum LowerClientError {
    /// Lower node is temporarily unreachable (network, timeout, connection failure); eligible for retry.
    #[error("lower node unreachable: {reason}")]
    Unreachable {
        /// Sanitized transport reason.
        reason: String,
    },

    /// Lower node rejected the RPC with a permanent error (`invalid-value`, `access-denied`, etc.).
    #[error("lower node rejected request: {reason}")]
    Rejected {
        /// Sanitized protocol reason.
        reason: String,
    },

    /// Lower node reported `data-missing` for the queried `item-id` (e.g., lower queue restarted/purged).
    #[error("lower item {item_id} unknown on lower node")]
    UnknownItem {
        /// Missing lower queue item identifier.
        item_id: LowerItemId,
    },

    /// Lower node is a Raft cluster follower and refused the write; provides known leader address.
    #[error("lower node is a follower (leader: {leader:?})")]
    NotLeader {
        /// Known leader address if reported.
        leader: Option<String>,
    },
}

/// Lifecycle state of a two-stage element in [`LsaQueue`].
///
/// ```
/// use nos_txn::lsa_queue::LsaState;
///
/// let s = LsaState::Submitting;
/// assert_eq!(s, LsaState::Submitting);
/// ```
#[derive(Clone, PartialEq, Eq)]
pub enum LsaState {
    /// Waiting behind older top elements touching at least one common lower node.
    Waiting {
        /// Older top element identifiers blocking this element.
        waiting_for: Vec<IdElement>,
    },
    /// Submitting `commit-queued` to touched lower nodes.
    Submitting,
    /// Submitted to lower nodes; polling until all lower items finish.
    WaitingLower {
        /// Per-lower-node `item-id` (`None` if submission to that node has not succeeded yet).
        lower_items: BTreeMap<LowerNodeId, Option<LowerItemId>>,
    },
    /// Completed on all (or according to `error_option`, handled) lower nodes.
    Completed,
    /// Terminal failure after permanent error or failed rollback.
    Failed {
        /// Sanitized failure summary.
        reason: String,
    },
    /// Locked explicitly by operator or automatically via `OptionErreur::Arret` (`stop`).
    Locked {
        /// Sanitized lock reason.
        reason: String,
    },
}

impl fmt::Debug for LsaState {
    /// Redacts remote error text in `Failed` and `Locked`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Waiting { waiting_for } => f
                .debug_struct("Waiting")
                .field("waiting_for", waiting_for)
                .finish(),
            Self::Submitting => f.write_str("Submitting"),
            Self::WaitingLower { lower_items } => f
                .debug_struct("WaitingLower")
                .field("lower_items", lower_items)
                .finish(),
            Self::Completed => f.write_str("Completed"),
            Self::Failed { .. } => f.write_str("Failed([redacted])"),
            Self::Locked { .. } => f.write_str("Locked([redacted])"),
        }
    }
}

/// Per-lower-node child state tracked inside [`LsaElement`].
#[derive(Clone, PartialEq, Eq)]
pub struct LowerNodeChange {
    /// Base top-store commit version of the lower node's stored copy, if any.
    pub base: Option<NumeroCommit>,
    /// Encoded `nos-data` diff to apply to the top store once the lower node accepts.
    pub encoded_diff: Vec<u8>,
    /// Exact XML `<config>` payload sent to this lower node (`BRIEF-SIG-1`).
    pub payload_xml: String,
    /// Plan fingerprint displayed to the user.
    pub plan_fingerprint: EmpreintePlan,
    /// Deterministic idempotency label sent in `commit-queued` for this lower node.
    pub label: String,
    /// `item-id` returned by the lower node's `commit-queued`, once acknowledged.
    pub lower_item_id: Option<LowerItemId>,
    /// Last observed status of `lower_item_id` on the lower node.
    pub lower_state: Option<LowerItemState>,
    /// Older lower item IDs that this lower item is waiting for on the lower node.
    pub lower_waiting_for: Vec<LowerItemId>,
    /// Failure details if this lower node failed.
    pub failure: Option<LowerNodeFailure>,
    /// Rollback `item-id` issued if this lower node was rolled back.
    pub rollback_item_id: Option<LowerItemId>,
}

impl fmt::Debug for LowerNodeChange {
    /// Redacts configuration payloads and encoded diffs.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LowerNodeChange")
            .field("base", &self.base)
            .field("diff_bytes", &self.encoded_diff.len())
            .field("payload_bytes", &self.payload_xml.len())
            .field("label", &self.label)
            .field("lower_item_id", &self.lower_item_id)
            .field("lower_state", &self.lower_state)
            .finish()
    }
}

/// Persistent two-stage commit queue element stored on the top node.
#[derive(Clone)]
pub struct LsaElement {
    /// Monotonic queue element identifier shared with J8 (`IdElement`).
    pub id: IdElement,
    /// Originating top transaction identifier.
    pub transaction: IdTransaction,
    /// Calling user identity (`BRIEF-TRACE-1`).
    pub author: String,
    /// Operator message or comment.
    pub message: String,
    /// Deposit timestamp.
    pub created_at: Horodatage,
    /// Effective atomicity mode (`Atomique` or `NonAtomique`).
    pub mode: Mode,
    /// Effective error handling policy (`Continuer`, `RetourArriere`, or `Arret`).
    pub error_option: OptionErreur,
    /// Current two-stage state.
    pub state: LsaState,
    /// Touched lower nodes ordered by [`LowerNodeId`].
    pub nodes: BTreeMap<LowerNodeId, LowerNodeChange>,
}

impl fmt::Debug for LsaElement {
    /// Redacts configuration payloads and author metadata.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LsaElement")
            .field("id", &self.id)
            .field("mode", &self.mode)
            .field("error_option", &self.error_option)
            .field("state", &self.state)
            .field("nodes", &self.nodes.len())
            .finish()
    }
}

/// Per-node payload supplied to [`LsaQueue::deposit`].
#[derive(Clone)]
pub struct LowerNodePayload {
    /// Base top-store commit version of this lower node's stored copy, if any.
    pub base: Option<NumeroCommit>,
    /// Encoded `nos-data` diff for the top store.
    pub encoded_diff: Vec<u8>,
    /// Exact XML `<config>` payload to transmit to the lower node (`BRIEF-SIG-1`).
    pub payload_xml: String,
    /// Plan fingerprint presented to the caller.
    pub plan_fingerprint: EmpreintePlan,
}

impl fmt::Debug for LowerNodePayload {
    /// Redacts configuration payloads.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LowerNodePayload")
            .field("base", &self.base)
            .field("diff_bytes", &self.encoded_diff.len())
            .field("payload_bytes", &self.payload_xml.len())
            .finish()
    }
}

/// Multi-node plan submitted to [`LsaQueue::deposit`].
#[derive(Clone, Debug)]
pub struct LowerNodePlan {
    /// Originating top transaction identifier.
    pub transaction: IdTransaction,
    /// Changes grouped by touched lower node.
    pub nodes: BTreeMap<LowerNodeId, LowerNodePayload>,
}

/// Per-deposit options for [`LsaQueue::deposit`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LsaOptions {
    /// `Asynchrone`, `Synchrone`, or `Contourner`.
    pub send: Envoi,
    /// Optional atomicity override (`None` = queue default).
    pub mode: Option<Mode>,
    /// Optional error policy override (`None` = queue default).
    pub error_option: Option<OptionErreur>,
    /// Optional timeout when `send == Envoi::Synchrone`.
    pub sync_timeout: Option<Duration>,
    /// Calling user identity (`BRIEF-TRACE-1`).
    pub author: String,
    /// Commit message.
    pub message: String,
    /// Optional comment forwarded to lower `commit-queued`.
    pub comment: String,
}

/// Global settings for [`LsaQueue`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LsaSettings {
    /// Default atomicity mode (`Mode::Atomique`).
    pub default_mode: Mode,
    /// Default error policy (`OptionErreur::Continuer`).
    pub default_error_option: OptionErreur,
    /// Delay before retrying an unreachable lower node (default 30 s).
    pub retry_delay: Duration,
    /// Polling interval for `queue-item-status` (default 500 ms).
    pub poll_interval: Duration,
    /// Maximum concurrent lower-node submissions/elements (default 16, max 10_000).
    pub parallelism: usize,
    /// Maximum number of completed records retained in memory/history (default 1_000).
    pub completed_retention: usize,
    /// Maximum active elements (default 10_000).
    pub max_active_elements: usize,
    /// Maximum total serialized active bytes (default 256 MiB).
    pub max_active_bytes: usize,
}

impl Default for LsaSettings {
    /// Returns conservative J8-aligned defaults (`Atomique`, `Continuer`, 30 s retry, 16 parallel).
    fn default() -> Self {
        Self {
            default_mode: Mode::Atomique,
            default_error_option: OptionErreur::Continuer,
            retry_delay: Duration::from_secs(30),
            poll_interval: Duration::from_millis(500),
            parallelism: 16,
            completed_retention: 1_000,
            max_active_elements: LSA_QUEUE_MAX_ACTIVE,
            max_active_bytes: LSA_QUEUE_MAX_ACTIVE_BYTES,
        }
    }
}

/// Outcome returned by [`LsaQueue::deposit`].
#[derive(Debug, Clone)]
pub enum LsaDepositResult {
    /// Asynchronous deposit succeeded once all touched lower nodes returned an `item-id`.
    AsyncSubmitted {
        /// Assigned top queue element identifier.
        id: IdElement,
        /// `item-id` acknowledged by each touched lower node.
        lower_items: BTreeMap<LowerNodeId, LowerItemId>,
    },
    /// Synchronous deposit completed on all lower nodes within the timeout.
    Completed(LsaCompletedElement),
}

/// Final summary of a completed two-stage queue element.
#[derive(Clone)]
pub struct LsaCompletedElement {
    /// Top queue element identifier.
    pub id: IdElement,
    /// Completion timestamp.
    pub finished_at: Horodatage,
    /// Lower nodes that succeeded with their lower `item-id`.
    pub succeeded: BTreeMap<LowerNodeId, LowerItemId>,
    /// Lower nodes that failed with their device and sanitized reason.
    pub failed: BTreeMap<LowerNodeId, LowerNodeFailure>,
    /// Lower nodes rolled back due to `OptionErreur::RetourArriere`.
    pub rolled_back: Vec<LowerNodeId>,
    /// Lower nodes where rollback itself failed.
    pub rollback_failed: Vec<LowerNodeFailure>,
}

impl fmt::Debug for LsaCompletedElement {
    /// Redacts remote error reasons.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LsaCompletedElement")
            .field("id", &self.id)
            .field("finished_at", &self.finished_at)
            .field("succeeded", &self.succeeded.len())
            .field("failed", &self.failed.len())
            .field("rolled_back", &self.rolled_back.len())
            .field("rollback_failed", &self.rollback_failed.len())
            .finish()
    }
}

/// Per-lower-node status projection inside [`LsaSummary`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LowerNodeView {
    /// Lower `item-id`, once assigned.
    pub item_id: Option<LowerItemId>,
    /// Last known state on the lower node.
    pub state: Option<LowerItemState>,
    /// Older lower `item-id`s blocking execution on that lower node.
    pub waiting_for: Vec<LowerItemId>,
}

/// Compact operational view of an active [`LsaElement`] returned by [`LsaQueue::list`].
#[derive(Debug, Clone)]
pub struct LsaSummary {
    /// Top queue element identifier.
    pub id: IdElement,
    /// Current two-stage state.
    pub state: LsaState,
    /// Calling user identity.
    pub author: String,
    /// `true` if mode is `Atomique`.
    pub atomic: bool,
    /// Older top elements blocking this element.
    pub waiting_for_top: Vec<IdElement>,
    /// Per-lower-node `item-id` and `waiting-for` details.
    pub lower_nodes: BTreeMap<LowerNodeId, LowerNodeView>,
    /// Transient failures currently under retry.
    pub transient_errors: Vec<LowerNodeFailure>,
}

/// Filter parameters for [`LsaQueue::list`].
#[derive(Debug, Clone, Default)]
pub struct LsaFilter {
    /// Optional lower node filter.
    pub lower_node: Option<LowerNodeId>,
    /// Optional maximum number of returned entries (`Some(0)` returns empty).
    pub limit: Option<usize>,
}

/// Result of [`LsaQueue::wait`] and [`LsaQueue::wait_empty`].
#[derive(Debug, Clone)]
pub enum LsaWaitResult {
    /// Target element finished (or queue became empty).
    Completed(LsaCompletedElement),
    /// Specified wait timeout expired while the element remains active.
    TimedOut,
}

/// Summary of actions taken during [`LsaQueue::recover`] after restart.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LsaRecoveryReport {
    /// Elements already completed on all lower nodes and finalized.
    pub completed: usize,
    /// Lower nodes with stored `item-id` that were polled (never resubmitted).
    pub polled: usize,
    /// Lower nodes without stored `item-id` that were resubmitted with the same `label`.
    pub resubmitted: usize,
    /// Elements left locked due to ambiguous or unknown lower state.
    pub locked: usize,
}

/// Handle controlling the background scheduler of [`LsaQueue`].
pub struct LsaQueueHandle {
    _private: (),
}

impl LsaQueueHandle {
    /// Gracefully stops the two-stage queue scheduler after in-flight polls/submissions finish.
    pub async fn stop(self) {
        unimplemented!("WP1015")
    }
}

/// Persistent two-stage commit queue on the top CFS node.
///
/// ```no_run
/// use std::sync::Arc;
/// use nos_store::moteur::Magasin;
/// use nos_txn::file_commits::{AlarmeFile, IdElement, SignalAlarmeFile};
/// use nos_txn::lsa_queue::{LsaQueue, LsaSettings};
///
/// struct NoopAlarm;
/// impl SignalAlarmeFile for NoopAlarm {
///     fn lever(&self, _: AlarmeFile, _: IdElement, _: Option<&nos_store::moteur::IdEquipement>, _: &str) {}
///     fn effacer(&self, _: AlarmeFile, _: IdElement, _: Option<&nos_store::moteur::IdEquipement>) {}
/// }
///
/// # fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let store = Arc::new(Magasin::en_memoire()?);
/// let _queue = LsaQueue::open(store, LsaSettings::default(), Arc::new(NoopAlarm))?;
/// # Ok(()) }
/// ```
pub struct LsaQueue {
    _store: Arc<Magasin>,
    _settings: LsaSettings,
    _alarms: Arc<dyn SignalAlarmeFile>,
}

impl LsaQueue {
    /// Opens the two-stage queue and reloads persisted active elements from `store`.
    ///
    /// # Errors
    ///
    /// Returns [`LsaError::InvalidSettings`] or [`LsaError::Corrupted`].
    pub fn open(
        _store: Arc<Magasin>,
        _settings: LsaSettings,
        _alarms: Arc<dyn SignalAlarmeFile>,
    ) -> Result<Self, LsaError> {
        unimplemented!("WP1015")
    }

    /// Attaches an injectable clock for deterministic timestamping and testing.
    pub fn with_clock(self, _clock: Arc<dyn Horloge>) -> Self {
        unimplemented!("WP1015")
    }

    /// Starts the background scheduler polling and advancing two-stage elements.
    ///
    /// # Errors
    ///
    /// Returns [`LsaError::AlreadyStarted`] if an active scheduler is already running.
    pub fn start(&self, _client: Arc<dyn LowerQueueClient>) -> Result<LsaQueueHandle, LsaError> {
        unimplemented!("WP1015")
    }

    /// Deposits a multi-lower-node plan into the two-stage queue.
    ///
    /// - In `Envoi::Asynchrone`, returns [`LsaDepositResult::AsyncSubmitted`] as soon as all
    ///   touched lower nodes have acknowledged an `item-id` (or after persisting if blocked behind
    ///   an older element).
    /// - In `Envoi::Synchrone`, waits up to `options.sync_timeout` for all lower nodes to reach
    ///   a terminal state; on expiration returns [`LsaError::Timeout`] while leaving the element
    ///   active in the queue.
    /// - An empty `plan.nodes` completes immediately without contacting any lower node.
    ///
    /// # Errors
    ///
    /// Returns [`LsaError::QueueFull`], [`LsaError::InvalidSettings`], [`LsaError::Timeout`],
    /// [`LsaError::LowerFailed`], or [`LsaError::Corrupted`].
    pub async fn deposit(
        &self,
        _client: &dyn LowerQueueClient,
        _plan: LowerNodePlan,
        _options: LsaOptions,
    ) -> Result<LsaDepositResult, LsaError> {
        unimplemented!("WP1015")
    }

    /// Returns the current [`LsaState`] of `id`, or `None` if unknown.
    pub fn state(&self, _id: IdElement) -> Option<LsaState> {
        unimplemented!("WP1015")
    }

    /// Returns the full persisted [`LsaElement`] for `id`, or `None` if unknown.
    ///
    /// # Errors
    ///
    /// Returns [`LsaError::Corrupted`] if stored data cannot be decoded.
    pub fn detail(&self, _id: IdElement) -> Result<Option<LsaElement>, LsaError> {
        unimplemented!("WP1015")
    }

    /// Lists active queue elements matching `filter` in ascending [`IdElement`] order.
    ///
    /// # Errors
    ///
    /// Returns [`LsaError::Corrupted`] on internal store inconsistency.
    pub fn list(&self, _filter: LsaFilter) -> Result<Vec<LsaSummary>, LsaError> {
        unimplemented!("WP1015")
    }

    /// Lists up to `limit` completed elements from newest to oldest.
    ///
    /// # Errors
    ///
    /// Returns [`LsaError::Corrupted`] on internal store inconsistency.
    pub fn completed(&self, _limit: usize) -> Result<Vec<LsaCompletedElement>, LsaError> {
        unimplemented!("WP1015")
    }

    /// Locks an active element that is not currently executing (`Submitting` / `WaitingLower`).
    ///
    /// # Errors
    ///
    /// Returns [`LsaError::UnknownElement`] or [`LsaError::ElementInProgress`].
    pub fn lock(&self, _id: IdElement) -> Result<(), LsaError> {
        unimplemented!("WP1015")
    }

    /// Unlocks a locked element so the scheduler can resume it.
    ///
    /// # Errors
    ///
    /// Returns [`LsaError::UnknownElement`] or [`LsaError::ElementNotLocked`].
    pub fn unlock(&self, _id: IdElement) -> Result<(), LsaError> {
        unimplemented!("WP1015")
    }

    /// Re-queues a locked/failed element for retry and clears failure alarms on success.
    ///
    /// # Errors
    ///
    /// Returns [`LsaError::UnknownElement`], [`LsaError::ElementInProgress`], or
    /// [`LsaError::ElementNotLocked`].
    pub fn retry(&self, _id: IdElement) -> Result<(), LsaError> {
        unimplemented!("WP1015")
    }

    /// Deletes a non-executing element and unblocks any successors waiting on it.
    ///
    /// # Errors
    ///
    /// Returns [`LsaError::UnknownElement`] or [`LsaError::ElementInProgress`].
    pub fn delete(&self, _id: IdElement) -> Result<(), LsaError> {
        unimplemented!("WP1015")
    }

    /// Waits up to `timeout` for element `id` to complete (`Duration::ZERO` checks immediately).
    ///
    /// # Errors
    ///
    /// Returns [`LsaError::UnknownElement`].
    pub async fn wait(
        &self,
        _id: IdElement,
        _timeout: Option<Duration>,
    ) -> Result<LsaWaitResult, LsaError> {
        unimplemented!("WP1015")
    }

    /// Waits up to `timeout` until no active elements remain in the queue.
    ///
    /// # Errors
    ///
    /// Returns [`LsaError::Corrupted`] on store error.
    pub async fn wait_empty(&self, _timeout: Option<Duration>) -> Result<LsaWaitResult, LsaError> {
        unimplemented!("WP1015")
    }

    /// Rolls back a completed element by calling `queue-item-rollback` on every lower node that
    /// succeeded (never on failed lower nodes) and creating a new tracking [`IdElement`].
    ///
    /// # Errors
    ///
    /// Returns [`LsaError::UnknownElement`] or [`LsaError::RollbackFailed`].
    pub async fn rollback_completed(
        &self,
        _client: &dyn LowerQueueClient,
        _id: IdElement,
    ) -> Result<IdElement, LsaError> {
        unimplemented!("WP1015")
    }

    /// Reconciles active elements after restart:
    /// - lower nodes with a stored `lower_item_id` are **polled** via `queue_item_status` and
    ///   **never resubmitted**;
    /// - lower nodes without a stored `lower_item_id` are resubmitted with the same `label`;
    /// - if a lower node responds `UnknownItem`, the element is locked rather than blindly resent.
    ///
    /// # Errors
    ///
    /// Returns [`LsaError::Corrupted`] on persistence errors.
    pub async fn recover(
        &self,
        _client: &dyn LowerQueueClient,
    ) -> Result<LsaRecoveryReport, LsaError> {
        unimplemented!("WP1015")
    }
}

/// Typed errors for the two-stage LSA commit queue.
#[derive(Debug, Error)]
pub enum LsaError {
    /// Element identifier not found in active or completed records.
    #[error("LSA queue element {id} not found")]
    UnknownElement {
        /// Requested element identifier.
        id: IdElement,
    },

    /// Operation disallowed while element is currently submitting or waiting on lower nodes.
    #[error("LSA queue element {id} is currently in progress")]
    ElementInProgress {
        /// Active element identifier.
        id: IdElement,
    },

    /// Unlock or retry requested on an element that is not locked.
    #[error("LSA queue element {id} is not locked")]
    ElementNotLocked {
        /// Element identifier.
        id: IdElement,
    },

    /// Synchronous wait expired while the element remains active in the queue.
    #[error("LSA queue element {id} timed out while still active")]
    Timeout {
        /// Element identifier still running in background.
        id: IdElement,
    },

    /// One or more lower nodes failed (cites lower node, failing device when known, and reason).
    #[error("LSA queue element {id} failed on lower node '{lower_node}'{}", format_device(.device, .reason))]
    LowerFailed {
        /// Top queue element identifier.
        id: IdElement,
        /// Failing lower node identifier.
        lower_node: LowerNodeId,
        /// Failing device on the lower node, if reported.
        device: Option<String>,
        /// Sanitized failure reason.
        reason: String,
    },

    /// Rollback failed on one or more lower nodes.
    #[error("LSA rollback failed for element {id} on {} lower node(s)", .failures.len())]
    RollbackFailed {
        /// Element identifier.
        id: IdElement,
        /// Lower nodes whose rollback failed.
        failures: Vec<LowerNodeFailure>,
    },

    /// Admission rejected because queue capacity limits would be exceeded.
    #[error("LSA queue full ({elements}/{max_elements} elements, {bytes}/{max_bytes} bytes)")]
    QueueFull {
        /// Current active element count.
        elements: usize,
        /// Configured element limit.
        max_elements: usize,
        /// Current serialized active bytes.
        bytes: usize,
        /// Configured byte limit.
        max_bytes: usize,
    },

    /// Invalid queue settings, payload limits, or non-representable deadline.
    #[error("invalid LSA queue settings: {reason}")]
    InvalidSettings {
        /// Rule violated.
        reason: String,
    },

    /// Scheduler already started for this [`LsaQueue`] instance.
    #[error("LSA queue scheduler is already running")]
    AlreadyStarted,

    /// Persisted queue record failed checksum, version, or bounds verification.
    #[error("LSA queue persistence corrupted: {reason}")]
    Corrupted {
        /// Sanitized corruption detail.
        reason: String,
    },
}

fn format_device(device: &Option<String>, reason: &str) -> String {
    match device {
        Some(dev) => format!(" (device '{dev}': {reason})"),
        None => format!(": {reason}"),
    }
}
