//! Two-stage commit queue for Layered Service Architecture (LSA).
//!
//! Contract: `WP1001` §6. Implementation: `WP1015`. Tests: `WP1014T` (`tests/lsa_queue.rs`).
//!
//! A top-node [`LsaElement`] tracks one lower-node child per touched lower NOS node. The top node
//! submits `<edit-config>` + `commit-queued` over NETCONF (`LowerQueueClient`) outside any
//! critical section, waits for or polls `queue-item-status`, handles `continue`/`rollback`/`stop`
//! error options, persists state atomically in `nos-store`, and commits accepted changes to the
//! top store only after lower-node acceptance.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use nos_devices::lsa::LowerNodeId;
use nos_store::engine::{
    CommitNumber, DeviceChange, DeviceId, NewCommit, Operation, Store, Timestamp,
};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::sync::{Notify, watch};
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::commit_queue::{AlarmQueue, AlarmQueueSignal, Dispatch, ErrorOption, IdElement, Mode};
use crate::plan::PlanFingerprint;
use crate::tracked::IdTransaction;
use crate::transaction::{Clock, SystemClock};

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
    pub error_option: ErrorOption,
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
    /// Locked explicitly by operator or automatically via `ErrorOption::Stop` (`stop`).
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
    pub base: Option<CommitNumber>,
    /// Encoded `nos-data` diff to apply to the top store once the lower node accepts.
    pub encoded_diff: Vec<u8>,
    /// Exact XML `<config>` payload sent to this lower node (`BRIEF-SIG-1`).
    pub payload_xml: String,
    /// Plan fingerprint displayed to the user.
    pub plan_fingerprint: PlanFingerprint,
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
    /// Service instance paths that produced this element.
    pub services: Vec<String>,
    /// Deposit timestamp.
    pub created_at: Timestamp,
    /// Effective atomicity mode (`Atomic` or `NotAtomic`).
    pub mode: Mode,
    /// Effective error handling policy (`Continue`, `Rollback`, or `Stop`).
    pub error_option: ErrorOption,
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
    pub base: Option<CommitNumber>,
    /// Encoded `nos-data` diff for the top store.
    pub encoded_diff: Vec<u8>,
    /// Exact XML `<config>` payload to transmit to the lower node (`BRIEF-SIG-1`).
    pub payload_xml: String,
    /// Plan fingerprint presented to the caller.
    pub plan_fingerprint: PlanFingerprint,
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
    /// `Asynchronous`, `Synchronous`, or `Bypass`.
    pub send: Dispatch,
    /// Optional atomicity override (`None` = queue default).
    pub mode: Option<Mode>,
    /// Optional error policy override (`None` = queue default).
    pub error_option: Option<ErrorOption>,
    /// Optional timeout when `send == Dispatch::Synchronous`.
    pub sync_timeout: Option<Duration>,
    /// Calling user identity (`BRIEF-TRACE-1`).
    pub author: String,
    /// Commit message.
    pub message: String,
    /// Optional comment forwarded to lower `commit-queued`.
    pub comment: String,
    /// Service instance paths that produced this element.
    pub services: Vec<String>,
}

/// Global settings for [`LsaQueue`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LsaSettings {
    /// Default atomicity mode (`Mode::Atomic`).
    pub default_mode: Mode,
    /// Default error policy (`ErrorOption::Continue`).
    pub default_error_option: ErrorOption,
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
    /// Returns conservative J8-aligned defaults (`Atomic`, `Continue`, 30 s retry, 16 parallel).
    fn default() -> Self {
        Self {
            default_mode: Mode::Atomic,
            default_error_option: ErrorOption::Continue,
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
    pub finished_at: Timestamp,
    /// Service instance paths that produced this element.
    pub services: Vec<String>,
    /// Lower nodes that succeeded with their lower `item-id`.
    pub succeeded: BTreeMap<LowerNodeId, LowerItemId>,
    /// Lower nodes that failed with their device and sanitized reason.
    pub failed: BTreeMap<LowerNodeId, LowerNodeFailure>,
    /// Lower nodes rolled back due to `ErrorOption::Rollback`.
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
    /// Service instance paths that produced this element.
    pub services: Vec<String>,
    /// `true` if mode is `Atomic`.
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
    inner: Arc<Inner>,
    stop: Arc<Notify>,
    task: tokio::task::JoinHandle<()>,
}

impl LsaQueueHandle {
    /// Gracefully stops the two-stage queue scheduler after in-flight polls/submissions finish.
    pub async fn stop(self) {
        self.stop.notify_one();
        let _ = self.task.await;
        self.inner.started.store(false, Ordering::SeqCst);
    }
}

// ---------------------------------------------------------------------------------------------
// Internal state
// ---------------------------------------------------------------------------------------------

/// Space of the auxiliary store holding the active two-stage elements.
const ELEMENT_SPACE: &str = "lsa";
/// Space and key of the identifier counter shared with the J8 queue (one numbering only).
const COUNTER_SPACE: &str = "file";
const COUNTER_KEY: &str = "compteur";
/// Prefix of the element keys inside [`ELEMENT_SPACE`].
const ELEMENT_PREFIX: &str = "element/";
/// Magic and version of the durable element record.
const RECORD_MAGIC: &[u8; 4] = b"LQ02";
const LEGACY_RECORD_MAGIC: &[u8; 4] = b"LQ01";
/// Prefix of the keys of the completed elements inside [`ELEMENT_SPACE`]: they stay readable (status,
/// rollback) after a restart of the node.
const DONE_PREFIX: &str = "done/";
/// Magic and version of the durable record of a completed element.
const DONE_MAGIC: &[u8; 4] = b"LD02";
const LEGACY_DONE_MAGIC: &[u8; 4] = b"LD01";
/// Author recorded in the top store for bookkeeping commits.
const SYSTEM_AUTHOR: &str = "nos-txn";

/// Internal phase of an active element (the public [`LsaState`] is derived from it).
#[derive(Clone, PartialEq, Eq)]
enum Phase {
    Waiting,
    Running,
    Failed(String),
    Locked(String),
}

/// Runtime view of one lower node of an active element.
#[derive(Clone)]
struct NodeRt {
    change: LowerNodeChange,
    /// A call to this lower node is in flight (claimed by the scheduler, a deposit or a recovery).
    busy: bool,
    /// Earliest instant of the next call (retry or poll); `None` means "now".
    due: Option<Instant>,
    /// Transient failure under retry.
    transient: Option<LowerNodeFailure>,
}

/// An active element with its runtime bookkeeping.
struct Active {
    id: IdElement,
    transaction: IdTransaction,
    author: String,
    message: String,
    services: Vec<String>,
    comment: String,
    created_at: Timestamp,
    mode: Mode,
    error_option: ErrorOption,
    phase: Phase,
    nodes: BTreeMap<LowerNodeId, NodeRt>,
    /// Alarms currently raised for this element (memory only).
    raised: Vec<(AlarmQueue, LowerNodeId)>,
    /// The final step of the element is running.
    finalizing: bool,
    /// Serialized size, for the admission limits.
    bytes: usize,
    /// Annexes of the top store written in the same commit as the accepted changes (the memory and
    /// the data of the service instances of a service commit). Nothing is written when the element
    /// does not end well.
    top_annexes: Vec<TopAnnex>,
    /// Expected commit numbers of `top_annexes` captured at deposit time for freshness verification.
    expected_annex_versions: BTreeMap<String, Option<CommitNumber>>,
}

/// An annex of the top store: its key and its new content (`None` removes it).
pub type TopAnnex = (String, Option<Vec<u8>>);

#[derive(Default)]
struct Data {
    next: u64,
    active: BTreeMap<IdElement, Active>,
    done: BTreeMap<IdElement, LsaCompletedElement>,
    done_order: VecDeque<IdElement>,
    bytes: usize,
}

struct Inner {
    store: Arc<Store>,
    settings: LsaSettings,
    alarms: Arc<dyn AlarmQueueSignal>,
    clock: Mutex<Arc<dyn Clock>>,
    data: Mutex<Data>,
    top_write_lock: Mutex<()>,
    change: watch::Sender<u64>,
    wake: Notify,
    started: AtomicBool,
}

fn keep<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poison| poison.into_inner())
}

impl Inner {
    fn data(&self) -> MutexGuard<'_, Data> {
        keep(&self.data)
    }

    fn now(&self) -> Timestamp {
        let clock = Arc::clone(&*keep(&self.clock));
        clock.now()
    }

    /// Announces a state change to waiters and to the scheduler.
    fn touch(&self) {
        self.change.send_modify(|v| *v = v.wrapping_add(1));
        self.wake.notify_one();
    }
}

fn corrupted(reason: &str) -> LsaError {
    LsaError::Corrupted {
        reason: reason.to_owned(),
    }
}

fn storage_error() -> LsaError {
    corrupted("top store access failed")
}

fn invalid(reason: &str) -> LsaError {
    LsaError::InvalidSettings {
        reason: reason.to_owned(),
    }
}

fn check_settings(settings: &LsaSettings) -> Result<(), LsaError> {
    if settings.parallelism == 0 || settings.parallelism > 10_000 {
        return Err(invalid("parallelism must be between 1 and 10000"));
    }
    if settings.max_active_elements == 0 || settings.max_active_elements > LSA_QUEUE_MAX_ACTIVE {
        return Err(invalid("max_active_elements out of range"));
    }
    if settings.max_active_bytes == 0 || settings.max_active_bytes > LSA_QUEUE_MAX_ACTIVE_BYTES {
        return Err(invalid("max_active_bytes out of range"));
    }
    if settings.poll_interval.is_zero() {
        return Err(invalid("poll_interval must not be zero"));
    }
    Ok(())
}

/// Bounds a remote text and removes control characters (no secret is ever added by the queue).
fn sanitize(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars() {
        let c = if c.is_control() { ' ' } else { c };
        if out.len() + c.len_utf8() > LSA_REASON_MAX_BYTES {
            break;
        }
        out.push(c);
    }
    out
}

fn client_reason(error: &LowerClientError) -> String {
    match error {
        LowerClientError::Unreachable { reason } | LowerClientError::Rejected { reason } => {
            sanitize(reason)
        }
        LowerClientError::UnknownItem { item_id } => {
            sanitize(&format!("lower item {item_id} unknown"))
        }
        LowerClientError::NotLeader { .. } => "lower node is a follower".to_owned(),
    }
}

fn element_key(id: IdElement) -> String {
    format!("{ELEMENT_PREFIX}{:020}", id.0)
}

fn node_label(id: IdElement, transaction: &IdTransaction, node: &LowerNodeId) -> String {
    format!("lsa/{}/{:016x}/{}", id.0, transaction.value(), node)
}

fn terminal(node: &NodeRt) -> bool {
    node.change.failure.is_some() || node.change.lower_state == Some(LowerItemState::Completed)
}

/// Older active elements sharing at least one lower node with `nodes` (locked ones included).
fn blockers(
    active: &BTreeMap<IdElement, Active>,
    id: IdElement,
    nodes: &BTreeMap<LowerNodeId, NodeRt>,
) -> Vec<IdElement> {
    active
        .range(..id)
        .filter(|(_, other)| nodes.keys().any(|n| other.nodes.contains_key(n)))
        .map(|(other_id, _)| *other_id)
        .collect()
}

fn items_of(active: &Active) -> BTreeMap<LowerNodeId, Option<LowerItemId>> {
    active
        .nodes
        .iter()
        .map(|(n, rt)| (n.clone(), rt.change.lower_item_id))
        .collect()
}

fn state_of(data: &Data, active: &Active) -> LsaState {
    match &active.phase {
        Phase::Waiting => LsaState::Waiting {
            waiting_for: blockers(&data.active, active.id, &active.nodes),
        },
        Phase::Running => LsaState::WaitingLower {
            lower_items: items_of(active),
        },
        Phase::Failed(reason) => LsaState::Failed {
            reason: reason.clone(),
        },
        Phase::Locked(reason) => LsaState::Locked {
            reason: reason.clone(),
        },
    }
}

fn element_of(data: &Data, active: &Active) -> LsaElement {
    LsaElement {
        id: active.id,
        transaction: active.transaction,
        author: active.author.clone(),
        message: active.message.clone(),
        services: active.services.clone(),
        created_at: active.created_at,
        mode: active.mode,
        error_option: active.error_option,
        state: state_of(data, active),
        nodes: active
            .nodes
            .iter()
            .map(|(n, rt)| (n.clone(), rt.change.clone()))
            .collect(),
    }
}

// ---------------------------------------------------------------------------------------------
// Alarms
// ---------------------------------------------------------------------------------------------

fn raise(
    inner: &Inner,
    id: IdElement,
    raised: &mut Vec<(AlarmQueue, LowerNodeId)>,
    kind: AlarmQueue,
    node: &LowerNodeId,
    text: &str,
) {
    let device = node.to_device_id().ok();
    inner.alarms.raise(kind, id, device.as_ref(), text);
    if !raised.iter().any(|(k, n)| *k == kind && n == node) {
        raised.push((kind, node.clone()));
    }
}

fn erase(
    inner: &Inner,
    id: IdElement,
    raised: &mut Vec<(AlarmQueue, LowerNodeId)>,
    kind: AlarmQueue,
    node: &LowerNodeId,
) {
    if let Some(pos) = raised.iter().position(|(k, n)| *k == kind && n == node) {
        raised.remove(pos);
        let device = node.to_device_id().ok();
        inner.alarms.erase(kind, id, device.as_ref());
    }
}

fn erase_where(
    inner: &Inner,
    id: IdElement,
    raised: &mut Vec<(AlarmQueue, LowerNodeId)>,
    keep_kind: impl Fn(AlarmQueue) -> bool,
) {
    let all = std::mem::take(raised);
    for (kind, node) in all {
        if keep_kind(kind) {
            raised.push((kind, node));
        } else {
            let device = node.to_device_id().ok();
            inner.alarms.erase(kind, id, device.as_ref());
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Durable encoding (`LQ01`)
// ---------------------------------------------------------------------------------------------

fn put_field(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), LsaError> {
    let n = u32::try_from(bytes.len()).map_err(|_| invalid("field too large"))?;
    out.extend_from_slice(&n.to_le_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

fn put_strings(out: &mut Vec<u8>, values: &[String]) -> Result<(), LsaError> {
    let count = u32::try_from(values.len()).map_err(|_| invalid("too many service references"))?;
    out.extend_from_slice(&count.to_le_bytes());
    for value in values {
        put_field(out, value.as_bytes())?;
    }
    Ok(())
}

fn put_opt_u64(out: &mut Vec<u8>, value: Option<u64>) {
    match value {
        Some(v) => {
            out.push(1);
            out.extend_from_slice(&v.to_le_bytes());
        }
        None => out.push(0),
    }
}

fn state_tag(state: Option<LowerItemState>) -> u8 {
    match state {
        None => 0,
        Some(LowerItemState::Waiting) => 1,
        Some(LowerItemState::Executing) => 2,
        Some(LowerItemState::Locked) => 3,
        Some(LowerItemState::Completed) => 4,
        Some(LowerItemState::Failed) => 5,
    }
}

fn encode(active: &Active) -> Result<Vec<u8>, LsaError> {
    let mut b = Vec::new();
    b.extend_from_slice(RECORD_MAGIC);
    b.extend_from_slice(&active.id.0.to_le_bytes());
    b.extend_from_slice(&active.transaction.value().to_le_bytes());
    b.extend_from_slice(&active.created_at.0.to_le_bytes());
    b.push(match active.mode {
        Mode::Atomic => 0,
        Mode::NotAtomic => 1,
    });
    b.push(match active.error_option {
        ErrorOption::Continue => 0,
        ErrorOption::Rollback => 1,
        ErrorOption::Stop => 2,
    });
    match &active.phase {
        Phase::Waiting => {
            b.push(0);
            put_field(&mut b, &[])?;
        }
        Phase::Running => {
            b.push(1);
            put_field(&mut b, &[])?;
        }
        Phase::Failed(reason) => {
            b.push(2);
            put_field(&mut b, reason.as_bytes())?;
        }
        Phase::Locked(reason) => {
            b.push(3);
            put_field(&mut b, reason.as_bytes())?;
        }
    }
    put_field(&mut b, active.author.as_bytes())?;
    put_field(&mut b, active.message.as_bytes())?;
    put_field(&mut b, active.comment.as_bytes())?;
    put_strings(&mut b, &active.services)?;
    let n = u32::try_from(active.nodes.len()).map_err(|_| invalid("too many lower nodes"))?;
    b.extend_from_slice(&n.to_le_bytes());
    for (node, rt) in &active.nodes {
        let c = &rt.change;
        put_field(&mut b, node.as_str().as_bytes())?;
        put_opt_u64(&mut b, c.base.map(|v| v.0));
        put_field(&mut b, &c.encoded_diff)?;
        put_field(&mut b, c.payload_xml.as_bytes())?;
        b.extend_from_slice(c.plan_fingerprint.bytes());
        put_field(&mut b, c.label.as_bytes())?;
        put_opt_u64(&mut b, c.lower_item_id.map(|v| v.0));
        b.push(state_tag(c.lower_state));
        let w = u32::try_from(c.lower_waiting_for.len()).map_err(|_| invalid("too many ids"))?;
        b.extend_from_slice(&w.to_le_bytes());
        for item in &c.lower_waiting_for {
            b.extend_from_slice(&item.0.to_le_bytes());
        }
        match &c.failure {
            Some(f) => {
                b.push(1);
                match &f.device {
                    Some(d) => {
                        b.push(1);
                        put_field(&mut b, d.as_bytes())?;
                    }
                    None => b.push(0),
                }
                put_field(&mut b, f.reason.as_bytes())?;
            }
            None => b.push(0),
        }
        put_opt_u64(&mut b, c.rollback_item_id.map(|v| v.0));
    }
    // Trailing section, absent from the records written before it existed.
    if !active.top_annexes.is_empty() || !active.expected_annex_versions.is_empty() {
        let n = u32::try_from(active.top_annexes.len()).map_err(|_| invalid("too many annexes"))?;
        b.extend_from_slice(&n.to_le_bytes());
        for (key, bytes) in &active.top_annexes {
            put_field(&mut b, key.as_bytes())?;
            match bytes {
                Some(bytes) => {
                    b.push(1);
                    put_field(&mut b, bytes)?;
                }
                None => b.push(0),
            }
        }
        if !active.expected_annex_versions.is_empty() {
            let v_count = u32::try_from(active.expected_annex_versions.len())
                .map_err(|_| invalid("too many annex versions"))?;
            b.extend_from_slice(&v_count.to_le_bytes());
            for (key, ver) in &active.expected_annex_versions {
                put_field(&mut b, key.as_bytes())?;
                put_opt_u64(&mut b, ver.map(|c| c.0));
            }
        }
    }
    let checksum = Sha256::digest(&b);
    b.extend_from_slice(&checksum);
    if b.len() > LSA_ELEMENT_MAX_BYTES {
        return Err(invalid("element exceeds the maximum serialized size"));
    }
    Ok(b)
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], LsaError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| corrupted("invalid offset"))?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or_else(|| corrupted("truncated record"))?;
        self.pos = end;
        Ok(slice)
    }

    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    fn u8(&mut self) -> Result<u8, LsaError> {
        let s = self.take(1)?;
        Ok(s.first().copied().unwrap_or(0))
    }

    fn u32(&mut self) -> Result<usize, LsaError> {
        let s = self.take(4)?;
        let mut raw = [0u8; 4];
        raw.copy_from_slice(s);
        Ok(u32::from_le_bytes(raw) as usize)
    }

    fn u64(&mut self) -> Result<u64, LsaError> {
        let s = self.take(8)?;
        let mut raw = [0u8; 8];
        raw.copy_from_slice(s);
        Ok(u64::from_le_bytes(raw))
    }

    fn opt_u64(&mut self) -> Result<Option<u64>, LsaError> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.u64()?)),
            _ => Err(corrupted("invalid option flag")),
        }
    }

    fn field(&mut self, max: usize) -> Result<&'a [u8], LsaError> {
        let n = self.u32()?;
        if n > max || n > self.remaining() {
            return Err(corrupted("invalid field length"));
        }
        self.take(n)
    }

    fn text(&mut self, max: usize) -> Result<String, LsaError> {
        String::from_utf8(self.field(max)?.to_vec()).map_err(|_| corrupted("invalid UTF-8 text"))
    }
}

fn read_strings(reader: &mut Reader<'_>) -> Result<Vec<String>, LsaError> {
    let count = reader.u32()?;
    if count > reader.remaining() / 4 {
        return Err(corrupted("invalid string count"));
    }
    let mut values = Vec::new();
    for _ in 0..count {
        values.push(reader.text(65_536)?);
    }
    Ok(values)
}

fn state_from_tag(tag: u8) -> Result<Option<LowerItemState>, LsaError> {
    Ok(match tag {
        0 => None,
        1 => Some(LowerItemState::Waiting),
        2 => Some(LowerItemState::Executing),
        3 => Some(LowerItemState::Locked),
        4 => Some(LowerItemState::Completed),
        5 => Some(LowerItemState::Failed),
        _ => return Err(corrupted("invalid lower state")),
    })
}

fn decode(bytes: &[u8]) -> Result<Active, LsaError> {
    if bytes.len() < 4 + 32 || bytes.len() > LSA_ELEMENT_MAX_BYTES {
        return Err(corrupted("invalid record size"));
    }
    let (content, checksum) = bytes.split_at(bytes.len() - 32);
    if Sha256::digest(content).as_slice() != checksum {
        return Err(corrupted("checksum mismatch"));
    }
    let magic = content.get(..4);
    if magic != Some(RECORD_MAGIC.as_slice()) && magic != Some(LEGACY_RECORD_MAGIC.as_slice()) {
        return Err(corrupted("unknown record version"));
    }
    let mut r = Reader {
        bytes: content,
        pos: 4,
    };
    let id = IdElement(r.u64()?);
    let transaction = IdTransaction::from_value(r.u64()?);
    let created_at = Timestamp(r.u64()?);
    let mode = match r.u8()? {
        0 => Mode::Atomic,
        1 => Mode::NotAtomic,
        _ => return Err(corrupted("invalid mode")),
    };
    let error_option = match r.u8()? {
        0 => ErrorOption::Continue,
        1 => ErrorOption::Rollback,
        2 => ErrorOption::Stop,
        _ => return Err(corrupted("invalid error option")),
    };
    let tag = r.u8()?;
    let reason = r.text(4096)?;
    let phase = match tag {
        0 => Phase::Waiting,
        1 => Phase::Running,
        2 => Phase::Failed(reason),
        3 => Phase::Locked(reason),
        _ => return Err(corrupted("invalid phase")),
    };
    let author = r.text(4096)?;
    let message = r.text(65_536)?;
    let comment = r.text(65_536)?;
    let services = if magic == Some(RECORD_MAGIC.as_slice()) {
        read_strings(&mut r)?
    } else {
        Vec::new()
    };
    let count = r.u32()?;
    if count > r.remaining() / 40 {
        return Err(corrupted("invalid node count"));
    }
    let mut nodes = BTreeMap::new();
    for _ in 0..count {
        let name = r.text(64)?;
        let node = LowerNodeId::new(&name).map_err(|_| corrupted("invalid lower node id"))?;
        node.to_device_id()
            .map_err(|_| corrupted("invalid lower node id"))?;
        let base = r.opt_u64()?.map(CommitNumber);
        let encoded_diff = r.field(LSA_ELEMENT_MAX_BYTES)?.to_vec();
        let payload_xml = r.text(LSA_ELEMENT_MAX_BYTES)?;
        let mut fingerprint = [0u8; 32];
        fingerprint.copy_from_slice(r.take(32)?);
        let label = r.text(4096)?;
        let lower_item_id = r.opt_u64()?.map(LowerItemId);
        let lower_state = state_from_tag(r.u8()?)?;
        let waiting = r.u32()?;
        if waiting > r.remaining() / 8 {
            return Err(corrupted("invalid waiting list"));
        }
        let mut lower_waiting_for = Vec::new();
        for _ in 0..waiting {
            lower_waiting_for.push(LowerItemId(r.u64()?));
        }
        let failure = match r.u8()? {
            0 => None,
            1 => {
                let device = match r.u8()? {
                    0 => None,
                    1 => Some(r.text(4096)?),
                    _ => return Err(corrupted("invalid device flag")),
                };
                let reason = r.text(4096)?;
                Some(LowerNodeFailure {
                    lower_node: node.clone(),
                    device,
                    reason,
                })
            }
            _ => return Err(corrupted("invalid failure flag")),
        };
        let rollback_item_id = r.opt_u64()?.map(LowerItemId);
        let change = LowerNodeChange {
            base,
            encoded_diff,
            payload_xml,
            plan_fingerprint: PlanFingerprint::from_bytes(fingerprint),
            label,
            lower_item_id,
            lower_state,
            lower_waiting_for,
            failure,
            rollback_item_id,
        };
        let rt = NodeRt {
            change,
            busy: false,
            due: None,
            transient: None,
        };
        if nodes.insert(node, rt).is_some() {
            return Err(corrupted("duplicate lower node"));
        }
    }
    let mut top_annexes = Vec::new();
    let mut expected_annex_versions = BTreeMap::new();
    if r.remaining() != 0 {
        let count = r.u32()?;
        if count > r.remaining() / 5 {
            return Err(corrupted("invalid annex count"));
        }
        for _ in 0..count {
            let key = r.text(4096)?;
            let bytes = match r.u8()? {
                0 => None,
                1 => Some(r.field(LSA_ELEMENT_MAX_BYTES)?.to_vec()),
                _ => return Err(corrupted("invalid annex flag")),
            };
            top_annexes.push((key, bytes));
        }
        if r.remaining() != 0 {
            let v_count = r.u32()?;
            if v_count > r.remaining() / 5 {
                return Err(corrupted("invalid annex version count"));
            }
            for _ in 0..v_count {
                let key = r.text(4096)?;
                let ver = r.opt_u64()?.map(CommitNumber);
                expected_annex_versions.insert(key, ver);
            }
            if r.remaining() != 0 {
                return Err(corrupted("trailing bytes"));
            }
        }
    }
    Ok(Active {
        id,
        transaction,
        author,
        message,
        services,
        comment,
        created_at,
        mode,
        error_option,
        phase,
        nodes,
        raised: Vec::new(),
        finalizing: false,
        bytes: bytes.len(),
        top_annexes,
        expected_annex_versions,
    })
}

// ---------------------------------------------------------------------------------------------
// Persistence
// ---------------------------------------------------------------------------------------------

fn author_of(active_author: &str) -> String {
    if active_author.is_empty() {
        SYSTEM_AUTHOR.to_owned()
    } else {
        active_author.to_owned()
    }
}

/// Rewrites the durable record of an active element.
fn persist(inner: &Inner, active: &Active) -> Result<(), LsaError> {
    let bytes = encode(active)?;
    inner
        .store
        .validate_commit_with(
            NewCommit {
                author: SYSTEM_AUTHOR.to_owned(),
                message: format!("lsa queue: element {:020}", active.id.0),
                timestamp: inner.now(),
                changes: Vec::new(),
            },
            vec![Operation {
                space: ELEMENT_SPACE.to_owned(),
                key: element_key(active.id),
                value: Some(bytes),
                expected_version: None,
            }],
        )
        .map(|_| ())
        .map_err(|_| storage_error())
}

/// Best-effort persistence used by the background paths: a failure is logged, never fatal.
fn persist_logged(inner: &Inner, active: &Active) {
    if persist(inner, active).is_err() {
        tracing::warn!(
            element = active.id.0,
            "lsa queue: could not persist element"
        );
    }
}

fn counter_op(id: IdElement) -> Operation {
    Operation {
        space: COUNTER_SPACE.to_owned(),
        key: COUNTER_KEY.to_owned(),
        value: Some(id.0.to_le_bytes().to_vec()),
        expected_version: None,
    }
}

fn read_counter(store: &Store) -> Result<u64, LsaError> {
    match store
        .read_auxiliary(COUNTER_SPACE, COUNTER_KEY)
        .map_err(|_| storage_error())?
    {
        None => Ok(0),
        Some(v) => {
            let raw: [u8; 8] = v
                .bytes
                .as_slice()
                .try_into()
                .map_err(|_| corrupted("invalid counter"))?;
            Ok(u64::from_le_bytes(raw))
        }
    }
}

/// Next identifier: after every identifier seen by this queue and by the shared counter.
fn next_id(inner: &Inner, data: &Data) -> Result<IdElement, LsaError> {
    let stored = read_counter(&inner.store)?;
    data.next
        .max(stored)
        .checked_add(1)
        .map(IdElement)
        .ok_or_else(|| invalid("identifier space exhausted"))
}

/// Keeps `record` in memory. Returns the elements that left the retention window; their durable
/// records are removed by [`forget_done`].
fn push_done(inner: &Inner, data: &mut Data, record: LsaCompletedElement) -> Vec<IdElement> {
    let id = record.id;
    data.done.insert(id, record);
    data.done_order.push_back(id);
    let keep_count = inner.settings.completed_retention.max(1);
    let mut evicted = Vec::new();
    while data.done_order.len() > keep_count {
        if let Some(old) = data.done_order.pop_front() {
            data.done.remove(&old);
            evicted.push(old);
        }
    }
    evicted
}

/// Removes the durable records of completed elements that left the retention window (best effort:
/// a record that stays is dropped at the next opening).
fn forget_done(inner: &Inner, evicted: &[IdElement]) {
    if evicted.is_empty() {
        return;
    }
    let operations = evicted
        .iter()
        .map(|id| Operation {
            space: ELEMENT_SPACE.to_owned(),
            key: done_key(*id),
            value: None,
            expected_version: None,
        })
        .collect();
    // An element that left the window cannot be rolled back any more: its saved annexes go too.
    let changes = evicted
        .iter()
        .filter(|id| matches!(inner.store.read_annex(&previous_key(**id)), Ok(Some(_))))
        .map(|id| DeviceChange::Annex {
            key: previous_key(*id),
            bytes: None,
        })
        .collect();
    let result = inner.store.validate_commit_with(
        NewCommit {
            author: SYSTEM_AUTHOR.to_owned(),
            message: "lsa queue: forget completed elements".to_owned(),
            timestamp: inner.now(),
            changes,
        },
        operations,
    );
    if result.is_err() {
        tracing::warn!("lsa queue: could not remove old completed elements");
    }
}

fn done_key(id: IdElement) -> String {
    format!("{DONE_PREFIX}{:020}", id.0)
}

/// The operation that writes the durable record of a completed element.
fn done_op(record: &LsaCompletedElement) -> Result<Operation, LsaError> {
    Ok(Operation {
        space: ELEMENT_SPACE.to_owned(),
        key: done_key(record.id),
        value: Some(encode_done(record)?),
        expected_version: None,
    })
}

fn put_failure(out: &mut Vec<u8>, failure: &LowerNodeFailure) -> Result<(), LsaError> {
    put_field(out, failure.lower_node.as_str().as_bytes())?;
    match &failure.device {
        Some(device) => {
            out.push(1);
            put_field(out, device.as_bytes())?;
        }
        None => out.push(0),
    }
    put_field(out, failure.reason.as_bytes())
}

fn encode_done(record: &LsaCompletedElement) -> Result<Vec<u8>, LsaError> {
    let count = |n: usize| u32::try_from(n).map_err(|_| invalid("too many lower nodes"));
    let mut b = Vec::new();
    b.extend_from_slice(DONE_MAGIC);
    b.extend_from_slice(&record.id.0.to_le_bytes());
    b.extend_from_slice(&record.finished_at.0.to_le_bytes());
    put_strings(&mut b, &record.services)?;
    b.extend_from_slice(&count(record.succeeded.len())?.to_le_bytes());
    for (node, item) in &record.succeeded {
        put_field(&mut b, node.as_str().as_bytes())?;
        b.extend_from_slice(&item.0.to_le_bytes());
    }
    b.extend_from_slice(&count(record.failed.len())?.to_le_bytes());
    for failure in record.failed.values() {
        put_failure(&mut b, failure)?;
    }
    b.extend_from_slice(&count(record.rolled_back.len())?.to_le_bytes());
    for node in &record.rolled_back {
        put_field(&mut b, node.as_str().as_bytes())?;
    }
    b.extend_from_slice(&count(record.rollback_failed.len())?.to_le_bytes());
    for failure in &record.rollback_failed {
        put_failure(&mut b, failure)?;
    }
    let checksum = Sha256::digest(&b);
    b.extend_from_slice(&checksum);
    if b.len() > LSA_ELEMENT_MAX_BYTES {
        return Err(invalid(
            "completed element exceeds the maximum serialized size",
        ));
    }
    Ok(b)
}

fn read_node(r: &mut Reader<'_>) -> Result<LowerNodeId, LsaError> {
    let name = r.text(64)?;
    let node = LowerNodeId::new(&name).map_err(|_| corrupted("invalid lower node id"))?;
    node.to_device_id()
        .map_err(|_| corrupted("invalid lower node id"))?;
    Ok(node)
}

fn read_failure(r: &mut Reader<'_>) -> Result<LowerNodeFailure, LsaError> {
    let lower_node = read_node(r)?;
    let device = match r.u8()? {
        0 => None,
        1 => Some(r.text(4096)?),
        _ => return Err(corrupted("invalid device flag")),
    };
    let reason = r.text(4096)?;
    Ok(LowerNodeFailure {
        lower_node,
        device,
        reason,
    })
}

fn decode_done(bytes: &[u8]) -> Result<LsaCompletedElement, LsaError> {
    if bytes.len() < 4 + 32 || bytes.len() > LSA_ELEMENT_MAX_BYTES {
        return Err(corrupted("invalid record size"));
    }
    let (content, checksum) = bytes.split_at(bytes.len() - 32);
    if Sha256::digest(content).as_slice() != checksum {
        return Err(corrupted("checksum mismatch"));
    }
    let magic = content.get(..4);
    if magic != Some(DONE_MAGIC.as_slice()) && magic != Some(LEGACY_DONE_MAGIC.as_slice()) {
        return Err(corrupted("unknown record version"));
    }
    let mut r = Reader {
        bytes: content,
        pos: 4,
    };
    let id = IdElement(r.u64()?);
    let finished_at = Timestamp(r.u64()?);
    let services = if magic == Some(DONE_MAGIC.as_slice()) {
        read_strings(&mut r)?
    } else {
        Vec::new()
    };
    let mut succeeded = BTreeMap::new();
    let n = r.u32()?;
    if n > r.remaining() / 12 {
        return Err(corrupted("invalid node count"));
    }
    for _ in 0..n {
        let node = read_node(&mut r)?;
        succeeded.insert(node, LowerItemId(r.u64()?));
    }
    let mut failed = BTreeMap::new();
    let n = r.u32()?;
    if n > r.remaining() / 9 {
        return Err(corrupted("invalid failure count"));
    }
    for _ in 0..n {
        let failure = read_failure(&mut r)?;
        failed.insert(failure.lower_node.clone(), failure);
    }
    let mut rolled_back = Vec::new();
    let n = r.u32()?;
    if n > r.remaining() / 4 {
        return Err(corrupted("invalid rollback count"));
    }
    for _ in 0..n {
        rolled_back.push(read_node(&mut r)?);
    }
    let mut rollback_failed = Vec::new();
    let n = r.u32()?;
    if n > r.remaining() / 9 {
        return Err(corrupted("invalid rollback failure count"));
    }
    for _ in 0..n {
        rollback_failed.push(read_failure(&mut r)?);
    }
    if r.remaining() != 0 {
        return Err(corrupted("trailing bytes"));
    }
    Ok(LsaCompletedElement {
        id,
        finished_at,
        services,
        succeeded,
        failed,
        rolled_back,
        rollback_failed,
    })
}

// ---------------------------------------------------------------------------------------------
// Calls to the lower nodes (never made while the data lock is held)
// ---------------------------------------------------------------------------------------------

fn release(inner: &Inner, id: IdElement, node: &LowerNodeId) {
    let mut d = inner.data();
    if let Some(n) = d.active.get_mut(&id).and_then(|a| a.nodes.get_mut(node)) {
        n.busy = false;
    }
}

/// Sends `commit-queued` to one lower node of a running element (the node is already claimed).
async fn submit_one(
    inner: &Inner,
    client: &dyn LowerQueueClient,
    id: IdElement,
    node: &LowerNodeId,
) {
    let request = {
        let d = inner.data();
        d.active
            .get(&id)
            .filter(|a| a.phase == Phase::Running)
            .and_then(|a| {
                let n = a.nodes.get(node)?;
                if n.change.lower_item_id.is_some() || n.change.failure.is_some() {
                    return None;
                }
                Some(LowerCommitRequest {
                    payload_xml: n.change.payload_xml.clone(),
                    error_option: a.error_option,
                    atomic: a.mode == Mode::Atomic,
                    label: n.change.label.clone(),
                    comment: a.comment.clone(),
                    author: a.author.clone(),
                })
            })
    };
    let Some(request) = request else {
        release(inner, id, node);
        return;
    };
    let result = client.submit_commit_queued(node, &request).await;
    let mut d = inner.data();
    let Some(a) = d.active.get_mut(&id) else {
        return;
    };
    let retry_delay = inner.settings.retry_delay;
    let mut dirty = false;
    {
        let Active { nodes, raised, .. } = &mut *a;
        let Some(n) = nodes.get_mut(node) else {
            return;
        };
        n.busy = false;
        match result {
            Ok(item) => {
                n.change.lower_item_id = Some(item);
                n.change.lower_state = None;
                n.due = None;
                n.transient = None;
                erase(inner, id, raised, AlarmQueue::TransientlyFailed, node);
                dirty = true;
            }
            Err(LowerClientError::Unreachable { .. } | LowerClientError::NotLeader { .. }) => {
                let reason = match &result {
                    Err(e) => client_reason(e),
                    Ok(_) => String::new(),
                };
                n.due = Some(Instant::now() + retry_delay);
                n.transient = Some(LowerNodeFailure {
                    lower_node: node.clone(),
                    device: None,
                    reason,
                });
                raise(
                    inner,
                    id,
                    raised,
                    AlarmQueue::TransientlyFailed,
                    node,
                    &format!("element {id}: lower node {node} unreachable, will retry"),
                );
            }
            Err(error) => {
                n.change.failure = Some(LowerNodeFailure {
                    lower_node: node.clone(),
                    device: None,
                    reason: client_reason(&error),
                });
                n.due = None;
                dirty = true;
            }
        }
    }
    if dirty {
        persist_logged(inner, a);
    }
    drop(d);
    inner.touch();
}

/// Interrogates one lower node about a known lower item (the node is already claimed).
async fn poll_one(
    inner: &Inner,
    client: &dyn LowerQueueClient,
    id: IdElement,
    node: &LowerNodeId,
    item: LowerItemId,
) {
    let result = client.queue_item_status(node, item).await;
    let mut d = inner.data();
    let Some(a) = d.active.get_mut(&id) else {
        return;
    };
    let retry_delay = inner.settings.retry_delay;
    let poll_interval = inner.settings.poll_interval;
    let mut dirty = false;
    let mut lock_reason: Option<String> = None;
    {
        let Active { nodes, raised, .. } = &mut *a;
        let Some(n) = nodes.get_mut(node) else {
            return;
        };
        n.busy = false;
        match result {
            Ok(status) => {
                dirty = n.change.lower_state != Some(status.state)
                    || n.change.lower_waiting_for != status.waiting_for;
                n.change.lower_state = Some(status.state);
                n.change.lower_waiting_for = status.waiting_for.clone();
                n.transient = None;
                erase(inner, id, raised, AlarmQueue::TransientlyFailed, node);
                match status.state {
                    LowerItemState::Failed => {
                        let device = status.failed_devices.first().map(|f| sanitize(&f.name));
                        let reason = if status.failed_devices.is_empty() {
                            "lower item failed".to_owned()
                        } else {
                            let joined: Vec<&str> = status
                                .failed_devices
                                .iter()
                                .map(|f| f.reason.as_str())
                                .collect();
                            sanitize(&joined.join("; "))
                        };
                        n.change.failure = Some(LowerNodeFailure {
                            lower_node: node.clone(),
                            device,
                            reason,
                        });
                        n.due = None;
                        dirty = true;
                    }
                    LowerItemState::Completed => n.due = None,
                    _ => n.due = Some(Instant::now() + poll_interval),
                }
            }
            Err(LowerClientError::Unreachable { .. } | LowerClientError::NotLeader { .. }) => {
                let reason = match &result {
                    Err(e) => client_reason(e),
                    Ok(_) => String::new(),
                };
                n.due = Some(Instant::now() + retry_delay);
                n.transient = Some(LowerNodeFailure {
                    lower_node: node.clone(),
                    device: None,
                    reason,
                });
                raise(
                    inner,
                    id,
                    raised,
                    AlarmQueue::TransientlyFailed,
                    node,
                    &format!("element {id}: lower node {node} unreachable, will retry"),
                );
            }
            Err(LowerClientError::UnknownItem { .. }) => {
                lock_reason = Some(sanitize(&format!(
                    "lower item unknown on lower node '{node}'"
                )));
                n.due = None;
            }
            Err(LowerClientError::Rejected { reason }) => {
                n.change.failure = Some(LowerNodeFailure {
                    lower_node: node.clone(),
                    device: None,
                    reason: sanitize(&reason),
                });
                n.due = None;
                dirty = true;
            }
        }
        if lock_reason.is_some() {
            raise(
                inner,
                id,
                raised,
                AlarmQueue::Stuck,
                node,
                &format!("element {id}: lower item unknown on lower node {node}"),
            );
            dirty = true;
        }
    }
    if let Some(reason) = lock_reason {
        a.phase = Phase::Locked(reason);
    }
    if dirty {
        persist_logged(inner, a);
    }
    drop(d);
    inner.touch();
}

/// Longest wait for the rollback item of one lower node to end.
const ROLLBACK_WAIT_MAX: Duration = Duration::from_secs(120);

/// Waits until the rollback item `item` of `node` has ended, polling its status.
///
/// `Ok(())` when it completed (an item the lower node already forgot has ended). `Err(reason)`
/// when it failed, is locked, cannot be asked about, or does not end within
/// [`ROLLBACK_WAIT_MAX`].
async fn wait_rollback_item(
    inner: &Inner,
    client: &dyn LowerQueueClient,
    node: &LowerNodeId,
    item: LowerItemId,
) -> Result<(), String> {
    let deadline = tokio::time::Instant::now() + ROLLBACK_WAIT_MAX;
    loop {
        match client.queue_item_status(node, item).await {
            Ok(status) => match status.state {
                LowerItemState::Completed => return Ok(()),
                LowerItemState::Failed => {
                    let reasons: Vec<&str> = status
                        .failed_devices
                        .iter()
                        .map(|f| f.reason.as_str())
                        .collect();
                    return Err(if reasons.is_empty() {
                        "rollback item failed on the lower node".to_owned()
                    } else {
                        sanitize(&reasons.join("; "))
                    });
                }
                LowerItemState::Locked => {
                    return Err("rollback item is locked on the lower node".to_owned());
                }
                LowerItemState::Waiting | LowerItemState::Executing => {}
            },
            Err(LowerClientError::UnknownItem { .. }) => return Ok(()),
            Err(LowerClientError::Unreachable { .. }) => {}
            Err(other) => return Err(client_reason(&other)),
        }
        if tokio::time::Instant::now() >= deadline {
            return Err("rollback did not end on the lower node in time".to_owned());
        }
        tokio::time::sleep(inner.settings.poll_interval).await;
    }
}

/// Final step of a running element whose lower nodes all reached a terminal outcome.
///
/// Returns `true` when the element finished (and left the active set).
async fn finalize(inner: &Inner, client: &dyn LowerQueueClient, id: IdElement) -> bool {
    struct Snapshot {
        mode: Mode,
        policy: ErrorOption,
        author: String,
        message: String,
        services: Vec<String>,
        nodes: BTreeMap<LowerNodeId, LowerNodeChange>,
        annexes: Vec<TopAnnex>,
        expected_annex_versions: BTreeMap<String, Option<CommitNumber>>,
    }
    let snap = {
        let mut d = inner.data();
        let Some(a) = d.active.get_mut(&id) else {
            return false;
        };
        if a.phase != Phase::Running
            || a.finalizing
            || a.nodes.values().any(|n| n.busy || !terminal(n))
        {
            return false;
        }
        a.finalizing = true;
        Snapshot {
            mode: a.mode,
            policy: a.error_option,
            author: a.author.clone(),
            message: a.message.clone(),
            services: a.services.clone(),
            annexes: a.top_annexes.clone(),
            expected_annex_versions: a.expected_annex_versions.clone(),
            nodes: a
                .nodes
                .iter()
                .map(|(k, n)| (k.clone(), n.change.clone()))
                .collect(),
        }
    };

    let mut failed: BTreeMap<LowerNodeId, LowerNodeFailure> = BTreeMap::new();
    let mut succeeded: BTreeMap<LowerNodeId, LowerItemId> = BTreeMap::new();
    for (node, change) in &snap.nodes {
        if let Some(f) = &change.failure {
            failed.insert(node.clone(), f.clone());
        } else if let Some(item) = change.lower_item_id {
            succeeded.insert(node.clone(), item);
        }
    }

    if !failed.is_empty() && snap.policy == ErrorOption::Stop {
        let mut d = inner.data();
        if let Some(a) = d.active.get_mut(&id) {
            a.finalizing = false;
            if let Some((first, f)) = failed.iter().next() {
                a.phase = Phase::Locked(sanitize(&format!("lower node '{first}' failed")));
                let Active { raised, .. } = &mut *a;
                for (node, failure) in &failed {
                    let text = match &failure.device {
                        Some(dev) => {
                            format!("element {id} stuck: lower node {node} failed (device {dev})")
                        }
                        None => format!("element {id} stuck: lower node {node} failed"),
                    };
                    raise(inner, id, raised, AlarmQueue::Stuck, node, &text);
                }
                let _ = f;
            }
            persist_logged(inner, a);
        }
        drop(d);
        inner.touch();
        return false;
    }

    let mut rolled_back: Vec<LowerNodeId> = Vec::new();
    let mut rollback_failed: Vec<LowerNodeFailure> = Vec::new();
    let mut rollback_items: BTreeMap<LowerNodeId, LowerItemId> = BTreeMap::new();
    if !failed.is_empty() && snap.policy == ErrorOption::Rollback {
        for (node, item) in &succeeded {
            match client.queue_item_rollback(node, *item).await {
                Ok(new_item) => {
                    rollback_items.insert(node.clone(), new_item);
                    // The lower node queues the rollback as an item of its own and answers at
                    // once. The element must not end (and so must not be reported `failed`)
                    // before the lower node is really back to its starting state.
                    match wait_rollback_item(inner, client, node, new_item).await {
                        Ok(()) => rolled_back.push(node.clone()),
                        Err(reason) => rollback_failed.push(LowerNodeFailure {
                            lower_node: node.clone(),
                            device: None,
                            reason,
                        }),
                    }
                }
                Err(error) => rollback_failed.push(LowerNodeFailure {
                    lower_node: node.clone(),
                    device: None,
                    reason: client_reason(&error),
                }),
            }
        }
    }

    // What the top store receives: only what the lower nodes accepted.
    let mut groups: Vec<Vec<(DeviceId, Vec<u8>)>> = Vec::new();
    let write_top = match snap.policy {
        ErrorOption::Rollback => failed.is_empty(),
        _ => failed.is_empty() || snap.mode == Mode::NotAtomic,
    };
    if write_top {
        let mut entries: Vec<(DeviceId, Vec<u8>)> = Vec::new();
        for node in succeeded.keys() {
            if let (Ok(device), Some(change)) = (node.to_device_id(), snap.nodes.get(node)) {
                entries.push((device, change.encoded_diff.clone()));
            }
        }
        match snap.mode {
            Mode::Atomic => {
                if !entries.is_empty() {
                    groups.push(entries);
                }
            }
            Mode::NotAtomic => groups.extend(entries.into_iter().map(|e| vec![e])),
        }
    }
    let record = LsaCompletedElement {
        id,
        finished_at: inner.now(),
        services: snap.services.clone(),
        succeeded: succeeded.clone(),
        failed: failed.clone(),
        rolled_back: rolled_back.clone(),
        rollback_failed: rollback_failed.clone(),
    };
    // Service memory/data annexes describe the whole service instance across all touched lower
    // nodes. When a lower node failed, a removal is never applied (CARB-01: the devices that kept
    // the change still carry the service), but the content written for the instance is kept, so
    // that the top node remembers a service that a `continue` / not-atomic element left on the
    // devices that accepted it (D19) and can delete it from them later.
    let kept_annexes: Vec<TopAnnex>;
    let effective_annexes: &[TopAnnex] = if failed.is_empty() {
        &snap.annexes
    } else if groups.is_empty() {
        // Nothing accepted is recorded (rollback policy, or every lower node failed).
        &[]
    } else {
        kept_annexes = snap
            .annexes
            .iter()
            .filter(|(_, bytes)| bytes.is_some())
            .cloned()
            .collect();
        &kept_annexes
    };
    let written = write_top_store(
        inner,
        TopStoreWrite {
            id,
            author: &snap.author,
            message: &snap.message,
            groups,
            annexes: effective_annexes,
            expected_annex_versions: &snap.expected_annex_versions,
            record: &record,
        },
    );

    let mut d = inner.data();
    let Some(a) = d.active.get_mut(&id) else {
        return false;
    };
    a.finalizing = false;
    if written.is_err() {
        // The lower nodes accepted the change but the top store could not record it: keep the
        // element, locked, so that an operator can retry once the store answers again.
        if let Some(node) = succeeded.keys().next().or_else(|| snap.nodes.keys().next()) {
            let node = node.clone();
            let Active { raised, .. } = &mut *a;
            raise(
                inner,
                id,
                raised,
                AlarmQueue::Stuck,
                &node,
                &format!("element {id} stuck: top store write failed"),
            );
        }
        a.phase = Phase::Locked("top store write failed".to_owned());
        persist_logged(inner, a);
        drop(d);
        inner.touch();
        return false;
    }
    for (node, change) in a.nodes.iter_mut().map(|(k, n)| (k, &mut n.change)) {
        if let Some(item) = rollback_items.get(node) {
            change.rollback_item_id = Some(*item);
        }
    }
    {
        let Active { raised, .. } = &mut *a;
        for (node, failure) in &failed {
            let text = match &failure.device {
                Some(dev) => format!("element {id}: lower node {node} failed (device {dev})"),
                None => format!("element {id}: lower node {node} failed"),
            };
            raise(inner, id, raised, AlarmQueue::Unsuccessful, node, &text);
        }
        for failure in &rollback_failed {
            raise(
                inner,
                id,
                raised,
                AlarmQueue::RollbackFailed,
                &failure.lower_node,
                &format!(
                    "element {id}: rollback failed on lower node {}",
                    failure.lower_node
                ),
            );
        }
        erase_where(inner, id, raised, |kind| {
            kind != AlarmQueue::TransientlyFailed && kind != AlarmQueue::Stuck
        });
    }
    let bytes = a.bytes;
    d.active.remove(&id);
    d.bytes = d.bytes.saturating_sub(bytes);
    let evicted = push_done(inner, &mut d, record);
    drop(d);
    forget_done(inner, &evicted);
    inner.touch();
    true
}

/// Annex that holds the change accepted for a lower node's device by an element.
fn accepted_key(id: IdElement, device: &DeviceId) -> String {
    format!("lsa-top/accepted/{:020}/{device}", id.0)
}

/// Annex that holds what the annexes written by an element (the memory and the data of the service
/// instances) held before it, so that the rollback of the element can write it back.
fn previous_key(id: IdElement) -> String {
    format!("lsa-top/previous/{:020}", id.0)
}

fn encode_annexes(annexes: &[TopAnnex]) -> Result<Vec<u8>, LsaError> {
    let mut out = Vec::new();
    let n = u32::try_from(annexes.len()).map_err(|_| invalid("too many annexes"))?;
    out.extend_from_slice(&n.to_le_bytes());
    for (key, bytes) in annexes {
        put_field(&mut out, key.as_bytes())?;
        match bytes {
            Some(bytes) => {
                out.push(1);
                put_field(&mut out, bytes)?;
            }
            None => out.push(0),
        }
    }
    Ok(out)
}

fn decode_annexes(bytes: &[u8]) -> Result<Vec<TopAnnex>, LsaError> {
    let mut r = Reader { bytes, pos: 0 };
    let count = r.u32()?;
    if count > r.remaining() / 5 {
        return Err(corrupted("invalid annex count"));
    }
    let mut annexes = Vec::with_capacity(count);
    for _ in 0..count {
        let key = r.text(4096)?;
        let value = match r.u8()? {
            0 => None,
            1 => Some(r.field(LSA_ELEMENT_MAX_BYTES)?.to_vec()),
            _ => return Err(corrupted("invalid annex flag")),
        };
        annexes.push((key, value));
    }
    if r.remaining() != 0 {
        return Err(corrupted("trailing bytes"));
    }
    Ok(annexes)
}

/// Writes the accepted changes into the top store and removes the durable queue record in the
/// last commit, so that an element is never both recorded as done and still queued.
struct TopStoreWrite<'a> {
    id: IdElement,
    author: &'a str,
    message: &'a str,
    groups: Vec<Vec<(DeviceId, Vec<u8>)>>,
    annexes: &'a [TopAnnex],
    expected_annex_versions: &'a BTreeMap<String, Option<CommitNumber>>,
    record: &'a LsaCompletedElement,
}

fn write_top_store(inner: &Inner, req: TopStoreWrite<'_>) -> Result<(), LsaError> {
    let TopStoreWrite {
        id,
        author,
        message,
        groups,
        annexes,
        expected_annex_versions,
        record,
    } = req;
    let _serial = keep(&inner.top_write_lock);
    // The element leaves the active set and its completed record appears in the same commit.
    let delete = || -> Result<Vec<Operation>, LsaError> {
        Ok(vec![
            Operation {
                space: ELEMENT_SPACE.to_owned(),
                key: element_key(id),
                value: None,
                expected_version: None,
            },
            done_op(record)?,
        ])
    };
    let prepare_annex_changes = |changes: &mut Vec<DeviceChange>| -> Result<(), LsaError> {
        if annexes.is_empty() {
            return Ok(());
        }
        let view = inner.store.reading().map_err(|_| storage_error())?;
        if view
            .read_annex(&previous_key(id))
            .map_err(|_| storage_error())?
            .is_some()
        {
            return Ok(());
        }
        let mut held = Vec::with_capacity(annexes.len());
        for (key, _) in annexes {
            if let Some(expected_ver) = expected_annex_versions.get(key) {
                let current_ver = view.commit_number_annex(key).map_err(|_| storage_error())?;
                if current_ver != *expected_ver {
                    return Err(storage_error());
                }
            }
            let value = view.read_annex(key).map_err(|_| storage_error())?;
            held.push((key.clone(), value));
        }
        changes.push(DeviceChange::Annex {
            key: previous_key(id),
            bytes: Some(encode_annexes(&held)?),
        });
        for (key, bytes) in annexes {
            changes.push(DeviceChange::Annex {
                key: key.clone(),
                bytes: bytes.clone(),
            });
        }
        Ok(())
    };
    let author = author_of(author);

    // Filter out any devices whose accepted change was already committed on an earlier attempt
    // (idempotent recovery if a later `NotAtomic` group failed on the first try).
    let mut pending_groups = Vec::with_capacity(groups.len());
    for group in groups {
        let mut remaining = Vec::with_capacity(group.len());
        for (device, bytes) in group {
            let already_written = inner
                .store
                .read_annex(&accepted_key(id, &device))
                .map_err(|_| storage_error())?
                .is_some();
            if !already_written {
                remaining.push((device, bytes));
            }
        }
        if !remaining.is_empty() {
            pending_groups.push(remaining);
        }
    }

    if pending_groups.is_empty() {
        let mut changes = Vec::new();
        prepare_annex_changes(&mut changes)?;
        return inner
            .store
            .validate_commit_with(
                NewCommit {
                    author,
                    message: message.to_owned(),
                    timestamp: inner.now(),
                    changes,
                },
                delete()?,
            )
            .map(|_| ())
            .map_err(|_| storage_error());
    }

    let last = pending_groups.len() - 1;
    for (index, group) in pending_groups.into_iter().enumerate() {
        let mut changes = Vec::new();
        for (device, bytes) in group {
            changes.push(DeviceChange::Annex {
                key: accepted_key(id, &device),
                bytes: Some(bytes),
            });
            let record_bytes = inner
                .store
                .read_record(&device)
                .map_err(|_| storage_error())?;
            changes.push(DeviceChange::Record {
                device,
                record: record_bytes,
            });
        }
        if index == last {
            prepare_annex_changes(&mut changes)?;
        }
        let operations = if index == last { delete()? } else { Vec::new() };
        inner
            .store
            .validate_commit_with(
                NewCommit {
                    author: author.clone(),
                    message: message.to_owned(),
                    timestamp: inner.now(),
                    changes,
                },
                operations,
            )
            .map_err(|_| storage_error())?;
    }
    Ok(())
}

/// Releases the claims of a deposit that is cancelled before it finished its submissions.
struct Claims<'a> {
    inner: &'a Inner,
    id: IdElement,
    pending: Vec<LowerNodeId>,
}

impl Drop for Claims<'_> {
    fn drop(&mut self) {
        if self.pending.is_empty() {
            return;
        }
        {
            let mut d = self.inner.data();
            if let Some(a) = d.active.get_mut(&self.id) {
                for node in &self.pending {
                    if let Some(n) = a.nodes.get_mut(node) {
                        n.busy = false;
                    }
                }
            }
        }
        self.inner.touch();
    }
}

// ---------------------------------------------------------------------------------------------
// Scheduler
// ---------------------------------------------------------------------------------------------

enum Action {
    Submit(IdElement, LowerNodeId),
    Poll(IdElement, LowerNodeId, LowerItemId),
    Finalize(IdElement),
}

/// Promotes unblocked elements and picks the calls to make now (claiming their nodes).
fn plan_actions(inner: &Inner, capacity: usize) -> (Vec<Action>, Option<Instant>) {
    let mut d = inner.data();
    let promote: Vec<IdElement> = d
        .active
        .values()
        .filter(|a| a.phase == Phase::Waiting && blockers(&d.active, a.id, &a.nodes).is_empty())
        .map(|a| a.id)
        .collect();
    for id in promote {
        if let Some(a) = d.active.get_mut(&id) {
            a.phase = Phase::Running;
            persist_logged(inner, a);
        }
    }
    let now = Instant::now();
    let mut actions = Vec::new();
    let mut next_due: Option<Instant> = None;
    for a in d.active.values_mut() {
        if a.phase != Phase::Running || a.finalizing {
            continue;
        }
        let id = a.id;
        let mut all_terminal = true;
        let mut any_busy = false;
        for (node, n) in &mut a.nodes {
            if n.busy {
                any_busy = true;
                all_terminal = false;
                continue;
            }
            if terminal(n) {
                continue;
            }
            all_terminal = false;
            if let Some(t) = n.due
                && t > now
            {
                next_due = Some(next_due.map_or(t, |x| x.min(t)));
                continue;
            }
            if actions.len() >= capacity {
                continue;
            }
            n.busy = true;
            match n.change.lower_item_id {
                Some(item) => actions.push(Action::Poll(id, node.clone(), item)),
                None => actions.push(Action::Submit(id, node.clone())),
            }
        }
        if all_terminal && !any_busy && actions.len() < capacity {
            actions.push(Action::Finalize(id));
        }
    }
    (actions, next_due)
}

async fn run_scheduler(inner: Arc<Inner>, client: Arc<dyn LowerQueueClient>, stop: Arc<Notify>) {
    let mut tasks: JoinSet<()> = JoinSet::new();
    loop {
        while tasks.try_join_next().is_some() {}
        let capacity = inner.settings.parallelism.saturating_sub(tasks.len());
        let (actions, next_due) = plan_actions(&inner, capacity);
        for action in actions {
            let inner = Arc::clone(&inner);
            let client = Arc::clone(&client);
            tasks.spawn(async move {
                match action {
                    Action::Submit(id, node) => submit_one(&inner, &*client, id, &node).await,
                    Action::Poll(id, node, item) => {
                        poll_one(&inner, &*client, id, &node, item).await;
                    }
                    Action::Finalize(id) => {
                        finalize(&inner, &*client, id).await;
                    }
                }
            });
        }
        let sleeper = async {
            match next_due {
                Some(t) => tokio::time::sleep_until(t).await,
                None => std::future::pending::<()>().await,
            }
        };
        tokio::select! {
            () = stop.notified() => break,
            () = inner.wake.notified() => {}
            _ = tasks.join_next(), if !tasks.is_empty() => {}
            () = sleeper => {}
        }
    }
    while tasks.join_next().await.is_some() {}
}

// ---------------------------------------------------------------------------------------------
// Public queue
// ---------------------------------------------------------------------------------------------

/// Persistent two-stage commit queue on the top CFS node.
///
/// Behaviour notes:
///
/// - An element is persisted before anything is sent; the `item-id` of each lower node is
///   persisted as soon as it is known, and a lower node that already has an `item-id` is never
///   sent the same element again (after a restart it is polled).
/// - The internal lock is never held across a call to a lower node. Alarm callbacks run under
///   that lock and must not call back into the queue.
/// - `Dispatch::Bypass` has no meaning between two stages and behaves like `Dispatch::Asynchronous`.
/// - The accepted changes are written to the top store as the annex `lsa-top/accepted/<element>/<device>`,
///   carrying `encoded_diff` unchanged; the same commit names the lower node's device (its inventory
///   record rewritten as it is) and never replaces that record.
///
/// ```no_run
/// use std::sync::Arc;
/// use nos_store::engine::Store;
/// use nos_txn::commit_queue::{AlarmQueue, IdElement, AlarmQueueSignal};
/// use nos_txn::lsa_queue::{LsaQueue, LsaSettings};
///
/// struct NoopAlarm;
/// impl AlarmQueueSignal for NoopAlarm {
///     fn raise(&self, _: AlarmQueue, _: IdElement, _: Option<&nos_store::engine::DeviceId>, _: &str) {}
///     fn erase(&self, _: AlarmQueue, _: IdElement, _: Option<&nos_store::engine::DeviceId>) {}
/// }
///
/// # fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let store = Arc::new(Store::in_memory()?);
/// let _queue = LsaQueue::open(store, LsaSettings::default(), Arc::new(NoopAlarm))?;
/// # Ok(()) }
/// ```
pub struct LsaQueue {
    inner: Arc<Inner>,
}

impl LsaQueue {
    /// Opens the two-stage queue and reloads persisted active elements from `store`.
    ///
    /// # Errors
    ///
    /// Returns [`LsaError::InvalidSettings`] or [`LsaError::Corrupted`].
    pub fn open(
        store: Arc<Store>,
        settings: LsaSettings,
        alarms: Arc<dyn AlarmQueueSignal>,
    ) -> Result<Self, LsaError> {
        check_settings(&settings)?;
        let mut data = Data {
            next: read_counter(&store)?,
            ..Data::default()
        };
        let items = store
            .list_items(
                ELEMENT_SPACE,
                ELEMENT_PREFIX,
                Some(LSA_QUEUE_MAX_ACTIVE + 1),
            )
            .map_err(|_| storage_error())?;
        if items.len() > settings.max_active_elements.max(LSA_QUEUE_MAX_ACTIVE) {
            return Err(corrupted("too many active elements"));
        }
        for (key, value) in items {
            let active = decode(&value.bytes)?;
            if key != element_key(active.id) || data.active.contains_key(&active.id) {
                return Err(corrupted("inconsistent element identifier"));
            }
            data.next = data.next.max(active.id.0);
            data.bytes = data.bytes.saturating_add(active.bytes);
            data.active.insert(active.id, active);
        }
        // The completed elements of the previous runs, oldest first, within the retention window.
        let mut done_items = store
            .list_items(ELEMENT_SPACE, DONE_PREFIX, None)
            .map_err(|_| storage_error())?;
        done_items.sort_by(|a, b| a.0.cmp(&b.0));
        let mut stale = Vec::new();
        for (key, value) in done_items {
            let record = decode_done(&value.bytes)?;
            if key != done_key(record.id) {
                return Err(corrupted("inconsistent completed element identifier"));
            }
            data.next = data.next.max(record.id.0);
            data.done_order.push_back(record.id);
            data.done.insert(record.id, record);
        }
        let keep_count = settings.completed_retention.max(1);
        while data.done_order.len() > keep_count {
            if let Some(old) = data.done_order.pop_front() {
                data.done.remove(&old);
                stale.push(old);
            }
        }
        let (change, _rx) = watch::channel(0);
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let inner = Arc::new(Inner {
            store,
            settings,
            alarms,
            clock: Mutex::new(clock),
            data: Mutex::new(data),
            top_write_lock: Mutex::new(()),
            change,
            wake: Notify::new(),
            started: AtomicBool::new(false),
        });
        forget_done(&inner, &stale);
        Ok(Self { inner })
    }

    /// Attaches an injectable clock for deterministic timestamping and testing.
    pub fn with_clock(self, clock: Arc<dyn Clock>) -> Self {
        *keep(&self.inner.clock) = clock;
        self
    }

    /// Starts the background scheduler polling and advancing two-stage elements.
    ///
    /// # Errors
    ///
    /// Returns [`LsaError::AlreadyStarted`] if an active scheduler is already running, or
    /// [`LsaError::InvalidSettings`] when called outside a tokio runtime.
    pub fn start(&self, client: Arc<dyn LowerQueueClient>) -> Result<LsaQueueHandle, LsaError> {
        let runtime =
            tokio::runtime::Handle::try_current().map_err(|_| invalid("no tokio runtime"))?;
        if self.inner.started.swap(true, Ordering::SeqCst) {
            return Err(LsaError::AlreadyStarted);
        }
        let stop = Arc::new(Notify::new());
        let task = runtime.spawn(run_scheduler(
            Arc::clone(&self.inner),
            client,
            Arc::clone(&stop),
        ));
        Ok(LsaQueueHandle {
            inner: Arc::clone(&self.inner),
            stop,
            task,
        })
    }

    /// Waits until `cond` returns a value; `cond` is re-evaluated after every state change.
    async fn until<T>(&self, mut cond: impl FnMut(&Inner) -> Option<T>) -> T {
        let mut rx = self.inner.change.subscribe();
        loop {
            if let Some(value) = cond(&self.inner) {
                return value;
            }
            let _ = rx.changed().await;
        }
    }

    /// Deposits a multi-lower-node plan into the two-stage queue.
    ///
    /// - In `Dispatch::Asynchronous`, returns [`LsaDepositResult::AsyncSubmitted`] as soon as all
    ///   touched lower nodes have acknowledged an `item-id` (or after persisting if blocked behind
    ///   an older element).
    /// - In `Dispatch::Synchronous`, waits up to `options.sync_timeout` for all lower nodes to reach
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
        client: &dyn LowerQueueClient,
        plan: LowerNodePlan,
        options: LsaOptions,
    ) -> Result<LsaDepositResult, LsaError> {
        self.deposit_with_annexes(client, plan, options, Vec::new())
            .await
    }

    /// Like [`LsaQueue::deposit`], with annexes of the top store that are written in the commit that
    /// records the accepted changes, and only then (the memory and the data of the service instances
    /// of a service commit). The annexes are kept with the element, so they survive a restart.
    pub async fn deposit_with_annexes(
        &self,
        client: &dyn LowerQueueClient,
        plan: LowerNodePlan,
        options: LsaOptions,
        annexes: Vec<TopAnnex>,
    ) -> Result<LsaDepositResult, LsaError> {
        let inner = &*self.inner;
        let policy = options
            .error_option
            .unwrap_or(inner.settings.default_error_option);
        let mode = options.mode.unwrap_or(inner.settings.default_mode);
        for node in plan.nodes.keys() {
            node.to_device_id()
                .map_err(|_| invalid("lower node id is not a valid device id"))?;
        }

        let (id, running) = {
            let mut d = inner.data();
            let id = next_id(inner, &d)?;
            if plan.nodes.is_empty() {
                let record = LsaCompletedElement {
                    id,
                    finished_at: inner.now(),
                    services: options.services.clone(),
                    succeeded: BTreeMap::new(),
                    failed: BTreeMap::new(),
                    rolled_back: Vec::new(),
                    rollback_failed: Vec::new(),
                };
                inner
                    .store
                    .validate_commit_with(
                        NewCommit {
                            author: SYSTEM_AUTHOR.to_owned(),
                            message: format!("lsa queue: element {:020}", id.0),
                            timestamp: inner.now(),
                            changes: Vec::new(),
                        },
                        vec![counter_op(id), done_op(&record)?],
                    )
                    .map_err(|_| storage_error())?;
                d.next = id.0;
                let evicted = push_done(inner, &mut d, record.clone());
                drop(d);
                forget_done(inner, &evicted);
                inner.touch();
                return Ok(if options.send == Dispatch::Asynchronous {
                    LsaDepositResult::AsyncSubmitted {
                        id,
                        lower_items: BTreeMap::new(),
                    }
                } else {
                    LsaDepositResult::Completed(record)
                });
            }
            let nodes: BTreeMap<LowerNodeId, NodeRt> = plan
                .nodes
                .iter()
                .map(|(node, payload)| {
                    let change = LowerNodeChange {
                        base: payload.base,
                        encoded_diff: payload.encoded_diff.clone(),
                        payload_xml: payload.payload_xml.clone(),
                        plan_fingerprint: payload.plan_fingerprint,
                        label: node_label(id, &plan.transaction, node),
                        lower_item_id: None,
                        lower_state: None,
                        lower_waiting_for: Vec::new(),
                        failure: None,
                        rollback_item_id: None,
                    };
                    (
                        node.clone(),
                        NodeRt {
                            change,
                            busy: false,
                            due: None,
                            transient: None,
                        },
                    )
                })
                .collect();
            let mut expected_annex_versions = BTreeMap::new();
            for (key, _) in &annexes {
                let ver = inner
                    .store
                    .commit_number_annex(key)
                    .map_err(|_| storage_error())?;
                expected_annex_versions.insert(key.clone(), ver);
            }
            let blocked = !blockers(&d.active, id, &nodes).is_empty();
            let mut active = Active {
                id,
                transaction: plan.transaction,
                author: options.author.clone(),
                message: options.message.clone(),
                services: options.services.clone(),
                comment: options.comment.clone(),
                created_at: inner.now(),
                mode,
                error_option: policy,
                phase: if blocked {
                    Phase::Waiting
                } else {
                    Phase::Running
                },
                nodes,
                raised: Vec::new(),
                finalizing: false,
                bytes: 0,
                top_annexes: annexes,
                expected_annex_versions,
            };
            let encoded = encode(&active)?;
            active.bytes = encoded.len();
            let full = LsaError::QueueFull {
                elements: d.active.len(),
                max_elements: inner.settings.max_active_elements,
                bytes: d.bytes,
                max_bytes: inner.settings.max_active_bytes,
            };
            if d.active.len() >= inner.settings.max_active_elements
                || d.bytes
                    .checked_add(encoded.len())
                    .is_none_or(|n| n > inner.settings.max_active_bytes)
            {
                return Err(full);
            }
            inner
                .store
                .validate_commit_with(
                    NewCommit {
                        author: SYSTEM_AUTHOR.to_owned(),
                        message: format!("lsa queue: element {:020}", id.0),
                        timestamp: inner.now(),
                        changes: Vec::new(),
                    },
                    vec![
                        Operation {
                            space: ELEMENT_SPACE.to_owned(),
                            key: element_key(id),
                            value: Some(encoded),
                            expected_version: None,
                        },
                        counter_op(id),
                    ],
                )
                .map_err(|_| storage_error())?;
            if !blocked {
                for n in active.nodes.values_mut() {
                    n.busy = true;
                }
            }
            d.next = id.0;
            d.bytes = d.bytes.saturating_add(active.bytes);
            d.active.insert(id, active);
            (id, !blocked)
        };
        inner.touch();

        if running {
            let pending: Vec<LowerNodeId> = plan.nodes.keys().cloned().collect();
            let mut claims = Claims {
                inner,
                id,
                pending: pending.clone(),
            };
            for node in &pending {
                submit_one(inner, client, id, node).await;
                claims.pending.retain(|n| n != node);
            }
        }

        if options.send == Dispatch::Synchronous {
            let outcome = self.until(|inner| sync_outcome(inner, id));
            let outcome = match options.sync_timeout {
                Some(limit) => tokio::time::timeout(limit, outcome)
                    .await
                    .map_err(|_| LsaError::Timeout { id })?,
                None => outcome.await,
            }?;
            if let Some((node, failure)) = outcome.failed.iter().next()
                && policy != ErrorOption::Continue
            {
                return Err(LsaError::LowerFailed {
                    id,
                    lower_node: node.clone(),
                    device: failure.device.clone(),
                    reason: failure.reason.clone(),
                });
            }
            if !outcome.rollback_failed.is_empty() {
                return Err(LsaError::RollbackFailed {
                    id,
                    failures: outcome.rollback_failed.clone(),
                });
            }
            return Ok(LsaDepositResult::Completed(outcome));
        }

        let lower_items = if running {
            self.until(|inner| {
                let d = inner.data();
                match d.active.get(&id) {
                    Some(a) => {
                        let pending = a.phase == Phase::Running
                            && a.nodes.values().any(|n| {
                                n.change.lower_item_id.is_none() && n.change.failure.is_none()
                            });
                        if pending { None } else { Some(known_items(a)) }
                    }
                    None => Some(
                        d.done
                            .get(&id)
                            .map(|c| c.succeeded.clone())
                            .unwrap_or_default(),
                    ),
                }
            })
            .await
        } else {
            BTreeMap::new()
        };
        Ok(LsaDepositResult::AsyncSubmitted { id, lower_items })
    }

    /// Returns the current [`LsaState`] of `id`, or `None` if unknown.
    pub fn state(&self, id: IdElement) -> Option<LsaState> {
        let d = self.inner.data();
        match d.active.get(&id) {
            Some(a) => Some(state_of(&d, a)),
            None => d.done.contains_key(&id).then_some(LsaState::Completed),
        }
    }

    /// Returns the full persisted [`LsaElement`] for `id`, or `None` if unknown.
    ///
    /// # Errors
    ///
    /// Returns [`LsaError::Corrupted`] if stored data cannot be decoded.
    pub fn detail(&self, id: IdElement) -> Result<Option<LsaElement>, LsaError> {
        let d = self.inner.data();
        Ok(d.active.get(&id).map(|a| element_of(&d, a)))
    }

    /// Lists active queue elements matching `filter` in ascending [`IdElement`] order.
    ///
    /// # Errors
    ///
    /// Returns [`LsaError::Corrupted`] on internal store inconsistency.
    pub fn list(&self, filter: LsaFilter) -> Result<Vec<LsaSummary>, LsaError> {
        let d = self.inner.data();
        let limit = filter.limit.unwrap_or(usize::MAX);
        let mut out = Vec::new();
        for a in d.active.values() {
            if out.len() >= limit {
                break;
            }
            if let Some(wanted) = &filter.lower_node
                && !a.nodes.contains_key(wanted)
            {
                continue;
            }
            out.push(LsaSummary {
                id: a.id,
                state: state_of(&d, a),
                author: a.author.clone(),
                services: a.services.clone(),
                atomic: a.mode == Mode::Atomic,
                waiting_for_top: blockers(&d.active, a.id, &a.nodes),
                lower_nodes: a
                    .nodes
                    .iter()
                    .map(|(node, n)| {
                        (
                            node.clone(),
                            LowerNodeView {
                                item_id: n.change.lower_item_id,
                                state: n.change.lower_state,
                                waiting_for: n.change.lower_waiting_for.clone(),
                            },
                        )
                    })
                    .collect(),
                transient_errors: a
                    .nodes
                    .values()
                    .filter_map(|n| n.transient.clone())
                    .collect(),
            });
        }
        Ok(out)
    }

    /// Lists up to `limit` completed elements from newest to oldest.
    ///
    /// # Errors
    ///
    /// Returns [`LsaError::Corrupted`] on internal store inconsistency.
    pub fn completed(&self, limit: usize) -> Result<Vec<LsaCompletedElement>, LsaError> {
        let d = self.inner.data();
        Ok(d.done_order
            .iter()
            .rev()
            .filter_map(|id| d.done.get(id).cloned())
            .take(limit)
            .collect())
    }

    /// Locks an active element that is not currently executing (`Submitting` / `WaitingLower`).
    ///
    /// # Errors
    ///
    /// Returns [`LsaError::UnknownElement`] or [`LsaError::ElementInProgress`].
    pub fn lock(&self, id: IdElement) -> Result<(), LsaError> {
        let inner = &*self.inner;
        let mut d = inner.data();
        let a = d
            .active
            .get_mut(&id)
            .ok_or(LsaError::UnknownElement { id })?;
        match a.phase {
            Phase::Running => return Err(LsaError::ElementInProgress { id }),
            Phase::Locked(_) | Phase::Failed(_) => return Ok(()),
            Phase::Waiting => {}
        }
        a.phase = Phase::Locked("locked by operator".to_owned());
        if let Err(error) = persist(inner, a) {
            a.phase = Phase::Waiting;
            return Err(error);
        }
        drop(d);
        inner.touch();
        Ok(())
    }

    /// Unlocks a locked element so the scheduler can resume it.
    ///
    /// # Errors
    ///
    /// Returns [`LsaError::UnknownElement`] or [`LsaError::ElementNotLocked`].
    pub fn unlock(&self, id: IdElement) -> Result<(), LsaError> {
        let inner = &*self.inner;
        let mut d = inner.data();
        let a = d
            .active
            .get_mut(&id)
            .ok_or(LsaError::UnknownElement { id })?;
        let Phase::Locked(reason) = a.phase.clone() else {
            return Err(LsaError::ElementNotLocked { id });
        };
        a.phase = Phase::Waiting;
        if let Err(error) = persist(inner, a) {
            a.phase = Phase::Locked(reason);
            return Err(error);
        }
        drop(d);
        inner.touch();
        Ok(())
    }

    /// Re-queues a locked/failed element for retry and clears failure alarms on success.
    ///
    /// The lower nodes that failed are sent again; the nodes that succeeded are kept.
    ///
    /// # Errors
    ///
    /// Returns [`LsaError::UnknownElement`], [`LsaError::ElementInProgress`], or
    /// [`LsaError::ElementNotLocked`].
    pub fn retry(&self, id: IdElement) -> Result<(), LsaError> {
        let inner = &*self.inner;
        let mut d = inner.data();
        let a = d
            .active
            .get_mut(&id)
            .ok_or(LsaError::UnknownElement { id })?;
        match a.phase {
            Phase::Running => return Err(LsaError::ElementInProgress { id }),
            Phase::Waiting => return Err(LsaError::ElementNotLocked { id }),
            Phase::Locked(_) | Phase::Failed(_) => {}
        }
        let before = a.phase.clone();
        a.phase = Phase::Waiting;
        let saved: Vec<(LowerNodeId, LowerNodeChange)> = a
            .nodes
            .iter()
            .filter(|(_, n)| n.change.failure.is_some())
            .map(|(k, n)| (k.clone(), n.change.clone()))
            .collect();
        for (_, n) in a
            .nodes
            .iter_mut()
            .filter(|(_, n)| n.change.failure.is_some())
        {
            n.change.failure = None;
            n.change.lower_item_id = None;
            n.change.lower_state = None;
            n.change.lower_waiting_for.clear();
            n.due = None;
            n.transient = None;
        }
        if let Err(error) = persist(inner, a) {
            a.phase = before;
            for (node, change) in saved {
                if let Some(n) = a.nodes.get_mut(&node) {
                    n.change = change;
                }
            }
            return Err(error);
        }
        erase_where(inner, id, &mut a.raised, |_| false);
        drop(d);
        inner.touch();
        Ok(())
    }

    /// Deletes a non-executing element and unblocks any successors waiting on it.
    ///
    /// # Errors
    ///
    /// Returns [`LsaError::UnknownElement`] or [`LsaError::ElementInProgress`].
    pub fn delete(&self, id: IdElement) -> Result<(), LsaError> {
        let inner = &*self.inner;
        let mut d = inner.data();
        let a = d.active.get(&id).ok_or(LsaError::UnknownElement { id })?;
        if a.phase == Phase::Running {
            return Err(LsaError::ElementInProgress { id });
        }
        inner
            .store
            .validate_commit_with(
                NewCommit {
                    author: SYSTEM_AUTHOR.to_owned(),
                    message: format!("lsa queue: delete element {:020}", id.0),
                    timestamp: inner.now(),
                    changes: Vec::new(),
                },
                vec![Operation {
                    space: ELEMENT_SPACE.to_owned(),
                    key: element_key(id),
                    value: None,
                    expected_version: None,
                }],
            )
            .map_err(|_| storage_error())?;
        if let Some(mut removed) = d.active.remove(&id) {
            d.bytes = d.bytes.saturating_sub(removed.bytes);
            erase_where(inner, id, &mut removed.raised, |_| false);
        }
        drop(d);
        inner.touch();
        Ok(())
    }

    /// Removes selected lower nodes from a queued element. Atomic elements are unchanged unless
    /// every lower node is selected; selecting all nodes deletes the element.
    pub fn prune(&self, id: IdElement, nodes: &[LowerNodeId]) -> Result<usize, LsaError> {
        let selected = nodes
            .iter()
            .cloned()
            .collect::<std::collections::BTreeSet<_>>();
        let mut data = self.inner.data();
        let item = data
            .active
            .get(&id)
            .ok_or(LsaError::UnknownElement { id })?;
        if item.phase == Phase::Running {
            return Err(LsaError::ElementInProgress { id });
        }
        let total = item.nodes.len();
        let count = item
            .nodes
            .keys()
            .filter(|node| selected.contains(*node))
            .count();
        if count == 0 || (item.mode == Mode::Atomic && count != total) {
            return Ok(0);
        }
        if count == total {
            drop(data);
            self.delete(id)?;
            return Ok(count);
        }
        let item = data
            .active
            .get_mut(&id)
            .ok_or(LsaError::UnknownElement { id })?;
        let previous_nodes = item.nodes.clone();
        item.nodes.retain(|node, _| !selected.contains(node));
        let previous_bytes = item.bytes;
        let encoded = match encode(item) {
            Ok(encoded) => encoded,
            Err(error) => {
                item.nodes = previous_nodes;
                return Err(error);
            }
        };
        item.bytes = encoded.len();
        if let Err(error) = persist(&self.inner, item) {
            item.nodes = previous_nodes;
            item.bytes = previous_bytes;
            return Err(error);
        }
        let current_bytes = item.bytes;
        let total_bytes = data
            .bytes
            .saturating_sub(previous_bytes)
            .saturating_add(current_bytes);
        data.bytes = total_bytes;
        drop(data);
        self.inner.touch();
        Ok(count)
    }

    /// Deletes eligible elements that touch the requested lower nodes.
    pub fn purge(&self, nodes: &[LowerNodeId]) -> Result<usize, LsaError> {
        let selected = nodes
            .iter()
            .cloned()
            .collect::<std::collections::BTreeSet<_>>();
        let ids = {
            let data = self.inner.data();
            data.active
                .iter()
                .filter_map(|(id, item)| {
                    let touched = item
                        .nodes
                        .keys()
                        .filter(|node| selected.contains(*node))
                        .count();
                    (item.phase != Phase::Running
                        && touched > 0
                        && (item.mode != Mode::Atomic || touched == item.nodes.len()))
                    .then_some(*id)
                })
                .collect::<Vec<_>>()
        };
        let count = ids.len();
        for id in ids {
            self.delete(id)?;
        }
        Ok(count)
    }

    /// Deletes all elements that are not currently executing.
    pub fn clear(&self) -> Result<usize, LsaError> {
        let ids = {
            let data = self.inner.data();
            data.active
                .iter()
                .filter_map(|(id, item)| (item.phase != Phase::Running).then_some(*id))
                .collect::<Vec<_>>()
        };
        let count = ids.len();
        for id in ids {
            self.delete(id)?;
        }
        Ok(count)
    }

    /// Waits up to `timeout` for element `id` to complete (`Duration::ZERO` checks immediately).
    ///
    /// # Errors
    ///
    /// Returns [`LsaError::UnknownElement`].
    pub async fn wait(
        &self,
        id: IdElement,
        timeout: Option<Duration>,
    ) -> Result<LsaWaitResult, LsaError> {
        let fut = self.until(|inner| {
            let d = inner.data();
            if d.active.contains_key(&id) {
                None
            } else {
                Some(
                    d.done
                        .get(&id)
                        .cloned()
                        .ok_or(LsaError::UnknownElement { id }),
                )
            }
        });
        match timeout {
            None => fut.await.map(LsaWaitResult::Completed),
            Some(limit) => match tokio::time::timeout(limit, fut).await {
                Ok(result) => result.map(LsaWaitResult::Completed),
                Err(_) => Ok(LsaWaitResult::TimedOut),
            },
        }
    }

    /// Waits up to `timeout` until no active elements remain in the queue.
    ///
    /// The returned summary is a synthetic empty record carrying the last allocated identifier.
    ///
    /// # Errors
    ///
    /// Returns [`LsaError::Corrupted`] on store error.
    pub async fn wait_empty(&self, timeout: Option<Duration>) -> Result<LsaWaitResult, LsaError> {
        let fut = self.until(|inner| {
            let d = inner.data();
            d.active.is_empty().then_some(d.next)
        });
        let last = match timeout {
            None => fut.await,
            Some(limit) => match tokio::time::timeout(limit, fut).await {
                Ok(last) => last,
                Err(_) => return Ok(LsaWaitResult::TimedOut),
            },
        };
        Ok(LsaWaitResult::Completed(LsaCompletedElement {
            id: IdElement(last),
            finished_at: self.inner.now(),
            services: Vec::new(),
            succeeded: BTreeMap::new(),
            failed: BTreeMap::new(),
            rolled_back: Vec::new(),
            rollback_failed: Vec::new(),
        }))
    }

    /// Rolls back a completed element by calling `queue-item-rollback` on every lower node that
    /// succeeded (never on failed lower nodes) and creating a new tracking [`IdElement`].
    ///
    /// Only completed elements still within the retention window can be rolled back; they are kept
    /// in the store, so this also holds after a restart of the node.
    ///
    /// # Errors
    ///
    /// Returns [`LsaError::UnknownElement`] or [`LsaError::RollbackFailed`].
    pub async fn rollback_completed(
        &self,
        client: &dyn LowerQueueClient,
        id: IdElement,
    ) -> Result<IdElement, LsaError> {
        let inner = &*self.inner;
        let targets: Vec<(LowerNodeId, LowerItemId)> = {
            let d = inner.data();
            match d.done.get(&id) {
                Some(done) => done
                    .succeeded
                    .iter()
                    .filter(|(n, _)| !done.rolled_back.contains(n))
                    .map(|(n, i)| (n.clone(), *i))
                    .collect(),
                None if d.active.contains_key(&id) => {
                    return Err(LsaError::ElementInProgress { id });
                }
                None => return Err(LsaError::UnknownElement { id }),
            }
        };
        let mut reverted: BTreeMap<LowerNodeId, LowerItemId> = BTreeMap::new();
        let mut failures: Vec<LowerNodeFailure> = Vec::new();
        for (node, item) in targets {
            match client.queue_item_rollback(&node, item).await {
                Ok(new_item) => match wait_rollback_item(inner, client, &node, new_item).await {
                    Ok(()) => {
                        reverted.insert(node, new_item);
                    }
                    Err(reason) => failures.push(LowerNodeFailure {
                        lower_node: node,
                        device: None,
                        reason,
                    }),
                },
                Err(error) => failures.push(LowerNodeFailure {
                    lower_node: node,
                    device: None,
                    reason: client_reason(&error),
                }),
            }
        }
        let new_id = {
            let mut d = inner.data();
            let new_id = next_id(inner, &d)?;
            let record = LsaCompletedElement {
                id: new_id,
                finished_at: inner.now(),
                services: d
                    .done
                    .get(&id)
                    .map(|done| done.services.clone())
                    .unwrap_or_default(),
                succeeded: reverted.clone(),
                failed: BTreeMap::new(),
                rolled_back: Vec::new(),
                rollback_failed: failures.clone(),
            };
            let mut operations = vec![counter_op(new_id), done_op(&record)?];
            let mut changes = Vec::new();
            if let Some(done) = d.done.get(&id) {
                let mut updated = done.clone();
                updated.rolled_back.extend(reverted.keys().cloned());
                // Once every lower node that took the element is back, the annexes of the top
                // store (service memory and instance data) go back to what they held before it.
                // With a node that could not roll back they stay: they still describe it.
                let all_back = failures.is_empty()
                    && done
                        .succeeded
                        .keys()
                        .all(|node| updated.rolled_back.contains(node));
                if all_back
                    && let Some(bytes) = inner
                        .store
                        .read_annex(&previous_key(id))
                        .map_err(|_| storage_error())?
                {
                    for (key, value) in decode_annexes(&bytes)? {
                        changes.push(DeviceChange::Annex { key, bytes: value });
                    }
                    changes.push(DeviceChange::Annex {
                        key: previous_key(id),
                        bytes: None,
                    });
                }
                operations.push(done_op(&updated)?);
            }
            inner
                .store
                .validate_commit_with(
                    NewCommit {
                        author: SYSTEM_AUTHOR.to_owned(),
                        message: format!("lsa queue: rollback of element {:020}", id.0),
                        timestamp: inner.now(),
                        changes,
                    },
                    operations,
                )
                .map_err(|_| storage_error())?;
            d.next = new_id.0;
            if let Some(done) = d.done.get_mut(&id) {
                done.rolled_back.extend(reverted.keys().cloned());
            }
            let evicted = push_done(inner, &mut d, record);
            drop(d);
            forget_done(inner, &evicted);
            new_id
        };
        for failure in &failures {
            let device = failure.lower_node.to_device_id().ok();
            inner.alarms.raise(
                AlarmQueue::RollbackFailed,
                id,
                device.as_ref(),
                &format!(
                    "element {id}: rollback failed on lower node {}",
                    failure.lower_node
                ),
            );
        }
        inner.touch();
        if failures.is_empty() {
            Ok(new_id)
        } else {
            Err(LsaError::RollbackFailed { id, failures })
        }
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
        client: &dyn LowerQueueClient,
    ) -> Result<LsaRecoveryReport, LsaError> {
        let inner = &*self.inner;
        let mut report = LsaRecoveryReport::default();
        let ids: Vec<IdElement> = {
            let mut d = inner.data();
            let mut running = Vec::new();
            for a in d.active.values_mut() {
                match &a.phase {
                    Phase::Running => running.push(a.id),
                    Phase::Locked(_) | Phase::Failed(_) => {
                        // The alarm state is not durable here: raise it again (idempotent).
                        let failing: Vec<LowerNodeId> = a
                            .nodes
                            .iter()
                            .filter(|(_, n)| n.change.failure.is_some())
                            .map(|(k, _)| k.clone())
                            .collect();
                        let id = a.id;
                        for node in failing {
                            raise(
                                inner,
                                id,
                                &mut a.raised,
                                AlarmQueue::Stuck,
                                &node,
                                &format!("element {id} stuck: lower node {node} failed"),
                            );
                        }
                    }
                    Phase::Waiting => {}
                }
            }
            running
        };
        for id in ids {
            let work: Vec<(LowerNodeId, Option<LowerItemId>)> = {
                let mut d = inner.data();
                let Some(a) = d.active.get_mut(&id) else {
                    continue;
                };
                let mut work = Vec::new();
                for (node, n) in &mut a.nodes {
                    if n.busy {
                        continue;
                    }
                    match (n.change.lower_item_id, n.change.failure.is_some()) {
                        (Some(item), _) => {
                            n.busy = true;
                            work.push((node.clone(), Some(item)));
                        }
                        (None, false) => {
                            n.busy = true;
                            work.push((node.clone(), None));
                        }
                        (None, true) => {}
                    }
                }
                work
            };
            let mut claims = Claims {
                inner,
                id,
                pending: work.iter().map(|(n, _)| n.clone()).collect(),
            };
            for (node, item) in &work {
                match item {
                    Some(item) => {
                        report.polled += 1;
                        poll_one(inner, client, id, node, *item).await;
                    }
                    None => {
                        report.resubmitted += 1;
                        submit_one(inner, client, id, node).await;
                    }
                }
                claims.pending.retain(|n| n != node);
            }
            drop(claims);
            let locked = matches!(
                inner.data().active.get(&id).map(|a| a.phase.clone()),
                Some(Phase::Locked(_))
            );
            if locked {
                report.locked += 1;
            } else if finalize(inner, client, id).await {
                report.completed += 1;
            }
        }
        Ok(report)
    }
}

fn known_items(active: &Active) -> BTreeMap<LowerNodeId, LowerItemId> {
    active
        .nodes
        .iter()
        .filter_map(|(n, rt)| rt.change.lower_item_id.map(|i| (n.clone(), i)))
        .collect()
}

/// Outcome a synchronous deposit waits for: the finished element, or a stopped one.
fn sync_outcome(inner: &Inner, id: IdElement) -> Option<Result<LsaCompletedElement, LsaError>> {
    let d = inner.data();
    match d.active.get(&id) {
        Some(a) => match &a.phase {
            Phase::Locked(reason) | Phase::Failed(reason) => {
                if let Some(failure) = a.nodes.values().find_map(|n| n.change.failure.clone()) {
                    Some(Err(LsaError::LowerFailed {
                        id,
                        lower_node: failure.lower_node,
                        device: failure.device,
                        reason: failure.reason,
                    }))
                } else if let Some(first_node) = a.nodes.keys().next().cloned() {
                    Some(Err(LsaError::LowerFailed {
                        id,
                        lower_node: first_node,
                        device: None,
                        reason: reason.clone(),
                    }))
                } else {
                    Some(Err(LsaError::ElementNotLocked { id }))
                }
            }
            _ => None,
        },
        None => Some(
            d.done
                .get(&id)
                .cloned()
                .ok_or(LsaError::UnknownElement { id }),
        ),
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

#[cfg(test)]
mod tests {
    use super::*;

    struct NoAlarm;

    impl AlarmQueueSignal for NoAlarm {
        fn raise(&self, _: AlarmQueue, _: IdElement, _: Option<&DeviceId>, _: &str) {}
        fn erase(&self, _: AlarmQueue, _: IdElement, _: Option<&DeviceId>) {}
    }

    /// Lower client that refuses everything: used where no lower node must be contacted.
    struct Refusing;

    impl LowerQueueClient for Refusing {
        fn submit_commit_queued<'a>(
            &'a self,
            _: &'a LowerNodeId,
            _: &'a LowerCommitRequest,
        ) -> Pin<Box<dyn Future<Output = Result<LowerItemId, LowerClientError>> + Send + 'a>>
        {
            Box::pin(async {
                Err(LowerClientError::Rejected {
                    reason: "refused".to_owned(),
                })
            })
        }

        fn queue_item_status<'a>(
            &'a self,
            _: &'a LowerNodeId,
            item_id: LowerItemId,
        ) -> Pin<Box<dyn Future<Output = Result<LowerItemStatus, LowerClientError>> + Send + 'a>>
        {
            Box::pin(async move { Err(LowerClientError::UnknownItem { item_id }) })
        }

        fn queue_item_rollback<'a>(
            &'a self,
            _: &'a LowerNodeId,
            item_id: LowerItemId,
        ) -> Pin<Box<dyn Future<Output = Result<LowerItemId, LowerClientError>> + Send + 'a>>
        {
            Box::pin(async move { Err(LowerClientError::UnknownItem { item_id }) })
        }
    }

    fn node(name: &str) -> LowerNodeId {
        LowerNodeId::new(name).unwrap()
    }

    fn sample(phase: Phase) -> Active {
        let mut nodes = BTreeMap::new();
        for (index, name) in ["lower-a", "lower-b"].into_iter().enumerate() {
            let n = node(name);
            let change = LowerNodeChange {
                base: (index == 1).then_some(CommitNumber(7)),
                encoded_diff: vec![1, 2, 3, index as u8],
                payload_xml: format!("<config>{index}</config>"),
                plan_fingerprint: PlanFingerprint::from_bytes([index as u8; 32]),
                label: format!("label-{index}"),
                lower_item_id: (index == 0).then_some(LowerItemId(41)),
                lower_state: (index == 0).then_some(LowerItemState::Executing),
                lower_waiting_for: if index == 0 {
                    vec![LowerItemId(3), LowerItemId(4)]
                } else {
                    Vec::new()
                },
                failure: (index == 1).then(|| LowerNodeFailure {
                    lower_node: n.clone(),
                    device: Some("dev".to_owned()),
                    reason: "boom".to_owned(),
                }),
                rollback_item_id: (index == 1).then_some(LowerItemId(9)),
            };
            nodes.insert(
                n,
                NodeRt {
                    change,
                    busy: false,
                    due: None,
                    transient: None,
                },
            );
        }
        Active {
            id: IdElement(12),
            transaction: IdTransaction::from_value(77),
            author: "author".to_owned(),
            message: "message".to_owned(),
            services: vec!["svc[a]".to_owned()],
            comment: "comment".to_owned(),
            created_at: Timestamp(1_000),
            mode: Mode::NotAtomic,
            error_option: ErrorOption::Stop,
            phase,
            nodes,
            raised: Vec::new(),
            finalizing: false,
            bytes: 0,
            top_annexes: vec![
                ("service/memory/a".to_owned(), Some(vec![1, 2, 3])),
                ("service/data/a".to_owned(), None),
            ],
            expected_annex_versions: BTreeMap::new(),
        }
    }

    #[test]
    fn lsa_queue_record_roundtrip_keeps_every_field() {
        for phase in [
            Phase::Waiting,
            Phase::Running,
            Phase::Failed("failed".to_owned()),
            Phase::Locked("locked".to_owned()),
        ] {
            let original = sample(phase.clone());
            let bytes = encode(&original).unwrap();
            assert_eq!(encode(&original).unwrap(), bytes, "deterministic encoding");
            let back = decode(&bytes).unwrap();
            assert_eq!(back.id, original.id);
            assert_eq!(back.transaction, original.transaction);
            assert_eq!(back.author, original.author);
            assert_eq!(back.message, original.message);
            assert_eq!(back.comment, original.comment);
            assert_eq!(back.created_at, original.created_at);
            assert_eq!(back.mode, original.mode);
            assert_eq!(back.error_option, original.error_option);
            assert!(back.phase == phase);
            assert_eq!(back.nodes.len(), 2);
            assert_eq!(back.top_annexes, original.top_annexes);
            for (name, rt) in &original.nodes {
                let other = &back.nodes[name].change;
                assert_eq!(other.base, rt.change.base);
                assert_eq!(other.encoded_diff, rt.change.encoded_diff);
                assert_eq!(other.payload_xml, rt.change.payload_xml);
                assert_eq!(other.plan_fingerprint, rt.change.plan_fingerprint);
                assert_eq!(other.label, rt.change.label);
                assert_eq!(other.lower_item_id, rt.change.lower_item_id);
                assert_eq!(other.lower_state, rt.change.lower_state);
                assert_eq!(other.lower_waiting_for, rt.change.lower_waiting_for);
                assert_eq!(other.failure, rt.change.failure);
                assert_eq!(other.rollback_item_id, rt.change.rollback_item_id);
            }
        }
    }

    #[test]
    fn lsa_queue_decode_rejects_damaged_records() {
        let good = encode(&sample(Phase::Running)).unwrap();

        let mut flipped = good.clone();
        flipped[10] ^= 0xff;
        assert!(matches!(decode(&flipped), Err(LsaError::Corrupted { .. })));

        for cut in [0, 3, 35, good.len() / 2, good.len() - 1] {
            assert!(
                matches!(decode(&good[..cut]), Err(LsaError::Corrupted { .. })),
                "truncated at {cut}"
            );
        }

        // Right checksum, wrong version.
        let mut body = good[..good.len() - 32].to_vec();
        body[3] = b'9';
        let sum = Sha256::digest(&body);
        body.extend_from_slice(&sum);
        assert!(matches!(decode(&body), Err(LsaError::Corrupted { .. })));

        // Right checksum, field length larger than the remaining bytes.
        let mut body = good[..good.len() - 32].to_vec();
        let author_len_at = 4 + 8 * 3 + 2 + 1 + 4;
        body[author_len_at..author_len_at + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        let sum = Sha256::digest(&body);
        body.extend_from_slice(&sum);
        assert!(matches!(decode(&body), Err(LsaError::Corrupted { .. })));
    }

    #[test]
    fn lsa_queue_sanitize_bounds_and_cleans_remote_text() {
        let long = "é".repeat(LSA_REASON_MAX_BYTES);
        let cleaned = sanitize(&long);
        assert!(cleaned.len() <= LSA_REASON_MAX_BYTES);
        assert!(cleaned.chars().all(|c| c == 'é'));
        assert_eq!(sanitize("a\nb\u{0}c"), "a b c");
    }

    #[test]
    fn lsa_queue_open_rejects_invalid_settings() {
        let bad = [
            LsaSettings {
                parallelism: 0,
                ..LsaSettings::default()
            },
            LsaSettings {
                parallelism: 10_001,
                ..LsaSettings::default()
            },
            LsaSettings {
                max_active_elements: 0,
                ..LsaSettings::default()
            },
            LsaSettings {
                max_active_bytes: LSA_QUEUE_MAX_ACTIVE_BYTES + 1,
                ..LsaSettings::default()
            },
            LsaSettings {
                poll_interval: Duration::ZERO,
                ..LsaSettings::default()
            },
        ];
        for settings in bad {
            let store = Arc::new(Store::in_memory().unwrap());
            assert!(matches!(
                LsaQueue::open(store, settings, Arc::new(NoAlarm)),
                Err(LsaError::InvalidSettings { .. })
            ));
        }
    }

    #[tokio::test]
    async fn lsa_queue_empty_plan_completes_without_contacting_a_node() {
        let store = Arc::new(Store::in_memory().unwrap());
        let queue = LsaQueue::open(store, LsaSettings::default(), Arc::new(NoAlarm)).unwrap();
        let options = |send| LsaOptions {
            send,
            mode: None,
            error_option: None,
            sync_timeout: None,
            author: "author".to_owned(),
            message: "message".to_owned(),
            comment: String::new(),
            services: Vec::new(),
        };
        let empty = || LowerNodePlan {
            transaction: IdTransaction::new(),
            nodes: BTreeMap::new(),
        };
        let first = queue
            .deposit(&Refusing, empty(), options(Dispatch::Synchronous))
            .await
            .unwrap();
        let LsaDepositResult::Completed(done) = first else {
            panic!("completed result expected");
        };
        assert!(done.succeeded.is_empty() && done.failed.is_empty());
        assert_eq!(queue.state(done.id), Some(LsaState::Completed));
        let second = queue
            .deposit(&Refusing, empty(), options(Dispatch::Asynchronous))
            .await
            .unwrap();
        let LsaDepositResult::AsyncSubmitted { id, lower_items } = second else {
            panic!("asynchronous result expected");
        };
        assert!(id > done.id && lower_items.is_empty());
        assert_eq!(queue.completed(10).unwrap().len(), 2);
        assert!(queue.list(LsaFilter::default()).unwrap().is_empty());
    }

    fn completed_sample(id: u64) -> LsaCompletedElement {
        LsaCompletedElement {
            id: IdElement(id),
            finished_at: Timestamp(77),
            services: vec!["svc[a]".to_owned()],
            succeeded: BTreeMap::from([(node("low-1"), LowerItemId(4))]),
            failed: BTreeMap::from([(
                node("low-2"),
                LowerNodeFailure {
                    lower_node: node("low-2"),
                    device: Some("sim-b2".to_owned()),
                    reason: "refused".to_owned(),
                },
            )]),
            rolled_back: vec![node("low-1")],
            rollback_failed: vec![LowerNodeFailure {
                lower_node: node("low-3"),
                device: None,
                reason: "locked".to_owned(),
            }],
        }
    }

    #[test]
    fn lsa_queue_completed_record_roundtrip_and_damage() {
        let record = completed_sample(12);
        let bytes = encode_done(&record).unwrap();
        let back = decode_done(&bytes).unwrap();
        assert_eq!(back.id, record.id);
        assert_eq!(back.finished_at, record.finished_at);
        assert_eq!(back.succeeded, record.succeeded);
        assert_eq!(back.failed.len(), 1);
        assert_eq!(
            back.failed[&node("low-2")].device.as_deref(),
            Some("sim-b2")
        );
        assert_eq!(back.rolled_back, record.rolled_back);
        assert_eq!(back.rollback_failed.len(), 1);
        assert_eq!(back.rollback_failed[0].reason, "locked");

        let mut flipped = bytes.clone();
        flipped[10] ^= 0xff;
        assert!(matches!(
            decode_done(&flipped),
            Err(LsaError::Corrupted { .. })
        ));
        for cut in [0, 3, 35, bytes.len() / 2, bytes.len() - 1] {
            assert!(
                matches!(decode_done(&bytes[..cut]), Err(LsaError::Corrupted { .. })),
                "truncated at {cut}"
            );
        }
        // Right checksum, wrong version.
        let mut body = bytes[..bytes.len() - 32].to_vec();
        body[3] = b'9';
        let sum = Sha256::digest(&body);
        body.extend_from_slice(&sum);
        assert!(matches!(
            decode_done(&body),
            Err(LsaError::Corrupted { .. })
        ));
    }

    #[tokio::test]
    async fn lsa_queue_completed_elements_survive_a_reopen_within_the_retention() {
        let store = Arc::new(Store::in_memory().unwrap());
        let settings = LsaSettings {
            completed_retention: 2,
            ..LsaSettings::default()
        };
        let queue =
            LsaQueue::open(Arc::clone(&store), settings.clone(), Arc::new(NoAlarm)).unwrap();
        let empty = || LowerNodePlan {
            transaction: IdTransaction::new(),
            nodes: BTreeMap::new(),
        };
        let options = LsaOptions {
            send: Dispatch::Synchronous,
            mode: None,
            error_option: None,
            sync_timeout: None,
            author: "author".to_owned(),
            message: "message".to_owned(),
            comment: String::new(),
            services: Vec::new(),
        };
        let mut ids = Vec::new();
        for _ in 0..3 {
            let LsaDepositResult::Completed(done) = queue
                .deposit(&Refusing, empty(), options.clone())
                .await
                .unwrap()
            else {
                panic!("completed result expected");
            };
            ids.push(done.id);
        }
        drop(queue);
        // Only the two newest are kept, in memory and in the store, after a restart.
        let queue = LsaQueue::open(store, settings, Arc::new(NoAlarm)).unwrap();
        assert_eq!(queue.state(ids[0]), None);
        assert_eq!(queue.state(ids[1]), Some(LsaState::Completed));
        assert_eq!(queue.state(ids[2]), Some(LsaState::Completed));
        assert_eq!(queue.completed(10).unwrap().len(), 2);
        // The numbering goes on after the last element seen.
        let LsaDepositResult::Completed(next) =
            queue.deposit(&Refusing, empty(), options).await.unwrap()
        else {
            panic!("completed result expected");
        };
        assert!(next.id > ids[2]);
    }

    #[tokio::test]
    async fn lsa_queue_rejected_submission_is_a_failure_and_survives_reopen() {
        let store = Arc::new(Store::in_memory().unwrap());
        let queue = LsaQueue::open(
            Arc::clone(&store),
            LsaSettings::default(),
            Arc::new(NoAlarm),
        )
        .unwrap();
        let mut payloads = BTreeMap::new();
        payloads.insert(
            node("lower-z"),
            LowerNodePayload {
                base: None,
                encoded_diff: vec![1],
                payload_xml: "<config/>".to_owned(),
                plan_fingerprint: PlanFingerprint::from_bytes([3; 32]),
            },
        );
        let plan = LowerNodePlan {
            transaction: IdTransaction::new(),
            nodes: payloads,
        };
        let options = LsaOptions {
            send: Dispatch::Asynchronous,
            mode: None,
            error_option: Some(ErrorOption::Continue),
            sync_timeout: None,
            author: "author".to_owned(),
            message: "message".to_owned(),
            comment: String::new(),
            services: Vec::new(),
        };
        let LsaDepositResult::AsyncSubmitted { id, lower_items } =
            queue.deposit(&Refusing, plan, options).await.unwrap()
        else {
            panic!("asynchronous result expected");
        };
        assert!(lower_items.is_empty(), "the node never gave an item id");
        let detail = queue.detail(id).unwrap().unwrap();
        assert_eq!(detail.nodes.len(), 1);
        assert!(detail.nodes.values().all(|c| c.failure.is_some()));
        drop(queue);

        let reopened = LsaQueue::open(store, LsaSettings::default(), Arc::new(NoAlarm)).unwrap();
        let again = reopened.detail(id).unwrap().unwrap();
        assert_eq!(again.id, id);
        assert!(again.nodes.values().all(|c| c.failure.is_some()));
        assert!(matches!(
            reopened.state(id),
            Some(LsaState::WaitingLower { .. })
        ));
    }

    #[tokio::test]
    async fn lsa_queue_services_and_prune_purge_clear_survive_persistence() {
        let store = Arc::new(Store::in_memory().unwrap());
        let queue = LsaQueue::open(
            Arc::clone(&store),
            LsaSettings::default(),
            Arc::new(NoAlarm),
        )
        .unwrap();
        let node_a = LowerNodeId::new("low-a").unwrap();
        let node_b = LowerNodeId::new("low-b").unwrap();
        let payload = || LowerNodePayload {
            base: None,
            encoded_diff: vec![1],
            payload_xml: "<config/>".to_owned(),
            plan_fingerprint: PlanFingerprint::from_bytes([7; 32]),
        };
        let options = LsaOptions {
            send: Dispatch::Asynchronous,
            mode: Some(Mode::NotAtomic),
            error_option: Some(ErrorOption::Continue),
            sync_timeout: None,
            author: "author".to_owned(),
            message: "service commit".to_owned(),
            comment: String::new(),
            services: vec!["svc[a]".to_owned()],
        };
        let plan = LowerNodePlan {
            transaction: IdTransaction::new(),
            nodes: BTreeMap::from([(node_a.clone(), payload()), (node_b.clone(), payload())]),
        };
        let LsaDepositResult::AsyncSubmitted { id, .. } = queue
            .deposit(&Refusing, plan, options.clone())
            .await
            .unwrap()
        else {
            panic!("asynchronous deposit expected");
        };
        {
            let mut data = queue.inner.data();
            let active = data.active.get_mut(&id).unwrap();
            active.phase = Phase::Locked("operator lock".to_owned());
            persist(&queue.inner, active).unwrap();
        }
        assert_eq!(
            queue.detail(id).unwrap().unwrap().services,
            options.services
        );
        assert_eq!(
            queue.list(LsaFilter::default()).unwrap()[0].services,
            options.services
        );
        assert_eq!(queue.prune(id, std::slice::from_ref(&node_a)).unwrap(), 1);
        assert_eq!(queue.detail(id).unwrap().unwrap().nodes.len(), 1);
        assert_eq!(queue.purge(std::slice::from_ref(&node_b)).unwrap(), 1);
        assert_eq!(queue.state(id), None);

        let LsaDepositResult::AsyncSubmitted { id: clear_id, .. } = queue
            .deposit(
                &Refusing,
                LowerNodePlan {
                    transaction: IdTransaction::new(),
                    nodes: BTreeMap::from([(node_a, payload())]),
                },
                options,
            )
            .await
            .unwrap()
        else {
            panic!("asynchronous deposit expected");
        };
        {
            let mut data = queue.inner.data();
            let active = data.active.get_mut(&clear_id).unwrap();
            active.phase = Phase::Locked("operator lock".to_owned());
            persist(&queue.inner, active).unwrap();
        }
        drop(queue);
        let reopened = LsaQueue::open(store, LsaSettings::default(), Arc::new(NoAlarm)).unwrap();
        assert_eq!(
            reopened.detail(clear_id).unwrap().unwrap().services,
            vec!["svc[a]"]
        );
        assert_eq!(reopened.clear().unwrap(), 1);
        assert_eq!(reopened.state(clear_id), None);
    }

    #[tokio::test]
    async fn lsa_queue_sync_unblocks_on_lock_without_failure_waits_rollback_and_protects_partial_annexes()
     {
        struct ScriptedLower {
            unknown_on_poll: AtomicBool,
            fail_node_b: AtomicBool,
            fail_rollback_poll: AtomicBool,
        }
        impl LowerQueueClient for ScriptedLower {
            fn submit_commit_queued<'a>(
                &'a self,
                n: &'a LowerNodeId,
                _: &'a LowerCommitRequest,
            ) -> Pin<Box<dyn Future<Output = Result<LowerItemId, LowerClientError>> + Send + 'a>>
            {
                let fail_b = self.fail_node_b.load(Ordering::SeqCst) && n.as_str() == "low-b";
                Box::pin(async move {
                    if fail_b {
                        Err(LowerClientError::Rejected {
                            reason: "node b rejected".to_owned(),
                        })
                    } else {
                        Ok(LowerItemId(10))
                    }
                })
            }
            fn queue_item_status<'a>(
                &'a self,
                _: &'a LowerNodeId,
                item_id: LowerItemId,
            ) -> Pin<Box<dyn Future<Output = Result<LowerItemStatus, LowerClientError>> + Send + 'a>>
            {
                let unknown = self.unknown_on_poll.load(Ordering::SeqCst);
                let fail_rb =
                    self.fail_rollback_poll.load(Ordering::SeqCst) && item_id == LowerItemId(99);
                Box::pin(async move {
                    if unknown {
                        return Err(LowerClientError::UnknownItem { item_id });
                    }
                    Ok(LowerItemStatus {
                        item_id,
                        state: if fail_rb {
                            LowerItemState::Failed
                        } else {
                            LowerItemState::Completed
                        },
                        waiting_for: Vec::new(),
                        failed_devices: Vec::new(),
                    })
                })
            }
            fn queue_item_rollback<'a>(
                &'a self,
                _: &'a LowerNodeId,
                _: LowerItemId,
            ) -> Pin<Box<dyn Future<Output = Result<LowerItemId, LowerClientError>> + Send + 'a>>
            {
                Box::pin(async { Ok(LowerItemId(99)) })
            }
        }

        let Ok(store_raw) = Store::in_memory() else {
            panic!("store");
        };
        let store = Arc::new(store_raw);
        let settings = LsaSettings {
            poll_interval: Duration::from_millis(2),
            ..LsaSettings::default()
        };
        let Ok(queue) = LsaQueue::open(Arc::clone(&store), settings, Arc::new(NoAlarm)) else {
            panic!("queue");
        };
        let client = Arc::new(ScriptedLower {
            unknown_on_poll: AtomicBool::new(true),
            fail_node_b: AtomicBool::new(false),
            fail_rollback_poll: AtomicBool::new(false),
        });
        let client_dyn: Arc<dyn LowerQueueClient> =
            Arc::clone(&client) as Arc<dyn LowerQueueClient>;
        let Ok(handle) = queue.start(client_dyn) else {
            panic!("start");
        };

        let Ok(node_a) = LowerNodeId::new("low-a") else {
            panic!("node_a");
        };
        let Ok(node_b) = LowerNodeId::new("low-b") else {
            panic!("node_b");
        };
        let payload = || LowerNodePayload {
            base: None,
            encoded_diff: vec![1, 2],
            payload_xml: "<config/>".to_owned(),
            plan_fingerprint: PlanFingerprint::from_bytes([5; 32]),
        };

        // TXN-10(1): Synchronous deposit when poll returns `UnknownItem` (`Phase::Locked` without `n.change.failure`)
        // must immediately return `Err(LsaError::LowerFailed { .. })` instead of hanging forever!
        let sync_res = tokio::time::timeout(
            Duration::from_millis(500),
            queue.deposit(
                &*client,
                LowerNodePlan {
                    transaction: IdTransaction::new(),
                    nodes: BTreeMap::from([(node_a.clone(), payload())]),
                },
                LsaOptions {
                    send: Dispatch::Synchronous,
                    mode: Some(Mode::Atomic),
                    error_option: Some(ErrorOption::Continue),
                    sync_timeout: None,
                    author: "op".to_owned(),
                    message: "test-unknown".to_owned(),
                    comment: String::new(),
                    services: Vec::new(),
                },
            ),
        )
        .await;
        assert!(matches!(sync_res, Ok(Err(LsaError::LowerFailed { .. }))));
        assert!(queue.clear().is_ok());

        // CARB-01: Seed service memory annex, run `Mode::NotAtomic` partial failure (`low-a` succeeds, `low-b` fails)
        // with a destructive `("service_memoire/s1", None)` annex -> must NOT delete `service_memoire/s1`!
        assert!(
            store
                .validate_commit_with(
                    NewCommit {
                        author: "op".to_owned(),
                        message: "seed".to_owned(),
                        timestamp: Timestamp(1),
                        changes: vec![DeviceChange::Annex {
                            key: "service_memoire/s1".to_owned(),
                            bytes: Some(b"alive".to_vec()),
                        }],
                    },
                    Vec::new(),
                )
                .is_ok()
        );
        client.unknown_on_poll.store(false, Ordering::SeqCst);
        client.fail_node_b.store(true, Ordering::SeqCst);
        let Ok(LsaDepositResult::Completed(partial_done)) = queue
            .deposit_with_annexes(
                &*client,
                LowerNodePlan {
                    transaction: IdTransaction::new(),
                    nodes: BTreeMap::from([(node_a.clone(), payload()), (node_b, payload())]),
                },
                LsaOptions {
                    send: Dispatch::Synchronous,
                    mode: Some(Mode::NotAtomic),
                    error_option: Some(ErrorOption::Continue),
                    sync_timeout: Some(Duration::from_secs(2)),
                    author: "op".to_owned(),
                    message: "partial-delete".to_owned(),
                    comment: String::new(),
                    services: vec!["s1".to_owned()],
                },
                vec![("service_memoire/s1".to_owned(), None)],
            )
            .await
        else {
            panic!("NotAtomic partial completion");
        };
        assert_eq!(partial_done.succeeded.len(), 1);
        assert_eq!(partial_done.failed.len(), 1);
        assert_eq!(
            store.read_annex("service_memoire/s1").ok().flatten(),
            Some(b"alive".to_vec()),
            "CARB-01: partial NotAtomic failure must not delete service memory annex"
        );

        // TXN-10(2): Full success writes `service_memoire/s1 = v2`, then `rollback_completed` where lower rollback item
        // finishes in `LowerItemState::Failed` must NOT restore `service_memoire/s1` prematurely!
        client.fail_node_b.store(false, Ordering::SeqCst);
        let Ok(LsaDepositResult::Completed(ok_done)) = queue
            .deposit_with_annexes(
                &*client,
                LowerNodePlan {
                    transaction: IdTransaction::new(),
                    nodes: BTreeMap::from([(node_a, payload())]),
                },
                LsaOptions {
                    send: Dispatch::Synchronous,
                    mode: Some(Mode::Atomic),
                    error_option: Some(ErrorOption::Continue),
                    sync_timeout: Some(Duration::from_secs(2)),
                    author: "op".to_owned(),
                    message: "full-update".to_owned(),
                    comment: String::new(),
                    services: vec!["s1".to_owned()],
                },
                vec![("service_memoire/s1".to_owned(), Some(b"v2".to_vec()))],
            )
            .await
        else {
            panic!("full update completes");
        };
        assert_eq!(
            store.read_annex("service_memoire/s1").ok().flatten(),
            Some(b"v2".to_vec())
        );

        client.fail_rollback_poll.store(true, Ordering::SeqCst);
        let rb_failed = queue.rollback_completed(&*client, ok_done.id).await;
        assert!(matches!(rb_failed, Err(LsaError::RollbackFailed { .. })));
        assert_eq!(
            store.read_annex("service_memoire/s1").ok().flatten(),
            Some(b"v2".to_vec()),
            "TXN-10: failed lower rollback item must not restore top-store annex prematurely"
        );

        client.fail_rollback_poll.store(false, Ordering::SeqCst);
        assert!(queue.rollback_completed(&*client, ok_done.id).await.is_ok());
        assert_eq!(
            store.read_annex("service_memoire/s1").ok().flatten(),
            Some(b"alive".to_vec())
        );
        handle.stop().await;
    }
}
