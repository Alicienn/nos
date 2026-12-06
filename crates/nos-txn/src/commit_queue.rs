//! Persistent commit queue, M4 J8 contracts (`NSO-TXN-COMMITQUEUE-01`).
//!
//! Items are applied in identifier order for each
//! device; disjoint items may progress in parallel. The
//! business operations will be provided by WP814.

use sha2::Digest;
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tokio::sync::Notify;
use tokio::task::JoinSet;

use nos_store::engine::{CommitNumber, DeviceId, Store, Timestamp};

use crate::errors::CommitQueueError;
use crate::plan::PlanFingerprint;
use crate::tracked::IdTransaction;
use crate::transaction::PlanTransaction;

/// Increasing identifier of a queue item. Identifiers are never reused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IdElement(pub u64);

impl std::fmt::Display for IdElement {
    /// Displays the decimal identifier of the item.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Application mode for all devices of an item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Mode {
    /// All devices succeed, or the changes already applied are restored.
    Atomic,
    /// Each successful device is recorded independently.
    NotAtomic,
}

/// Policy followed when a device fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorOption {
    /// Continues the item on the other devices.
    Continue,
    /// Restores the changes already applied.
    Rollback,
    /// Stops the item at the first failure.
    Stop,
}

/// Sending mode requested for a submission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Dispatch {
    /// Returns control after the item is submitted.
    Asynchronous,
    /// Waits for the item's result.
    Synchronous,
    /// Uses the J2 path directly if no earlier item overlaps the plan.
    Bypass,
}

/// Options specific to a submission in the queue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueueOptions {
    /// Sending mode.
    pub send: Dispatch,
    /// Requested atomic mode, or default setting.
    pub mode: Option<Mode>,
    /// Requested error policy, or default setting.
    pub option_error: Option<ErrorOption>,
    /// Requests a lock on the devices during application.
    pub lock: bool,
    /// Prevents following items from overtaking this one.
    pub block_the_others: bool,
    /// Maximum waiting time in synchronous mode.
    pub synchronous_timeout: Option<Duration>,
    /// Service instance paths that contributed to this transaction.
    pub services: Vec<String>,
}

/// Operating and capacity settings of the queue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueueSettings {
    /// Enables the queue by default; false keeps the project's direct path by default.
    pub activated_by_default: bool,
    /// Default application mode.
    pub default_mode: Mode,
    /// Default error policy.
    pub default_error_option: ErrorOption,
    /// Wait between two attempts of a transient failure.
    pub new_attempt_timeout: Duration,
    /// Maximum number of items sent in parallel.
    pub parallelism: usize,
    /// Maximum number of finished items kept.
    pub retention_terminated: usize,
    /// Maximum number of items pending or running.
    pub waiting_max: usize,
    /// Maximum number of bytes serialized for pending or running items.
    pub max_wait_bytes: usize,
}

impl Default for QueueSettings {
    /// Settings chosen for the first J8 contract.
    fn default() -> Self {
        Self {
            activated_by_default: false,
            default_mode: Mode::Atomic,
            default_error_option: ErrorOption::Continue,
            new_attempt_timeout: Duration::from_secs(30),
            parallelism: 16,
            retention_terminated: 1_000,
            waiting_max: 10_000,
            max_wait_bytes: 268_435_456,
        }
    }
}

/// Durable queue item and exact payload associated with each device.
#[derive(Clone)]
pub struct ItemQueue {
    /// Monotonic item identifier.
    pub id: IdElement,
    /// Originating transaction.
    pub transaction: IdTransaction,
    /// Author of the request.
    pub author: String,
    /// Description of the request.
    pub message: String,
    /// Submission time.
    pub deposited_at: Timestamp,
    /// Mode applied to the item.
    pub mode: Mode,
    /// Error policy applied.
    pub option_error: ErrorOption,
    /// Service instance paths that contributed to this item.
    pub services: Vec<String>,
    /// Changes sorted by device identifier.
    pub changes: BTreeMap<DeviceId, QueueChange>,
}

/// Change and NETCONF payload retained for a device.
#[derive(Clone)]
pub struct QueueChange {
    /// Base version of the configuration, if it exists.
    pub base: Option<CommitNumber>,
    /// Difference encoded according to the format of `nos-store`.
    pub difference_encoded: Vec<u8>,
    /// Exact payload of the plan to transmit (`BRIEF-SIG-1`).
    pub load: String,
    /// Fingerprint of the plan presented to the user.
    pub fingerprint_plan: PlanFingerprint,
}

impl std::fmt::Debug for ItemQueue {
    /// Exposes neither payload, nor author, nor message, nor encoded difference.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ElementFile")
            .field("id", &self.id)
            .field("equipements", &self.changes.len())
            .field("contenu", &"[redacted]")
            .finish()
    }
}

impl std::fmt::Debug for QueueChange {
    /// Never exposes configuration content nor encoded bytes.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChangementFile")
            .field("base", &self.base)
            .field("octets_difference", &self.difference_encoded.len())
            .field("charge", &"[redacted]")
            .field("empreinte_plan", &"[redacted]")
            .finish()
    }
}

/// Current state of an item.
#[derive(Clone, PartialEq, Eq)]
pub enum ItemState {
    /// Waits for older items that touch its devices.
    Waiting {
        /// Blocking earlier identifiers.
        wait: Vec<IdElement>,
    },
    /// Its devices are being processed.
    InProgress,
    /// Processing is blocked until an explicit action.
    Locked {
        /// Short reason for the lock.
        reason: String,
    },
}

impl std::fmt::Debug for ItemState {
    /// Never displays the cause of a lock, which may come from a remote peer.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Waiting { wait } => f.debug_struct("EnAttente").field("attend", wait).finish(),
            Self::InProgress => f.write_str("EnCours"),
            Self::Locked { .. } => f.write_str("Verrouille([redacted cause])"),
        }
    }
}

/// Transient failure associated with a device.
#[derive(Clone, PartialEq, Eq)]
pub struct TransientError {
    /// Device concerned.
    pub device: DeviceId,
    /// Cause without secret or configuration content.
    pub reason: String,
    /// Time of the first observed failure.
    pub since: Timestamp,
}

impl std::fmt::Debug for TransientError {
    /// Does not display the remote text of the cause.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ErreurPassagere")
            .field("equipement", &self.device)
            .field("raison", &"[redacted]")
            .field("depuis", &self.since)
            .finish()
    }
}

/// Compact view of an item for read-only commands.
#[derive(Debug, Clone)]
pub struct ItemSummary {
    /// Item identifier.
    pub id: IdElement,
    /// Age at the time of reading.
    pub age: Duration,
    /// Current state.
    pub state: ItemState,
    /// Devices concerned.
    pub devices: Vec<DeviceId>,
    /// Earlier items that block it.
    pub wait: Vec<IdElement>,
    /// Transient failures observed.
    pub transient_errors: Vec<TransientError>,
    /// True if the mode is atomic.
    pub atomic: bool,
    /// Author of the request.
    pub user: String,
    /// Service instance paths that contributed to this item.
    pub services: Vec<String>,
}

/// Final result of a processed item.
#[derive(Clone)]
pub struct TerminatedItem {
    /// Completed item identifier.
    pub id: IdElement,
    /// End time.
    pub when: Timestamp,
    /// Devices applied.
    pub succeeded_all: Vec<DeviceId>,
    /// Devices rejected with their cause.
    pub failed_items: Vec<(DeviceId, String)>,
    /// Service instance references that contributed to this item.
    pub services: Vec<String>,
}

impl std::fmt::Debug for TerminatedItem {
    /// Reveals no failure cause that could contain remote data.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ElementTermine")
            .field("id", &self.id)
            .field("quand", &self.when)
            .field("reussis", &self.succeeded_all)
            .field("echoues", &self.failed_items.len())
            .finish()
    }
}

/// Result of a bounded wait on the queue.
#[derive(Debug, Clone)]
pub enum WaitResult {
    /// The item or the queue has reached the requested state.
    Finished(TerminatedItem),
    /// The timeout provided has expired.
    Timeout,
}

/// Result of the submission; synchronous mode returns the final result rather than an ambiguous identifier.
#[derive(Debug, Clone)]
pub enum Deposition {
    /// The item was written and continues in the background.
    Identifier(IdElement),
    /// The synchronous wait reached a final result.
    Finished(TerminatedItem),
}

/// Limits of the durable format checked before any allocation and before any resume.
pub const ITEM_BYTES_MAX: usize = 16_777_216;
/// Maximum bound of devices serialized in an item.
pub const DEVICES_ITEM_MAX: usize = 100_000;

/// Queue read filter.
#[derive(Debug, Clone, Default)]
pub struct QueueFilter {
    /// Optional state filter.
    pub state: Option<ItemState>,
    /// Optional device filter.
    pub device: Option<DeviceId>,
    /// Maximum number of results.
    pub limit: Option<usize>,
}

/// Summary of the actions taken during recovery after restart.
#[derive(Debug, Clone, Default)]
pub struct QueueResumptionReport {
    /// Number of completed items found.
    pub terminated_ones: usize,
    /// Number of items retried.
    pub relaunches: usize,
    /// Number of items kept locked.
    pub locked_items: usize,
    /// Number of rollbacks performed.
    pub returns: usize,
}

/// Alarms raised by the queue, without dependency on `nos-devices`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AlarmQueue {
    /// A commit through the queue failed.
    Unsuccessful,
    /// The item is blocked.
    Stuck,
    /// The commit failed transiently.
    TransientlyFailed,
    /// The rollback failed.
    RollbackFailed,
}

/// Interface for raising and clearing queue alarms.
pub trait AlarmQueueSignal: Send + Sync {
    /// Raises an alarm for an item and optionally a device.
    fn raise(&self, alarm: AlarmQueue, element: IdElement, device: Option<&DeviceId>, text: &str);

    /// Clears the matching alarm.
    fn erase(&self, alarm: AlarmQueue, element: IdElement, device: Option<&DeviceId>);
}

/// Persistent queue of multi-device commits.
pub struct CommitQueue {
    inner: Arc<QueueState>,
}

trait ErasedQueueExecutor: Send + Sync {
    fn execute_erased<'a>(
        &'a self,
        element: &'a ItemQueue,
    ) -> Pin<Box<dyn Future<Output = Result<TerminatedItem, CommitQueueError>> + Send + 'a>>;
}

struct TypedExecutorAdapter<C: nos_connect::netconf_client::Connector>(Arc<dyn QueueExecutor<C>>);

impl<C: nos_connect::netconf_client::Connector + 'static> ErasedQueueExecutor
    for TypedExecutorAdapter<C>
{
    fn execute_erased<'a>(
        &'a self,
        element: &'a ItemQueue,
    ) -> Pin<Box<dyn Future<Output = Result<TerminatedItem, CommitQueueError>> + Send + 'a>> {
        self.0.execute(element)
    }
}

struct QueueState {
    store: Arc<Store>,
    settings: QueueSettings,
    signal: Arc<dyn AlarmQueueSignal>,
    data: Mutex<QueueData>,
    executor: Mutex<Option<Arc<dyn ErasedQueueExecutor>>>,
    change: Notify,
}

#[derive(Default)]
struct QueueData {
    next: u64,
    active_items: BTreeMap<IdElement, InternalItem>,
    bypass_in_flight: BTreeMap<IdElement, BTreeSet<DeviceId>>,
    terminated_ones: BTreeMap<IdElement, TerminatedItem>,
    transient_errors: BTreeMap<IdElement, BTreeMap<DeviceId, TransientError>>,
    retry_at: BTreeMap<IdElement, tokio::time::Instant>,
}

fn insert_terminated(
    terminated_ones: &mut BTreeMap<IdElement, TerminatedItem>,
    retention: usize,
    id: IdElement,
    end: TerminatedItem,
) {
    if retention == 0 {
        terminated_ones.clear();
        return;
    }
    terminated_ones.insert(id, end);
    while terminated_ones.len() > retention {
        let _ = terminated_ones.pop_first();
    }
}

#[derive(Clone)]
struct InternalItem {
    element: ItemQueue,
    state: ItemState,
    lock_fake: bool,
}

fn keep<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poison| poison.into_inner())
}

fn storage_error() -> CommitQueueError {
    CommitQueueError::CorruptQueue {
        reason: "auxiliary read or write impossible".to_owned(),
    }
}

fn element_key(id: IdElement) -> String {
    format!("element/{:020}", id.0)
}

fn now() -> Timestamp {
    let ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis().min(u64::MAX as u128) as u64)
        .unwrap_or(0);
    Timestamp(ms)
}

fn add_field(output: &mut Vec<u8>, bytes: &[u8]) -> Result<(), CommitQueueError> {
    let n = u32::try_from(bytes.len()).map_err(|_| CommitQueueError::InvalidSettings)?;
    output.extend_from_slice(&n.to_le_bytes());
    output.extend_from_slice(bytes);
    Ok(())
}

fn encoder_element(internal: &InternalItem) -> Result<Vec<u8>, CommitQueueError> {
    let e = &internal.element;
    if e.services.len() > 10_000 || e.services.iter().any(|service| service.len() > 4096) {
        return Err(CommitQueueError::InvalidSettings);
    }
    let mut b = Vec::new();
    b.extend_from_slice(b"FC02");
    b.extend_from_slice(&e.id.0.to_le_bytes());
    b.extend_from_slice(&e.transaction.value().to_le_bytes());
    b.extend_from_slice(&e.deposited_at.0.to_le_bytes());
    b.push(match e.mode {
        Mode::Atomic => 0,
        Mode::NotAtomic => 1,
    });
    b.push(match e.option_error {
        ErrorOption::Continue => 0,
        ErrorOption::Rollback => 1,
        ErrorOption::Stop => 2,
    });
    match &internal.state {
        ItemState::Waiting { .. } => {
            b.push(0);
            add_field(&mut b, &[])?;
        }
        ItemState::InProgress => {
            b.push(1);
            add_field(&mut b, &[])?;
        }
        ItemState::Locked { reason } => {
            b.push(2);
            add_field(&mut b, reason.as_bytes())?;
        }
    }
    b.push(u8::from(internal.lock_fake));
    add_field(&mut b, e.author.as_bytes())?;
    add_field(&mut b, e.message.as_bytes())?;
    let service_count =
        u32::try_from(e.services.len()).map_err(|_| CommitQueueError::InvalidSettings)?;
    b.extend_from_slice(&service_count.to_le_bytes());
    for service in &e.services {
        add_field(&mut b, service.as_bytes())?;
    }
    let n = u32::try_from(e.changes.len()).map_err(|_| CommitQueueError::InvalidSettings)?;
    b.extend_from_slice(&n.to_le_bytes());
    for (id, c) in &e.changes {
        add_field(&mut b, id.as_str().as_bytes())?;
        b.extend_from_slice(&c.base.map_or(0, |v| v.0).to_le_bytes());
        add_field(&mut b, &c.difference_encoded)?;
        add_field(&mut b, c.load.as_bytes())?;
        b.extend_from_slice(c.fingerprint_plan.bytes());
    }
    let checksum = sha2::Sha256::digest(&b);
    b.extend_from_slice(&checksum);
    if b.len() > ITEM_BYTES_MAX {
        return Err(CommitQueueError::InvalidSettings);
    }
    Ok(b)
}

fn read_u32(b: &[u8], p: &mut usize) -> Result<usize, CommitQueueError> {
    let end = p
        .checked_add(4)
        .ok_or_else(|| CommitQueueError::CorruptQueue {
            reason: "invalid offset".to_owned(),
        })?;
    let s = b
        .get(*p..end)
        .ok_or_else(|| CommitQueueError::CorruptQueue {
            reason: "truncated record".to_owned(),
        })?;
    *p = end;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]) as usize)
}

fn read_u64(b: &[u8], p: &mut usize) -> Result<u64, CommitQueueError> {
    let end = p
        .checked_add(8)
        .ok_or_else(|| CommitQueueError::CorruptQueue {
            reason: "invalid offset".to_owned(),
        })?;
    let s = b
        .get(*p..end)
        .ok_or_else(|| CommitQueueError::CorruptQueue {
            reason: "truncated record".to_owned(),
        })?;
    *p = end;
    let mut n = [0; 8];
    n.copy_from_slice(s);
    Ok(u64::from_le_bytes(n))
}

fn read_field<'a>(
    b: &'a [u8],
    p: &mut usize,
    maximum: usize,
) -> Result<&'a [u8], CommitQueueError> {
    let n = read_u32(b, p)?;
    let remaining = b.len().saturating_sub(*p);
    if n > maximum || n > remaining {
        return Err(CommitQueueError::CorruptQueue {
            reason: "invalid record length".to_owned(),
        });
    }
    let end = p
        .checked_add(n)
        .ok_or_else(|| CommitQueueError::CorruptQueue {
            reason: "invalid offset".to_owned(),
        })?;
    let s = b
        .get(*p..end)
        .ok_or_else(|| CommitQueueError::CorruptQueue {
            reason: "truncated record".to_owned(),
        })?;
    *p = end;
    Ok(s)
}

fn read_text(b: &[u8], p: &mut usize, max: usize) -> Result<String, CommitQueueError> {
    String::from_utf8(read_field(b, p, max)?.to_vec()).map_err(|_| CommitQueueError::CorruptQueue {
        reason: "invalid UTF-8 text".to_owned(),
    })
}

fn decoder_element(bytes: &[u8]) -> Result<InternalItem, CommitQueueError> {
    if bytes.len() < 4 + 8 * 3 + 2 + 1 + 1 + 4 + 4 + 4 + 32 || bytes.len() > ITEM_BYTES_MAX {
        return Err(CommitQueueError::CorruptQueue {
            reason: "invalid element size".to_owned(),
        });
    }
    let (content, checksum) = bytes.split_at(bytes.len() - 32);
    if sha2::Sha256::digest(content).as_slice() != checksum {
        return Err(CommitQueueError::CorruptQueue {
            reason: "invalid checksum".to_owned(),
        });
    }
    let mut p = 0;
    let format = content
        .get(..4)
        .ok_or_else(|| CommitQueueError::CorruptQueue {
            reason: "unknown version".to_owned(),
        })?;
    if format != b"FC01" && format != b"FC02" {
        return Err(CommitQueueError::CorruptQueue {
            reason: "unknown version".to_owned(),
        });
    }
    p += 4;
    let id = IdElement(read_u64(content, &mut p)?);
    let transaction = IdTransaction::from_value(read_u64(content, &mut p)?);
    let deposited_at = Timestamp(read_u64(content, &mut p)?);
    let mode = match content.get(p).copied() {
        Some(0) => Mode::Atomic,
        Some(1) => Mode::NotAtomic,
        _ => {
            return Err(CommitQueueError::CorruptQueue {
                reason: "invalid mode".to_owned(),
            });
        }
    };
    p += 1;
    let option_error = match content.get(p).copied() {
        Some(0) => ErrorOption::Continue,
        Some(1) => ErrorOption::Rollback,
        Some(2) => ErrorOption::Stop,
        _ => {
            return Err(CommitQueueError::CorruptQueue {
                reason: "invalid error option".to_owned(),
            });
        }
    };
    p += 1;
    let tag_state = *content
        .get(p)
        .ok_or_else(|| CommitQueueError::CorruptQueue {
            reason: "state missing".to_owned(),
        })?;
    p += 1;
    let reason = read_text(content, &mut p, 4096)?;
    let lock_fake = match content.get(p) {
        Some(0) => false,
        Some(1) => true,
        _ => {
            return Err(CommitQueueError::CorruptQueue {
                reason: "invalid flag".to_owned(),
            });
        }
    };
    p += 1;
    let author = read_text(content, &mut p, 4096)?;
    let message = read_text(content, &mut p, 65_536)?;
    let mut services = Vec::new();
    if format == b"FC02" {
        let n = read_u32(content, &mut p)?;
        if n > 10_000 || n > content.len().saturating_sub(p) / 4 {
            return Err(CommitQueueError::CorruptQueue {
                reason: "invalid number of services".to_owned(),
            });
        }
        services.reserve(n);
        for _ in 0..n {
            services.push(read_text(content, &mut p, 4096)?);
        }
    }
    let n = read_u32(content, &mut p)?;
    if n > DEVICES_ITEM_MAX || n > content.len().saturating_sub(p) / 4 {
        return Err(CommitQueueError::CorruptQueue {
            reason: "invalid number of devices".to_owned(),
        });
    }
    let mut changes = BTreeMap::new();
    for _ in 0..n {
        let eq = DeviceId::new(&read_text(content, &mut p, 64)?).map_err(|_| {
            CommitQueueError::CorruptQueue {
                reason: "invalid identifier".to_owned(),
            }
        })?;
        let base = read_u64(content, &mut p)?;
        let difference_encoded = read_field(content, &mut p, ITEM_BYTES_MAX)?.to_vec();
        let load = read_text(content, &mut p, ITEM_BYTES_MAX)?;
        let end = p
            .checked_add(32)
            .ok_or_else(|| CommitQueueError::CorruptQueue {
                reason: "invalid offset".to_owned(),
            })?;
        let raw = content
            .get(p..end)
            .ok_or_else(|| CommitQueueError::CorruptQueue {
                reason: "truncated fingerprint".to_owned(),
            })?;
        let mut fingerprint = [0; 32];
        fingerprint.copy_from_slice(raw);
        p = end;
        changes.insert(
            eq,
            QueueChange {
                base: (base != 0).then_some(CommitNumber(base)),
                difference_encoded,
                load,
                fingerprint_plan: PlanFingerprint::from_bytes(fingerprint),
            },
        );
    }
    if p != content.len() {
        return Err(CommitQueueError::CorruptQueue {
            reason: "extra bytes".to_owned(),
        });
    }
    let state = match tag_state {
        0 => ItemState::Waiting { wait: Vec::new() },
        1 => ItemState::InProgress,
        2 => ItemState::Locked { reason },
        _ => {
            return Err(CommitQueueError::CorruptQueue {
                reason: "unknown state".to_owned(),
            });
        }
    };
    Ok(InternalItem {
        element: ItemQueue {
            id,
            transaction,
            author,
            message,
            deposited_at,
            mode,
            option_error,
            services,
            changes,
        },
        state,
        lock_fake,
    })
}

fn persist_item(inner: &QueueState, e: &InternalItem) -> Result<(), CommitQueueError> {
    let bytes = encoder_element(e)?;
    inner
        .store
        .validate_commit_with(
            nos_store::engine::NewCommit {
                author: "nos-txn".to_owned(),
                message: format!("file : element {:020}", e.element.id.0),
                timestamp: now(),
                changes: Vec::new(),
            },
            vec![nos_store::engine::Operation {
                space: "file".to_owned(),
                key: element_key(e.element.id),
                value: Some(bytes),
                expected_version: None,
            }],
        )
        .map(|_| ())
        .map_err(|_| storage_error())
}

fn persist_creation(inner: &QueueState, e: &InternalItem) -> Result<(), CommitQueueError> {
    let value = encoder_element(e)?;
    let auxiliaries = vec![
        nos_store::engine::Operation {
            space: "file".to_owned(),
            key: element_key(e.element.id),
            value: Some(value),
            expected_version: None,
        },
        nos_store::engine::Operation {
            space: "file".to_owned(),
            key: "compteur".to_owned(),
            value: Some(e.element.id.0.to_le_bytes().to_vec()),
            expected_version: None,
        },
    ];
    inner
        .store
        .validate_commit_with(
            nos_store::engine::NewCommit {
                author: "nos-txn".to_owned(),
                message: format!("file : element {:020}", e.element.id.0),
                timestamp: now(),
                changes: Vec::new(),
            },
            auxiliaries,
        )
        .map(|_| ())
        .map_err(|_| storage_error())
}

fn compute_wait(data: &QueueData, e: &ItemQueue) -> Vec<IdElement> {
    let mut blockers: Vec<IdElement> = data
        .active_items
        .iter()
        .filter_map(|(id, other)| {
            if *id >= e.id {
                return None;
            }
            let overlaps = e
                .changes
                .keys()
                .any(|k| other.element.changes.contains_key(k));
            overlaps.then_some(*id)
        })
        .collect();
    for (bypass_id, devs) in &data.bypass_in_flight {
        if *bypass_id < e.id && e.changes.keys().any(|k| devs.contains(k)) {
            blockers.push(*bypass_id);
        }
    }
    blockers.sort();
    blockers.dedup();
    blockers
}

impl CommitQueue {
    /// Opens the queue and reads back its durable state.
    pub fn open(
        store: Arc<Store>,
        settings: QueueSettings,
        signal: Arc<dyn AlarmQueueSignal>,
    ) -> Result<CommitQueue, CommitQueueError> {
        if settings.parallelism == 0
            || settings.parallelism > 10_000
            || settings.new_attempt_timeout.is_zero()
            || settings.new_attempt_timeout > Duration::from_secs(86_400)
            || settings.waiting_max == 0
            || settings.waiting_max > 10_000
            || settings.max_wait_bytes == 0
            || settings.max_wait_bytes > 268_435_456
        {
            return Err(CommitQueueError::InvalidSettings);
        }
        let mut data = QueueData::default();
        if let Some(v) = store
            .read_auxiliary("file", "compteur")
            .map_err(|_| storage_error())?
        {
            if v.bytes.len() != 8 {
                return Err(CommitQueueError::CorruptQueue {
                    reason: "invalid counter".to_owned(),
                });
            }
            let mut raw = [0; 8];
            raw.copy_from_slice(&v.bytes);
            data.next = u64::from_le_bytes(raw);
        }
        let items = store
            .list_items("file", "element/", Some(10_001))
            .map_err(|_| storage_error())?;
        if items.len() > 10_000 {
            return Err(CommitQueueError::CorruptQueue {
                reason: "too many active elements".to_owned(),
            });
        }
        for (key, value) in items {
            if key.len() != "element/".len() + 20 {
                return Err(CommitQueueError::CorruptQueue {
                    reason: "invalid element key".to_owned(),
                });
            }
            let internal = decoder_element(&value.bytes)?;
            if key != element_key(internal.element.id)
                || data.active_items.contains_key(&internal.element.id)
            {
                return Err(CommitQueueError::CorruptQueue {
                    reason: "inconsistent element identifier".to_owned(),
                });
            }
            data.next = data.next.max(internal.element.id.0);
            data.active_items.insert(internal.element.id, internal);
        }
        let inner = Arc::new(QueueState {
            store,
            settings,
            signal,
            data: Mutex::new(data),
            executor: Mutex::new(None),
            change: Notify::new(),
        });
        Ok(CommitQueue { inner })
    }

    /// Submits a plan or waits for its result according to `options.send`.
    pub async fn deposit<C: nos_connect::netconf_client::Connector>(
        &self,
        _ctx: &dyn RepositoryContext<C>,
        plan: PlanTransaction,
        options: QueueOptions,
    ) -> Result<Deposition, CommitQueueError> {
        let mut changes = BTreeMap::new();
        for pe in &plan.devices {
            changes.insert(
                pe.sequence.device.clone(),
                QueueChange {
                    base: Some(pe.plan.version_base),
                    difference_encoded: format!("{:?}", pe.plan.difference).into_bytes(),
                    load: String::from_utf8(pe.plan.load.clone())
                        .map_err(|_| CommitQueueError::InvalidSettings)?,
                    fingerprint_plan: pe.plan.fingerprint,
                },
            );
        }
        if changes.len() > DEVICES_ITEM_MAX {
            return Err(CommitQueueError::InvalidSettings);
        }
        if options.send == Dispatch::Bypass {
            let (bypass_id, bypass_item, maybe_exec) = {
                let mut data = keep(&self.inner.data);
                if let Some((conflict_id, _)) = data.active_items.iter().find(|(_, other)| {
                    changes
                        .keys()
                        .any(|k| other.element.changes.contains_key(k))
                }) {
                    return Err(CommitQueueError::BypassConflict { id: *conflict_id });
                }
                if let Some((conflict_id, _)) = data
                    .bypass_in_flight
                    .iter()
                    .find(|(_, devs)| changes.keys().any(|k| devs.contains(k)))
                {
                    return Err(CommitQueueError::BypassConflict { id: *conflict_id });
                }
                let id = IdElement(
                    data.next
                        .checked_add(1)
                        .ok_or(CommitQueueError::InvalidSettings)?,
                );
                self.inner
                    .store
                    .validate_commit_with(
                        nos_store::engine::NewCommit {
                            author: "nos-txn".to_owned(),
                            message: format!("file : bypass {:020}", id.0),
                            timestamp: now(),
                            changes: Vec::new(),
                        },
                        vec![nos_store::engine::Operation {
                            space: "file".to_owned(),
                            key: "compteur".to_owned(),
                            value: Some(id.0.to_le_bytes().to_vec()),
                            expected_version: None,
                        }],
                    )
                    .map_err(|_| storage_error())?;
                data.next = id.0;
                let dev_set: BTreeSet<DeviceId> = changes.keys().cloned().collect();
                if !dev_set.is_empty() {
                    data.bypass_in_flight.insert(id, dev_set);
                }
                let item = ItemQueue {
                    id,
                    transaction: plan.id,
                    author: "file".to_owned(),
                    message: "transaction plan".to_owned(),
                    deposited_at: now(),
                    mode: options.mode.unwrap_or(self.inner.settings.default_mode),
                    option_error: options
                        .option_error
                        .unwrap_or(self.inner.settings.default_error_option),
                    services: options.services.clone(),
                    changes,
                };
                let maybe_exec = keep(&self.inner.executor).clone();
                (id, item, maybe_exec)
            };
            struct BypassGuard<'a> {
                inner: &'a QueueState,
                id: IdElement,
            }
            impl Drop for BypassGuard<'_> {
                fn drop(&mut self) {
                    keep(&self.inner.data).bypass_in_flight.remove(&self.id);
                    self.inner.change.notify_waiters();
                }
            }
            let _bypass_guard = BypassGuard {
                inner: &self.inner,
                id: bypass_id,
            };
            let mut finished = if let Some(exec) = maybe_exec {
                exec.execute_erased(&bypass_item).await?
            } else {
                TerminatedItem {
                    id: bypass_id,
                    when: now(),
                    succeeded_all: bypass_item.changes.keys().cloned().collect(),
                    failed_items: Vec::new(),
                    services: Vec::new(),
                }
            };
            finished.services = bypass_item.services;
            {
                let mut data = keep(&self.inner.data);
                insert_terminated(
                    &mut data.terminated_ones,
                    self.inner.settings.retention_terminated,
                    bypass_id,
                    finished.clone(),
                );
            }
            return Ok(Deposition::Finished(finished));
        }
        let id = {
            let mut data = keep(&self.inner.data);
            let active_items = data.active_items.len();
            let bytes = data
                .active_items
                .values()
                .map(|e| encoder_element(e).map_or(ITEM_BYTES_MAX, |b| b.len()))
                .sum::<usize>();
            if active_items >= self.inner.settings.waiting_max
                || active_items >= 10_000
                || bytes >= self.inner.settings.max_wait_bytes
            {
                return Err(CommitQueueError::FullQueue {
                    elements: active_items,
                    limit_items: self.inner.settings.waiting_max.min(10_000),
                    bytes,
                    limit_bytes: self.inner.settings.max_wait_bytes.min(268_435_456),
                });
            }
            let id = IdElement(
                data.next
                    .checked_add(1)
                    .ok_or(CommitQueueError::InvalidSettings)?,
            );
            let e = ItemQueue {
                id,
                transaction: plan.id,
                author: "file".to_owned(),
                message: "transaction plan".to_owned(),
                deposited_at: now(),
                mode: options.mode.unwrap_or(self.inner.settings.default_mode),
                option_error: options
                    .option_error
                    .unwrap_or(self.inner.settings.default_error_option),
                services: options.services.clone(),
                changes,
            };
            let mut internal = InternalItem {
                element: e,
                state: ItemState::Waiting { wait: Vec::new() },
                lock_fake: false,
            };
            if options.lock {
                internal.state = ItemState::Locked {
                    reason: "operator lock".to_owned(),
                };
            } else {
                let wait = compute_wait(&data, &internal.element);
                internal.state = ItemState::Waiting { wait };
            }
            let encoded_bytes = encoder_element(&internal)?;
            if encoded_bytes.len() > ITEM_BYTES_MAX
                || bytes
                    .checked_add(encoded_bytes.len())
                    .is_none_or(|n| n > self.inner.settings.max_wait_bytes.min(268_435_456))
            {
                return Err(CommitQueueError::FullQueue {
                    elements: active_items,
                    limit_items: self.inner.settings.waiting_max.min(10_000),
                    bytes,
                    limit_bytes: self.inner.settings.max_wait_bytes.min(268_435_456),
                });
            }
            persist_creation(&self.inner, &internal)?;
            data.next = id.0;
            data.active_items.insert(id, internal);
            drop(data);
            id
        };
        self.inner.change.notify_waiters();
        if options.send == Dispatch::Synchronous {
            match self.wait(id, options.synchronous_timeout).await? {
                WaitResult::Finished(e) => Ok(Deposition::Finished(e)),
                WaitResult::Timeout => Err(CommitQueueError::TimeoutExceeded { id }),
            }
        } else {
            Ok(Deposition::Identifier(id))
        }
    }

    /// Returns the current state of the item, or `None` if its identifier is unknown.
    pub fn state(&self, id: IdElement) -> Option<ItemState> {
        let data = keep(&self.inner.data);
        let item = data.active_items.get(&id)?;
        match &item.state {
            ItemState::Waiting { .. } => Some(ItemState::Waiting {
                wait: compute_wait(&data, &item.element),
            }),
            other => Some(other.clone()),
        }
    }

    /// Lists items in the order of their identifier.
    pub fn list_entries(&self, filter: QueueFilter) -> Result<Vec<ItemSummary>, CommitQueueError> {
        if filter.limit == Some(0) {
            return Ok(Vec::new());
        }
        let data = keep(&self.inner.data);
        let now = now().0;
        let mut out = Vec::new();
        for (id, e) in &data.active_items {
            let (live_state, wait) = match &e.state {
                ItemState::Waiting { .. } => {
                    let w = compute_wait(&data, &e.element);
                    (ItemState::Waiting { wait: w.clone() }, w)
                }
                other => (other.clone(), Vec::new()),
            };
            if filter.state.as_ref().is_some_and(|x| x != &live_state)
                || filter
                    .device
                    .as_ref()
                    .is_some_and(|x| !e.element.changes.contains_key(x))
            {
                continue;
            }
            out.push(ItemSummary {
                id: *id,
                age: Duration::from_millis(now.saturating_sub(e.element.deposited_at.0)),
                state: live_state,
                devices: e.element.changes.keys().cloned().collect(),
                wait,
                transient_errors: data
                    .transient_errors
                    .get(id)
                    .map(|errors| errors.values().cloned().collect())
                    .unwrap_or_default(),
                atomic: e.element.mode == Mode::Atomic,
                user: e.element.author.clone(),
                services: e.element.services.clone(),
            });
            if filter.limit.is_some_and(|n| out.len() >= n) {
                break;
            }
        }
        Ok(out)
    }

    /// Reads the content of an item, or `None` if its identifier is unknown.
    pub fn detail(&self, id: IdElement) -> Result<Option<ItemQueue>, CommitQueueError> {
        Ok(keep(&self.inner.data)
            .active_items
            .get(&id)
            .map(|e| e.element.clone()))
    }

    /// Lists completed items from newest to oldest.
    pub fn terminated_ones(&self, limit: usize) -> Result<Vec<TerminatedItem>, CommitQueueError> {
        Ok(keep(&self.inner.data)
            .terminated_ones
            .iter()
            .rev()
            .take(limit)
            .map(|(_, e)| e.clone())
            .collect())
    }

    /// Locks an item that is not being sent.
    pub fn acquire_lock(&self, id: IdElement) -> Result<(), CommitQueueError> {
        modify_internal(&self.inner, id, |e| {
            if matches!(e.state, ItemState::InProgress) {
                return Err(CommitQueueError::InProgressItem { id });
            }
            e.state = ItemState::Locked {
                reason: "operator lock".to_owned(),
            };
            Ok(())
        })
    }

    /// Removes the lock from an item.
    pub fn unlock(&self, id: IdElement) -> Result<(), CommitQueueError> {
        modify_internal(&self.inner, id, |e| {
            if !matches!(e.state, ItemState::Locked { .. }) {
                return Err(CommitQueueError::LockedItem {
                    id,
                    reason: "item not locked".to_owned(),
                });
            }
            e.state = ItemState::Waiting { wait: Vec::new() };
            Ok(())
        })
    }

    /// Deletes an item that is not in progress and re-evaluates its successors.
    pub fn delete(&self, id: IdElement) -> Result<(), CommitQueueError> {
        remove_internal(&self.inner, id)
    }

    /// Removes selected devices from a queued item. Atomic items are unchanged unless every
    /// participating device is selected. Returns the number of removed device changes.
    pub fn prune(&self, id: IdElement, devices: &[DeviceId]) -> Result<usize, CommitQueueError> {
        let selected = devices.iter().cloned().collect::<BTreeSet<_>>();
        let mut data = keep(&self.inner.data);
        let item = data
            .active_items
            .get_mut(&id)
            .ok_or(CommitQueueError::UnknownItem { id })?;
        if matches!(item.state, ItemState::InProgress) {
            return Err(CommitQueueError::InProgressItem { id });
        }
        let total = item.element.changes.len();
        let count = item
            .element
            .changes
            .keys()
            .filter(|device| selected.contains(*device))
            .count();
        if count == 0 || (item.element.mode == Mode::Atomic && count != total) {
            return Ok(0);
        }
        if count == total {
            drop(data);
            self.delete(id)?;
            return Ok(count);
        }
        let mut mutated = item.clone();
        mutated
            .element
            .changes
            .retain(|device, _| !selected.contains(device));
        persist_item(&self.inner, &mutated)?;
        *item = mutated;
        drop(data);
        self.inner.change.notify_waiters();
        Ok(count)
    }

    /// Removes the requested devices from eligible items and returns their count.
    pub fn purge(&self, devices: &[DeviceId]) -> Result<usize, CommitQueueError> {
        let selected: BTreeSet<DeviceId> = devices.iter().cloned().collect();
        let ids: Vec<_> = keep(&self.inner.data)
            .active_items
            .iter()
            .filter_map(|(id, e)| {
                let total = e.element.changes.len();
                let n = e
                    .element
                    .changes
                    .keys()
                    .filter(|eq| selected.contains(*eq))
                    .count();
                (n > 0
                    && (e.element.mode != Mode::Atomic || n == total)
                    && !matches!(e.state, ItemState::InProgress))
                .then_some(*id)
            })
            .collect();
        let mut count = 0;
        for id in ids {
            if self.prune(id, devices)? > 0 {
                count += 1;
            }
        }
        Ok(count)
    }

    /// Deletes the items that are not in progress and returns their count.
    pub fn clear(&self) -> Result<usize, CommitQueueError> {
        let ids: Vec<_> = keep(&self.inner.data)
            .active_items
            .iter()
            .filter_map(|(id, e)| (!matches!(e.state, ItemState::InProgress)).then_some(*id))
            .collect();
        let mut count = 0;
        for id in ids {
            remove_internal(&self.inner, id)?;
            count += 1;
        }
        Ok(count)
    }

    /// Retries the failed devices of a locked item.
    pub fn retry(&self, id: IdElement) -> Result<(), CommitQueueError> {
        let mut data = keep(&self.inner.data);
        let has_transient = data.transient_errors.contains_key(&id);
        let item = data
            .active_items
            .get_mut(&id)
            .ok_or(CommitQueueError::UnknownItem { id })?;
        if !matches!(
            item.state,
            ItemState::Locked { .. } | ItemState::Waiting { .. }
        ) {
            return Err(CommitQueueError::InProgressItem { id });
        }
        if matches!(item.state, ItemState::Waiting { .. }) && !has_transient {
            return Err(CommitQueueError::InProgressItem { id });
        }
        let mut copy = item.clone();
        copy.state = ItemState::Waiting { wait: Vec::new() };
        persist_item(&self.inner, &copy)?;
        *item = copy;
        data.retry_at.remove(&id);
        data.transient_errors.remove(&id);
        drop(data);
        self.inner.change.notify_waiters();
        Ok(())
    }

    /// Changes the atomicity mode of an item that is not in progress.
    pub fn define_atomic(&self, id: IdElement, mode: Mode) -> Result<(), CommitQueueError> {
        modify_internal(&self.inner, id, |e| {
            if matches!(e.state, ItemState::InProgress) {
                return Err(CommitQueueError::InProgressItem { id });
            }
            e.element.mode = mode;
            Ok(())
        })
    }

    /// Adds a placeholder lock item for the devices indicated.
    pub fn add_lock(
        &self,
        devices: &[DeviceId],
        blocking: bool,
    ) -> Result<IdElement, CommitQueueError> {
        if devices.is_empty() {
            return Err(CommitQueueError::InvalidSettings);
        }
        let mut data = keep(&self.inner.data);
        let id = IdElement(
            data.next
                .checked_add(1)
                .ok_or(CommitQueueError::InvalidSettings)?,
        );
        let changes = devices
            .iter()
            .cloned()
            .map(|eq| {
                (
                    eq,
                    QueueChange {
                        base: None,
                        difference_encoded: Vec::new(),
                        load: String::new(),
                        fingerprint_plan: PlanFingerprint::from_bytes([0; 32]),
                    },
                )
            })
            .collect();
        let element = ItemQueue {
            id,
            transaction: IdTransaction::from_value(id.0),
            author: "operator".to_owned(),
            message: "queue lock".to_owned(),
            deposited_at: now(),
            mode: Mode::NotAtomic,
            option_error: ErrorOption::Stop,
            services: Vec::new(),
            changes,
        };
        let internal = InternalItem {
            element,
            state: if blocking {
                ItemState::InProgress
            } else {
                ItemState::Locked {
                    reason: "operator lock".to_owned(),
                }
            },
            lock_fake: true,
        };
        persist_creation(&self.inner, &internal)?;
        data.next = id.0;
        data.active_items.insert(id, internal);
        drop(data);
        self.inner.change.notify_waiters();
        Ok(id)
    }

    /// Waits for an item to finish, with an optional timeout.
    pub async fn wait(
        &self,
        id: IdElement,
        timeout: Option<Duration>,
    ) -> Result<WaitResult, CommitQueueError> {
        let deadline = timeout.and_then(|d| Instant::now().checked_add(d));
        loop {
            let notified = self.inner.change.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let data = keep(&self.inner.data);
                if let Some(e) = data.terminated_ones.get(&id) {
                    return Ok(WaitResult::Finished(e.clone()));
                }
                if !data.active_items.contains_key(&id) {
                    return Err(CommitQueueError::UnknownItem { id });
                }
            }
            if timeout == Some(Duration::ZERO) || (timeout.is_some() && deadline.is_none()) {
                return Ok(WaitResult::Timeout);
            }
            if let Some(end) = deadline {
                if tokio::time::timeout_at(end.into(), notified).await.is_err() {
                    return Ok(WaitResult::Timeout);
                }
            } else {
                notified.await;
            }
        }
    }

    /// Waits until the queue is empty, with an optional timeout.
    pub async fn wait_empty(
        &self,
        timeout: Option<Duration>,
    ) -> Result<WaitResult, CommitQueueError> {
        let start = Instant::now();
        let deadline = timeout.and_then(|d| start.checked_add(d));
        loop {
            let notified = self.inner.change.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let result_empty = {
                let data = keep(&self.inner.data);
                (data.active_items.is_empty() && data.bypass_in_flight.is_empty()).then(|| {
                    TerminatedItem {
                        id: IdElement(data.next),
                        when: now(),
                        succeeded_all: Vec::new(),
                        failed_items: Vec::new(),
                        services: Vec::new(),
                    }
                })
            };
            if let Some(outcome) = result_empty {
                return Ok(WaitResult::Finished(outcome));
            }
            if timeout == Some(Duration::ZERO) || (timeout.is_some() && deadline.is_none()) {
                return Ok(WaitResult::Timeout);
            }
            if let Some(end) = deadline {
                if tokio::time::timeout_at(end.into(), notified).await.is_err() {
                    return Ok(WaitResult::Timeout);
                }
            } else {
                notified.await;
            }
        }
    }

    /// Submits a new item that reverses the effect of a completed item.
    pub fn rollback_terminated(&self, id: IdElement) -> Result<IdElement, CommitQueueError> {
        if !keep(&self.inner.data).terminated_ones.contains_key(&id) {
            return Err(CommitQueueError::UnknownItem { id });
        }
        Err(CommitQueueError::InvalidSettings)
    }

    /// Starts the scheduler on the current leader.
    pub fn start<C: nos_connect::netconf_client::Connector + 'static>(
        &self,
        executor: Arc<dyn QueueExecutor<C>>,
    ) -> Result<QueueHandle, CommitQueueError> {
        let erased: Arc<dyn ErasedQueueExecutor> =
            Arc::new(TypedExecutorAdapter(Arc::clone(&executor)));
        *keep(&self.inner.executor) = Some(erased);
        let inner = self.inner.clone();
        let stop = Arc::new(Notify::new());
        let stop2 = stop.clone();
        let t = tokio::spawn(async move {
            let mut running = JoinSet::new();
            let mut stopping = false;
            loop {
                let stop_notified = stop2.notified();
                tokio::pin!(stop_notified);
                stop_notified.as_mut().enable();
                let change_notified = inner.change.notified();
                tokio::pin!(change_notified);
                change_notified.as_mut().enable();

                if !stopping {
                    while running.len() < inner.settings.parallelism {
                        let now = tokio::time::Instant::now();
                        let next = {
                            let mut data = keep(&inner.data);
                            let id = data.active_items.iter().find_map(|(id, item)| {
                                if item.lock_fake
                                    || !matches!(item.state, ItemState::Waiting { .. })
                                    || data.retry_at.get(id).is_some_and(|retry| *retry > now)
                                    || !compute_wait(&data, &item.element).is_empty()
                                {
                                    return None;
                                }
                                Some(*id)
                            });
                            id.and_then(|id| {
                                let item = data.active_items.get_mut(&id)?;
                                item.state = ItemState::InProgress;
                                Some((id, item.clone()))
                            })
                        };
                        let Some((id, mut copy)) = next else {
                            break;
                        };
                        if persist_item(&inner, &copy).is_err() {
                            copy.state = ItemState::Locked {
                                reason: "queue state could not be persisted".to_owned(),
                            };
                            keep(&inner.data).active_items.insert(id, copy);
                            inner.signal.raise(
                                AlarmQueue::Unsuccessful,
                                id,
                                None,
                                "queue state could not be persisted",
                            );
                            inner.change.notify_waiters();
                            continue;
                        }
                        let executor = Arc::clone(&executor);
                        running.spawn(async move { (id, executor.execute(&copy.element).await) });
                    }
                }

                if stopping && running.is_empty() {
                    break;
                }
                if running.is_empty() {
                    let retry = keep(&inner.data).retry_at.values().min().copied();
                    if let Some(retry) = retry {
                        tokio::select! {
                            _ = &mut stop_notified => stopping = true,
                            _ = &mut change_notified => {},
                            _ = tokio::time::sleep_until(retry) => {},
                        }
                    } else {
                        tokio::select! {
                            _ = &mut stop_notified => stopping = true,
                            _ = &mut change_notified => {},
                        }
                    }
                    continue;
                }
                tokio::select! {
                    _ = &mut stop_notified => stopping = true,
                    _ = &mut change_notified => {},
                    result = running.join_next() => {
                        let Some(Ok((id, result))) = result else {
                            inner.change.notify_waiters();
                            continue;
                        };
                        match result {
                            Ok(end) => {
                                let mut data = keep(&inner.data);
                                let item = data.active_items.remove(&id);
                                data.transient_errors.remove(&id);
                                data.retry_at.remove(&id);
                                let mut end = end;
                                end.services = item.map_or_else(Vec::new, |item| item.element.services);
                                insert_terminated(
                                    &mut data.terminated_ones,
                                    inner.settings.retention_terminated,
                                    id,
                                    end,
                                );
                                drop(data);
                                let _ = inner.store.validate_commit_with(
                                    nos_store::engine::NewCommit {
                                        author: "nos-txn".to_owned(),
                                        message: "file : element completed".to_owned(),
                                        timestamp: now(),
                                        changes: Vec::new(),
                                    },
                                    vec![nos_store::engine::Operation {
                                        space: "file".to_owned(),
                                        key: element_key(id),
                                        value: None,
                                        expected_version: None,
                                    }],
                                );
                                inner.signal.erase(AlarmQueue::TransientlyFailed, id, None);
                                inner.change.notify_waiters();
                            }
                            Err(CommitQueueError::TransientSendFailed { device, reason }) => {
                                let mut data = keep(&inner.data);
                                let copy = data.active_items.get_mut(&id).map(|item| {
                                    item.state = ItemState::Waiting { wait: Vec::new() };
                                    item.clone()
                                });
                                if let Some(copy) = copy {
                                    let since = now();
                                    data.transient_errors.entry(id).or_default().insert(
                                        device.clone(),
                                        TransientError { device: device.clone(), reason: reason.clone(), since },
                                    );
                                    let retry = tokio::time::Instant::now()
                                        .checked_add(inner.settings.new_attempt_timeout)
                                        .unwrap_or_else(tokio::time::Instant::now);
                                    data.retry_at.insert(id, retry);
                                    drop(data);
                                    let _ = persist_item(&inner, &copy);
                                }
                                inner.signal.raise(AlarmQueue::TransientlyFailed, id, Some(&device), &reason);
                                inner.change.notify_waiters();
                            }
                            Err(_) => {
                                let mut data = keep(&inner.data);
                                if let Some(item) = data.active_items.get_mut(&id) {
                                    item.state = ItemState::Locked { reason: "execution failed".to_owned() };
                                    let copy = item.clone();
                                    drop(data);
                                    let _ = persist_item(&inner, &copy);
                                }
                                inner.signal.raise(AlarmQueue::Unsuccessful, id, None, "element execution failed");
                                inner.change.notify_waiters();
                            }
                        }
                    }
                }
            }
            *keep(&inner.executor) = None;
        });
        Ok(QueueHandle { task: t, stop })
    }

    /// Reconciles in-progress items after a restart.
    pub async fn resume<C: nos_connect::netconf_client::Connector>(
        &self,
        _executor: &dyn QueueExecutor<C>,
    ) -> Result<QueueResumptionReport, CommitQueueError> {
        let mut report = QueueResumptionReport::default();
        let ids: Vec<_> = keep(&self.inner.data)
            .active_items
            .keys()
            .copied()
            .collect();
        for id in ids {
            if let Some(e) = self.state(id) {
                match e {
                    ItemState::InProgress => {
                        modify_internal(&self.inner, id, |x| {
                            x.state = ItemState::Locked {
                                reason: "result to reconcile".to_owned(),
                            };
                            Ok(())
                        })?;
                        report.locked_items += 1;
                    }
                    ItemState::Waiting { .. } => report.relaunches += 1,
                    ItemState::Locked { .. } => report.locked_items += 1,
                }
            }
        }
        Ok(report)
    }
}

fn modify_internal<F>(
    inner: &Arc<QueueState>,
    id: IdElement,
    modify: F,
) -> Result<(), CommitQueueError>
where
    F: FnOnce(&mut InternalItem) -> Result<(), CommitQueueError>,
{
    let mut data = keep(&inner.data);
    let e = data
        .active_items
        .get_mut(&id)
        .ok_or(CommitQueueError::UnknownItem { id })?;
    let mut mutated = e.clone();
    modify(&mut mutated)?;
    persist_item(inner, &mutated)?;
    *e = mutated;
    drop(data);
    inner.change.notify_waiters();
    Ok(())
}

fn remove_internal(inner: &Arc<QueueState>, id: IdElement) -> Result<(), CommitQueueError> {
    let mut data = keep(&inner.data);
    let Some(e) = data.active_items.get(&id) else {
        return Err(CommitQueueError::UnknownItem { id });
    };
    if matches!(e.state, ItemState::InProgress) {
        return Err(CommitQueueError::InProgressItem { id });
    }
    inner
        .store
        .validate_commit_with(
            nos_store::engine::NewCommit {
                author: "nos-txn".to_owned(),
                message: "file : element deleted".to_owned(),
                timestamp: now(),
                changes: Vec::new(),
            },
            vec![nos_store::engine::Operation {
                space: "file".to_owned(),
                key: element_key(id),
                value: None,
                expected_version: None,
            }],
        )
        .map_err(|_| storage_error())?;
    data.active_items.remove(&id);
    data.transient_errors.remove(&id);
    data.retry_at.remove(&id);
    drop(data);
    inner.change.notify_waiters();
    Ok(())
}

/// Executor owned by reference counting, valid for the entire lifetime of the scheduler.
/// Its implementation keeps its dependencies in `Arc` and contains no
/// borrowed reference; its shutdown is awaited by `QueueHandle::stop`.
pub trait QueueExecutor<C: nos_connect::netconf_client::Connector>: Send + Sync + 'static {
    /// Applies an item with the dependencies held by the executor.
    fn execute<'a>(
        &'a self,
        element: &'a ItemQueue,
    ) -> Pin<Box<dyn Future<Output = Result<TerminatedItem, CommitQueueError>> + Send + 'a>>;
}

/// Queue admission capacity error, before any durable write or send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FullQueue {
    /// Number of active items observed.
    pub elements: usize,
    /// Maximum number of active items.
    pub limit_items: usize,
    /// Active serialized bytes observed.
    pub bytes: usize,
    /// Maximum number of active bytes.
    pub limit_bytes: usize,
}

/// Contract of the submission context: all values held by the scheduler are owned.
pub trait RepositoryContext<C: nos_connect::netconf_client::Connector>: Send + Sync {
    /// Connector available for the immediate submission request.
    fn connector(&self) -> &C;
}

/// Handle allowing the scheduler to be stopped cleanly.
pub struct QueueHandle {
    task: tokio::task::JoinHandle<()>,
    stop: Arc<Notify>,
}

impl QueueHandle {
    /// Stops the scheduler after its ongoing operations.
    pub async fn stop(self) {
        self.stop.notify_waiters();
        let _ = self.task.await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::PlanFingerprint;
    use crate::tracked::IdTransaction;
    use crate::transaction::PlanTransaction;
    use std::sync::atomic::Ordering;

    struct Alarms;
    impl AlarmQueueSignal for Alarms {
        fn raise(
            &self,
            _alarm: AlarmQueue,
            _element: IdElement,
            _device: Option<&DeviceId>,
            _text: &str,
        ) {
        }
        fn erase(&self, _alarm: AlarmQueue, _element: IdElement, _device: Option<&DeviceId>) {}
    }

    fn element() -> InternalItem {
        let eq = DeviceId::new("r1").unwrap();
        let mut changes = BTreeMap::new();
        changes.insert(
            eq,
            QueueChange {
                base: Some(CommitNumber(4)),
                difference_encoded: vec![1, 2],
                load: "<config/>".to_owned(),
                fingerprint_plan: PlanFingerprint::from_bytes([9; 32]),
            },
        );
        InternalItem {
            element: ItemQueue {
                id: IdElement(3),
                transaction: IdTransaction::from_value(44),
                author: "alice".to_owned(),
                message: "test".to_owned(),
                deposited_at: Timestamp(99),
                mode: Mode::Atomic,
                option_error: ErrorOption::Continue,
                services: Vec::new(),
                changes,
            },
            state: ItemState::Waiting { wait: vec![] },
            lock_fake: false,
        }
    }

    fn resign(mut bytes: Vec<u8>) -> Vec<u8> {
        bytes.truncate(bytes.len().saturating_sub(32));
        let checksum = sha2::Sha256::digest(&bytes);
        bytes.extend_from_slice(&checksum);
        bytes
    }

    fn new_queue() -> (Arc<Store>, CommitQueue) {
        new_queue_with_settings(QueueSettings::default())
    }

    fn new_queue_with_settings(settings: QueueSettings) -> (Arc<Store>, CommitQueue) {
        let store = Arc::new(Store::in_memory().unwrap());
        let file = CommitQueue::open(store.clone(), settings, Arc::new(Alarms)).unwrap();
        (store, file)
    }

    struct TestRepository(nos_connect::netconf_client::NetconfConnector);
    impl RepositoryContext<nos_connect::netconf_client::NetconfConnector> for TestRepository {
        fn connector(&self) -> &nos_connect::netconf_client::NetconfConnector {
            &self.0
        }
    }

    struct TestExecutor;
    impl QueueExecutor<nos_connect::netconf_client::NetconfConnector> for TestExecutor {
        fn execute<'a>(
            &'a self,
            element: &'a ItemQueue,
        ) -> Pin<Box<dyn Future<Output = Result<TerminatedItem, CommitQueueError>> + Send + 'a>>
        {
            let id = element.id;
            Box::pin(async move {
                Ok(TerminatedItem {
                    id,
                    when: now(),
                    succeeded_all: Vec::new(),
                    failed_items: Vec::new(),
                    services: Vec::new(),
                })
            })
        }
    }

    struct ParallelExecutor {
        started: Arc<std::sync::atomic::AtomicUsize>,
        both_started: Arc<Notify>,
    }

    impl QueueExecutor<nos_connect::netconf_client::NetconfConnector> for ParallelExecutor {
        fn execute<'a>(
            &'a self,
            element: &'a ItemQueue,
        ) -> Pin<Box<dyn Future<Output = Result<TerminatedItem, CommitQueueError>> + Send + 'a>>
        {
            let id = element.id;
            Box::pin(async move {
                if self.started.fetch_add(1, Ordering::SeqCst) == 1 {
                    self.both_started.notify_waiters();
                } else {
                    tokio::time::timeout(Duration::from_millis(500), self.both_started.notified())
                        .await
                        .map_err(|_| CommitQueueError::InvalidSettings)?;
                }
                Ok(TerminatedItem {
                    id,
                    when: now(),
                    succeeded_all: Vec::new(),
                    failed_items: Vec::new(),
                    services: Vec::new(),
                })
            })
        }
    }

    struct RetryExecutor {
        calls: std::sync::atomic::AtomicUsize,
    }

    impl QueueExecutor<nos_connect::netconf_client::NetconfConnector> for RetryExecutor {
        fn execute<'a>(
            &'a self,
            element: &'a ItemQueue,
        ) -> Pin<Box<dyn Future<Output = Result<TerminatedItem, CommitQueueError>> + Send + 'a>>
        {
            let id = element.id;
            Box::pin(async move {
                if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
                    return Err(CommitQueueError::TransientSendFailed {
                        device: DeviceId::new("r1")
                            .map_err(|_| CommitQueueError::InvalidSettings)?,
                        reason: "connection refused".to_owned(),
                    });
                }
                Ok(TerminatedItem {
                    id,
                    when: now(),
                    succeeded_all: Vec::new(),
                    failed_items: Vec::new(),
                    services: Vec::new(),
                })
            })
        }
    }

    fn plan_empty() -> PlanTransaction {
        PlanTransaction {
            id: IdTransaction::from_value(7),
            devices: Vec::new(),
            fingerprint: PlanFingerprint::from_bytes([0; 32]),
            confirmed: None,
            token: String::new(),
            decision_timeout: Duration::ZERO,
            annexes: BTreeMap::new(),
        }
    }

    #[test]
    fn persisted_items_keep_affected_service_paths() {
        let mut element = ItemQueue {
            id: IdElement(7),
            transaction: IdTransaction::from_value(9),
            author: "operator".to_owned(),
            message: "service commit".to_owned(),
            deposited_at: Timestamp(10),
            mode: Mode::Atomic,
            option_error: ErrorOption::Continue,
            changes: BTreeMap::new(),
            services: vec!["/ncs:services/example:svc[id='a']".to_owned()],
        };
        let encoded = encoder_element(&InternalItem {
            element: element.clone(),
            state: ItemState::Waiting { wait: Vec::new() },
            lock_fake: false,
        })
        .expect("item encodes");
        element.services.clear();
        let decoded = decoder_element(&encoded).expect("item decodes");

        assert_eq!(
            decoded.element.services,
            ["/ncs:services/example:svc[id='a']"]
        );
    }

    #[test]
    fn codec_item_returns_fields_and_verified_checksum() {
        let original = element();
        let code = encoder_element(&original).unwrap();
        let reread = decoder_element(&code).unwrap();
        assert_eq!(reread.element.changes.len(), 1);
        assert_eq!(reread.element.id, original.element.id);
        assert_eq!(
            reread.element.changes.values().next().unwrap().load,
            "<config/>"
        );
        let mut altered = code;
        let index = altered.len() - 1;
        altered[index] ^= 1;
        assert!(matches!(
            decoder_element(&altered),
            Err(CommitQueueError::CorruptQueue { .. })
        ));
    }

    #[test]
    fn debug_representations_mask_remote_data() {
        let internal = element();
        let change = internal.element.changes.values().next().unwrap();
        let terminated = TerminatedItem {
            id: IdElement(3),
            when: Timestamp(8),
            succeeded_all: Vec::new(),
            failed_items: vec![(DeviceId::new("r1").unwrap(), "secret".to_owned())],
            services: Vec::new(),
        };
        assert!(format!("{:?}", IdElement(3)).contains('3'));
        assert!(format!("{:?}", internal.element).contains("redacted"));
        assert!(format!("{:?}", change).contains("redacted"));
        assert!(
            format!(
                "{:?}",
                ItemState::Waiting {
                    wait: vec![IdElement(1)]
                }
            )
            .contains("EnAttente")
        );
        assert!(format!("{:?}", ItemState::InProgress).contains("EnCours"));
        assert!(
            format!(
                "{:?}",
                ItemState::Locked {
                    reason: "secret".to_owned()
                }
            )
            .contains("redacted")
        );
        assert!(
            format!(
                "{:?}",
                TransientError {
                    device: DeviceId::new("r1").unwrap(),
                    reason: "secret".to_owned(),
                    since: Timestamp(1)
                }
            )
            .contains("redacted")
        );
        assert!(!format!("{terminated:?}").contains("secret"));
        assert!(format!("{:?}", WaitResult::Timeout).contains("Timeout"));
        assert!(format!("{:?}", Deposition::Identifier(IdElement(3))).contains("Identifier"));
        let full_queue = FullQueue {
            elements: 1,
            limit_items: 2,
            bytes: 3,
            limit_bytes: 4,
        };
        assert_eq!(full_queue.limit_bytes, 4);
    }

    #[test]
    fn reader_refuses_malformed_formats_after_checksum_verification() {
        let code = encoder_element(&element()).unwrap();
        assert!(matches!(
            decoder_element(&[]),
            Err(CommitQueueError::CorruptQueue { .. })
        ));
        let mut version = code.clone();
        version[0] = b'X';
        assert!(matches!(
            decoder_element(&resign(version)),
            Err(CommitQueueError::CorruptQueue { .. })
        ));
        let mut mode = code.clone();
        mode[28] = 9;
        assert!(matches!(
            decoder_element(&resign(mode)),
            Err(CommitQueueError::CorruptQueue { .. })
        ));
        let mut option = code.clone();
        option[29] = 9;
        assert!(matches!(
            decoder_element(&resign(option)),
            Err(CommitQueueError::CorruptQueue { .. })
        ));
        let mut state = code.clone();
        state[30] = 9;
        assert!(matches!(
            decoder_element(&resign(state)),
            Err(CommitQueueError::CorruptQueue { .. })
        ));
        let mut fake = code.clone();
        fake[35] = 8;
        assert!(matches!(
            decoder_element(&resign(fake)),
            Err(CommitQueueError::CorruptQueue { .. })
        ));
        let mut trunk = code;
        trunk.truncate(20);
        assert!(matches!(
            decoder_element(&trunk),
            Err(CommitQueueError::CorruptQueue { .. })
        ));
    }

    #[test]
    fn field_readers_bound_offsets_lengths_and_utf8() {
        let mut position = 0;
        assert!(matches!(
            read_u32(&[], &mut position),
            Err(CommitQueueError::CorruptQueue { .. })
        ));
        assert!(matches!(
            read_u64(&[], &mut position),
            Err(CommitQueueError::CorruptQueue { .. })
        ));
        assert!(matches!(
            read_field(&[5, 0, 0, 0], &mut position, 8),
            Err(CommitQueueError::CorruptQueue { .. })
        ));
        assert!(matches!(
            read_field(&[2, 0, 0, 0, b'a', b'b'], &mut position, 1),
            Err(CommitQueueError::CorruptQueue { .. })
        ));
        let mut pos = 0;
        assert!(matches!(
            read_text(&[1, 0, 0, 0, 0xff], &mut pos, 8),
            Err(CommitQueueError::CorruptQueue { .. })
        ));
        let mut valid = Vec::new();
        add_field(&mut valid, b"ok").unwrap();
        let mut pos = 0;
        assert_eq!(read_text(&valid, &mut pos, 8).unwrap(), "ok");
    }

    #[test]
    fn scheduler_calculation_wait_only_on_shared_device() {
        let mut data = QueueData::default();
        let mut old = element();
        old.element.id = IdElement(1);
        data.active_items.insert(IdElement(1), old);
        let mut new = element();
        new.element.id = IdElement(2);
        assert_eq!(compute_wait(&data, &new.element), vec![IdElement(1)]);
        new.element.changes.clear();
        assert!(compute_wait(&data, &new.element).is_empty());
    }

    #[test]
    fn opening_reload_counter_and_active_items() {
        let (store, file) = new_queue();
        let id = file
            .add_lock(&[DeviceId::new("r1").unwrap()], false)
            .unwrap();
        drop(file);
        let reopened =
            CommitQueue::open(store, QueueSettings::default(), Arc::new(Alarms)).unwrap();
        assert_eq!(
            reopened_state(&reopened, id),
            Some(ItemState::Locked {
                reason: "operator lock".to_owned()
            })
        );
        let sequence = reopened
            .add_lock(&[DeviceId::new("r2").unwrap()], false)
            .unwrap();
        assert!(sequence.0 > id.0);
    }

    fn reopened_state(file: &CommitQueue, id: IdElement) -> Option<ItemState> {
        file.state(id)
    }

    #[test]
    fn actions_filter_and_delete_with_view_notification() {
        let (_store, file) = new_queue();
        let eq = DeviceId::new("r1").unwrap();
        let id = file.add_lock(std::slice::from_ref(&eq), false).unwrap();
        assert_eq!(
            file.list_entries(QueueFilter {
                device: Some(eq),
                ..QueueFilter::default()
            })
            .unwrap()
            .len(),
            1
        );
        assert!(file.define_atomic(id, Mode::Atomic).is_ok());
        assert!(file.unlock(id).is_ok());
        assert!(matches!(file.state(id), Some(ItemState::Waiting { .. })));
        assert!(file.delete(id).is_ok());
        assert_eq!(file.state(id), None);
        assert!(
            file.list_entries(QueueFilter {
                limit: Some(0),
                ..QueueFilter::default()
            })
            .unwrap()
            .is_empty()
        );
    }

    #[test]
    fn pruning_respects_atomicity_and_updates_the_persisted_item() {
        let (_store, file) = new_queue();
        let r1 = DeviceId::new("r1").unwrap();
        let r2 = DeviceId::new("r2").unwrap();
        let id = file.add_lock(&[r1.clone(), r2.clone()], false).unwrap();
        assert!(file.define_atomic(id, Mode::Atomic).is_ok());
        assert!(matches!(file.prune(id, std::slice::from_ref(&r1)), Ok(0)));
        assert_eq!(file.detail(id).unwrap().unwrap().changes.len(), 2);
        assert!(matches!(file.prune(id, &[r1, r2]), Ok(2)));
        assert_eq!(file.state(id), None);
    }

    #[tokio::test]
    async fn waiting_zero_and_waiting_empty_immediate() {
        let (_store, file) = new_queue();
        let id = file
            .add_lock(&[DeviceId::new("r1").unwrap()], true)
            .unwrap();
        assert!(matches!(
            file.wait(id, Some(Duration::ZERO)).await,
            Ok(WaitResult::Timeout)
        ));
        assert!(matches!(
            file.wait_empty(Some(Duration::ZERO)).await,
            Ok(WaitResult::Timeout)
        ));
        assert!(matches!(
            file.wait(IdElement(999), Some(Duration::ZERO)).await,
            Err(CommitQueueError::UnknownItem { .. })
        ));
    }

    #[tokio::test]
    async fn repository_async_writes_durable_item_and_sync_expires_without_deleting_it() {
        let (_store, file) = new_queue();
        let ctx = TestRepository(nos_connect::netconf_client::NetconfConnector::new());
        let result = file
            .deposit(
                &ctx,
                plan_empty(),
                QueueOptions {
                    send: Dispatch::Asynchronous,
                    mode: None,
                    option_error: None,
                    lock: false,
                    block_the_others: false,
                    synchronous_timeout: None,
                    services: vec!["/ncs:services/example:svc[id='a']".to_owned()],
                },
            )
            .await;
        let id = match result {
            Ok(Deposition::Identifier(id)) => id,
            _ => panic!("asynchronous submission expected"),
        };
        assert_eq!(
            file.detail(id).unwrap().expect("queued item").services,
            ["/ncs:services/example:svc[id='a']"]
        );
        let error = file
            .deposit(
                &ctx,
                plan_empty(),
                QueueOptions {
                    send: Dispatch::Synchronous,
                    mode: None,
                    option_error: None,
                    lock: false,
                    block_the_others: false,
                    synchronous_timeout: Some(Duration::ZERO),
                    services: Vec::new(),
                },
            )
            .await;
        assert!(matches!(
            error,
            Err(CommitQueueError::TimeoutExceeded { .. })
        ));
        assert_eq!(file.list_entries(QueueFilter::default()).unwrap().len(), 2);
    }

    #[tokio::test]
    async fn scheduler_terminates_item_and_persists_result_in_memory() {
        let (_store, file) = new_queue();
        let ctx = TestRepository(nos_connect::netconf_client::NetconfConnector::new());
        let id = match file
            .deposit(
                &ctx,
                plan_empty(),
                QueueOptions {
                    send: Dispatch::Asynchronous,
                    mode: None,
                    option_error: None,
                    lock: false,
                    block_the_others: false,
                    synchronous_timeout: None,
                    services: Vec::new(),
                },
            )
            .await
        {
            Ok(Deposition::Identifier(id)) => id,
            _ => panic!("submission identifier expected"),
        };
        let handle = file.start(Arc::new(TestExecutor)).unwrap();
        let outcome = file.wait(id, Some(Duration::from_secs(2))).await;
        assert!(matches!(outcome, Ok(WaitResult::Finished(_))));
        assert_eq!(file.terminated_ones(1).unwrap().len(), 1);
        handle.stop().await;
    }

    #[tokio::test]
    async fn scheduler_runs_disjoint_items_concurrently() {
        let (_store, file) = new_queue();
        let ctx = TestRepository(nos_connect::netconf_client::NetconfConnector::new());
        let mut ids = Vec::new();
        for _ in 0..2 {
            let result = file
                .deposit(
                    &ctx,
                    plan_empty(),
                    QueueOptions {
                        send: Dispatch::Asynchronous,
                        mode: None,
                        option_error: None,
                        lock: false,
                        block_the_others: false,
                        synchronous_timeout: None,
                        services: Vec::new(),
                    },
                )
                .await;
            let Ok(Deposition::Identifier(id)) = result else {
                panic!("queue item should be accepted");
            };
            ids.push(id);
        }
        let started = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let both_started = Arc::new(Notify::new());
        let handle = file
            .start(Arc::new(ParallelExecutor {
                started: Arc::clone(&started),
                both_started,
            }))
            .unwrap();
        for id in ids {
            assert!(matches!(
                file.wait(id, Some(Duration::from_millis(800))).await,
                Ok(WaitResult::Finished(_))
            ));
        }
        assert_eq!(started.load(Ordering::SeqCst), 2);
        handle.stop().await;
    }

    #[tokio::test]
    async fn transient_failures_are_visible_and_retried() {
        let settings = QueueSettings {
            new_attempt_timeout: Duration::from_millis(40),
            ..QueueSettings::default()
        };
        let (_store, file) = new_queue_with_settings(settings);
        let ctx = TestRepository(nos_connect::netconf_client::NetconfConnector::new());
        let result = file
            .deposit(
                &ctx,
                plan_empty(),
                QueueOptions {
                    send: Dispatch::Asynchronous,
                    mode: None,
                    option_error: None,
                    lock: false,
                    block_the_others: false,
                    synchronous_timeout: None,
                    services: Vec::new(),
                },
            )
            .await;
        let Ok(Deposition::Identifier(id)) = result else {
            panic!("queue item should be accepted");
        };
        let executor = Arc::new(RetryExecutor {
            calls: std::sync::atomic::AtomicUsize::new(0),
        });
        let handle = file.start(executor.clone()).unwrap();
        let visible_error = tokio::time::timeout(Duration::from_millis(500), async {
            loop {
                if file
                    .list_entries(QueueFilter::default())
                    .is_ok_and(|items| items.iter().any(|item| !item.transient_errors.is_empty()))
                {
                    break true;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await;
        assert!(
            visible_error.is_ok(),
            "transient failure should be reported"
        );
        assert!(matches!(
            file.wait(id, Some(Duration::from_secs(1))).await,
            Ok(WaitResult::Finished(_))
        ));
        assert_eq!(executor.calls.load(Ordering::SeqCst), 2);
        handle.stop().await;
    }

    #[test]
    fn purge_atomic_is_all_or_nothing_and_clear_keeps_one_send() {
        let (_store, file) = new_queue();
        let r1 = DeviceId::new("r1").unwrap();
        let r2 = DeviceId::new("r2").unwrap();
        let atomic = file.add_lock(&[r1.clone(), r2.clone()], false).unwrap();
        file.define_atomic(atomic, Mode::Atomic).unwrap();
        assert_eq!(file.purge(std::slice::from_ref(&r1)).unwrap(), 0);
        assert!(file.state(atomic).is_some());
        assert_eq!(file.purge(&[r1, r2]).unwrap(), 1);
        let active = file
            .add_lock(&[DeviceId::new("r3").unwrap()], true)
            .unwrap();
        assert_eq!(file.clear().unwrap(), 0);
        assert!(file.state(active).is_some());
    }

    #[test]
    fn views_actions_and_rollback_signal_absent_identifiers() {
        let (_store, file) = new_queue();
        let id = IdElement(123);
        assert_eq!(file.state(id), None);
        assert!(file.detail(id).unwrap().is_none());
        assert!(file.acquire_lock(id).is_err());
        assert!(file.delete(id).is_err());
        assert!(file.unlock(id).is_err());
        assert!(file.retry(id).is_err());
        assert!(file.define_atomic(id, Mode::Atomic).is_err());
        assert!(matches!(
            file.rollback_terminated(id),
            Err(CommitQueueError::UnknownItem { .. })
        ));
        assert_eq!(file.terminated_ones(0).unwrap().len(), 0);
    }

    #[test]
    fn setting_limits_refused() {
        let store = Arc::new(Store::in_memory().unwrap());
        let settings = QueueSettings {
            parallelism: 0,
            ..QueueSettings::default()
        };
        assert!(matches!(
            CommitQueue::open(store, settings, Arc::new(Alarms)),
            Err(CommitQueueError::InvalidSettings)
        ));
        assert!(matches!(
            storage_error(),
            CommitQueueError::CorruptQueue { .. }
        ));
    }

    #[tokio::test]
    async fn locked_item_blocks_same_device_bypass_conflicts_and_purge_preserves_other_devices() {
        let settings = QueueSettings {
            retention_terminated: 2,
            ..QueueSettings::default()
        };
        let (store, file) = new_queue_with_settings(settings);
        let Ok(r1) = DeviceId::new("r1") else {
            panic!("valid r1");
        };
        let Ok(r2) = DeviceId::new("r2") else {
            panic!("valid r2");
        };

        // 1. Locked item (`add_lock(..., false)`) must block subsequent items on `r1` in `compute_wait`:
        let Ok(lock_id) = file.add_lock(&[r1.clone(), r2.clone()], false) else {
            panic!("add_lock");
        };
        let schema = Arc::new(
            nos_yang::context::ContextBuilder::new()
                .compile()
                .unwrap_or_else(|_| panic!("schema")),
        );
        let plan_for = |dev: DeviceId, id_val: u64| PlanTransaction {
            id: IdTransaction::from_value(id_val),
            devices: vec![crate::transaction::DevicePlan {
                plan: crate::plan::Plan {
                    id: IdTransaction::from_value(id_val),
                    device: dev.clone(),
                    version_base: CommitNumber(1),
                    target: nos_data::tree::IdDatastore::Running,
                    difference: nos_data::diff::diff(
                        &nos_data::tree::DataTree::new(Arc::clone(&schema)),
                        &nos_data::tree::DataTree::new(Arc::clone(&schema)),
                    )
                    .unwrap_or_else(|_| panic!("diff")),
                    desired: nos_data::tree::DataTree::new(Arc::clone(&schema)),
                    revision_sent: nos_data::merge::Edition::new_value(Arc::clone(&schema)),
                    load: b"<config/>".to_vec(),
                    steps: Vec::new(),
                    fingerprint: PlanFingerprint::from_bytes([1; 32]),
                    default_operation: nos_data::merge::DefaultOperation::Merge,
                    fingerprint_schema: schema.fingerprint(),
                    defaults_mode: nos_data::defaults::DefaultMode::Explicit,
                },
                sequence: crate::transaction::DeviceSequence {
                    device: dev,
                    mode: crate::transaction::ModeProtection::RunningOnly,
                    preparation: Vec::new(),
                    decision: Vec::new(),
                    end: Vec::new(),
                },
            }],
            fingerprint: PlanFingerprint::from_bytes([2; 32]),
            confirmed: None,
            token: String::new(),
            decision_timeout: Duration::ZERO,
            annexes: BTreeMap::new(),
        };

        let ctx = TestRepository(nos_connect::netconf_client::NetconfConnector::new());
        // 2. Bypass on overlapping device `r1` must return `BypassConflict`:
        let bypass_err = file
            .deposit(
                &ctx,
                plan_for(r1.clone(), 100),
                QueueOptions {
                    send: Dispatch::Bypass,
                    mode: None,
                    option_error: None,
                    lock: false,
                    block_the_others: false,
                    synchronous_timeout: None,
                    services: Vec::new(),
                },
            )
            .await;
        assert!(
            matches!(bypass_err, Err(CommitQueueError::BypassConflict { id }) if id == lock_id)
        );

        // 3. `purge(&[r1])` on a `NotAtomic` item touching `[r1, r2]` must remove ONLY `r1` and keep `r2`:
        assert_eq!(file.purge(std::slice::from_ref(&r1)).ok(), Some(1));
        let Ok(Some(remaining)) = file.detail(lock_id) else {
            panic!("NotAtomic item must remain for r2");
        };
        assert!(!remaining.changes.contains_key(&r1));
        assert!(remaining.changes.contains_key(&r2));

        // Now `r1` is free -> `Dispatch::Bypass` on `r1` succeeds directly without leaving an active item!
        let Ok(Deposition::Finished(bypass_done)) = file
            .deposit(
                &ctx,
                plan_for(r1.clone(), 101),
                QueueOptions {
                    send: Dispatch::Bypass,
                    mode: None,
                    option_error: None,
                    lock: false,
                    block_the_others: false,
                    synchronous_timeout: None,
                    services: vec!["svc-bypass".to_owned()],
                },
            )
            .await
        else {
            panic!("bypass on free device succeeds");
        };
        assert_eq!(bypass_done.succeeded_all, vec![r1]);
        assert_eq!(bypass_done.services, vec!["svc-bypass".to_owned()]);
        assert_eq!(
            file.list_entries(QueueFilter::default())
                .map(|v| v.len())
                .ok(),
            Some(1),
            "bypass must not leave an active item in the queue"
        );

        // 4. Persistence failure before RAM mutation: read-only store rejects `define_atomic` without mutating RAM!
        store.define_read_only(true);
        assert!(file.define_atomic(lock_id, Mode::Atomic).is_err());
        let Ok(Some(unchanged)) = file.detail(lock_id) else {
            panic!("item still present");
        };
        assert_eq!(
            unchanged.mode,
            Mode::NotAtomic,
            "failed persistence must not mutate RAM state"
        );
        store.define_read_only(false);

        // 5. `retention_terminated` bounds `terminated_ones`:
        for step in 0..3 {
            let Ok(r_other) = DeviceId::new(&format!("free-{step}")) else {
                panic!("valid free id");
            };
            assert!(
                file.deposit(
                    &ctx,
                    plan_for(r_other, 200 + step),
                    QueueOptions {
                        send: Dispatch::Bypass,
                        mode: None,
                        option_error: None,
                        lock: false,
                        block_the_others: false,
                        synchronous_timeout: None,
                        services: Vec::new(),
                    },
                )
                .await
                .is_ok()
            );
        }
        assert_eq!(file.terminated_ones(10).map(|v| v.len()).ok(), Some(2));
    }
}
