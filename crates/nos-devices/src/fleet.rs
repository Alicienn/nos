//! Bounded execution of tasks on a fleet of devices (J8).
//!
//! The inventory is loaded without opening any connection. Tasks reserve their memory and
//! connection before acting; reports are handed over as they come.

use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nos_connect::errors::{ConnectionError, RpcError};
use nos_connect::netconf_client::{
    Capabilities, Connector, Filter, OptionsEdition, DeviceSession,
};
use nos_connect::profile::EffectiveSettings;
use nos_data::tree::IdDatastore;
use nos_data::diff::Difference;
use nos_store::engine::{Timestamp, DeviceId, Store};
use nos_yang::context::YangContext;

use crate::drifts::SyncState;
use crate::errors::{DeviceError, FleetError};
use crate::inventory::{Device, Inventory, decode_record};

/// Maximum number of devices indexed by a fleet.
pub const FLEET_DEVICES_MAX: usize = 100_000;
/// Maximum length of a prefix and of a non-sensitive text cause.
pub const FLEET_TEXT_MAX_BYTES: usize = 256;
/// Initial estimated maximum size of a configuration response.
pub const INITIAL_READ_BYTES_ESTIMATE: u64 = 1_048_576;

/// Shared budget of memory, connections and concurrent tasks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceBudget {
    /// Ceiling of counted memory, in bytes.
    pub memory_max: u64,
    /// Maximum number of open sessions.
    pub max_connections: usize,
    /// Maximum number of devices processed at the same time.
    pub max_parallelism: usize,
    /// Maximum delay granted to a session operation, custom task included.
    pub operation_timeout: Duration,
}

impl Default for ResourceBudget {
    /// Initial budget: 512 MiB, 256 connections and 64 simultaneous tasks.
    fn default() -> Self {
        Self {
            memory_max: 536_870_912,
            max_connections: 256,
            max_parallelism: 64,
            operation_timeout: Duration::from_secs(30),
        }
    }
}

/// Operation to run on each selected device.
#[derive(Clone)]
pub enum Task {
    /// Reads the configuration and computes the drift against the copy.
    VerifyDrifts,
    /// Reads the device configuration and updates the kept copy.
    SyncFrom,
    /// Runs a task provided by the caller.
    CustomValue(Arc<dyn DeviceTask>),
}

/// Set of devices to process.
#[derive(Debug, Clone)]
pub enum DeviceSelection {
    /// All devices in the inventory. J1 defines no inventory lock state.
    AllItems,
    /// Explicitly chosen identifiers.
    List(Vec<DeviceId>),
    /// All identifiers starting with this text.
    Prefix(String),
    /// All devices in the requested state.
    State(SyncState),
}

/// Provides the effective settings and schema of a device.
pub trait ContextSource: Send + Sync {
    /// Returns the computed settings for the device.
    fn settings(&self, eq: &Device) -> Result<EffectiveSettings, DeviceError>;

    /// Returns the compiled YANG context of the device.
    fn schema(&self, eq: &Device) -> Result<Arc<YangContext>, DeviceError>;
}

/// Object-safe view of the operations allowed to a custom task.
///
/// The async methods of `DeviceSession` use opaque return types and are not directly callable
/// through a dynamic object; only read, configuration edit and close are exposed. Each
/// call receives a finite deadline; expiry cancels the future, closes the session and
/// releases the connection. The whole task also has the same maximum deadline.
pub trait SessionTask: Send {
    /// Reads the requested configuration from the device.
    fn read_config<'a>(
        &'a mut self,
        deadline: std::time::Instant,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, DeviceError>> + Send + 'a>>;

    /// Sends the exact configuration payload to the connector.
    fn edit<'a>(
        &'a mut self,
        load: &'a [u8],
        deadline: std::time::Instant,
    ) -> Pin<Box<dyn Future<Output = Result<(), DeviceError>> + Send + 'a>>;

    /// Explicitly closes the session after success, failure or cancellation.
    fn close<'a>(
        &'a mut self,
        deadline: std::time::Instant,
    ) -> Pin<Box<dyn Future<Output = Result<(), DeviceError>> + Send + 'a>>;
}

/// Normalized result of the task performed on a device.
#[derive(Clone, PartialEq, Eq)]
pub enum DeviceResult {
    /// The kept configuration and the read configuration are identical.
    InPhase,
    /// The read configuration differs from the kept copy.
    Drift,
    /// The kept copy was replaced by the device read.
    Synced,
    /// Result specific to a custom task, as a bounded message.
    Custom(String),
}

impl std::fmt::Debug for DeviceResult {
    /// Sanitizes the text provided by a custom task.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InPhase => f.write_str("EnPhase"),
            Self::Drift => f.write_str("Ecart"),
            Self::Synced => f.write_str("Synchronise"),
            Self::Custom(_) => f.write_str("Personnalise([détails expurgés])"),
        }
    }
}

/// Output of a custom task, with its optional diff.
#[derive(Clone)]
pub struct TaskOutput {
    /// Result put into the fleet report.
    pub outcome: DeviceResult,
    /// Computed diff, if the operation produces one.
    pub difference: Option<Difference>,
}

impl std::fmt::Debug for TaskOutput {
    /// Does not reveal any values contained in a configuration diff.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SortieTache")
            .field("resultat", &self.outcome)
            .field(
                "difference",
                &self.difference.as_ref().map(|_| "[expurgée]"),
            )
            .finish()
    }
}

/// Custom function applied to a device and a bounded session.
pub trait DeviceTask: Send + Sync {
    /// Runs an operation and returns its result without keeping the session.
    fn execute<'a>(
        &'a self,
        eq: &'a Device,
        session: &'a mut dyn SessionTask,
    ) -> Pin<Box<dyn Future<Output = Result<TaskOutput, DeviceError>> + Send + 'a>>;
}

/// Synchronous receiver of individual results; the fleet does not keep these reports.
pub trait ResultReceiver: Send + Sync {
    /// Receives a device result before its working memory is released.
    fn receive(&self, r: &DeviceReport);
}

/// Detailed result for a device.
pub struct DeviceReport {
    /// Device processed.
    pub device: DeviceId,
    /// Result or failure of the operation.
    pub outcome: Result<DeviceResult, FleetError>,
    /// Total task time for this device.
    pub duration: Duration,
    /// Tool's own time, excluding network wait.
    pub own_tool_duration: Duration,
    /// Cumulative time spent waiting for network responses for this device.
    pub device_wait_duration: Duration,
}

/// Aggregated report of a task run on a fleet.
#[derive(Debug, Clone)]
pub struct FleetReport {
    /// Task start time.
    pub start: Timestamp,
    /// Total task duration.
    pub total_duration: Duration,
    /// Number of selected devices.
    pub total: u64,
    /// Number of devices still in the working phase at close.
    pub in_phase: u64,
    /// Number of devices out of phase.
    pub out_of_phase: u64,
    /// Number of synchronized devices.
    pub synchronized: u64,
    /// Number of failures.
    pub failures: u64,
    /// First failures, limited to 1 000 entries.
    pub first_failures: Vec<(DeviceId, String)>,
    /// Median duration per device.
    pub duration_p50: Duration,
    /// 99th percentile of duration per device.
    pub duration_p99: Duration,
    /// Share of total time attributable to the tool (`BRIEF-PERF-2`).
    pub tool_overhead_rate: f64,
    /// Peak of counted memory during the task.
    pub counted_peak_memory: u64,
}

impl std::fmt::Debug for DeviceReport {
    /// Never displays the text provided by a task or a remote error.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RapportEquipement")
            .field("equipement", &self.device)
            .field("resultat", &self.outcome.as_ref().map(|_| "[résultat]"))
            .field("duree", &self.duration)
            .field("duree_propre_outil", &self.own_tool_duration)
            .field("duree_attente_equipement", &self.device_wait_duration)
            .finish()
    }
}

/// Snapshot of the fleet counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FleetState {
    /// Number of loaded devices.
    pub count: usize,
    /// Sessions currently open.
    pub open_connections: usize,
    /// Tasks currently active.
    pub tasks_in_progress: usize,
    /// Counted memory currently reserved.
    pub memory_counted: u64,
    /// Peak counted memory since startup.
    pub counted_peak_memory: u64,
}

/// Tracker of a task started on the fleet.
pub struct TaskTracking {
    outcome: tokio::sync::oneshot::Receiver<Result<FleetReport, FleetError>>,
    progression: Arc<AtomicU64>,
    total: u64,
    cancellation: Arc<AtomicBool>,
    change: tokio::sync::watch::Sender<u64>,
}

impl TaskTracking {
    /// Waits for the end and returns the aggregated report.
    pub async fn wait(self) -> Result<FleetReport, FleetError> {
        match self.outcome.await {
            Ok(res) => res,
            Err(_) => Err(FleetError::InvalidSettings),
        }
    }

    /// Returns the completed count and the total count.
    pub fn progression(&self) -> (u64, u64) {
        (self.progression.load(Ordering::Relaxed), self.total)
    }

    /// Requests the task to stop.
    pub fn cancel(&self) {
        self.cancellation.store(true, Ordering::SeqCst);
        self.change.send_modify(|v| *v = v.wrapping_add(1));
    }
}

/// Compact entry of the fleet index (<= 120 bytes, invariant F3).
#[derive(Clone)]
struct IndexEntry {
    id: DeviceId,
    estimated_bytes: u64,
}

fn select(
    inventory: &[IndexEntry],
    selection: &DeviceSelection,
    states: &Mutex<HashMap<DeviceId, SyncState>>,
) -> Result<Vec<IndexEntry>, FleetError> {
    let outcome = match selection {
        DeviceSelection::AllItems => inventory.to_vec(),
        DeviceSelection::Prefix(path_prefix) => {
            if path_prefix.chars().count() > 64 {
                return Err(FleetError::InvalidSelection {
                    reason: "préfixe supérieur à 64 caractères".to_owned(),
                });
            }
            if path_prefix.is_empty() {
                inventory.to_vec()
            } else {
                inventory
                    .iter()
                    .filter(|e| e.id.as_str().starts_with(path_prefix))
                    .cloned()
                    .collect()
            }
        }
        DeviceSelection::List(ids) => {
            if ids.len() > FLEET_DEVICES_MAX {
                return Err(FleetError::InvalidSelection {
                    reason: "liste supérieure à la limite".to_owned(),
                });
            }
            let mut seen_items = HashSet::with_capacity(ids.len());
            let mut outcome = Vec::with_capacity(ids.len());
            for id in ids {
                if !seen_items.insert(id) {
                    return Err(FleetError::InvalidSelection {
                        reason: "identifiant en double".to_owned(),
                    });
                }
                match inventory.binary_search_by(|e| e.id.cmp(id)) {
                    Ok(pos) => outcome.push(inventory[pos].clone()),
                    Err(_) => {
                        return Err(FleetError::InvalidSelection {
                            reason: format!("équipement {id} inconnu"),
                        });
                    }
                }
            }
            outcome
        }
        DeviceSelection::State(state) => {
            let index = states.lock().map_err(|_| FleetError::InvalidSettings)?;
            inventory
                .iter()
                .filter(|eq| {
                    index
                        .get(&eq.id)
                        .copied()
                        .unwrap_or(SyncState::NeverSynced)
                        == *state
                })
                .cloned()
                .collect()
        }
    };
    if outcome.len() > FLEET_DEVICES_MAX {
        return Err(FleetError::InvalidSelection {
            reason: "sélection supérieure à la limite".to_owned(),
        });
    }
    Ok(outcome)
}

struct AggregationStats {
    in_phase: u64,
    out_of_phase: u64,
    synchronized: u64,
    failures: u64,
    errors: Vec<(DeviceId, String)>,
    bins: [u64; 64],
    duration: Duration,
    waiting: Duration,
    overflow_duration: bool,
}

impl AggregationStats {
    fn new() -> Self {
        Self {
            in_phase: 0,
            out_of_phase: 0,
            synchronized: 0,
            failures: 0,
            errors: Vec::new(),
            bins: [0; 64],
            duration: Duration::ZERO,
            waiting: Duration::ZERO,
            overflow_duration: false,
        }
    }

    fn add(&mut self, report: &DeviceReport) {
        match &report.outcome {
            Ok(DeviceResult::InPhase) => self.in_phase += 1,
            Ok(DeviceResult::Drift) => self.out_of_phase += 1,
            Ok(DeviceResult::Synced) => self.synchronized += 1,
            Ok(DeviceResult::Custom(_)) => self.in_phase += 1,
            Err(e) => {
                self.failures += 1;
                if self.errors.len() < 1_000 {
                    self.errors
                        .push((report.device.clone(), bound_text(&e.to_string())));
                }
            }
        }
        let nanos = report.duration.as_nanos();
        let bin = if nanos == 0 {
            0
        } else {
            (127 - nanos.leading_zeros() as usize).min(63)
        };
        self.bins[bin] += 1;
        match self.duration.checked_add(report.duration) {
            Some(d) => self.duration = d,
            None => self.overflow_duration = true,
        }
        match self.waiting.checked_add(report.device_wait_duration) {
            Some(a) => self.waiting = a,
            None => self.overflow_duration = true,
        }
    }

    fn total_processed(&self) -> u64 {
        self.in_phase
            .saturating_add(self.out_of_phase)
            .saturating_add(self.synchronized)
            .saturating_add(self.failures)
    }

    fn percentile(&self, p: u64) -> Duration {
        let total = self.total_processed();
        if total == 0 {
            return Duration::ZERO;
        }
        let target = total.saturating_mul(p).saturating_add(99) / 100;
        let mut total = 0u64;
        for (i, n) in self.bins.iter().enumerate() {
            total = total.saturating_add(*n);
            if total >= target {
                return Duration::from_nanos(if i == 0 {
                    0
                } else {
                    1u64.checked_shl(i as u32).unwrap_or(u64::MAX)
                });
            }
        }
        Duration::MAX
    }

    fn terminate(
        self,
        start: Timestamp,
        total_duration: Duration,
        peak: u64,
    ) -> Result<FleetReport, FleetError> {
        if self.overflow_duration {
            return Err(FleetError::InvalidSettings);
        }
        let rate = if self.duration.is_zero() {
            0.0
        } else {
            self.duration.saturating_sub(self.waiting).as_secs_f64() / self.duration.as_secs_f64()
        };
        let p50 = self.percentile(50);
        let p99 = self.percentile(99);
        let total = self.total_processed();
        Ok(FleetReport {
            start,
            total_duration,
            total,
            in_phase: self.in_phase,
            out_of_phase: self.out_of_phase,
            synchronized: self.synchronized,
            failures: self.failures,
            first_failures: self.errors,
            duration_p50: p50,
            duration_p99: p99,
            tool_overhead_rate: rate.clamp(0.0, 1.0),
            counted_peak_memory: peak,
        })
    }
}

fn bound_text(text: &str) -> String {
    let mut end = text.len().min(FLEET_TEXT_MAX_BYTES);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

fn computation_reservation(estimated_bytes: u64) -> Result<u64, FleetError> {
    let margin = estimated_bytes
        .checked_mul(4)
        .ok_or(FleetError::InvalidSettings)?;
    Ok(margin.max(INITIAL_READ_BYTES_ESTIMATE))
}

struct SchedulerState {
    active_tasks: usize,
    ongoing_connections: usize,
    memory_reserved: u64,
    next_batch: u64,
    queue_batches: VecDeque<u64>,
}

struct Scheduler {
    state: Mutex<SchedulerState>,
    change: tokio::sync::watch::Sender<u64>,
    open_connections: AtomicUsize,
    peak_memory: AtomicU64,
    planned_tasks: AtomicUsize,
}

impl Scheduler {
    fn new() -> Self {
        let (change, _) = tokio::sync::watch::channel(0u64);
        Self {
            state: Mutex::new(SchedulerState {
                active_tasks: 0,
                ongoing_connections: 0,
                memory_reserved: 0,
                next_batch: 1,
                queue_batches: VecDeque::new(),
            }),
            change,
            open_connections: AtomicUsize::new(0),
            peak_memory: AtomicU64::new(0),
            planned_tasks: AtomicUsize::new(0),
        }
    }

    fn notify_change(&self) {
        self.change.send_modify(|v| *v = v.wrapping_add(1));
    }

    fn record_batch(&self) -> Result<u64, FleetError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| FleetError::InvalidSettings)?;
        let id = state.next_batch;
        state.next_batch = id.checked_add(1).ok_or(FleetError::InvalidSettings)?;
        state.queue_batches.push_back(id);
        Ok(id)
    }

    fn remove_batch(&self, batch_id: u64) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if let Some(pos) = state.queue_batches.iter().position(|&id| id == batch_id) {
            state.queue_batches.remove(pos);
        }
        drop(state);
        self.notify_change();
    }
}

struct GuardBatch {
    scheduler: Arc<Scheduler>,
    batch_id: u64,
    removes: bool,
}

impl GuardBatch {
    fn new(scheduler: Arc<Scheduler>, batch_id: u64) -> Self {
        Self {
            scheduler,
            batch_id,
            removes: false,
        }
    }

    fn remove(&mut self) {
        if !self.removes {
            self.removes = true;
            self.scheduler.remove_batch(self.batch_id);
        }
    }
}

impl Drop for GuardBatch {
    fn drop(&mut self) {
        self.remove();
    }
}

struct ScheduledTaskGuard {
    scheduler: Arc<Scheduler>,
}

impl Drop for ScheduledTaskGuard {
    fn drop(&mut self) {
        self.scheduler
            .planned_tasks
            .fetch_sub(1, Ordering::SeqCst);
    }
}

struct PermittedExecution {
    scheduler: Arc<Scheduler>,
    reservation: u64,
    connection_reserved: bool,
    session_open: bool,
}

impl PermittedExecution {
    fn mark_session_open(&mut self) {
        if !self.session_open {
            self.session_open = true;
            self.scheduler
                .open_connections
                .fetch_add(1, Ordering::SeqCst);
        }
    }

    fn release_connection(&mut self) {
        if self.session_open {
            self.session_open = false;
            self.scheduler
                .open_connections
                .fetch_sub(1, Ordering::SeqCst);
        }
        if self.connection_reserved {
            self.connection_reserved = false;
            let mut state = self
                .scheduler
                .state
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            state.ongoing_connections = state.ongoing_connections.saturating_sub(1);
            drop(state);
            self.scheduler.notify_change();
        }
    }
}

impl Drop for PermittedExecution {
    fn drop(&mut self) {
        if self.session_open {
            self.session_open = false;
            self.scheduler
                .open_connections
                .fetch_sub(1, Ordering::SeqCst);
        }
        let mut state = self
            .scheduler
            .state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        state.active_tasks = state.active_tasks.saturating_sub(1);
        state.memory_reserved = state.memory_reserved.saturating_sub(self.reservation);
        if self.connection_reserved {
            self.connection_reserved = false;
            state.ongoing_connections = state.ongoing_connections.saturating_sub(1);
        }
        drop(state);
        self.scheduler.notify_change();
    }
}

enum AcquirePermission {
    Permitted(PermittedExecution, ResourceBudget),
    ImmediateDenial(FleetError),
    Cancelled,
}

async fn acquire_permitted(
    scheduler: &Arc<Scheduler>,
    budgets: &Arc<Mutex<ResourceBudget>>,
    batch_guard: &mut GuardBatch,
    is_last_of_batch: bool,
    device: &DeviceId,
    estimated_bytes: u64,
    cancellation: &AtomicBool,
) -> AcquirePermission {
    let reservation = match computation_reservation(estimated_bytes) {
        Ok(r) => r,
        Err(e) => {
            if is_last_of_batch {
                batch_guard.remove();
            }
            return AcquirePermission::ImmediateDenial(e);
        }
    };

    let mut rx = scheduler.change.subscribe();
    loop {
        let _ = rx.borrow_and_update();
        if cancellation.load(Ordering::SeqCst) {
            batch_guard.remove();
            return AcquirePermission::Cancelled;
        }
        let setting = match budgets.lock() {
            Ok(b) => *b,
            Err(_) => {
                if is_last_of_batch {
                    batch_guard.remove();
                }
                return AcquirePermission::ImmediateDenial(FleetError::InvalidSettings);
            }
        };
        if setting.operation_timeout.is_zero()
            || Instant::now()
                .checked_add(setting.operation_timeout)
                .is_none()
        {
            if is_last_of_batch {
                batch_guard.remove();
            }
            return AcquirePermission::ImmediateDenial(FleetError::InvalidSettings);
        }

        let mut can_acquire = false;
        {
            let mut state = match scheduler.state.lock() {
                Ok(e) => e,
                Err(_) => {
                    if is_last_of_batch {
                        batch_guard.remove();
                    }
                    return AcquirePermission::ImmediateDenial(FleetError::InvalidSettings);
                }
            };
            if state.queue_batches.front() == Some(&batch_guard.batch_id) {
                if reservation > setting.memory_max {
                    drop(state);
                    if is_last_of_batch {
                        batch_guard.remove();
                    }
                    return AcquirePermission::ImmediateDenial(FleetError::BudgetExceeded {
                        device: device.clone(),
                        need: reservation,
                        budget: setting.memory_max,
                    });
                }
                if state.active_tasks < setting.max_parallelism
                    && state.ongoing_connections < setting.max_connections
                    && state
                        .memory_reserved
                        .checked_add(reservation)
                        .is_some_and(|total| total <= setting.memory_max)
                {
                    state.active_tasks += 1;
                    state.ongoing_connections += 1;
                    state.memory_reserved += reservation;
                    scheduler
                        .peak_memory
                        .fetch_max(state.memory_reserved, Ordering::Relaxed);
                    can_acquire = true;
                }
            }
        }

        if can_acquire {
            if is_last_of_batch {
                batch_guard.remove();
            }
            return AcquirePermission::Permitted(
                PermittedExecution {
                    scheduler: Arc::clone(scheduler),
                    reservation,
                    connection_reserved: true,
                    session_open: false,
                },
                setting,
            );
        }

        if rx.changed().await.is_err() {
            batch_guard.remove();
            return AcquirePermission::Cancelled;
        }
    }
}

struct TimerSession<S: DeviceSession> {
    internal: S,
    waiting_nanos: Arc<AtomicU64>,
    max_read_size: Arc<AtomicU64>,
}

impl<S: DeviceSession> TimerSession<S> {
    fn add_wait(&self, start: Instant) {
        let dt = start.elapsed();
        let ns = u64::try_from(dt.as_nanos()).unwrap_or(u64::MAX);
        self.waiting_nanos.fetch_add(ns, Ordering::Relaxed);
    }
}

impl<S: DeviceSession> DeviceSession for TimerSession<S> {
    fn capabilities(&self) -> &Capabilities {
        self.internal.capabilities()
    }

    fn is_usable(&self) -> bool {
        self.internal.is_usable()
    }

    fn settings(&self) -> Option<&EffectiveSettings> {
        self.internal.settings()
    }

    fn last_warnings(&self) -> &[RpcError] {
        self.internal.last_warnings()
    }

    async fn read_config(
        &mut self,
        source: IdDatastore,
        filter: Option<&Filter>,
    ) -> Result<Vec<u8>, ConnectionError> {
        let t0 = Instant::now();
        let res = self.internal.read_config(source, filter).await;
        self.add_wait(t0);
        if let Ok(ref bytes) = res {
            self.max_read_size
                .fetch_max(bytes.len() as u64, Ordering::Relaxed);
        }
        res
    }

    async fn read_state(&mut self, filter: Option<&Filter>) -> Result<Vec<u8>, ConnectionError> {
        let t0 = Instant::now();
        let res = self.internal.read_state(filter).await;
        self.add_wait(t0);
        res
    }

    async fn obtain_schema(
        &mut self,
        identifier: &str,
        version: Option<&str>,
        format: &str,
    ) -> Result<String, ConnectionError> {
        let t0 = Instant::now();
        let res = self
            .internal
            .obtain_schema(identifier, version, format)
            .await;
        self.add_wait(t0);
        res
    }

    async fn edit(
        &mut self,
        target: IdDatastore,
        config: &[u8],
        options: &OptionsEdition,
    ) -> Result<(), ConnectionError> {
        let t0 = Instant::now();
        let res = self.internal.edit(target, config, options).await;
        self.add_wait(t0);
        res
    }

    async fn acquire_lock(&mut self, target: IdDatastore) -> Result<(), ConnectionError> {
        let t0 = Instant::now();
        let res = self.internal.acquire_lock(target).await;
        self.add_wait(t0);
        res
    }

    async fn unlock(&mut self, target: IdDatastore) -> Result<(), ConnectionError> {
        let t0 = Instant::now();
        let res = self.internal.unlock(target).await;
        self.add_wait(t0);
        res
    }

    async fn validate(&mut self, source: IdDatastore) -> Result<(), ConnectionError> {
        let t0 = Instant::now();
        let res = self.internal.validate(source).await;
        self.add_wait(t0);
        res
    }

    async fn validate_candidate(&mut self) -> Result<(), ConnectionError> {
        let t0 = Instant::now();
        let res = self.internal.validate_candidate().await;
        self.add_wait(t0);
        res
    }

    async fn confirmed_commit(
        &mut self,
        timeout: Duration,
        persist: Option<&str>,
    ) -> Result<(), ConnectionError> {
        let t0 = Instant::now();
        let res = self.internal.confirmed_commit(timeout, persist).await;
        self.add_wait(t0);
        res
    }

    async fn confirm_commit(&mut self, persist_id: Option<&str>) -> Result<(), ConnectionError> {
        let t0 = Instant::now();
        let res = self.internal.confirm_commit(persist_id).await;
        self.add_wait(t0);
        res
    }

    async fn cancel_commit(&mut self, persist_id: Option<&str>) -> Result<(), ConnectionError> {
        let t0 = Instant::now();
        let res = self.internal.cancel_commit(persist_id).await;
        self.add_wait(t0);
        res
    }

    async fn commit_confirmed_extended(
        &mut self,
        timeout: Duration,
        persist_id: &str,
        new_token: Option<&str>,
    ) -> Result<(), ConnectionError> {
        let t0 = Instant::now();
        let res = self
            .internal
            .commit_confirmed_extended(timeout, persist_id, new_token)
            .await;
        self.add_wait(t0);
        res
    }

    async fn abandon(&mut self) -> Result<(), ConnectionError> {
        let t0 = Instant::now();
        let res = self.internal.abandon().await;
        self.add_wait(t0);
        res
    }

    async fn close(self) -> Result<(), ConnectionError> {
        let t0 = Instant::now();
        let waiting_nanos = Arc::clone(&self.waiting_nanos);
        let res = self.internal.close().await;
        let dt = t0.elapsed();
        let ns = u64::try_from(dt.as_nanos()).unwrap_or(u64::MAX);
        waiting_nanos.fetch_add(ns, Ordering::Relaxed);
        res
    }
}

struct ExecutionDependencies<C: Connector> {
    connector: Arc<C>,
    store: Arc<Store>,
    context: Arc<dyn ContextSource>,
    timestamp: Timestamp,
}

fn read_device_store(
    store: &Store,
    id: &DeviceId,
) -> Result<Device, FleetError> {
    let bytes = store
        .read_record(id)
        .map_err(|e| {
            FleetError::Device(Box::new(DeviceError::Storage {
                device: id.clone(),
                source: e,
            }))
        })?
        .ok_or_else(|| {
            FleetError::Device(Box::new(DeviceError::UnknownDevice {
                id: id.clone(),
            }))
        })?;
    decode_record(id, &bytes).map_err(|e| FleetError::Device(Box::new(e)))
}

async fn execute_device<C: Connector>(
    dependency_list: ExecutionDependencies<C>,
    id: DeviceId,
    task: Task,
    setting: ResourceBudget,
    mut permitted: PermittedExecution,
) -> (DeviceReport, Option<SyncState>, u64) {
    let start = Instant::now();
    let waiting_nanos = Arc::new(AtomicU64::new(0));
    let max_read_size = Arc::new(AtomicU64::new(0));

    let outcome = match read_device_store(&dependency_list.store, &id) {
        Err(e) => Err(e),
        Ok(eq) => match Inventory::ssh_target(&eq) {
            Err(e) => Err(FleetError::Device(Box::new(e))),
            Ok(target) => {
                let t0_opening = Instant::now();
                let opening = tokio::time::timeout(
                    setting.operation_timeout,
                    dependency_list.connector.open(&target, None),
                )
                .await;
                let ns_opening =
                    u64::try_from(t0_opening.elapsed().as_nanos()).unwrap_or(u64::MAX);
                waiting_nanos.fetch_add(ns_opening, Ordering::Relaxed);

                match opening {
                    Err(_) => Err(FleetError::TaskTimeout {
                        device: id.clone(),
                        timeout: setting.operation_timeout,
                    }),
                    Ok(Err(e)) => Err(FleetError::Device(Box::new(
                        DeviceError::from_connection(id.clone(), e),
                    ))),
                    Ok(Ok(session_brute)) => {
                        permitted.mark_session_open();
                        let mut session_opt = Some(TimerSession {
                            internal: session_brute,
                            waiting_nanos: Arc::clone(&waiting_nanos),
                            max_read_size: Arc::clone(&max_read_size),
                        });

                        let op = tokio::time::timeout(setting.operation_timeout, async {
                            match task {
                                Task::VerifyDrifts => {
                                    let schema = dependency_list
                                        .context
                                        .schema(&eq)
                                        .map_err(|e| FleetError::Device(Box::new(e)))?;
                                    let settings = dependency_list
                                        .context
                                        .settings(&eq)
                                        .map_err(|e| FleetError::Device(Box::new(e)))?;
                                    let Some(session) = session_opt.as_mut() else {
                                        return Err(FleetError::Device(Box::new(
                                            DeviceError::from_connection(
                                                eq.id.clone(),
                                                ConnectionError::ClosedSession,
                                            ),
                                        )));
                                    };
                                    let report = crate::drifts::verify_drifts_on_session(
                                        session,
                                        &eq,
                                        Some(&settings),
                                        &schema,
                                        &dependency_list.store,
                                    )
                                    .await
                                    .map_err(|e| FleetError::Device(Box::new(e)))?;
                                    Ok((
                                        if report.in_phase() {
                                            DeviceResult::InPhase
                                        } else {
                                            DeviceResult::Drift
                                        },
                                        Some(report.state),
                                    ))
                                }
                                Task::SyncFrom => {
                                    let schema = dependency_list
                                        .context
                                        .schema(&eq)
                                        .map_err(|e| FleetError::Device(Box::new(e)))?;
                                    let settings = dependency_list
                                        .context
                                        .settings(&eq)
                                        .map_err(|e| FleetError::Device(Box::new(e)))?;
                                    let Some(session) = session_opt.as_mut() else {
                                        return Err(FleetError::Device(Box::new(
                                            DeviceError::from_connection(
                                                eq.id.clone(),
                                                ConnectionError::ClosedSession,
                                            ),
                                        )));
                                    };
                                    crate::sync::sync_on_session(
                                        session,
                                        &eq,
                                        Some(&settings),
                                        &schema,
                                        &dependency_list.store,
                                        "flotte",
                                        dependency_list.timestamp,
                                    )
                                    .await
                                    .map_err(|e| FleetError::Device(Box::new(e)))?;
                                    Ok((
                                        DeviceResult::Synced,
                                        Some(SyncState::InPhase),
                                    ))
                                }
                                Task::CustomValue(t) => {
                                    let mut adapter = SessionAdapter {
                                        session: &mut session_opt,
                                        id: eq.id.clone(),
                                    };
                                    let output = t
                                        .execute(&eq, &mut adapter)
                                        .await
                                        .map_err(|e| FleetError::Device(Box::new(e)))?;
                                    let res = match output.outcome {
                                        DeviceResult::Custom(s) => {
                                            DeviceResult::Custom(bound_text(&s))
                                        }
                                        x => x,
                                    };
                                    Ok((res, None))
                                }
                            }
                        })
                        .await;

                        let closing = if let Some(session) = session_opt.take() {
                            Some(
                                tokio::time::timeout(setting.operation_timeout, session.close())
                                    .await,
                            )
                        } else {
                            None
                        };
                        permitted.release_connection();

                        match op {
                            Err(_) => Err(FleetError::TaskTimeout {
                                device: id.clone(),
                                timeout: setting.operation_timeout,
                            }),
                            Ok(Err(e)) => Err(e),
                            Ok(Ok(v)) => match closing {
                                None | Some(Ok(Ok(()))) => Ok(v),
                                Some(Ok(Err(e))) => Err(FleetError::Device(Box::new(
                                    DeviceError::from_connection(id.clone(), e),
                                ))),
                                Some(Err(_)) => Err(FleetError::TaskTimeout {
                                    device: id.clone(),
                                    timeout: setting.operation_timeout,
                                }),
                            },
                        }
                    }
                }
            }
        },
    };

    drop(permitted);
    let (value, state) = match outcome {
        Ok((r, s)) => (Ok(r), s),
        Err(e) => (Err(e), None),
    };
    let duration = start.elapsed();
    let waiting = Duration::from_nanos(waiting_nanos.load(Ordering::Relaxed)).min(duration);
    let own = duration.saturating_sub(waiting);
    let report = DeviceReport {
        device: id,
        outcome: value,
        duration,
        own_tool_duration: own,
        device_wait_duration: waiting,
    };
    (report, state, max_read_size.load(Ordering::Relaxed))
}

struct SessionAdapter<'a, S: DeviceSession> {
    session: &'a mut Option<TimerSession<S>>,
    id: DeviceId,
}

impl<S: DeviceSession> SessionTask for SessionAdapter<'_, S> {
    fn read_config<'a>(
        &'a mut self,
        deadline: std::time::Instant,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, DeviceError>> + Send + 'a>> {
        Box::pin(async move {
            let Some(session) = self.session.as_mut() else {
                return Err(DeviceError::from_connection(
                    self.id.clone(),
                    ConnectionError::ClosedSession,
                ));
            };
            let now = Instant::now();
            if deadline <= now {
                return Err(DeviceError::from_connection(
                    self.id.clone(),
                    ConnectionError::TimeoutExceeded {
                        operation: "get-config".to_owned(),
                        duration: Duration::ZERO,
                    },
                ));
            }
            let remains = deadline.saturating_duration_since(now);
            match tokio::time::timeout(remains, session.read_config(IdDatastore::Running, None)).await
            {
                Ok(res) => res.map_err(|e| DeviceError::from_connection(self.id.clone(), e)),
                Err(_) => Err(DeviceError::from_connection(
                    self.id.clone(),
                    ConnectionError::TimeoutExceeded {
                        operation: "get-config".to_owned(),
                        duration: remains,
                    },
                )),
            }
        })
    }

    fn edit<'a>(
        &'a mut self,
        load: &'a [u8],
        deadline: std::time::Instant,
    ) -> Pin<Box<dyn Future<Output = Result<(), DeviceError>> + Send + 'a>> {
        Box::pin(async move {
            let Some(session) = self.session.as_mut() else {
                return Err(DeviceError::from_connection(
                    self.id.clone(),
                    ConnectionError::ClosedSession,
                ));
            };
            let now = Instant::now();
            if deadline <= now {
                return Err(DeviceError::from_connection(
                    self.id.clone(),
                    ConnectionError::TimeoutExceeded {
                        operation: "edit-config".to_owned(),
                        duration: Duration::ZERO,
                    },
                ));
            }
            let remains = deadline.saturating_duration_since(now);
            let options = OptionsEdition::default();
            match tokio::time::timeout(
                remains,
                session.edit(IdDatastore::Running, load, &options),
            )
            .await
            {
                Ok(res) => res.map_err(|e| DeviceError::from_connection(self.id.clone(), e)),
                Err(_) => Err(DeviceError::from_connection(
                    self.id.clone(),
                    ConnectionError::TimeoutExceeded {
                        operation: "edit-config".to_owned(),
                        duration: remains,
                    },
                )),
            }
        })
    }

    fn close<'a>(
        &'a mut self,
        deadline: std::time::Instant,
    ) -> Pin<Box<dyn Future<Output = Result<(), DeviceError>> + Send + 'a>> {
        Box::pin(async move {
            let Some(session) = self.session.take() else {
                return Ok(());
            };
            let now = Instant::now();
            if deadline <= now {
                return Err(DeviceError::from_connection(
                    self.id.clone(),
                    ConnectionError::TimeoutExceeded {
                        operation: "close-session".to_owned(),
                        duration: Duration::ZERO,
                    },
                ));
            }
            let remains = deadline.saturating_duration_since(now);
            match tokio::time::timeout(remains, session.close()).await {
                Ok(res) => res.map_err(|e| DeviceError::from_connection(self.id.clone(), e)),
                Err(_) => Err(DeviceError::from_connection(
                    self.id.clone(),
                    ConnectionError::TimeoutExceeded {
                        operation: "close-session".to_owned(),
                        duration: remains,
                    },
                )),
            }
        })
    }
}

/// Task manager over an inventory, with a shared budget.
pub struct Fleet<'m, C: Connector> {
    connector: Arc<C>,
    inventory: Arc<Inventory<'m>>,
    store: Arc<Store>,
    context: Arc<dyn ContextSource>,
    budget: Arc<Mutex<ResourceBudget>>,
    devices: Arc<Mutex<Vec<IndexEntry>>>,
    states: Arc<Mutex<HashMap<DeviceId, SyncState>>>,
    scheduler: Arc<Scheduler>,
}

impl<'m, C: Connector> Fleet<'m, C> {
    /// Builds the fleet without reading the inventory or opening any connection.
    pub fn new_value(
        connector: Arc<C>,
        inventory: Arc<Inventory<'m>>,
        store: Arc<Store>,
        context: Arc<dyn ContextSource>,
        budget: ResourceBudget,
    ) -> Fleet<'m, C> {
        Fleet {
            connector,
            inventory,
            store,
            context,
            budget: Arc::new(Mutex::new(budget)),
            devices: Arc::new(Mutex::new(Vec::new())),
            states: Arc::new(Mutex::new(HashMap::new())),
            scheduler: Arc::new(Scheduler::new()),
        }
    }

    /// Loads the inventory into memory at a fixed cost per device, without connection.
    pub async fn load_inventory(&self) -> Result<usize, FleetError> {
        let records = self.inventory.store().records().map_err(|e| {
            FleetError::Device(Box::new(DeviceError::InventoryStorage { source: e }))
        })?;
        if records.len() > FLEET_DEVICES_MAX {
            return Err(FleetError::InventoryTooBig {
                count: FLEET_DEVICES_MAX.saturating_add(1),
                maximum: FLEET_DEVICES_MAX,
            });
        }
        let mut list = Vec::with_capacity(records.len());
        for (id, bytes) in records {
            let _ =
                decode_record(&id, &bytes).map_err(|e| FleetError::Device(Box::new(e)))?;
            list.push(IndexEntry {
                id,
                estimated_bytes: 0,
            });
        }
        list.sort_by(|a, b| a.id.cmp(&b.id));
        let count = list.len();
        if let Ok(mut guard) = self.devices.lock() {
            *guard = list;
        }
        Ok(count)
    }

    /// Schedules a task and returns its result via the tracker or the receiver.
    pub async fn schedule(
        &self,
        task: Task,
        selection: DeviceSelection,
        receiver: Option<Arc<dyn ResultReceiver>>,
    ) -> Result<TaskTracking, FleetError>
    where
        C: 'static,
    {
        let budget = *self
            .budget
            .lock()
            .map_err(|_| FleetError::InvalidSettings)?;
        if budget.max_parallelism == 0
            || budget.max_connections == 0
            || budget.memory_max == 0
            || budget.operation_timeout.is_zero()
        {
            return Err(FleetError::FleetOccupied);
        }
        if Instant::now().checked_add(budget.operation_timeout).is_none() {
            return Err(FleetError::InvalidSettings);
        }
        let chosen = {
            let guard = self
                .devices
                .lock()
                .map_err(|_| FleetError::InvalidSettings)?;
            select(&guard, &selection, &self.states)?
        };
        let total =
            u64::try_from(chosen.len()).map_err(|_| FleetError::InvalidSettings)?;
        let (tx, rx) = tokio::sync::oneshot::channel();
        let progression = Arc::new(AtomicU64::new(0));
        let cancellation = Arc::new(AtomicBool::new(false));
        let tracked = TaskTracking {
            outcome: rx,
            progression: Arc::clone(&progression),
            total,
            cancellation: Arc::clone(&cancellation),
            change: self.scheduler.change.clone(),
        };

        if chosen.is_empty() {
            let timestamp = Timestamp(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
                    .unwrap_or_default(),
            );
            let report = AggregationStats::new().terminate(
                timestamp,
                Duration::ZERO,
                self.scheduler.peak_memory.load(Ordering::Relaxed),
            );
            let _ = tx.send(report);
            return Ok(tracked);
        }

        let batch_id = self.scheduler.record_batch()?;
        let connector = Arc::clone(&self.connector);
        let store = Arc::clone(&self.store);
        let context = Arc::clone(&self.context);
        let budgets = Arc::clone(&self.budget);
        let devices_index = Arc::clone(&self.devices);
        let states = Arc::clone(&self.states);
        let scheduler = Arc::clone(&self.scheduler);
        scheduler
            .planned_tasks
            .fetch_add(1, Ordering::SeqCst);
        let task_guard = ScheduledTaskGuard {
            scheduler: Arc::clone(&scheduler),
        };

        tokio::spawn(async move {
            let _task_guard = task_guard;
            let mut batch_guard = GuardBatch::new(Arc::clone(&scheduler), batch_id);
            let start = Instant::now();
            let timestamp = Timestamp(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
                    .unwrap_or_default(),
            );
            let mut aggregation = AggregationStats::new();
            let mut active_items = tokio::task::JoinSet::new();
            let count = chosen.len();
            let mut collector = EndCollector {
                states: &states,
                devices_index: &devices_index,
                aggregation: &mut aggregation,
                receiver: &receiver,
                progression: &progression,
            };

            for (index, entry) in chosen.into_iter().enumerate() {
                if cancellation.load(Ordering::SeqCst) {
                    batch_guard.remove();
                    break;
                }
                let is_last = index + 1 == count;
                loop {
                    tokio::select! {
                        biased;
                        terminee = active_items.join_next(), if !active_items.is_empty() => {
                            if let Some(Ok((report, state, read_size))) = terminee {
                                process_device_end(
                                    &report,
                                    state,
                                    read_size,
                                    &mut collector,
                                );
                            }
                        }
                        acquiert = acquire_permitted(
                            &scheduler,
                            &budgets,
                            &mut batch_guard,
                            is_last,
                            &entry.id,
                            entry.estimated_bytes,
                            &cancellation,
                        ) => {
                            match acquiert {
                                AcquirePermission::Permitted(permitted, setting) => {
                                    let task = task.clone();
                                    let dependency_list = ExecutionDependencies {
                                        connector: Arc::clone(&connector),
                                        store: Arc::clone(&store),
                                        context: Arc::clone(&context),
                                        timestamp,
                                    };
                                    let id = entry.id;
                                    active_items.spawn(async move {
                                        execute_device(dependency_list, id, task, setting, permitted).await
                                    });
                                }
                                AcquirePermission::ImmediateDenial(e) => {
                                    let report = DeviceReport {
                                        device: entry.id,
                                        outcome: Err(e),
                                        duration: Duration::ZERO,
                                        own_tool_duration: Duration::ZERO,
                                        device_wait_duration: Duration::ZERO,
                                    };
                                    process_device_end(
                                        &report,
                                        None,
                                        0,
                                        &mut collector,
                                    );
                                }
                                AcquirePermission::Cancelled => {}
                            }
                            break;
                        }
                    }
                }
                if cancellation.load(Ordering::SeqCst) {
                    batch_guard.remove();
                    break;
                }
            }

            batch_guard.remove();
            while let Some(res) = active_items.join_next().await {
                if let Ok((report, state, read_size)) = res {
                    process_device_end(&report, state, read_size, &mut collector);
                }
            }

            let report = aggregation.terminate(
                timestamp,
                start.elapsed(),
                scheduler.peak_memory.load(Ordering::Relaxed),
            );
            let _ = tx.send(report);
        });

        Ok(tracked)
    }

    /// Returns a snapshot of the counters and consumed budgets.
    pub fn state(&self) -> FleetState {
        let memory_counted = self
            .scheduler
            .state
            .lock()
            .map(|e| e.memory_reserved)
            .unwrap_or(0);
        FleetState {
            count: self.devices.lock().map(|e| e.len()).unwrap_or(0),
            open_connections: self
                .scheduler
                .open_connections
                .load(Ordering::Relaxed),
            tasks_in_progress: self.scheduler.planned_tasks.load(Ordering::Relaxed),
            memory_counted,
            counted_peak_memory: self.scheduler.peak_memory.load(Ordering::Relaxed),
        }
    }

    /// Replaces the budget and applies the new limits immediately.
    pub fn define_budget(&self, budget: ResourceBudget) {
        if let Ok(mut current) = self.budget.lock() {
            *current = budget;
        }
        self.scheduler.notify_change();
    }
}

struct EndCollector<'a> {
    states: &'a Mutex<HashMap<DeviceId, SyncState>>,
    devices_index: &'a Mutex<Vec<IndexEntry>>,
    aggregation: &'a mut AggregationStats,
    receiver: &'a Option<Arc<dyn ResultReceiver>>,
    progression: &'a AtomicU64,
}

fn process_device_end(
    report: &DeviceReport,
    state: Option<SyncState>,
    read_size: u64,
    collector: &mut EndCollector<'_>,
) {
    if let (Ok(mut e), Some(s)) = (collector.states.lock(), state) {
        e.insert(report.device.clone(), s);
    }
    if read_size > 0
        && let Ok(mut index) = collector.devices_index.lock()
        && let Ok(pos) = index.binary_search_by(|e| e.id.cmp(&report.device))
    {
        index[pos].estimated_bytes = index[pos].estimated_bytes.max(read_size);
    }
    collector.aggregation.add(report);
    if let Some(r) = collector.receiver {
        r.receive(report);
    }
    collector.progression.fetch_add(1, Ordering::Relaxed);
}

#[cfg(test)]
mod tests {
    use super::{
        AggregationStats, FLEET_DEVICES_MAX, INITIAL_READ_BYTES_ESTIMATE, IndexEntry,
        FleetError, SyncState, ExecutionDependencies, Scheduler, PermittedExecution, DeviceReport,
        DeviceResult, DeviceSelection, SessionTask, TaskOutput, DeviceTask,
        computation_reservation, execute_device, select, bound_text,
    };
    use crate::errors::DeviceError;
    use crate::fleet::{ResourceBudget, Fleet, ContextSource, Task};
    use crate::inventory::{Device, Inventory, CredentialsSource, encode_record};
    use nos_connect::errors::ConnectionError;
    use nos_connect::netconf_client::{
        Capabilities, ClientNetconf, Connector, Filter, ExchangeObserver, OptionsEdition,
        DeviceSession,
    };
    use nos_connect::netconf_transport::SshTarget;
    use nos_connect::profile::EffectiveSettings;
    use nos_data::tree::IdDatastore;
    use nos_store::engine::{DeviceChange, Timestamp, DeviceId, Store};
    use nos_yang::context::YangContext;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    struct UnusedConnector;
    impl Connector for UnusedConnector {
        type Session = ClientNetconf;

        async fn open(
            &self,
            _target: &nos_connect::netconf_transport::SshTarget,
            _observer: Option<Arc<dyn nos_connect::netconf_client::ExchangeObserver>>,
        ) -> Result<Self::Session, ConnectionError> {
            Err(ConnectionError::ClosedSession)
        }
    }

    struct UnusedContext;
    impl ContextSource for UnusedContext {
        fn settings(&self, eq: &Device) -> Result<EffectiveSettings, DeviceError> {
            Err(DeviceError::UnknownCapabilities {
                device: eq.id.clone(),
            })
        }

        fn schema(&self, eq: &Device) -> Result<Arc<YangContext>, DeviceError> {
            Err(DeviceError::UnknownCapabilities {
                device: eq.id.clone(),
            })
        }
    }

    struct TestDoubleSession {
        capabilities: Capabilities,
        load: Vec<u8>,
        read_timeout: Duration,
        close_error: bool,
    }

    impl DeviceSession for TestDoubleSession {
        fn capabilities(&self) -> &Capabilities {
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
            _filter: Option<&Filter>,
        ) -> Result<Vec<u8>, ConnectionError> {
            if !self.read_timeout.is_zero() {
                tokio::time::sleep(self.read_timeout).await;
            }
            Ok(self.load.clone())
        }

        async fn read_state(
            &mut self,
            _filter: Option<&Filter>,
        ) -> Result<Vec<u8>, ConnectionError> {
            Err(ConnectionError::ClosedSession)
        }

        async fn obtain_schema(
            &mut self,
            _identifier: &str,
            _version: Option<&str>,
            _format: &str,
        ) -> Result<String, ConnectionError> {
            Err(ConnectionError::ClosedSession)
        }

        async fn edit(
            &mut self,
            _target: IdDatastore,
            _config: &[u8],
            _options: &OptionsEdition,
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

        async fn abandon(&mut self) -> Result<(), ConnectionError> {
            Ok(())
        }

        async fn close(self) -> Result<(), ConnectionError> {
            if self.close_error {
                Err(ConnectionError::ClosedSession)
            } else {
                Ok(())
            }
        }
    }

    struct TestDoubleConnectorTest {
        load: Vec<u8>,
        read_timeout: Duration,
        close_error: bool,
        log_order: Arc<Mutex<Vec<String>>>,
        active_set: AtomicUsize,
        max_active: AtomicUsize,
    }

    impl TestDoubleConnectorTest {
        fn new(load: Vec<u8>, read_timeout: Duration) -> Self {
            Self {
                load,
                read_timeout,
                close_error: false,
                log_order: Arc::new(Mutex::new(Vec::new())),
                active_set: AtomicUsize::new(0),
                max_active: AtomicUsize::new(0),
            }
        }
    }

    impl Connector for TestDoubleConnectorTest {
        type Session = TestDoubleSession;

        async fn open(
            &self,
            target: &SshTarget,
            _observer: Option<Arc<dyn ExchangeObserver>>,
        ) -> Result<Self::Session, ConnectionError> {
            let n = self.active_set.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_active.fetch_max(n, Ordering::SeqCst);
            if let Ok(mut j) = self.log_order.lock() {
                j.push(target.host.clone());
            }
            self.active_set.fetch_sub(1, Ordering::SeqCst);
            Ok(TestDoubleSession {
                capabilities: Capabilities::default(),
                load: self.load.clone(),
                read_timeout: self.read_timeout,
                close_error: self.close_error,
            })
        }
    }

    struct TaskCalculationWithoutNetwork {
        marker: &'static str,
        computation: Duration,
        close_session: bool,
    }

    impl DeviceTask for TaskCalculationWithoutNetwork {
        fn execute<'a>(
            &'a self,
            _dev: &'a Device,
            session: &'a mut dyn SessionTask,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<TaskOutput, DeviceError>> + Send + 'a,
            >,
        > {
            Box::pin(async move {
                if !self.computation.is_zero() {
                    tokio::time::sleep(self.computation).await;
                }
                if self.close_session {
                    session
                        .close(Instant::now() + Duration::from_secs(1))
                        .await?;
                }
                Ok(TaskOutput {
                    outcome: DeviceResult::Custom(self.marker.to_owned()),
                    difference: None,
                })
            })
        }
    }

    struct NetworkReadTask;

    impl DeviceTask for NetworkReadTask {
        fn execute<'a>(
            &'a self,
            _dev: &'a Device,
            session: &'a mut dyn SessionTask,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<TaskOutput, DeviceError>> + Send + 'a,
            >,
        > {
            Box::pin(async move {
                let _ = session
                    .read_config(Instant::now() + Duration::from_secs(5))
                    .await?;
                Ok(TaskOutput {
                    outcome: DeviceResult::InPhase,
                    difference: None,
                })
            })
        }
    }

    fn create_store_with_devices(n: usize, host_prefix: &str) -> Arc<Store> {
        let store = Arc::new(Store::in_memory().expect("magasin en mémoire"));
        let mut tx = store.writing().expect("transaction");
        for i in 1..=n {
            let name = format!("eq{i:04}");
            let host = format!("{host_prefix}-{i}");
            let eq = Device::new(
                &name,
                &host,
                "p",
                CredentialsSource::Environment {
                    user: "PATH".to_owned(),
                    password: "PATH".to_owned(),
                },
                "empreinte",
            )
            .expect("équipement valide");
            tx.add(DeviceChange::Record {
                device: eq.id.clone(),
                record: Some(encode_record(&eq)),
            })
            .expect("ajout fiche");
        }
        tx.validate("test".to_owned(), "init".to_owned(), Timestamp(1))
            .expect("validation");
        store
    }

    #[test]
    fn initial_reservation_is_bounded_and_verified() {
        assert_eq!(INITIAL_READ_BYTES_ESTIMATE, 1_048_576);
        assert_eq!(FLEET_DEVICES_MAX, 100_000);
        assert_eq!(computation_reservation(0).ok(), Some(1_048_576));
        assert_eq!(computation_reservation(100_000).ok(), Some(1_048_576));
        assert_eq!(computation_reservation(2_000_000).ok(), Some(8_000_000));
        assert!(matches!(
            computation_reservation(u64::MAX),
            Err(FleetError::InvalidSettings)
        ));
        assert!(std::mem::size_of::<IndexEntry>() <= 120);
    }

    #[test]
    fn histogram_returns_ordered_percentiles() {
        let mut stats = AggregationStats::new();
        stats.bins[10] = 1;
        stats.bins[12] = 1;
        stats.in_phase = 2;
        let p50 = stats.percentile(50);
        let p99 = stats.percentile(99);
        assert!(p50 <= p99);
        assert_eq!(p50, Duration::from_nanos(1 << 10));
        assert_eq!(p99, Duration::from_nanos(1 << 12));
    }

    #[test]
    fn aggregation_detects_duration_overflow() {
        let id = DeviceId::new("r1").expect("id valide");
        let mut stats = AggregationStats::new();
        stats.add(&DeviceReport {
            device: id.clone(),
            outcome: Ok(DeviceResult::InPhase),
            duration: Duration::MAX,
            own_tool_duration: Duration::ZERO,
            device_wait_duration: Duration::ZERO,
        });
        stats.add(&DeviceReport {
            device: id,
            outcome: Ok(DeviceResult::InPhase),
            duration: Duration::from_secs(1),
            own_tool_duration: Duration::ZERO,
            device_wait_duration: Duration::ZERO,
        });
        assert!(matches!(
            stats.terminate(Timestamp(1), Duration::from_secs(1), 0),
            Err(FleetError::InvalidSettings)
        ));
    }

    #[test]
    fn selection_by_prefix_list_state_and_limits() {
        let id = DeviceId::new("r1").expect("id valide");
        let devices = vec![IndexEntry {
            id: id.clone(),
            estimated_bytes: 0,
        }];
        let states = std::sync::Mutex::new(std::collections::HashMap::new());
        assert!(matches!(
            select(&devices, &DeviceSelection::Prefix("r".to_owned()), &states),
            Ok(v) if v.len() == 1
        ));
        assert!(matches!(
            select(&devices, &DeviceSelection::Prefix(String::new()), &states),
            Ok(v) if v.len() == 1
        ));
        let unknown = DeviceId::new("absent").expect("id");
        assert!(matches!(
            select(
                &devices,
                &DeviceSelection::List(vec![unknown.clone(), unknown]),
                &states
            ),
            Err(FleetError::InvalidSelection { .. })
        ));
        assert!(matches!(
            select(
                &devices,
                &DeviceSelection::Prefix("x".repeat(65)),
                &states
            ),
            Err(FleetError::InvalidSelection { .. })
        ));
        let list_too_large = vec![id.clone(); FLEET_DEVICES_MAX + 1];
        assert!(matches!(
            select(
                &devices,
                &DeviceSelection::List(list_too_large),
                &states
            ),
            Err(FleetError::InvalidSelection { .. })
        ));
        assert!(matches!(
            select(&devices, &DeviceSelection::List(vec![id]), &states),
            Ok(v) if v.len() == 1
        ));
        let absent2 = DeviceId::new("absent2").expect("id");
        assert!(matches!(
            select(
                &devices,
                &DeviceSelection::List(vec![absent2]),
                &states
            ),
            Err(FleetError::InvalidSelection { .. })
        ));
        assert!(matches!(
            select(
                &devices,
                &DeviceSelection::State(SyncState::NeverSynced),
                &states
            ),
            Ok(v) if v.len() == 1
        ));
    }

    #[test]
    fn aggregation_counts_success_and_failure_and_bounds_text() {
        let id = DeviceId::new("r1").expect("id");
        let mut stats = AggregationStats::new();
        stats.add(&DeviceReport {
            device: id.clone(),
            outcome: Ok(DeviceResult::Drift),
            duration: Duration::from_millis(2),
            own_tool_duration: Duration::from_millis(1),
            device_wait_duration: Duration::from_millis(1),
        });
        stats.add(&DeviceReport {
            device: id.clone(),
            outcome: Err(FleetError::Device(Box::new(
                DeviceError::UnknownDevice { id },
            ))),
            duration: Duration::from_millis(4),
            own_tool_duration: Duration::ZERO,
            device_wait_duration: Duration::from_millis(4),
        });
        let report = stats
            .terminate(Timestamp(1), Duration::from_millis(4), 8)
            .expect("rapport");
        assert_eq!(report.out_of_phase, 1);
        assert_eq!(report.failures, 1);
        assert_eq!(report.first_failures.len(), 1);
        assert_eq!(report.tool_overhead_rate, 1.0 / 6.0);
        assert_eq!(report.counted_peak_memory, 8);
        assert_eq!(bound_text(&"a".repeat(300)).len(), 256);
        let empty = AggregationStats::new();
        assert_eq!(empty.percentile(50), Duration::ZERO);
    }

    #[test]
    fn debug_results_and_reports_not_reveal_details() {
        assert_eq!(format!("{:?}", DeviceResult::InPhase), "EnPhase");
        assert_eq!(format!("{:?}", DeviceResult::Drift), "Ecart");
        assert_eq!(
            format!("{:?}", DeviceResult::Synced),
            "Synchronise"
        );
        assert!(
            !format!(
                "{:?}",
                DeviceResult::Custom("secret".to_owned())
            )
            .contains("secret")
        );
        let output = TaskOutput {
            outcome: DeviceResult::InPhase,
            difference: None,
        };
        assert!(format!("{output:?}").contains("resultat"));
        let id = DeviceId::new("r1").expect("id");
        let report = DeviceReport {
            device: id,
            outcome: Ok(DeviceResult::InPhase),
            duration: Duration::ZERO,
            own_tool_duration: Duration::ZERO,
            device_wait_duration: Duration::ZERO,
        };
        assert!(format!("{report:?}").contains("[résultat]"));
    }

    #[tokio::test]
    async fn fleet_empty_loads_and_terminates_without_session() {
        let store = Arc::new(Store::in_memory().expect("magasin"));
        let inventory = Arc::new(Inventory::on(&store));
        let fleet = Fleet::new_value(
            Arc::new(UnusedConnector),
            Arc::clone(&inventory),
            Arc::clone(&store),
            Arc::new(UnusedContext),
            ResourceBudget::default(),
        );
        assert!(matches!(fleet.load_inventory().await, Ok(0)));
        let tracked = fleet
            .schedule(
                Task::VerifyDrifts,
                DeviceSelection::List(Vec::new()),
                None,
            )
            .await
            .expect("suivi");
        let report = tracked.wait().await.expect("rapport");
        assert_eq!(report.total, 0);
        assert_eq!(fleet.state().count, 0);
    }

    #[tokio::test]
    async fn device_without_credentials_is_reported_without_opening() {
        let device = Device::new(
            "r1",
            "127.0.0.1",
            "p",
            CredentialsSource::Environment {
                user: "NOS_WP813_ABSENT_U".to_owned(),
                password: "NOS_WP813_ABSENT_P".to_owned(),
            },
            "empreinte",
        )
        .expect("eq");
        let store = Arc::new(Store::in_memory().expect("magasin"));
        let mut tx = store.writing().expect("tx");
        tx.add(DeviceChange::Record {
            device: device.id.clone(),
            record: Some(encode_record(&device)),
        })
        .expect("ajout");
        tx.validate("test".to_owned(), "init".to_owned(), Timestamp(1))
            .expect("valider");

        let dependency_list = ExecutionDependencies {
            connector: Arc::new(UnusedConnector),
            store: Arc::clone(&store),
            context: Arc::new(UnusedContext),
            timestamp: Timestamp(1),
        };
        let scheduler = Arc::new(Scheduler::new());
        let permitted = PermittedExecution {
            scheduler: Arc::clone(&scheduler),
            reservation: 4_194_304,
            connection_reserved: true,
            session_open: false,
        };
        let (report, _, _) = execute_device(
            dependency_list,
            device.id.clone(),
            Task::VerifyDrifts,
            ResourceBudget::default(),
            permitted,
        )
        .await;
        assert!(matches!(report.outcome, Err(FleetError::Device(_))));
        assert_eq!(scheduler.open_connections.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn overhead_rate_distinguishes_network_wait_and_tool_calculation() {
        let store = create_store_with_devices(2, "taux");
        let inventory = Arc::new(Inventory::on(&store));

        let network_connection = Arc::new(TestDoubleConnectorTest::new(
            Vec::new(),
            Duration::from_millis(40),
        ));
        let fleet_network = Fleet::new_value(
            network_connection,
            Arc::clone(&inventory),
            Arc::clone(&store),
            Arc::new(UnusedContext),
            ResourceBudget::default(),
        );
        assert_eq!(fleet_network.load_inventory().await.ok(), Some(2));
        let r_network = fleet_network
            .schedule(
                Task::CustomValue(Arc::new(NetworkReadTask)),
                DeviceSelection::AllItems,
                None,
            )
            .await
            .expect("planifier")
            .wait()
            .await
            .expect("rapport");
        assert!(r_network.tool_overhead_rate < 0.25);

        let conn_cpu = Arc::new(TestDoubleConnectorTest::new(Vec::new(), Duration::ZERO));
        let fleet_cpu = Fleet::new_value(
            conn_cpu,
            inventory,
            Arc::clone(&store),
            Arc::new(UnusedContext),
            ResourceBudget::default(),
        );
        assert_eq!(fleet_cpu.load_inventory().await.ok(), Some(2));
        let r_cpu = fleet_cpu
            .schedule(
                Task::CustomValue(Arc::new(TaskCalculationWithoutNetwork {
                    marker: "ok",
                    computation: Duration::from_millis(25),
                    close_session: true,
                })),
                DeviceSelection::AllItems,
                None,
            )
            .await
            .expect("planifier")
            .wait()
            .await
            .expect("rapport");
        assert!(r_cpu.tool_overhead_rate > 0.50);
        assert_eq!(r_cpu.in_phase, 2);
    }

    #[tokio::test]
    async fn scheduler_respects_fifo_and_dynamic_budget() {
        let store = create_store_with_devices(12, "fifo");
        let inventory = Arc::new(Inventory::on(&store));
        let connector = Arc::new(TestDoubleConnectorTest::new(
            Vec::new(),
            Duration::from_millis(10),
        ));
        let fleet = Fleet::new_value(
            Arc::clone(&connector),
            inventory,
            Arc::clone(&store),
            Arc::new(UnusedContext),
            ResourceBudget {
                max_parallelism: 2,
                max_connections: 2,
                ..ResourceBudget::default()
            },
        );
        assert_eq!(fleet.load_inventory().await.ok(), Some(12));

        let t1 = fleet
            .schedule(
                Task::CustomValue(Arc::new(NetworkReadTask)),
                DeviceSelection::Prefix("eq000".to_owned()),
                None,
            )
            .await
            .expect("lot 1");
        let t2 = fleet
            .schedule(
                Task::CustomValue(Arc::new(NetworkReadTask)),
                DeviceSelection::List(vec![
                    DeviceId::new("eq0010").expect("id"),
                    DeviceId::new("eq0011").expect("id"),
                    DeviceId::new("eq0012").expect("id"),
                ]),
                None,
            )
            .await
            .expect("lot 2");

        let (r1, r2) = tokio::join!(t1.wait(), t2.wait());
        assert!(r1.is_ok() && r2.is_ok());
        assert!(connector.max_active.load(Ordering::SeqCst) <= 2);

        let order = connector.log_order.lock().expect("journal");
        assert_eq!(order.len(), 12);
        let last_batch1 = order
            .iter()
            .rposition(|h| {
                let n: usize = h
                    .strip_prefix("fifo-")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
                n <= 9
            })
            .expect("lot1");
        let first_batch2 = order
            .iter()
            .position(|h| {
                let n: usize = h
                    .strip_prefix("fifo-")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
                n >= 10
            })
            .expect("lot2");
        assert!(last_batch1 < first_batch2);
        assert_eq!(fleet.state().tasks_in_progress, 0);
        assert_eq!(fleet.state().open_connections, 0);
        assert_eq!(fleet.state().memory_counted, 0);
    }

    #[tokio::test]
    async fn reading_greater_than_next_budget_gives_budget_exceeded() {
        let store = create_store_with_devices(2, "mem");
        let inventory = Arc::new(Inventory::on(&store));
        let big_load = vec![b'x'; 2_500_000];
        let connector = Arc::new(TestDoubleConnectorTest::new(
            big_load,
            Duration::ZERO,
        ));
        let fleet = Fleet::new_value(
            connector,
            inventory,
            Arc::clone(&store),
            Arc::new(UnusedContext),
            ResourceBudget {
                memory_max: 12_000_000,
                ..ResourceBudget::default()
            },
        );
        assert_eq!(fleet.load_inventory().await.ok(), Some(2));
        let r1 = fleet
            .schedule(
                Task::CustomValue(Arc::new(NetworkReadTask)),
                DeviceSelection::AllItems,
                None,
            )
            .await
            .expect("planifier 1")
            .wait()
            .await
            .expect("rapport 1");
        assert_eq!(r1.in_phase, 2);

        fleet.define_budget(ResourceBudget {
            memory_max: 8_000_000,
            ..ResourceBudget::default()
        });
        let r2 = fleet
            .schedule(
                Task::CustomValue(Arc::new(NetworkReadTask)),
                DeviceSelection::AllItems,
                None,
            )
            .await
            .expect("planifier 2")
            .wait()
            .await
            .expect("rapport 2");
        assert_eq!(r2.failures, 2);
    }

    #[tokio::test]
    async fn session_close_error_is_reported_as_failure() {
        let store = create_store_with_devices(1, "ferm");
        let inventory = Arc::new(Inventory::on(&store));
        let mut connector = TestDoubleConnectorTest::new(Vec::new(), Duration::ZERO);
        connector.close_error = true;
        let fleet = Fleet::new_value(
            Arc::new(connector),
            inventory,
            Arc::clone(&store),
            Arc::new(UnusedContext),
            ResourceBudget::default(),
        );
        assert_eq!(fleet.load_inventory().await.ok(), Some(1));
        let report = fleet
            .schedule(
                Task::CustomValue(Arc::new(TaskCalculationWithoutNetwork {
                    marker: "ok",
                    computation: Duration::ZERO,
                    close_session: false,
                })),
                DeviceSelection::AllItems,
                None,
            )
            .await
            .expect("planifier")
            .wait()
            .await
            .expect("rapport");
        assert_eq!(report.failures, 1);
        assert_eq!(report.in_phase, 0);
    }

    struct ValidContextTest {
        schema: Arc<YangContext>,
        settings: EffectiveSettings,
    }

    impl ValidContextTest {
        fn new() -> Self {
            let yang = r#"module m { yang-version 1.1; namespace "urn:m"; prefix m; container conf { leaf nom { type string; } } }"#;
            let builder = nos_yang::context::ContextBuilder::new()
                .add_module_text(yang, nos_yang::context::FormatSource::Yang)
                .expect("yang");
            let schema = Arc::new(builder.compile().expect("schema"));
            let settings = EffectiveSettings {
                target: IdDatastore::Running,
                acquire_lock: false,
                validate: false,
                deletion: nos_data::merge::Deletion::Delete,
                default_operation: nos_data::merge::DefaultOperation::Merge,
                defaults_mode: nos_data::defaults::DefaultMode::Explicit,
                read_filters: vec!["<conf xmlns=\"urn:m\"/>".to_owned()],
            };
            Self { schema, settings }
        }
    }

    impl ContextSource for ValidContextTest {
        fn settings(&self, _dev: &Device) -> Result<EffectiveSettings, DeviceError> {
            Ok(self.settings.clone())
        }

        fn schema(&self, _dev: &Device) -> Result<Arc<YangContext>, DeviceError> {
            Ok(Arc::clone(&self.schema))
        }
    }

    struct MutableTestConnector {
        load: Arc<Mutex<Vec<u8>>>,
    }

    impl Connector for MutableTestConnector {
        type Session = TestDoubleSession;

        async fn open(
            &self,
            _target: &SshTarget,
            _observer: Option<Arc<dyn ExchangeObserver>>,
        ) -> Result<Self::Session, ConnectionError> {
            let bytes = self.load.lock().expect("charge").clone();
            Ok(TestDoubleSession {
                capabilities: Capabilities::default(),
                load: bytes,
                read_timeout: Duration::ZERO,
                close_error: false,
            })
        }
    }

    struct TaskEditionAndDeadlines {
        closed_applied: Arc<AtomicUsize>,
    }

    impl DeviceTask for TaskEditionAndDeadlines {
        fn execute<'a>(
            &'a self,
            _device: &'a Device,
            session: &'a mut dyn SessionTask,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<TaskOutput, DeviceError>> + Send + 'a,
            >,
        > {
            Box::pin(async move {
                let password = Instant::now() - Duration::from_secs(1);
                assert!(session.read_config(password).await.is_err());
                assert!(session.edit(b"<conf/>", password).await.is_err());

                let future = Instant::now() + Duration::from_secs(5);
                session.edit(b"<conf/>", future).await?;
                session.close(future).await?;
                assert!(session.read_config(future).await.is_err());
                assert!(session.edit(b"<conf/>", future).await.is_err());
                session.close(future).await?;
                self.closed_applied.fetch_add(1, Ordering::SeqCst);
                Ok(TaskOutput {
                    outcome: DeviceResult::Custom("x".repeat(300)),
                    difference: None,
                })
            })
        }
    }

    #[tokio::test]
    async fn sync_then_verify_drifts_and_selection_by_state() {
        let store = create_store_with_devices(2, "sync");
        let inventory = Arc::new(Inventory::on(&store));
        let load = Arc::new(Mutex::new(
            b"<conf xmlns=\"urn:m\"><nom>routeur</nom></conf>".to_vec(),
        ));
        let fleet = Fleet::new_value(
            Arc::new(MutableTestConnector {
                load: Arc::clone(&load),
            }),
            inventory,
            Arc::clone(&store),
            Arc::new(ValidContextTest::new()),
            ResourceBudget::default(),
        );
        assert_eq!(fleet.load_inventory().await.ok(), Some(2));

        let r_sync = fleet
            .schedule(
                Task::SyncFrom,
                DeviceSelection::Prefix("eq0001".to_owned()),
                None,
            )
            .await
            .expect("sync")
            .wait()
            .await
            .expect("rapport sync");
        assert_eq!(r_sync.synchronized, 1);
        assert_eq!(r_sync.failures, 0);

        let r_ok = fleet
            .schedule(
                Task::VerifyDrifts,
                DeviceSelection::State(SyncState::InPhase),
                None,
            )
            .await
            .expect("verif 1")
            .wait()
            .await
            .expect("rapport verif 1");
        assert_eq!(r_ok.total, 1);
        assert_eq!(r_ok.in_phase, 1);

        *load.lock().expect("charge") =
            b"<conf xmlns=\"urn:m\"><nom>modifie</nom></conf>".to_vec();
        let r_drift = fleet
            .schedule(
                Task::VerifyDrifts,
                DeviceSelection::State(SyncState::InPhase),
                None,
            )
            .await
            .expect("verif 2")
            .wait()
            .await
            .expect("rapport verif 2");
        assert_eq!(r_drift.out_of_phase, 1);
        assert_eq!(r_drift.in_phase, 0);

        let r_state_drift = fleet
            .schedule(
                Task::VerifyDrifts,
                DeviceSelection::State(SyncState::Drift),
                None,
            )
            .await
            .expect("verif 3")
            .wait()
            .await
            .expect("rapport verif 3");
        assert_eq!(r_state_drift.total, 1);
        assert_eq!(r_state_drift.out_of_phase, 1);
    }

    #[tokio::test]
    async fn adapter_session_edits_deadlines_then_cancel_stopped() {
        let store = create_store_with_devices(4, "adapt");
        let inventory = Arc::new(Inventory::on(&store));
        let fleet = Fleet::new_value(
            Arc::new(TestDoubleConnectorTest::new(Vec::new(), Duration::ZERO)),
            inventory,
            Arc::clone(&store),
            Arc::new(UnusedContext),
            ResourceBudget::default(),
        );
        assert_eq!(fleet.load_inventory().await.ok(), Some(4));
        let calls = Arc::new(AtomicUsize::new(0));
        let tracked = fleet
            .schedule(
                Task::CustomValue(Arc::new(TaskEditionAndDeadlines {
                    closed_applied: Arc::clone(&calls),
                })),
                DeviceSelection::AllItems,
                None,
            )
            .await
            .expect("planifier");
        assert_eq!(tracked.progression().1, 4);
        let report = tracked.wait().await.expect("rapport");
        assert_eq!(calls.load(Ordering::SeqCst), 4);
        assert_eq!(report.total, 4);

        let fleet_slow = Fleet::new_value(
            Arc::new(TestDoubleConnectorTest::new(
                Vec::new(),
                Duration::from_millis(250),
            )),
            Arc::new(Inventory::on(&store)),
            Arc::clone(&store),
            Arc::new(UnusedContext),
            ResourceBudget {
                max_parallelism: 1,
                max_connections: 1,
                operation_timeout: Duration::from_millis(30),
                ..ResourceBudget::default()
            },
        );
        assert_eq!(fleet_slow.load_inventory().await.ok(), Some(4));
        let tracked_slow = fleet_slow
            .schedule(
                Task::CustomValue(Arc::new(NetworkReadTask)),
                DeviceSelection::AllItems,
                None,
            )
            .await
            .expect("planifier lent");
        tokio::time::sleep(Duration::from_millis(5)).await;
        tracked_slow.cancel();
        let report_cancelled = tracked_slow.wait().await.expect("rapport annule");
        assert!(report_cancelled.total <= 4);
        assert_eq!(fleet_slow.state().open_connections, 0);
    }

    #[tokio::test]
    async fn session_timer_relays_all_methods_and_absent_record_failed() {
        let waiting = Arc::new(AtomicU64::new(0));
        let size = Arc::new(AtomicU64::new(0));
        let mut timer = super::TimerSession {
            internal: TestDoubleSession {
                capabilities: Capabilities::default(),
                load: b"<c/>".to_vec(),
                read_timeout: Duration::ZERO,
                close_error: false,
            },
            waiting_nanos: Arc::clone(&waiting),
            max_read_size: Arc::clone(&size),
        };
        let _ = timer.capabilities();
        assert!(timer.is_usable());
        assert!(timer.settings().is_none());
        assert!(timer.read_state(None).await.is_err());
        assert!(timer.obtain_schema("m", None, "yang").await.is_err());
        assert!(
            timer
                .edit(IdDatastore::Running, b"<c/>", &OptionsEdition::default())
                .await
                .is_ok()
        );
        assert!(timer.acquire_lock(IdDatastore::Candidate).await.is_ok());
        assert!(timer.unlock(IdDatastore::Candidate).await.is_ok());
        assert!(timer.validate(IdDatastore::Candidate).await.is_ok());
        assert!(timer.validate_candidate().await.is_ok());
        assert!(
            timer
                .confirmed_commit(Duration::from_secs(5), Some("p"))
                .await
                .is_err()
        );
        assert!(timer.confirm_commit(Some("p")).await.is_err());
        assert!(timer.cancel_commit(Some("p")).await.is_err());
        assert!(
            timer
                .commit_confirmed_extended(Duration::from_secs(5), "p", None)
                .await
                .is_err()
        );
        assert!(timer.abandon().await.is_ok());
        assert!(timer.close().await.is_ok());

        let mut session_expired = Some(super::TimerSession {
            internal: TestDoubleSession {
                capabilities: Capabilities::default(),
                load: Vec::new(),
                read_timeout: Duration::ZERO,
                close_error: false,
            },
            waiting_nanos: Arc::new(AtomicU64::new(0)),
            max_read_size: Arc::new(AtomicU64::new(0)),
        });
        let id_exp = DeviceId::new("exp").expect("id");
        let mut adapt = super::SessionAdapter {
            session: &mut session_expired,
            id: id_exp,
        };
        let password = Instant::now() - Duration::from_secs(1);
        assert!(adapt.close(password).await.is_err());
        assert!(session_expired.is_none());

        let store = Arc::new(Store::in_memory().expect("mag"));
        let dependency_list = ExecutionDependencies {
            connector: Arc::new(UnusedConnector),
            store,
            context: Arc::new(UnusedContext),
            timestamp: Timestamp(1),
        };
        let scheduler = Arc::new(Scheduler::new());
        let permitted = PermittedExecution {
            scheduler,
            reservation: 1_048_576,
            connection_reserved: true,
            session_open: false,
        };
        let id = DeviceId::new("absent").expect("id");
        let (report, _, _) = execute_device(
            dependency_list,
            id,
            Task::VerifyDrifts,
            ResourceBudget::default(),
            permitted,
        )
        .await;
        assert!(matches!(report.outcome, Err(FleetError::Device(_))));
    }
}
