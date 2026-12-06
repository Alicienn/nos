//! Adapter notification hub, live-status (`GetState`), and modeled YANG actions (`Action`).

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use nos_data::codec_json::{
    JsonDecodingContext, JsonDecodingOptions, decoder_json, decoder_notification_json,
    decoder_operation_json,
};
use nos_data::codec_xml::Unknowns;
use nos_data::path::DataPath;
use nos_data::tree::DataTree;
use nos_data::validation::Scope;
use nos_devices::alarms::AlarmSeverity;
use nos_store::engine::DeviceId;
use nos_yang::context::YangContext;
use nos_yang::schema::{NodeKind, NodeSchema};
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio_stream::StreamExt;

use crate::backend::{
    AdapterBackend, AdapterNotification, Capabilities, NotificationKind, NotificationSeverity,
};
use crate::errors::AdapterError;
use crate::protocol::{
    MAX_ERROR_MESSAGE_BYTES, MAX_MESSAGE_BYTES, MAX_NOTIFICATION_PAYLOAD_BYTES, MAX_PATH_BYTES,
    sanitize_text,
};

/// Sink receiving device alarms translated from `NotificationKind::Alarm`.
pub trait AlarmSink: Send + Sync {
    /// Records or updates an alarm emitted by an adapter device.
    fn raise_alarm(
        &self,
        device: &DeviceId,
        severity: AlarmSeverity,
        source_text: &str,
        payload_json: &str,
    );
}

/// Sink receiving validated non-alarm event notifications (`NotificationKind::Event` / `State`).
pub trait EventSink: Send + Sync {
    /// Emits a validated event notification payload for `device`.
    fn emit_event(&self, device: &DeviceId, kind: &str, payload_json: &str);

    /// Emits a validated notification with its per-device stream sequence.
    fn emit_notification(&self, device: &DeviceId, _sequence: u64, kind: &str, payload_json: &str) {
        self.emit_event(device, kind, payload_json);
    }
}

/// Callback invoked (debounced) when an adapter reports `ConfigChange` or loses stream continuity.
pub trait ResyncSink: Send + Sync {
    /// Requests an out-of-band resynchronization check for `device`.
    fn request_resync(&self, device: &DeviceId);
}

/// Configuration for [`NotificationHub`].
///
/// ```
/// use nos_adapter::events::HubConfig;
///
/// let cfg = HubConfig::default();
/// assert_eq!(cfg.queue_capacity, 1024);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HubConfig {
    /// Bounded queue capacity per stream before dropping oldest events and requesting resync.
    pub queue_capacity: usize,
    /// Maximum accepted notifications per second per device.
    pub max_rate_per_device: u32,
    /// Debounce window coalescing repeated `ConfigChange` triggers for the same device.
    pub resync_debounce: Duration,
    /// Initial stream reconnect backoff.
    pub reconnect_initial: Duration,
    /// Maximum stream reconnect backoff.
    pub reconnect_max: Duration,
}

impl Default for HubConfig {
    fn default() -> Self {
        Self {
            queue_capacity: 1024,
            max_rate_per_device: 100,
            resync_debounce: Duration::from_millis(500),
            reconnect_initial: Duration::from_secs(1),
            reconnect_max: Duration::from_secs(60),
        }
    }
}

/// Status snapshot for one attached notification stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamStatus {
    /// Adapter stream identifier.
    pub adapter: String,
    /// Whether the stream is currently connected.
    pub active: bool,
    /// Total valid notifications processed.
    pub received: u64,
    /// Notifications dropped due to queue overflow, rate limiting, unknown device, or invalid payload.
    pub dropped: u64,
    /// Total resynchronization callbacks requested.
    pub resync_requests: u64,
}

/// Aggregated status across all streams managed by [`NotificationHub`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HubStatusReport {
    /// Per-stream counters sorted by adapter name.
    pub streams: Vec<StreamStatus>,
}

/// Translates an adapter [`NotificationSeverity`] into `nos_devices::alarms::AlarmSeverity`.
///
/// ```
/// use nos_adapter::backend::NotificationSeverity;
/// use nos_adapter::events::map_alarm_severity;
/// use nos_devices::alarms::AlarmSeverity;
///
/// assert_eq!(map_alarm_severity(NotificationSeverity::Critical), AlarmSeverity::Critical);
/// ```
pub fn map_alarm_severity(severity: NotificationSeverity) -> AlarmSeverity {
    match severity {
        NotificationSeverity::Indeterminate => AlarmSeverity::Indeterminate,
        NotificationSeverity::Warning => AlarmSeverity::Warning,
        NotificationSeverity::Minor => AlarmSeverity::Minor,
        NotificationSeverity::Major => AlarmSeverity::Major,
        NotificationSeverity::Critical => AlarmSeverity::Critical,
        NotificationSeverity::Cleared => AlarmSeverity::Erased,
    }
}

/// Computes stream reconnection backoff without overflow.
///
/// ```
/// use std::time::Duration;
/// use nos_adapter::events::stream_reconnect_delay;
///
/// let d = stream_reconnect_delay(2, Duration::from_millis(100), Duration::from_secs(1));
/// assert_eq!(d, Duration::from_millis(400));
/// ```
pub fn stream_reconnect_delay(attempt: u32, initial: Duration, max_delay: Duration) -> Duration {
    let factor = 1u32.checked_shl(attempt).unwrap_or(u32::MAX);
    initial
        .checked_mul(factor)
        .unwrap_or(max_delay)
        .min(max_delay)
}

/// Longest device name written to a log line.
const MAX_LOGGED_NAME_BYTES: usize = 64;
/// Most distinct unknown device names remembered per stream (bounds memory and log volume).
const MAX_WARNED_DEVICES: usize = 1024;
/// Length of the rate-limit window.
const RATE_WINDOW: Duration = Duration::from_secs(1);

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Counters and state of one stream, shared between its tasks and the hub.
struct Shared {
    active: AtomicBool,
    received: AtomicU64,
    dropped: AtomicU64,
    resync_requests: AtomicU64,
}

impl Shared {
    fn new() -> Self {
        Self {
            active: AtomicBool::new(false),
            received: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            resync_requests: AtomicU64::new(0),
        }
    }

    fn count_dropped(&self) {
        self.dropped.fetch_add(1, Ordering::Relaxed);
    }
}

/// A validated notification waiting for delivery to the sinks.
struct Queued {
    device: DeviceId,
    sequence: u64,
    kind: NotificationKind,
    severity: NotificationSeverity,
    payload: String,
    text: String,
}

/// Everything the two tasks of a stream share.
struct StreamContext {
    adapter: String,
    config: HubConfig,
    alarm_sink: Arc<dyn AlarmSink>,
    event_sink: Arc<dyn EventSink>,
    resync_sink: Arc<dyn ResyncSink>,
    shared: Arc<Shared>,
    queue: Mutex<VecDeque<Queued>>,
    wake: Notify,
    last_resync: Mutex<HashMap<String, Instant>>,
}

impl StreamContext {
    /// Calls the resync callback unless one was made for `device` within the debounce window.
    fn request_resync(&self, device: &DeviceId) {
        {
            let mut last = locked(&self.last_resync);
            let now = Instant::now();
            if let Some(previous) = last.get(device.as_str())
                && now.duration_since(*previous) < self.config.resync_debounce
            {
                return;
            }
            last.insert(device.as_str().to_owned(), now);
        }
        self.shared.resync_requests.fetch_add(1, Ordering::Relaxed);
        self.resync_sink.request_resync(device);
    }

    /// Adds a notification to the bounded queue; the oldest one is dropped when it is full.
    fn enqueue(&self, item: Queued) {
        let mut overflowed = None;
        {
            let mut queue = locked(&self.queue);
            if queue.len() >= self.config.queue_capacity.max(1) {
                overflowed = queue.pop_front();
            }
            queue.push_back(item);
        }
        self.wake.notify_one();
        if let Some(old) = overflowed {
            self.shared.count_dropped();
            self.request_resync(&old.device);
        }
    }

    fn deliver(&self, item: Queued) {
        self.shared.received.fetch_add(1, Ordering::Relaxed);
        match item.kind {
            NotificationKind::Alarm => {
                let text = sanitize_text(&item.text, MAX_ERROR_MESSAGE_BYTES, false);
                self.alarm_sink.raise_alarm(
                    &item.device,
                    map_alarm_severity(item.severity),
                    &text,
                    &item.payload,
                );
            }
            NotificationKind::Event => {
                self.event_sink.emit_notification(
                    &item.device,
                    item.sequence,
                    "event",
                    &item.payload,
                );
            }
            NotificationKind::State => {
                self.event_sink.emit_notification(
                    &item.device,
                    item.sequence,
                    "state",
                    &item.payload,
                );
            }
            NotificationKind::ConfigChange => self.request_resync(&item.device),
        }
    }

    fn resync_all(&self, known: &HashMap<String, DeviceId>) {
        let mut devices: Vec<&DeviceId> = known.values().collect();
        devices.sort_by(|a, b| a.as_str().cmp(b.as_str()));
        for device in devices {
            self.request_resync(device);
        }
    }
}

/// Per-stream filtering state, owned by the reading task.
#[derive(Default)]
struct Filter {
    last_sequence: HashMap<String, u64>,
    windows: HashMap<String, (Instant, u32)>,
    warned: HashSet<String>,
}

impl Filter {
    /// `true` if `device` may send one more notification in the current window.
    fn within_rate(&mut self, device: &str, max: u32) -> bool {
        let now = Instant::now();
        let window = self.windows.entry(device.to_owned()).or_insert((now, 0));
        if now.duration_since(window.0) >= RATE_WINDOW {
            *window = (now, 0);
        }
        if window.1 >= max {
            return false;
        }
        window.1 = window.1.saturating_add(1);
        true
    }
}

fn payload_options() -> JsonDecodingOptions {
    JsonDecodingOptions {
        scope: Scope::All,
        unknown_fields: Unknowns::Reject,
        max_size: MAX_NOTIFICATION_PAYLOAD_BYTES,
        ..JsonDecodingOptions::default()
    }
}

/// Checks a notification and queues it. Everything refused is counted in `dropped`.
fn handle_notification(
    ctx: &StreamContext,
    known: &HashMap<String, DeviceId>,
    schema: &Arc<YangContext>,
    filter: &mut Filter,
    notification: AdapterNotification,
) {
    let Some(device) = known.get(&notification.device) else {
        ctx.shared.count_dropped();
        if filter.warned.len() < MAX_WARNED_DEVICES
            && filter.warned.insert(notification.device.clone())
        {
            tracing::warn!(
                adapter = %ctx.adapter,
                device = %sanitize_text(&notification.device, MAX_LOGGED_NAME_BYTES, false),
                "notification for an unknown device ignored"
            );
        }
        return;
    };
    let seen = filter.last_sequence.get(device.as_str()).copied();
    if seen.is_some_and(|last| notification.sequence <= last) {
        ctx.shared.count_dropped();
        return;
    }
    if seen.is_some_and(|last| notification.sequence > last.saturating_add(1)) {
        tracing::warn!(
            adapter = %ctx.adapter,
            device = %sanitize_text(device.as_str(), MAX_LOGGED_NAME_BYTES, false),
            previous_sequence = seen.unwrap_or(0),
            received_sequence = notification.sequence,
            "notification sequence gap detected; requesting device resynchronization"
        );
        ctx.request_resync(device);
    }
    filter
        .last_sequence
        .insert(device.as_str().to_owned(), notification.sequence);
    if !filter.within_rate(device.as_str(), ctx.config.max_rate_per_device) {
        ctx.shared.count_dropped();
        ctx.request_resync(device);
        return;
    }
    let needs_payload = match notification.kind {
        NotificationKind::ConfigChange => false,
        NotificationKind::Alarm => !notification.payload_json.is_empty(),
        NotificationKind::Event | NotificationKind::State => true,
    };
    if needs_payload {
        // A payload is a data document, or the body of a YANG `notification` of the model
        // (the way NSO forwards the notifications of a device), checked against its definition.
        let accepted = notification.payload_json.len() <= MAX_NOTIFICATION_PAYLOAD_BYTES
            && (decoder_json(
                schema,
                notification.payload_json.as_bytes(),
                &JsonDecodingContext::Data,
                &payload_options(),
            )
            .is_ok()
                || decoder_notification_json(
                    schema,
                    notification.payload_json.as_bytes(),
                    &payload_options(),
                )
                .is_ok());
        if !accepted {
            ctx.shared.count_dropped();
            tracing::debug!(adapter = %ctx.adapter, "notification payload refused");
            return;
        }
    }
    ctx.enqueue(Queued {
        device: device.clone(),
        sequence: notification.sequence,
        kind: notification.kind,
        severity: notification.severity,
        payload: notification.payload_json,
        text: notification.native_text,
    });
}

/// Reads the stream of one adapter, reconnecting with a growing delay when it is lost.
async fn read_stream(
    ctx: Arc<StreamContext>,
    backend: Arc<dyn AdapterBackend>,
    known: HashMap<String, DeviceId>,
    schema: Arc<YangContext>,
) {
    let mut names: Vec<String> = known.keys().cloned().collect();
    names.sort();
    let mut attempt: u32 = 0;
    let mut reconnecting = false;
    loop {
        match backend.notifications(&names).await {
            Ok(mut stream) => {
                ctx.shared.active.store(true, Ordering::Relaxed);
                if reconnecting {
                    ctx.resync_all(&known);
                }
                let mut filter = Filter::default();
                while let Some(item) = stream.next().await {
                    match item {
                        Ok(notification) => {
                            attempt = 0;
                            handle_notification(&ctx, &known, &schema, &mut filter, notification);
                        }
                        Err(error) => {
                            tracing::warn!(adapter = %ctx.adapter, %error, "notification stream failed");
                            break;
                        }
                    }
                }
                drop(stream);
                ctx.shared.active.store(false, Ordering::Relaxed);
                ctx.resync_all(&known);
            }
            Err(error) => {
                ctx.shared.active.store(false, Ordering::Relaxed);
                tracing::warn!(adapter = %ctx.adapter, %error, "cannot open the notification stream");
            }
        }
        reconnecting = true;
        let delay = stream_reconnect_delay(
            attempt,
            ctx.config.reconnect_initial,
            ctx.config.reconnect_max,
        );
        attempt = attempt.saturating_add(1);
        tokio::time::sleep(delay).await;
    }
}

/// Hands the queued notifications to the sinks, one at a time.
async fn deliver_queue(ctx: Arc<StreamContext>) {
    loop {
        let next = locked(&ctx.queue).pop_front();
        match next {
            Some(item) => ctx.deliver(item),
            None => ctx.wake.notified().await,
        }
    }
}

struct StreamEntry {
    shared: Arc<Shared>,
    reader: JoinHandle<()>,
    delivery: JoinHandle<()>,
}

impl Drop for StreamEntry {
    fn drop(&mut self) {
        self.reader.abort();
        self.delivery.abort();
    }
}

/// Manages bounded `Notifications` streams across adapters with deduplication, rate limiting, and resync triggers.
pub struct NotificationHub {
    config: HubConfig,
    alarm_sink: Arc<dyn AlarmSink>,
    event_sink: Arc<dyn EventSink>,
    resync_sink: Arc<dyn ResyncSink>,
    streams: Mutex<BTreeMap<String, StreamEntry>>,
}

impl NotificationHub {
    /// Creates a new [`NotificationHub`] with the given configuration.
    pub fn new(
        config: HubConfig,
        alarm_sink: Arc<dyn AlarmSink>,
        event_sink: Arc<dyn EventSink>,
        resync_sink: Arc<dyn ResyncSink>,
    ) -> Self {
        Self {
            config,
            alarm_sink,
            event_sink,
            resync_sink,
            streams: Mutex::new(BTreeMap::new()),
        }
    }

    /// Attaches an adapter stream for the specified `known_devices` and `schema`.
    ///
    /// The stream is read by a task of its own and delivered to the sinks by another one. An
    /// adapter that does not declare the `notifications` capability is refused.
    pub async fn attach(
        &self,
        adapter_name: &str,
        backend: Arc<dyn AdapterBackend>,
        known_devices: Vec<DeviceId>,
        schema: Arc<YangContext>,
    ) -> Result<(), AdapterError> {
        let capabilities = backend.describe().await?;
        if !capabilities.notifications {
            return Err(AdapterError::NotSupported {
                operation: "notifications".to_owned(),
            });
        }
        self.detach(adapter_name).await;
        let known: HashMap<String, DeviceId> = known_devices
            .into_iter()
            .map(|device| (device.as_str().to_owned(), device))
            .collect();
        let shared = Arc::new(Shared::new());
        let ctx = Arc::new(StreamContext {
            adapter: adapter_name.to_owned(),
            config: self.config.clone(),
            alarm_sink: Arc::clone(&self.alarm_sink),
            event_sink: Arc::clone(&self.event_sink),
            resync_sink: Arc::clone(&self.resync_sink),
            shared: Arc::clone(&shared),
            queue: Mutex::new(VecDeque::new()),
            wake: Notify::new(),
            last_resync: Mutex::new(HashMap::new()),
        });
        let reader = tokio::spawn(read_stream(Arc::clone(&ctx), backend, known, schema));
        let delivery = tokio::spawn(deliver_queue(ctx));
        locked(&self.streams).insert(
            adapter_name.to_owned(),
            StreamEntry {
                shared,
                reader,
                delivery,
            },
        );
        Ok(())
    }

    /// Detaches and stops the background stream task for `adapter_name`.
    pub async fn detach(&self, adapter_name: &str) {
        let entry = locked(&self.streams).remove(adapter_name);
        if let Some(mut entry) = entry {
            entry.reader.abort();
            entry.delivery.abort();
            // Wait until the reading task is gone, so the stream is dropped when this returns.
            let _ = (&mut entry.reader).await;
        }
    }

    /// Returns per-stream status and counters.
    pub fn status(&self) -> HubStatusReport {
        let streams = locked(&self.streams)
            .iter()
            .map(|(name, entry)| StreamStatus {
                adapter: name.clone(),
                active: entry.shared.active.load(Ordering::Relaxed),
                received: entry.shared.received.load(Ordering::Relaxed),
                dropped: entry.shared.dropped.load(Ordering::Relaxed),
                resync_requests: entry.shared.resync_requests.load(Ordering::Relaxed),
            })
            .collect();
        HubStatusReport { streams }
    }
}

/// Builds the schema path (no predicates) of a data path, to look the node up in the schema.
fn schema_path_of(path: &DataPath) -> String {
    let mut out = String::new();
    let mut previous: Option<&str> = None;
    for step in path.steps() {
        out.push('/');
        let module = step.module.as_deref();
        if let Some(module) = module {
            if previous != Some(module) {
                out.push_str(module);
                out.push(':');
            }
            previous = Some(module);
        }
        out.push_str(&step.name);
    }
    out
}

/// Finds the schema node designated by `text` (list keys are not required).
fn schema_node<'c>(
    schema: &'c YangContext,
    device: &DeviceId,
    text: &str,
) -> Result<(DataPath, NodeSchema<'c>), AdapterError> {
    let refused = |message: &str| AdapterError::Validation {
        device: device.as_str().to_owned(),
        message: message.to_owned(),
    };
    if text.len() > MAX_PATH_BYTES {
        return Err(AdapterError::LimitExceeded {
            limit: "path".to_owned(),
            value: text.len(),
            maximum: MAX_PATH_BYTES,
        });
    }
    let path = DataPath::parse(text).map_err(|_| refused("the path is not valid"))?;
    let node = schema
        .node(&schema_path_of(&path))
        .map_err(|_| refused("the path is not in the model of the adapter"))?;
    Ok((path, node))
}

fn check_size(limit: &str, value: usize) -> Result<(), AdapterError> {
    if value > MAX_MESSAGE_BYTES {
        return Err(AdapterError::LimitExceeded {
            limit: limit.to_owned(),
            value,
            maximum: MAX_MESSAGE_BYTES,
        });
    }
    Ok(())
}

fn operation_options() -> JsonDecodingOptions {
    JsonDecodingOptions {
        scope: Scope::All,
        unknown_fields: Unknowns::Reject,
        max_size: MAX_MESSAGE_BYTES,
        ..JsonDecodingOptions::default()
    }
}

/// Retrieves live operational (`config false`) state nodes for `paths` validated against `schema`.
///
/// Rejects configuration paths (`config true`) before calling the adapter, and a reply that is
/// outside the model or carries configuration nodes.
pub async fn live_status(
    backend: &dyn AdapterBackend,
    device: &DeviceId,
    schema: &Arc<YangContext>,
    paths: &[String],
) -> Result<DataTree, AdapterError> {
    for text in paths {
        let (_, node) = schema_node(schema, device, text)?;
        if node.is_config() {
            return Err(AdapterError::Validation {
                device: device.as_str().to_owned(),
                message: "the path designates configuration, not state".to_owned(),
            });
        }
    }
    let reply = backend.get_state(device.as_str(), paths).await?;
    check_size("state reply", reply.len())?;
    let tree = decoder_json(
        schema,
        reply.as_bytes(),
        &JsonDecodingContext::Data,
        &operation_options(),
    )
    .map_err(|_| AdapterError::InvalidData {
        reason: "the state reply does not conform to the model".to_owned(),
    })?;
    for (_, view) in tree.browse() {
        let node = view.schema();
        let carries_value = matches!(node.kind(), NodeKind::Leaf | NodeKind::LeavesList);
        if carries_value && node.is_config() && !node.is_key() {
            return Err(AdapterError::InvalidData {
                reason: "the state reply carries configuration nodes".to_owned(),
            });
        }
    }
    Ok(tree)
}

/// Executes a YANG-modeled `Action` on `device`, validating `path`, `input_json`, and `output_json`
/// against `schema`.
pub async fn run_action(
    backend: &dyn AdapterBackend,
    capabilities: &Capabilities,
    device: &DeviceId,
    schema: &Arc<YangContext>,
    path: &str,
    input_json: &str,
) -> Result<String, AdapterError> {
    if !capabilities.actions {
        return Err(AdapterError::NotSupported {
            operation: "action".to_owned(),
        });
    }
    let (data_path, node) = schema_node(schema, device, path)?;
    if node.kind() != NodeKind::Action {
        return Err(AdapterError::Validation {
            device: device.as_str().to_owned(),
            message: "the path does not designate an action".to_owned(),
        });
    }
    check_size("action input", input_json.len())?;
    let options = operation_options();
    decoder_operation_json(
        schema,
        input_json.as_bytes(),
        &JsonDecodingContext::OperationEntry(data_path.clone()),
        &options,
    )
    .map_err(|_| AdapterError::Validation {
        device: device.as_str().to_owned(),
        message: "the action input does not conform to the model".to_owned(),
    })?;
    let output = backend.action(device.as_str(), path, input_json).await?;
    check_size("action output", output.len())?;
    decoder_operation_json(
        schema,
        output.as_bytes(),
        &JsonDecodingContext::OperationOutput(data_path),
        &options,
    )
    .map_err(|_| AdapterError::InvalidData {
        reason: "the action output does not conform to the model".to_owned(),
    })?;
    Ok(output)
}

#[cfg(test)]
mod south_audit_tests {
    use super::*;
    use crate::backend::NotificationSeverity;
    use nos_yang::context::{ContextBuilder, FormatSource};

    struct NoopAlarm;
    impl AlarmSink for NoopAlarm {
        fn raise_alarm(&self, _: &DeviceId, _: AlarmSeverity, _: &str, _: &str) {}
    }

    struct NoopEvent;
    impl EventSink for NoopEvent {
        fn emit_event(&self, _: &DeviceId, _: &str, _: &str) {}
    }

    struct RecordResync(Arc<Mutex<Vec<DeviceId>>>);
    impl ResyncSink for RecordResync {
        fn request_resync(&self, device: &DeviceId) {
            if let Ok(mut g) = self.0.lock() {
                g.push(device.clone());
            }
        }
    }

    #[test]
    fn south12_sequence_gap_triggers_resync_request() {
        let yang = r#"module m { yang-version 1.1; namespace "urn:m"; prefix m; container top { leaf a { type string; } } }"#;
        let b_res = ContextBuilder::new().add_module_text(yang, FormatSource::Yang);
        assert!(b_res.is_ok());
        let Ok(builder) = b_res else {
            return;
        };
        let c_res = builder.compile();
        assert!(c_res.is_ok());
        let Ok(compiled) = c_res else {
            return;
        };
        let schema = Arc::new(compiled);

        let resynced = Arc::new(Mutex::new(Vec::<DeviceId>::new()));
        let cfg = HubConfig {
            resync_debounce: Duration::ZERO,
            ..HubConfig::default()
        };
        let ctx = StreamContext {
            adapter: "test-adapter".to_owned(),
            config: cfg,
            alarm_sink: Arc::new(NoopAlarm),
            event_sink: Arc::new(NoopEvent),
            resync_sink: Arc::new(RecordResync(Arc::clone(&resynced))),
            shared: Arc::new(Shared::new()),
            queue: Mutex::new(VecDeque::new()),
            wake: Notify::new(),
            last_resync: Mutex::new(HashMap::new()),
        };
        let dev_res = DeviceId::new("r1");
        assert!(dev_res.is_ok());
        let Ok(dev) = dev_res else {
            return;
        };
        let mut known = HashMap::new();
        known.insert("r1".to_owned(), dev.clone());
        let mut filter = Filter::default();

        // First notification (seq 1): initializes last_sequence without resync.
        handle_notification(
            &ctx,
            &known,
            &schema,
            &mut filter,
            AdapterNotification {
                device: "r1".to_owned(),
                sequence: 1,
                time_ms: 100,
                kind: NotificationKind::Alarm,
                severity: NotificationSeverity::Indeterminate,
                payload_json: String::new(),
                native_text: String::new(),
            },
        );
        assert_eq!(resynced.lock().map(|g| g.len()).unwrap_or(99), 0);

        // Consecutive notification (seq 2): no gap -> no resync.
        handle_notification(
            &ctx,
            &known,
            &schema,
            &mut filter,
            AdapterNotification {
                device: "r1".to_owned(),
                sequence: 2,
                time_ms: 101,
                kind: NotificationKind::Alarm,
                severity: NotificationSeverity::Indeterminate,
                payload_json: String::new(),
                native_text: String::new(),
            },
        );
        assert_eq!(resynced.lock().map(|g| g.len()).unwrap_or(99), 0);

        // Gap notification (seq 5 > 2 + 1): must request resync for `r1`!
        handle_notification(
            &ctx,
            &known,
            &schema,
            &mut filter,
            AdapterNotification {
                device: "r1".to_owned(),
                sequence: 5,
                time_ms: 102,
                kind: NotificationKind::Alarm,
                severity: NotificationSeverity::Indeterminate,
                payload_json: String::new(),
                native_text: String::new(),
            },
        );
        let calls = resynced.lock().map(|g| g.clone()).unwrap_or_default();
        assert_eq!(calls, vec![dev]);
    }
}
