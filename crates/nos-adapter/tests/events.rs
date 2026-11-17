//! Locked tests of WP1110T: how the notifications, the live state and the actions of an adapter
//! reach NOS (`nos_adapter::events`: `NotificationHub`, `live_status`, `run_action`).
//!
//! The adapter is a scripted in-process backend (`AdapterBackend`) fed by the tests: it lets a test
//! send exactly the notifications it wants (duplicates, floods, broken payloads), close or fail the
//! stream, and record the calls received. The hub reports to recording sinks.
//!
//! Conventions chosen by these tests (the contract leaves them open, see the report):
//! - the payload of an `EVENT`, `STATE` or `ALARM` notification is an RFC 7951 document valid for
//!   the test model (`link-state` container); anything else is refused and counted as dropped;
//! - `EventSink::emit_event` receives the kind as `"event"` or `"state"`;
//! - the alarm text given to `AlarmSink` is the sanitized native text, at most
//!   `MAX_ERROR_MESSAGE_BYTES` bytes;
//! - an action input is `{"<module>:input": {...}}` and its output `{"<module>:output": {...}}`;
//! - a refused call returns `Validation`, `InvalidData`, `ProtocolViolation` or `LimitExceeded`.
//!
//! Device names are random per run. Waits are on events (a sink call, a counter, a closed channel)
//! with a wide guard delay, never on a fixed pause or a duration threshold.

use std::collections::VecDeque;
use std::error::Error;
use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use nos_adapter::backend::{
    AdapterBackend, AdapterNotification, BackendFuture, Capabilities, Change, CommitOutcome,
    ConnectionTarget, FingerprintKind, FingerprintValue, NotificationKind, NotificationSeverity,
    NotificationStream, PingOutcome, PreparedPlan, RollbackStrategy,
};
use nos_adapter::credentials::Credentials;
use nos_adapter::errors::{AdapterEffect, AdapterError};
use nos_adapter::events::{
    AlarmSink, EventSink, HubConfig, HubStatusReport, NotificationHub, ResyncSink, live_status,
    map_alarm_severity, run_action, stream_reconnect_delay,
};
use nos_adapter::protocol::{MAX_ERROR_MESSAGE_BYTES, MAX_NOTIFICATION_PAYLOAD_BYTES};
use nos_data::codec_json::{JsonEncodingOptions, encoder_json};
use nos_data::validation::Scope;
use nos_devices::alarms::AlarmSeverity;
use nos_store::engine::DeviceId;
use nos_yang::context::{ContextBuilder, FormatSource, YangContext};
use serde_json::{Value, json};
use tokio::sync::{mpsc, watch};
use tokio_stream::StreamExt;
use tokio_stream::wrappers::ReceiverStream;
use tracing_subscriber::layer::SubscriberExt;

type R<T = ()> = Result<T, Box<dyn Error>>;

/// Wide guard delay: only reached when the awaited event never happens.
const GUARD: Duration = Duration::from_secs(30);

const MODULE: &str = "nos-events-test";

/// Test model: a configuration container with a state subtree and an action, plus a
/// `config false` container used as the payload of events.
const MODEL: &str = r#"
module nos-events-test {
  yang-version 1.1;
  namespace "urn:nos:test:events";
  prefix net;

  container system {
    leaf hostname { type string; }
    container state {
      config false;
      leaf uptime { type uint32; }
      leaf load { type uint8; }
    }
    action reboot {
      input { leaf delay { type uint8; } }
      output { leaf status { type string; } }
    }
  }

  container link-state {
    config false;
    leaf ifname { type string; }
    leaf up { type boolean; }
  }
}
"#;

// ------------------------------------------------------------------ small helpers

fn random_hex(n: usize) -> R<String> {
    use std::io::Read;
    let mut buf = vec![0u8; n];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut buf)?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

fn locked<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

async fn guard<T>(future: impl Future<Output = T>) -> R<T> {
    tokio::time::timeout(GUARD, future)
        .await
        .map_err(|_| "guard delay elapsed: the awaited event never happened".into())
}

fn schema() -> R<Arc<YangContext>> {
    let context = ContextBuilder::new()
        .add_module_text(MODEL, FormatSource::Yang)?
        .compile()?;
    Ok(Arc::new(context))
}

fn path(tail: &str) -> String {
    format!("/{MODULE}:{tail}")
}

/// Refusals expected for a call that must not reach the device.
fn is_refusal(error: &AdapterError) -> bool {
    matches!(
        error,
        AdapterError::Validation { .. }
            | AdapterError::InvalidData { .. }
            | AdapterError::ProtocolViolation { .. }
            | AdapterError::LimitExceeded { .. }
    )
}

/// Waits until a counter published through a `watch` channel reaches `target`.
async fn wait_count(counter: &watch::Sender<usize>, target: usize) -> R {
    let mut rx = counter.subscribe();
    guard(rx.wait_for(|n| *n >= target)).await??;
    Ok(())
}

// ------------------------------------------------------------------ log capture

#[derive(Clone, Default)]
struct LogBuf(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogBuf {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        locked(&self.0).extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogBuf {
    type Writer = LogBuf;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

impl LogBuf {
    fn text(&self) -> String {
        String::from_utf8_lossy(&locked(&self.0)).into_owned()
    }
}

// ------------------------------------------------------------------ scripted adapter backend

type Item = Result<AdapterNotification, AdapterError>;

enum Plan {
    Open(mpsc::Receiver<Item>),
    Fail(AdapterError),
}

/// Feeding side of one notification stream.
struct Feed(mpsc::Sender<Item>);

impl Feed {
    async fn push(&self, notification: AdapterNotification) -> R {
        self.0
            .send(Ok(notification))
            .await
            .map_err(|e| e.to_string())?;
        Ok(())
    }
}

fn caps(notifications: bool, state_data: bool, actions: bool) -> Capabilities {
    Capabilities {
        protocol_version: 1,
        adapter_name: "scripted".to_owned(),
        adapter_version: "0.0.1".to_owned(),
        atomic_commit: false,
        rollback: RollbackStrategy::None,
        fingerprint: FingerprintKind::None,
        fingerprint_cheap: false,
        notifications,
        state_data,
        actions,
        needs_full_config: false,
        max_changes_per_prepare: 100,
        native_plan_language: "none".to_owned(),
        settings_schema_json: "{}".to_owned(),
    }
}

struct Scripted {
    caps: Capabilities,
    plans: Mutex<VecDeque<Plan>>,
    /// Number of `notifications` calls so far.
    opened: watch::Sender<usize>,
    /// Number of stream items taken out of the streams by the hub so far.
    consumed: Arc<watch::Sender<usize>>,
    states: Mutex<VecDeque<Result<String, AdapterError>>>,
    actions: Mutex<VecDeque<Result<String, AdapterError>>>,
    state_calls: Mutex<Vec<(String, Vec<String>)>>,
    action_calls: Mutex<Vec<(String, String, String)>>,
    open_calls: AtomicUsize,
}

impl Scripted {
    fn new(caps: Capabilities) -> Arc<Self> {
        Arc::new(Self {
            caps,
            plans: Mutex::new(VecDeque::new()),
            opened: watch::channel(0).0,
            consumed: Arc::new(watch::channel(0).0),
            states: Mutex::new(VecDeque::new()),
            actions: Mutex::new(VecDeque::new()),
            state_calls: Mutex::new(Vec::new()),
            action_calls: Mutex::new(Vec::new()),
            open_calls: AtomicUsize::new(0),
        })
    }

    /// Queues a stream for the next `notifications` call and returns its feeding side.
    fn feed(&self) -> Feed {
        let (tx, rx) = mpsc::channel(4096);
        locked(&self.plans).push_back(Plan::Open(rx));
        Feed(tx)
    }

    /// Queues a failure for the next `notifications` call.
    fn fail_next_open(&self, error: AdapterError) {
        locked(&self.plans).push_back(Plan::Fail(error));
    }

    fn reply_state(&self, reply: Result<String, AdapterError>) {
        locked(&self.states).push_back(reply);
    }

    fn reply_action(&self, reply: Result<String, AdapterError>) {
        locked(&self.actions).push_back(reply);
    }

    fn state_call_count(&self) -> usize {
        locked(&self.state_calls).len()
    }

    fn action_call_count(&self) -> usize {
        locked(&self.action_calls).len()
    }

    fn open_call_count(&self) -> usize {
        self.open_calls.load(Ordering::SeqCst)
    }
}

fn unsupported<T: Send + 'static>(
    operation: &str,
) -> BackendFuture<'static, Result<T, AdapterError>> {
    let error = AdapterError::NotSupported {
        operation: operation.to_owned(),
    };
    Box::pin(async move { Err(error) })
}

impl AdapterBackend for Scripted {
    fn describe(&self) -> BackendFuture<'_, Result<Capabilities, AdapterError>> {
        let caps = self.caps.clone();
        Box::pin(async move { Ok(caps) })
    }

    fn connect<'a>(
        &'a self,
        _target: &'a ConnectionTarget,
        _credentials: &'a Credentials,
    ) -> BackendFuture<'a, Result<(), AdapterError>> {
        unsupported("connect")
    }

    fn disconnect<'a>(&'a self, _device: &'a str) -> BackendFuture<'a, Result<(), AdapterError>> {
        unsupported("disconnect")
    }

    fn get_config<'a>(
        &'a self,
        _device: &'a str,
        _filter: &'a [String],
    ) -> BackendFuture<'a, Result<String, AdapterError>> {
        unsupported("get_config")
    }

    fn get_state<'a>(
        &'a self,
        device: &'a str,
        paths: &'a [String],
    ) -> BackendFuture<'a, Result<String, AdapterError>> {
        locked(&self.state_calls).push((device.to_owned(), paths.to_vec()));
        let reply = locked(&self.states).pop_front().unwrap_or_else(|| {
            Err(AdapterError::NotSupported {
                operation: "no scripted state reply".to_owned(),
            })
        });
        Box::pin(async move { reply })
    }

    fn prepare<'a>(
        &'a self,
        _device: &'a str,
        _transaction_id: &'a str,
        _changes: &'a [Change],
        _desired_config_json: Option<&'a str>,
        _dry_run: bool,
    ) -> BackendFuture<'a, Result<PreparedPlan, AdapterError>> {
        unsupported("prepare")
    }

    fn commit<'a>(
        &'a self,
        _device: &'a str,
        _transaction_id: &'a str,
        _token: &'a str,
    ) -> BackendFuture<'a, Result<CommitOutcome, AdapterError>> {
        unsupported("commit")
    }

    fn abort<'a>(
        &'a self,
        _device: &'a str,
        _transaction_id: &'a str,
        _token: &'a str,
    ) -> BackendFuture<'a, Result<(), AdapterError>> {
        unsupported("abort")
    }

    fn revert<'a>(
        &'a self,
        _device: &'a str,
        _transaction_id: &'a str,
        _revert_token: &'a str,
    ) -> BackendFuture<'a, Result<(), AdapterError>> {
        unsupported("revert")
    }

    fn fingerprint<'a>(
        &'a self,
        _device: &'a str,
    ) -> BackendFuture<'a, Result<FingerprintValue, AdapterError>> {
        unsupported("fingerprint")
    }

    fn action<'a>(
        &'a self,
        device: &'a str,
        path: &'a str,
        input_json: &'a str,
    ) -> BackendFuture<'a, Result<String, AdapterError>> {
        locked(&self.action_calls).push((
            device.to_owned(),
            path.to_owned(),
            input_json.to_owned(),
        ));
        let reply = locked(&self.actions).pop_front().unwrap_or_else(|| {
            Err(AdapterError::NotSupported {
                operation: "no scripted action reply".to_owned(),
            })
        });
        Box::pin(async move { reply })
    }

    fn notifications<'a>(
        &'a self,
        _devices: &'a [String],
    ) -> BackendFuture<'a, Result<NotificationStream, AdapterError>> {
        let plan = locked(&self.plans).pop_front();
        self.open_calls.fetch_add(1, Ordering::SeqCst);
        self.opened.send_modify(|n| *n += 1);
        let consumed = Arc::clone(&self.consumed);
        Box::pin(async move {
            match plan {
                Some(Plan::Open(rx)) => {
                    let stream = ReceiverStream::new(rx).map(move |item| {
                        consumed.send_modify(|n| *n += 1);
                        item
                    });
                    Ok(Box::pin(stream) as NotificationStream)
                }
                Some(Plan::Fail(error)) => Err(error),
                None => Ok(Box::pin(tokio_stream::pending::<Item>()) as NotificationStream),
            }
        })
    }

    fn ping(&self) -> BackendFuture<'_, Result<PingOutcome, AdapterError>> {
        unsupported("ping")
    }
}

// ------------------------------------------------------------------ recording sinks and rig

#[derive(Debug, Clone)]
enum Seen {
    Alarm {
        device: String,
        severity: AlarmSeverity,
        text: String,
        payload: String,
    },
    Event {
        device: String,
        kind: String,
        payload: String,
    },
    Resync {
        device: String,
    },
}

/// Lets a test hold the sinks inside their call, to fill the hub queue.
struct Gate {
    open: Mutex<bool>,
    changed: Condvar,
}

impl Gate {
    fn new(open: bool) -> Self {
        Self {
            open: Mutex::new(open),
            changed: Condvar::new(),
        }
    }

    fn wait(&self) {
        let mut open = locked(&self.open);
        while !*open {
            open = self
                .changed
                .wait(open)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    fn release(&self) {
        *locked(&self.open) = true;
        self.changed.notify_all();
    }
}

struct Sinks {
    tx: mpsc::UnboundedSender<Seen>,
    gate: Gate,
}

impl AlarmSink for Sinks {
    fn raise_alarm(
        &self,
        device: &DeviceId,
        severity: AlarmSeverity,
        source_text: &str,
        payload_json: &str,
    ) {
        self.gate.wait();
        let _ = self.tx.send(Seen::Alarm {
            device: device.as_str().to_owned(),
            severity,
            text: source_text.to_owned(),
            payload: payload_json.to_owned(),
        });
    }
}

impl EventSink for Sinks {
    fn emit_event(&self, device: &DeviceId, kind: &str, payload_json: &str) {
        self.gate.wait();
        let _ = self.tx.send(Seen::Event {
            device: device.as_str().to_owned(),
            kind: kind.to_owned(),
            payload: payload_json.to_owned(),
        });
    }
}

impl ResyncSink for Sinks {
    fn request_resync(&self, device: &DeviceId) {
        let _ = self.tx.send(Seen::Resync {
            device: device.as_str().to_owned(),
        });
    }
}

struct Rig {
    hub: NotificationHub,
    sinks: Arc<Sinks>,
    rx: mpsc::UnboundedReceiver<Seen>,
    schema: Arc<YangContext>,
    devices: Vec<DeviceId>,
}

impl Drop for Rig {
    fn drop(&mut self) {
        // Never leave a runtime thread blocked inside a sink when a test fails early.
        self.sinks.gate.release();
    }
}

impl Rig {
    fn new(config: HubConfig, device_count: usize, gate_open: bool) -> R<Self> {
        let (tx, rx) = mpsc::unbounded_channel();
        let sinks = Arc::new(Sinks {
            tx,
            gate: Gate::new(gate_open),
        });
        let alarm: Arc<dyn AlarmSink> = sinks.clone();
        let event: Arc<dyn EventSink> = sinks.clone();
        let resync: Arc<dyn ResyncSink> = sinks.clone();
        let mut devices = Vec::new();
        for _ in 0..device_count {
            devices.push(DeviceId::new(&format!("dev-{}", random_hex(4)?))?);
        }
        Ok(Self {
            hub: NotificationHub::new(config, alarm, event, resync),
            sinks,
            rx,
            schema: schema()?,
            devices,
        })
    }

    fn dev(&self, index: usize) -> String {
        self.devices
            .get(index)
            .map(|d| d.as_str().to_owned())
            .unwrap_or_default()
    }

    async fn attach(&self, name: &str, backend: &Arc<Scripted>) -> R {
        let dyn_backend: Arc<dyn AdapterBackend> = backend.clone();
        self.hub
            .attach(
                name,
                dyn_backend,
                self.devices.clone(),
                Arc::clone(&self.schema),
            )
            .await?;
        Ok(())
    }

    /// Collects what the sinks saw until `done` holds for everything collected so far.
    async fn collect_until(&mut self, done: impl Fn(&[Seen]) -> bool) -> R<Vec<Seen>> {
        let mut seen = Vec::new();
        while !done(&seen) {
            let next = guard(self.rx.recv())
                .await?
                .ok_or("the sinks were dropped")?;
            seen.push(next);
        }
        Ok(seen)
    }

    async fn until_marker(&mut self, marker: &str) -> R<Vec<Seen>> {
        self.collect_until(|v| v.iter().any(|s| marker_of(s).as_deref() == Some(marker)))
            .await
    }
}

async fn status_when(
    hub: &NotificationHub,
    predicate: impl Fn(&HubStatusReport) -> bool,
) -> R<HubStatusReport> {
    let wait = async {
        loop {
            let report = hub.status();
            if predicate(&report) {
                return report;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    };
    guard(wait).await
}

// ------------------------------------------------------------------ notification builders

fn link_payload(marker: &str) -> String {
    json!({ "nos-events-test:link-state": { "ifname": marker, "up": true } }).to_string()
}

fn marker_of(seen: &Seen) -> Option<String> {
    let payload = match seen {
        Seen::Event { payload, .. } | Seen::Alarm { payload, .. } => payload,
        Seen::Resync { .. } => return None,
    };
    let value: Value = serde_json::from_str(payload).ok()?;
    value
        .pointer("/nos-events-test:link-state/ifname")?
        .as_str()
        .map(str::to_owned)
}

fn is_resync(seen: &Seen) -> bool {
    matches!(seen, Seen::Resync { .. })
}

fn notification(
    device: &str,
    sequence: u64,
    kind: NotificationKind,
    severity: NotificationSeverity,
    payload_json: String,
    native_text: &str,
) -> AdapterNotification {
    AdapterNotification {
        device: device.to_owned(),
        sequence,
        time_ms: 1_700_000_000_000 + sequence,
        kind,
        severity,
        payload_json,
        native_text: native_text.to_owned(),
    }
}

fn event(device: &str, sequence: u64, marker: &str) -> AdapterNotification {
    notification(
        device,
        sequence,
        NotificationKind::Event,
        NotificationSeverity::Warning,
        link_payload(marker),
        "link event",
    )
}

fn config_change(device: &str, sequence: u64) -> AdapterNotification {
    notification(
        device,
        sequence,
        NotificationKind::ConfigChange,
        NotificationSeverity::Indeterminate,
        "{}".to_owned(),
        "configuration changed",
    )
}

fn marker_list(seen: &[Seen]) -> Vec<String> {
    seen.iter().filter_map(marker_of).collect()
}

// ------------------------------------------------------------------ notification stream

// exigence: NSO-DEVICE-NOTIF-02
#[tokio::test]
async fn evt_config_change_notification_triggers_the_callback_once() -> R {
    let mut rig = Rig::new(HubConfig::default(), 1, true)?;
    let dev = rig.dev(0);
    let backend = Scripted::new(caps(true, true, true));
    let feed = backend.feed();
    rig.attach("adapter-cfg", &backend).await?;

    // A burst of out-of-band change notifications.
    for sequence in 1..=5 {
        feed.push(config_change(&dev, sequence)).await?;
    }
    let first = rig.collect_until(|v| v.iter().any(is_resync)).await?;
    assert!(
        first
            .iter()
            .any(|s| matches!(s, Seen::Resync { device } if *device == dev)),
        "the resynchronization was not requested for the device: {first:?}"
    );

    // Whatever follows the burst, the callback was not called again for it.
    let marker = format!("after-{}", random_hex(4)?);
    feed.push(event(&dev, 6, &marker)).await?;
    let rest = rig.until_marker(&marker).await?;
    assert!(
        !rest.iter().any(is_resync),
        "the burst triggered the callback more than once: {rest:?}"
    );
    let report = status_when(&rig.hub, |r| {
        r.streams.iter().any(|s| s.resync_requests >= 1)
    })
    .await?;
    assert_eq!(report.streams.len(), 1);
    assert_eq!(report.streams.first().map(|s| s.resync_requests), Some(1));
    Ok(())
}

// exigence: NSO-OPS-ALARME-17
#[tokio::test]
async fn evt_alarm_notification_becomes_a_device_alarm_with_mapped_severity() -> R {
    let mut rig = Rig::new(HubConfig::default(), 1, true)?;
    let dev = rig.dev(0);
    let backend = Scripted::new(caps(true, true, true));
    let feed = backend.feed();
    rig.attach("adapter-alarm", &backend).await?;

    let cases = [
        (NotificationSeverity::Critical, AlarmSeverity::Critical),
        (NotificationSeverity::Major, AlarmSeverity::Major),
        (NotificationSeverity::Minor, AlarmSeverity::Minor),
        (NotificationSeverity::Warning, AlarmSeverity::Warning),
        (
            NotificationSeverity::Indeterminate,
            AlarmSeverity::Indeterminate,
        ),
        (NotificationSeverity::Cleared, AlarmSeverity::Erased),
    ];
    for (index, (severity, expected)) in (1u64..).zip(cases) {
        assert_eq!(map_alarm_severity(severity), expected);
        let text = format!("port down {index}");
        feed.push(notification(
            &dev,
            index,
            NotificationKind::Alarm,
            severity,
            link_payload(&format!("alarm-{index}")),
            &text,
        ))
        .await?;
    }
    let marker = format!("end-{}", random_hex(4)?);
    feed.push(event(&dev, 100, &marker)).await?;
    let seen = rig.until_marker(&marker).await?;

    let alarms: Vec<(&String, AlarmSeverity, &String)> = seen
        .iter()
        .filter_map(|s| match s {
            Seen::Alarm {
                device,
                severity,
                text,
                ..
            } => Some((device, *severity, text)),
            _ => None,
        })
        .collect();
    assert_eq!(alarms.len(), cases.len(), "alarms received: {seen:?}");
    for (index, ((device, severity, text), (_, expected))) in (1u64..).zip(alarms.iter().zip(cases))
    {
        assert_eq!(**device, dev);
        assert_eq!(*severity, expected);
        assert_eq!(**text, format!("port down {index}"));
    }
    Ok(())
}

// exigence: NSO-DEVICE-NOTIF-03
#[tokio::test]
async fn evt_event_notification_is_forwarded_as_json_to_the_event_sink() -> R {
    let mut rig = Rig::new(HubConfig::default(), 1, true)?;
    let dev = rig.dev(0);
    let backend = Scripted::new(caps(true, true, true));
    let feed = backend.feed();
    rig.attach("adapter-event", &backend).await?;

    let event_marker = format!("ev-{}", random_hex(4)?);
    let state_marker = format!("st-{}", random_hex(4)?);
    feed.push(event(&dev, 1, &event_marker)).await?;
    feed.push(notification(
        &dev,
        2,
        NotificationKind::State,
        NotificationSeverity::Indeterminate,
        link_payload(&state_marker),
        "state changed",
    ))
    .await?;
    let seen = rig.until_marker(&state_marker).await?;

    let events: Vec<(&String, &String, &String)> = seen
        .iter()
        .filter_map(|s| match s {
            Seen::Event {
                device,
                kind,
                payload,
            } => Some((device, kind, payload)),
            _ => None,
        })
        .collect();
    assert_eq!(events.len(), 2, "events received: {seen:?}");
    for ((device, kind, payload), (expected_kind, marker)) in events
        .iter()
        .zip([("event", &event_marker), ("state", &state_marker)])
    {
        assert_eq!(**device, dev);
        assert_eq!(kind.as_str(), expected_kind);
        let value: Value = serde_json::from_str(payload)?;
        assert_eq!(value, serde_json::from_str::<Value>(&link_payload(marker))?);
    }
    Ok(())
}

// exigence: NSO-DEVICE-NOTIF-02
#[tokio::test]
async fn evt_duplicate_sequence_numbers_are_dropped() -> R {
    let mut rig = Rig::new(HubConfig::default(), 2, true)?;
    let (dev0, dev1) = (rig.dev(0), rig.dev(1));
    let backend = Scripted::new(caps(true, true, true));
    let feed = backend.feed();
    rig.attach("adapter-dup", &backend).await?;

    feed.push(event(&dev0, 10, "a0")).await?;
    // Same sequence number for another device: not a duplicate.
    feed.push(event(&dev1, 10, "a1")).await?;
    // Same device, same sequence number: dropped, whatever it carries.
    feed.push(event(&dev0, 10, "dup0")).await?;
    feed.push(event(&dev0, 11, "end")).await?;
    let seen = rig.until_marker("end").await?;
    assert_eq!(
        marker_list(&seen),
        vec!["a0", "a1", "end"],
        "seen: {seen:?}"
    );
    Ok(())
}

// exigence: BRIEF-TEST-6
#[tokio::test]
async fn evt_stream_loss_requests_a_resync_and_reconnects_with_backoff() -> R {
    // The pure backoff function: doubling, capped, no overflow.
    let initial = Duration::from_millis(100);
    let max = Duration::from_secs(1);
    let delays: Vec<Duration> = (0..6)
        .map(|n| stream_reconnect_delay(n, initial, max))
        .collect();
    assert_eq!(
        delays,
        vec![
            Duration::from_millis(100),
            Duration::from_millis(200),
            Duration::from_millis(400),
            Duration::from_millis(800),
            max,
            max
        ]
    );
    assert_eq!(stream_reconnect_delay(u32::MAX, initial, max), max);
    assert_eq!(stream_reconnect_delay(3, max, initial), initial);

    // The hub: the stream ends, the next open fails, the one after works.
    let config = HubConfig {
        reconnect_initial: Duration::from_millis(5),
        reconnect_max: Duration::from_millis(20),
        ..HubConfig::default()
    };
    let mut rig = Rig::new(config, 1, true)?;
    let dev = rig.dev(0);
    let backend = Scripted::new(caps(true, true, true));
    let first = backend.feed();
    backend.fail_next_open(AdapterError::Unavailable {
        reason: "adapter restarting".to_owned(),
        effect: AdapterEffect::Unchanged,
    });
    let third = backend.feed();
    rig.attach("adapter-loss", &backend).await?;

    let before = format!("before-{}", random_hex(4)?);
    first.push(event(&dev, 1, &before)).await?;
    rig.until_marker(&before).await?;
    drop(first);

    let seen = rig.collect_until(|v| v.iter().any(is_resync)).await?;
    assert!(
        seen.iter()
            .any(|s| matches!(s, Seen::Resync { device } if *device == dev)),
        "the loss of the stream did not request a resynchronization: {seen:?}"
    );
    wait_count(&backend.opened, 3).await?;
    let after = format!("after-{}", random_hex(4)?);
    third.push(event(&dev, 2, &after)).await?;
    rig.until_marker(&after).await?;
    let report = status_when(&rig.hub, |r| r.streams.iter().any(|s| s.active)).await?;
    assert!(report.streams.iter().all(|s| s.resync_requests >= 1));
    Ok(())
}

// exigence: BRIEF-TEST-6
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn evt_queue_overflow_drops_the_oldest_counts_and_requests_a_resync() -> R {
    const SENT: u64 = 40;
    const CAPACITY: usize = 4;
    let config = HubConfig {
        queue_capacity: CAPACITY,
        max_rate_per_device: 1_000_000,
        ..HubConfig::default()
    };
    // The sinks are held shut: the queue of the stream fills up.
    let mut rig = Rig::new(config, 1, false)?;
    let dev = rig.dev(0);
    let backend = Scripted::new(caps(true, true, true));
    let feed = backend.feed();
    rig.attach("adapter-overflow", &backend).await?;

    for sequence in 1..=SENT {
        feed.push(event(&dev, sequence, &format!("m-{sequence}")))
            .await?;
    }
    // Every notification was taken out of the stream by the hub.
    wait_count(&backend.consumed, usize::try_from(SENT)?).await?;
    rig.sinks.gate.release();
    let seen = rig.until_marker(&format!("m-{SENT}")).await?;

    let numbers: Vec<u64> = marker_list(&seen)
        .iter()
        .filter_map(|m| m.strip_prefix("m-").and_then(|n| n.parse().ok()))
        .collect();
    let delivered = u64::try_from(numbers.len())?;
    assert!(delivered < SENT, "nothing was dropped: {numbers:?}");
    assert!(
        numbers.len() <= CAPACITY + 2,
        "more notifications delivered than the queue can hold: {numbers:?}"
    );
    assert_eq!(
        numbers.last(),
        Some(&SENT),
        "the newest was not kept: {numbers:?}"
    );
    // Apart from the one already in the sink, what was kept is the newest, without gap.
    let tail = numbers.get(1..).unwrap_or_default();
    assert!(
        tail.windows(2).all(|w| w[1] == w[0] + 1),
        "the oldest were not the ones dropped: {numbers:?}"
    );
    assert!(seen.iter().any(is_resync), "no resynchronization requested");
    let report = status_when(&rig.hub, |r| {
        r.streams.iter().any(|s| s.dropped == SENT - delivered)
    })
    .await?;
    assert_eq!(report.streams.first().map(|s| s.received), Some(delivered));
    assert!(report.streams.iter().all(|s| s.resync_requests >= 1));
    Ok(())
}

// exigence: BRIEF-SEC-1
#[tokio::test]
async fn evt_notification_text_is_sanitized_and_bounded() -> R {
    let mut rig = Rig::new(HubConfig::default(), 1, true)?;
    let dev = rig.dev(0);
    let backend = Scripted::new(caps(true, true, true));
    let feed = backend.feed();
    rig.attach("adapter-text", &backend).await?;

    let tag = random_hex(4)?;
    let hostile = format!(
        "\u{1b}[31mALERT-{tag}\u{0}\n\r\u{202e}{}",
        "x".repeat(100_000)
    );
    feed.push(notification(
        &dev,
        1,
        NotificationKind::Alarm,
        NotificationSeverity::Major,
        link_payload("hostile-text"),
        &hostile,
    ))
    .await?;
    // A payload beyond the protocol limit is refused, not forwarded.
    let oversize = "y".repeat(MAX_NOTIFICATION_PAYLOAD_BYTES + 10);
    feed.push(event(&dev, 2, &oversize)).await?;
    let marker = format!("end-{}", random_hex(4)?);
    feed.push(event(&dev, 3, &marker)).await?;
    let seen = rig.until_marker(&marker).await?;

    let texts: Vec<&String> = seen
        .iter()
        .filter_map(|s| match s {
            Seen::Alarm { text, .. } => Some(text),
            _ => None,
        })
        .collect();
    assert_eq!(texts.len(), 1, "seen: {} items", seen.len());
    let text = texts.first().map(|t| t.as_str()).unwrap_or_default();
    assert!(
        text.contains(&format!("ALERT-{tag}")),
        "text was lost: {text:?}"
    );
    assert!(
        text.chars().all(|c| !c.is_control() && c != '\u{202e}'),
        "control characters survived: {text:?}"
    );
    assert!(
        text.len() <= MAX_ERROR_MESSAGE_BYTES,
        "the text was not bounded: {} bytes",
        text.len()
    );
    assert!(
        !seen.iter().any(|s| matches!(
            s,
            Seen::Event { payload, .. } if payload.len() > MAX_NOTIFICATION_PAYLOAD_BYTES
        )),
        "an oversize payload was forwarded"
    );
    status_when(&rig.hub, |r| r.streams.iter().any(|s| s.dropped >= 1)).await?;
    Ok(())
}

// exigence: BRIEF-SEC-1
#[tokio::test]
async fn evt_notification_for_an_unknown_device_is_ignored_and_counted() -> R {
    let log = LogBuf::default();
    let subscriber = tracing_subscriber::registry()
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(log.clone())
                .with_ansi(false),
        )
        .with(
            tracing_subscriber::filter::Targets::new()
                .with_target("nos_adapter", tracing::Level::TRACE),
        );
    let _subscriber_guard = tracing::subscriber::set_default(subscriber);

    let mut rig = Rig::new(HubConfig::default(), 1, true)?;
    let dev = rig.dev(0);
    let ghost = format!("ghost-{}", random_hex(4)?);
    let backend = Scripted::new(caps(true, true, true));
    let feed = backend.feed();
    rig.attach("adapter-ghost", &backend).await?;

    for sequence in 1..=3 {
        feed.push(event(&ghost, sequence, "from-ghost")).await?;
    }
    let marker = format!("end-{}", random_hex(4)?);
    feed.push(event(&dev, 1, &marker)).await?;
    let seen = rig.until_marker(&marker).await?;

    assert_eq!(marker_list(&seen), vec![marker.clone()], "seen: {seen:?}");
    assert!(
        seen.iter().all(|s| match s {
            Seen::Event { device, .. } | Seen::Alarm { device, .. } | Seen::Resync { device } =>
                *device == dev,
        }),
        "something was emitted for the unknown device: {seen:?}"
    );
    status_when(&rig.hub, |r| r.streams.iter().any(|s| s.dropped == 3)).await?;
    let mentions = log.text().lines().filter(|l| l.contains(&ghost)).count();
    assert_eq!(
        mentions,
        1,
        "the unknown device must be logged once, got: {}",
        log.text()
    );
    Ok(())
}

// exigence: BRIEF-TEST-6
#[tokio::test]
async fn evt_notification_flood_is_rate_limited_per_device() -> R {
    const FLOOD: u64 = 200;
    let config = HubConfig {
        max_rate_per_device: 5,
        ..HubConfig::default()
    };
    let mut rig = Rig::new(config, 2, true)?;
    let (noisy, quiet) = (rig.dev(0), rig.dev(1));
    let backend = Scripted::new(caps(true, true, true));
    let feed = backend.feed();
    rig.attach("adapter-flood", &backend).await?;

    for sequence in 1..=FLOOD {
        feed.push(event(&noisy, sequence, &format!("f-{sequence}")))
            .await?;
    }
    feed.push(event(&quiet, 1, "quiet")).await?;
    let seen = rig.until_marker("quiet").await?;

    let passed = u64::try_from(
        seen.iter()
            .filter(|s| matches!(s, Seen::Event { device, .. } if *device == noisy))
            .count(),
    )?;
    assert!(passed >= 1, "the noisy device was cut off completely");
    assert!(passed < FLOOD, "the flood was not limited");
    assert!(seen.iter().any(is_resync), "no resynchronization requested");
    // The limit is per device: the quiet one was not affected.
    assert!(marker_list(&seen).iter().any(|m| m == "quiet"));
    status_when(&rig.hub, |r| {
        r.streams.iter().any(|s| s.dropped == FLOOD - passed)
    })
    .await?;
    Ok(())
}

// exigence: BRIEF-SEC-1
#[tokio::test]
async fn evt_invalid_notification_payload_is_refused_without_stopping_the_stream() -> R {
    let mut rig = Rig::new(HubConfig::default(), 1, true)?;
    let dev = rig.dev(0);
    let backend = Scripted::new(caps(true, true, true));
    let feed = backend.feed();
    rig.attach("adapter-invalid", &backend).await?;

    let out_of_model = json!({ "nos-events-test:link-state": { "bogus": 1 } }).to_string();
    let unknown_module = json!({ "no-such-module:thing": { "x": 1 } }).to_string();
    for (sequence, payload) in (1u64..).zip([out_of_model, unknown_module, "not json {".to_owned()])
    {
        feed.push(notification(
            &dev,
            sequence,
            NotificationKind::Event,
            NotificationSeverity::Warning,
            payload,
            "bad",
        ))
        .await?;
    }
    let marker = format!("good-{}", random_hex(4)?);
    feed.push(event(&dev, 4, &marker)).await?;
    let seen = rig.until_marker(&marker).await?;

    assert_eq!(marker_list(&seen), vec![marker.clone()]);
    assert_eq!(
        seen.iter()
            .filter(|s| matches!(s, Seen::Event { .. }))
            .count(),
        1,
        "an invalid payload was forwarded: {seen:?}"
    );
    let report = status_when(&rig.hub, |r| r.streams.iter().any(|s| s.dropped == 3)).await?;
    assert!(report.streams.iter().all(|s| s.active));
    assert_eq!(backend.open_call_count(), 1, "the stream was reopened");
    Ok(())
}

// exigence: BRIEF-PROD-1
#[tokio::test]
async fn evt_detach_stops_the_stream_task() -> R {
    let mut rig = Rig::new(HubConfig::default(), 1, true)?;
    let dev = rig.dev(0);
    let backend = Scripted::new(caps(true, true, true));
    let feed = backend.feed();
    rig.attach("adapter-detach", &backend).await?;
    let marker = format!("live-{}", random_hex(4)?);
    feed.push(event(&dev, 1, &marker)).await?;
    rig.until_marker(&marker).await?;

    rig.hub.detach("adapter-detach").await;
    // The hub dropped the stream: its receiving side is gone.
    guard(feed.0.closed()).await?;
    assert!(feed.push(event(&dev, 2, "late")).await.is_err());
    let report = rig.hub.status();
    assert!(
        report.streams.iter().all(|s| !s.active),
        "a stream is still active after the detach: {report:?}"
    );
    // Detaching a name that is not attached is harmless.
    rig.hub.detach("adapter-never-attached").await;
    Ok(())
}

// ------------------------------------------------------------------ live status

// exigence: NSO-DEVICE-ARBRE-11
#[tokio::test]
async fn evt_live_status_returns_only_state_nodes() -> R {
    let schema = schema()?;
    let device = DeviceId::new(&format!("dev-{}", random_hex(4)?))?;
    let backend = Scripted::new(caps(false, true, false));
    backend.reply_state(Ok(json!({
        "nos-events-test:system": { "state": { "uptime": 42, "load": 7 } }
    })
    .to_string()));

    let paths = vec![path("system/state")];
    let tree = live_status(backend.as_ref(), &device, &schema, &paths).await?;
    let rendered: Value = serde_json::from_str(&encoder_json(
        &tree,
        &JsonEncodingOptions {
            scope: Scope::All,
            ..JsonEncodingOptions::default()
        },
    ))?;
    assert_eq!(
        rendered.pointer("/nos-events-test:system/state/uptime"),
        Some(&json!(42)),
        "rendered: {rendered}"
    );
    assert_eq!(backend.state_call_count(), 1);
    assert_eq!(
        locked(&backend.state_calls).first(),
        Some(&(device.as_str().to_owned(), paths))
    );

    // A configuration path is refused before the adapter is called.
    let error = live_status(
        backend.as_ref(),
        &device,
        &schema,
        &[path("system/hostname")],
    )
    .await
    .err()
    .ok_or("a configuration path was accepted")?;
    assert!(is_refusal(&error), "unexpected error: {error:?}");
    assert_eq!(backend.state_call_count(), 1, "the adapter was called");
    Ok(())
}

// exigence: BRIEF-SEC-1
#[tokio::test]
async fn evt_live_status_rejects_json_outside_the_model() -> R {
    let schema = schema()?;
    let device = DeviceId::new(&format!("dev-{}", random_hex(4)?))?;
    let backend = Scripted::new(caps(false, true, false));
    let paths = vec![path("system/state")];

    // Control: a conforming reply is accepted.
    backend.reply_state(Ok(
        json!({ "nos-events-test:system": { "state": { "uptime": 1 } } }).to_string(),
    ));
    live_status(backend.as_ref(), &device, &schema, &paths).await?;

    let replies = [
        json!({ "nos-events-test:system": { "state": { "bogus": 1 } } }).to_string(),
        json!({ "no-such-module:thing": { "x": 1 } }).to_string(),
        json!({ "nos-events-test:system": { "hostname": "configuration, not state" } }).to_string(),
        "not json {".to_owned(),
    ];
    for reply in replies {
        backend.reply_state(Ok(reply.clone()));
        let outcome = live_status(backend.as_ref(), &device, &schema, &paths).await;
        match outcome {
            Err(error) => assert!(
                is_refusal(&error),
                "reply {reply}: unexpected error {error:?}"
            ),
            Ok(tree) => return Err(format!("reply {reply} rendered {} nodes", tree.size()).into()),
        }
    }
    Ok(())
}

// ------------------------------------------------------------------ actions

fn reboot_input(delay: u32) -> String {
    json!({ "nos-events-test:input": { "delay": delay } }).to_string()
}

fn reboot_output(status: &str) -> String {
    json!({ "nos-events-test:output": { "status": status } }).to_string()
}

// exigence: NSO-DEVICE-ACTION-03
#[tokio::test]
async fn evt_action_runs_a_declared_action_and_returns_validated_output() -> R {
    let schema = schema()?;
    let device = DeviceId::new(&format!("dev-{}", random_hex(4)?))?;
    let capabilities = caps(false, false, true);
    let backend = Scripted::new(capabilities.clone());
    let status = format!("scheduled-{}", random_hex(4)?);
    backend.reply_action(Ok(reboot_output(&status)));

    let action_path = path("system/reboot");
    let input = reboot_input(5);
    let output = run_action(
        backend.as_ref(),
        &capabilities,
        &device,
        &schema,
        &action_path,
        &input,
    )
    .await?;
    let value: Value = serde_json::from_str(&output)?;
    assert_eq!(
        value,
        serde_json::from_str::<Value>(&reboot_output(&status))?
    );
    assert_eq!(
        locked(&backend.action_calls).first(),
        Some(&(
            device.as_str().to_owned(),
            action_path.clone(),
            input.clone()
        ))
    );

    // An output outside the model is refused: nothing is returned.
    backend.reply_action(Ok(
        json!({ "nos-events-test:output": { "bogus": 1 } }).to_string()
    ));
    let error = run_action(
        backend.as_ref(),
        &capabilities,
        &device,
        &schema,
        &action_path,
        &input,
    )
    .await
    .err()
    .ok_or("an output outside the model was returned")?;
    assert!(is_refusal(&error), "unexpected error: {error:?}");
    Ok(())
}

// exigence: NSO-DEVICE-ACTION-03
#[tokio::test]
async fn evt_action_with_an_undeclared_path_is_refused_before_the_call() -> R {
    let schema = schema()?;
    let device = DeviceId::new(&format!("dev-{}", random_hex(4)?))?;
    let capabilities = caps(false, false, true);
    let backend = Scripted::new(capabilities.clone());
    for _ in 0..4 {
        backend.reply_action(Ok(reboot_output("done")));
    }

    // Control: the declared action goes through.
    run_action(
        backend.as_ref(),
        &capabilities,
        &device,
        &schema,
        &path("system/reboot"),
        &reboot_input(1),
    )
    .await?;
    assert_eq!(backend.action_call_count(), 1);

    for undeclared in [
        path("system/format-disk"),
        path("system/hostname"),
        "/no-such-module:reboot".to_owned(),
    ] {
        let error = run_action(
            backend.as_ref(),
            &capabilities,
            &device,
            &schema,
            &undeclared,
            &reboot_input(1),
        )
        .await
        .err()
        .ok_or_else(|| format!("{undeclared} was accepted"))?;
        assert!(
            is_refusal(&error),
            "{undeclared}: unexpected error {error:?}"
        );
    }
    assert_eq!(backend.action_call_count(), 1, "the adapter was called");
    Ok(())
}

// exigence: NSO-DEVICE-ACTION-03
#[tokio::test]
async fn evt_action_input_is_validated_against_the_yang_input() -> R {
    let schema = schema()?;
    let device = DeviceId::new(&format!("dev-{}", random_hex(4)?))?;
    let capabilities = caps(false, false, true);
    let backend = Scripted::new(capabilities.clone());
    for _ in 0..6 {
        backend.reply_action(Ok(reboot_output("done")));
    }
    let action_path = path("system/reboot");

    // Control: a conforming input goes through.
    run_action(
        backend.as_ref(),
        &capabilities,
        &device,
        &schema,
        &action_path,
        &reboot_input(7),
    )
    .await?;
    assert_eq!(backend.action_call_count(), 1);

    let bad_inputs = [
        json!({ "nos-events-test:input": { "delay": "soon" } }).to_string(),
        json!({ "nos-events-test:input": { "delay": 100_000 } }).to_string(),
        json!({ "nos-events-test:input": { "nope": 1 } }).to_string(),
        "not json {".to_owned(),
    ];
    for input in bad_inputs {
        let error = run_action(
            backend.as_ref(),
            &capabilities,
            &device,
            &schema,
            &action_path,
            &input,
        )
        .await
        .err()
        .ok_or_else(|| format!("input {input} was accepted"))?;
        assert!(
            is_refusal(&error),
            "input {input}: unexpected error {error:?}"
        );
    }
    assert_eq!(backend.action_call_count(), 1, "the adapter was called");
    Ok(())
}

// exigence: NSO-DEVICE-ACTION-03
#[tokio::test]
async fn evt_adapter_without_actions_capability_refuses_actions() -> R {
    let schema = schema()?;
    let device = DeviceId::new(&format!("dev-{}", random_hex(4)?))?;
    let action_path = path("system/reboot");

    // Control: with the capability, the action runs.
    let with = caps(false, false, true);
    let backend = Scripted::new(with.clone());
    backend.reply_action(Ok(reboot_output("done")));
    run_action(
        backend.as_ref(),
        &with,
        &device,
        &schema,
        &action_path,
        &reboot_input(1),
    )
    .await?;

    // Without it: typed refusal, the adapter is not called.
    let without = caps(false, false, false);
    let backend = Scripted::new(without.clone());
    backend.reply_action(Ok(reboot_output("done")));
    let error = run_action(
        backend.as_ref(),
        &without,
        &device,
        &schema,
        &action_path,
        &reboot_input(1),
    )
    .await
    .err()
    .ok_or("the action ran although the adapter declares no actions")?;
    assert!(
        matches!(error, AdapterError::NotSupported { .. }),
        "unexpected error: {error:?}"
    );
    assert_eq!(backend.action_call_count(), 0, "the adapter was called");
    Ok(())
}

// ------------------------------------------------------------------ hub status

// exigence: NSO-DEVICE-NOTIF-03
#[tokio::test]
async fn evt_hub_status_lists_streams_and_counters() -> R {
    let mut rig = Rig::new(HubConfig::default(), 1, true)?;
    let dev = rig.dev(0);
    let ghost = format!("ghost-{}", random_hex(4)?);
    let tag = random_hex(4)?;
    let (name_a, name_b) = (format!("adapter-a-{tag}"), format!("adapter-b-{tag}"));
    let (backend_a, backend_b) = (
        Scripted::new(caps(true, true, true)),
        Scripted::new(caps(true, true, true)),
    );
    let (feed_a, feed_b) = (backend_a.feed(), backend_b.feed());
    // Attached in reverse order: the report is sorted by adapter name.
    rig.attach(&name_b, &backend_b).await?;
    rig.attach(&name_a, &backend_a).await?;

    feed_a.push(event(&ghost, 1, "ghost")).await?;
    feed_a.push(event(&dev, 1, "a1")).await?;
    feed_a.push(event(&dev, 2, "a2")).await?;
    feed_b.push(config_change(&dev, 1)).await?;
    feed_b.push(event(&dev, 2, "b1")).await?;
    rig.collect_until(|v| {
        let markers = marker_list(v);
        ["a1", "a2", "b1"]
            .iter()
            .all(|m| markers.iter().any(|x| x == m))
            && v.iter().any(is_resync)
    })
    .await?;

    let report = status_when(&rig.hub, |r| {
        r.streams.len() == 2
            && r.streams.iter().map(|s| s.received).sum::<u64>() == 4
            && r.streams.iter().map(|s| s.dropped).sum::<u64>() == 1
    })
    .await?;
    let names: Vec<&str> = report.streams.iter().map(|s| s.adapter.as_str()).collect();
    assert_eq!(names, vec![name_a.as_str(), name_b.as_str()]);
    let (a, b) = match report.streams.as_slice() {
        [a, b] => (a, b),
        other => return Err(format!("unexpected report: {other:?}").into()),
    };
    assert!(a.active && b.active);
    assert_eq!((a.received, a.dropped, a.resync_requests), (2, 1, 0));
    assert_eq!((b.received, b.dropped, b.resync_requests), (2, 0, 1));
    Ok(())
}
