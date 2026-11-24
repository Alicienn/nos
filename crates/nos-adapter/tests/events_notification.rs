//! Notification hub and YANG `notification` payloads (suite-adapt, point 1).
//!
//! A trap that a model declares as a YANG `notification` (like `example-link-change` of the SNMP
//! example) is accepted by the hub when its payload is valid for the definition of the
//! notification, the way NSO forwards the notifications of a device. A payload that does not match
//! the definition is still refused and counted as dropped.

use std::error::Error;
use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use nos_adapter::backend::{
    AdapterBackend, AdapterNotification, BackendFuture, Capabilities, Change, CommitOutcome,
    ConnectionTarget, FingerprintKind, FingerprintValue, NotificationKind, NotificationSeverity,
    NotificationStream, PingOutcome, PreparedPlan, RollbackStrategy,
};
use nos_adapter::credentials::Credentials;
use nos_adapter::errors::AdapterError;
use nos_adapter::events::{AlarmSink, EventSink, HubConfig, NotificationHub, ResyncSink};
use nos_devices::alarms::AlarmSeverity;
use nos_store::engine::DeviceId;
use nos_yang::context::{ContextBuilder, FormatSource, YangContext};
use serde_json::json;
use tokio::sync::mpsc;
use tokio_stream::StreamExt;
use tokio_stream::wrappers::ReceiverStream;

type R<T = ()> = Result<T, Box<dyn Error>>;

const GUARD: Duration = Duration::from_secs(30);

const MODEL: &str = r#"
module nos-notif-test {
  yang-version 1.1;
  namespace "urn:nos:test:notif";
  prefix nt;
  container objects { leaf name { type string; } }
  notification link-change {
    leaf if-name { type string; }
    leaf if-admin { type enumeration { enum up; enum down; } }
  }
}
"#;

fn locked<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

async fn guard<T>(future: impl Future<Output = T>) -> R<T> {
    tokio::time::timeout(GUARD, future)
        .await
        .map_err(|_| "guard delay elapsed".into())
}

fn schema() -> R<Arc<YangContext>> {
    Ok(Arc::new(
        ContextBuilder::new()
            .add_module_text(MODEL, FormatSource::Yang)?
            .compile()?,
    ))
}

#[derive(Default)]
struct Sinks {
    events: Mutex<Vec<(String, String)>>,
    sequences: Mutex<Vec<u64>>,
    tx: Mutex<Option<mpsc::UnboundedSender<()>>>,
}

impl AlarmSink for Sinks {
    fn raise_alarm(&self, _: &DeviceId, _: AlarmSeverity, _: &str, _: &str) {}
}

impl EventSink for Sinks {
    fn emit_event(&self, _: &DeviceId, kind: &str, payload_json: &str) {
        locked(&self.events).push((kind.to_owned(), payload_json.to_owned()));
        if let Some(tx) = locked(&self.tx).as_ref() {
            let _ = tx.send(());
        }
    }

    fn emit_notification(&self, device: &DeviceId, sequence: u64, kind: &str, payload_json: &str) {
        locked(&self.sequences).push(sequence);
        self.emit_event(device, kind, payload_json);
    }
}

impl ResyncSink for Sinks {
    fn request_resync(&self, _: &DeviceId) {}
}

/// A backend whose stream carries the notifications given at construction, then stays open.
struct Fixed {
    items: Mutex<Option<Vec<AdapterNotification>>>,
}

fn unsupported<T: Send + 'static>(op: &str) -> BackendFuture<'static, Result<T, AdapterError>> {
    let error = AdapterError::NotSupported {
        operation: op.to_owned(),
    };
    Box::pin(async move { Err(error) })
}

impl AdapterBackend for Fixed {
    fn describe(&self) -> BackendFuture<'_, Result<Capabilities, AdapterError>> {
        Box::pin(async {
            Ok(Capabilities {
                protocol_version: 1,
                adapter_name: "fixed".to_owned(),
                adapter_version: "0.0.1".to_owned(),
                atomic_commit: false,
                rollback: RollbackStrategy::None,
                fingerprint: FingerprintKind::None,
                fingerprint_cheap: false,
                notifications: true,
                state_data: false,
                actions: false,
                needs_full_config: false,
                max_changes_per_prepare: 100,
                native_plan_language: "none".to_owned(),
                settings_schema_json: "{}".to_owned(),
            })
        })
    }
    fn connect<'a>(
        &'a self,
        _: &'a ConnectionTarget,
        _: &'a Credentials,
    ) -> BackendFuture<'a, Result<(), AdapterError>> {
        unsupported("connect")
    }
    fn disconnect<'a>(&'a self, _: &'a str) -> BackendFuture<'a, Result<(), AdapterError>> {
        unsupported("disconnect")
    }
    fn get_config<'a>(
        &'a self,
        _: &'a str,
        _: &'a [String],
    ) -> BackendFuture<'a, Result<String, AdapterError>> {
        unsupported("get_config")
    }
    fn get_state<'a>(
        &'a self,
        _: &'a str,
        _: &'a [String],
    ) -> BackendFuture<'a, Result<String, AdapterError>> {
        unsupported("get_state")
    }
    fn prepare<'a>(
        &'a self,
        _: &'a str,
        _: &'a str,
        _: &'a [Change],
        _: Option<&'a str>,
        _: bool,
    ) -> BackendFuture<'a, Result<PreparedPlan, AdapterError>> {
        unsupported("prepare")
    }
    fn commit<'a>(
        &'a self,
        _: &'a str,
        _: &'a str,
        _: &'a str,
    ) -> BackendFuture<'a, Result<CommitOutcome, AdapterError>> {
        unsupported("commit")
    }
    fn abort<'a>(
        &'a self,
        _: &'a str,
        _: &'a str,
        _: &'a str,
    ) -> BackendFuture<'a, Result<(), AdapterError>> {
        unsupported("abort")
    }
    fn revert<'a>(
        &'a self,
        _: &'a str,
        _: &'a str,
        _: &'a str,
    ) -> BackendFuture<'a, Result<(), AdapterError>> {
        unsupported("revert")
    }
    fn fingerprint<'a>(
        &'a self,
        _: &'a str,
    ) -> BackendFuture<'a, Result<FingerprintValue, AdapterError>> {
        unsupported("fingerprint")
    }
    fn action<'a>(
        &'a self,
        _: &'a str,
        _: &'a str,
        _: &'a str,
    ) -> BackendFuture<'a, Result<String, AdapterError>> {
        unsupported("action")
    }
    fn notifications<'a>(
        &'a self,
        _: &'a [String],
    ) -> BackendFuture<'a, Result<NotificationStream, AdapterError>> {
        let items = locked(&self.items).take().unwrap_or_default();
        Box::pin(async move {
            let (tx, rx) = mpsc::channel(16);
            for item in items {
                let _ = tx.send(Ok(item)).await;
            }
            // Keep the sender alive: the stream stays open after the scripted items.
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(120)).await;
                drop(tx);
            });
            Ok(Box::pin(ReceiverStream::new(rx).map(|item| item)) as NotificationStream)
        })
    }
    fn ping(&self) -> BackendFuture<'_, Result<PingOutcome, AdapterError>> {
        unsupported("ping")
    }
}

fn item(device: &str, sequence: u64, payload: String) -> AdapterNotification {
    AdapterNotification {
        device: device.to_owned(),
        sequence,
        time_ms: 1_700_000_000_000 + sequence,
        kind: NotificationKind::Event,
        severity: NotificationSeverity::Warning,
        payload_json: payload,
        native_text: "trap".to_owned(),
    }
}

// exigence: NSO-OPS-ALARME-17
#[tokio::test]
async fn hub_accepts_a_yang_notification_payload_and_refuses_an_invalid_one() -> R {
    let device = DeviceId::new("dev-notif")?;
    let good = json!({ "nos-notif-test:link-change": { "if-name": "eth0", "if-admin": "down" } });
    let bad_value = json!({ "nos-notif-test:link-change": { "if-admin": "sideways" } });
    let bad_child = json!({ "nos-notif-test:link-change": { "nope": "x" } });
    let not_a_notification = json!({ "nos-notif-test:other": {} });
    let backend = Arc::new(Fixed {
        items: Mutex::new(Some(vec![
            item("dev-notif", 1, bad_value.to_string()),
            item("dev-notif", 2, bad_child.to_string()),
            item("dev-notif", 3, not_a_notification.to_string()),
            item("dev-notif", 4, good.to_string()),
        ])),
    });
    let sinks = Arc::new(Sinks::default());
    let (tx, mut rx) = mpsc::unbounded_channel();
    *locked(&sinks.tx) = Some(tx);
    let hub = NotificationHub::new(
        HubConfig::default(),
        Arc::clone(&sinks) as Arc<dyn AlarmSink>,
        Arc::clone(&sinks) as Arc<dyn EventSink>,
        Arc::clone(&sinks) as Arc<dyn ResyncSink>,
    );
    hub.attach("fixed", backend, vec![device], schema()?)
        .await?;
    guard(rx.recv()).await?.ok_or("no event delivered")?;
    let events = locked(&sinks.events).clone();
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(*locked(&sinks.sequences), vec![4]);
    assert_eq!(events[0].0, "event");
    let delivered: serde_json::Value = serde_json::from_str(&events[0].1)?;
    assert_eq!(delivered, good);
    let report = hub.status();
    let stream = report.streams.first().ok_or("no stream")?;
    assert_eq!(stream.received, 1);
    assert_eq!(
        stream.dropped, 3,
        "invalid payloads are refused and counted"
    );
    hub.detach("fixed").await;
    Ok(())
}
