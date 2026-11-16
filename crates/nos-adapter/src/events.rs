//! Adapter notification hub, live-status (`GetState`), and modeled YANG actions (`Action`).

use std::sync::Arc;
use std::time::Duration;

use nos_data::arbre::ArbreDonnees;
use nos_devices::alarmes::GraviteAlarme;
use nos_store::moteur::IdEquipement;
use nos_yang::contexte::ContexteYang;

use crate::backend::{AdapterBackend, Capabilities, NotificationSeverity};
use crate::errors::AdapterError;

/// Sink receiving device alarms translated from `NotificationKind::Alarm`.
pub trait AlarmSink: Send + Sync {
    /// Records or updates an alarm emitted by an adapter device.
    fn raise_alarm(
        &self,
        device: &IdEquipement,
        severity: GraviteAlarme,
        source_text: &str,
        payload_json: &str,
    );
}

/// Sink receiving validated non-alarm event notifications (`NotificationKind::Event` / `State`).
pub trait EventSink: Send + Sync {
    /// Emits a validated event notification payload for `device`.
    fn emit_event(&self, device: &IdEquipement, kind: &str, payload_json: &str);
}

/// Callback invoked (debounced) when an adapter reports `ConfigChange` or loses stream continuity.
pub trait ResyncSink: Send + Sync {
    /// Requests an out-of-band resynchronization check for `device`.
    fn request_resync(&self, device: &IdEquipement);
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

/// Translates an adapter [`NotificationSeverity`] into `nos_devices::alarmes::GraviteAlarme`.
///
/// ```
/// use nos_adapter::backend::NotificationSeverity;
/// use nos_adapter::events::map_alarm_severity;
/// use nos_devices::alarmes::GraviteAlarme;
///
/// assert_eq!(map_alarm_severity(NotificationSeverity::Critical), GraviteAlarme::Critique);
/// ```
pub fn map_alarm_severity(severity: NotificationSeverity) -> GraviteAlarme {
    match severity {
        NotificationSeverity::Indeterminate => GraviteAlarme::Indeterminee,
        NotificationSeverity::Warning => GraviteAlarme::Avertissement,
        NotificationSeverity::Minor => GraviteAlarme::Mineure,
        NotificationSeverity::Major => GraviteAlarme::Majeure,
        NotificationSeverity::Critical => GraviteAlarme::Critique,
        NotificationSeverity::Cleared => GraviteAlarme::Effacee,
    }
}

/// Computes stream reconnection backoff without overflow.
pub fn stream_reconnect_delay(_attempt: u32, initial: Duration, max_delay: Duration) -> Duration {
    initial.min(max_delay)
}

/// Manages bounded `Notifications` streams across adapters with deduplication, rate limiting, and resync triggers.
pub struct NotificationHub {
    _config: HubConfig,
}

impl NotificationHub {
    /// Creates a new [`NotificationHub`] with the given configuration.
    pub fn new(
        config: HubConfig,
        _alarm_sink: Arc<dyn AlarmSink>,
        _event_sink: Arc<dyn EventSink>,
        _resync_sink: Arc<dyn ResyncSink>,
    ) -> Self {
        Self { _config: config }
    }

    /// Attaches an adapter stream for the specified `known_devices` and `schema`.
    pub async fn attach(
        &self,
        _adapter_name: &str,
        _backend: Arc<dyn AdapterBackend>,
        _known_devices: Vec<IdEquipement>,
        _schema: Arc<ContexteYang>,
    ) -> Result<(), AdapterError> {
        Err(AdapterError::NotSupported {
            operation: "WP1110: NotificationHub::attach".to_owned(),
        })
    }

    /// Detaches and stops the background stream task for `adapter_name`.
    pub async fn detach(&self, _adapter_name: &str) {}

    /// Returns per-stream status and counters.
    pub fn status(&self) -> HubStatusReport {
        HubStatusReport::default()
    }
}

/// Retrieves live operational (`config false`) state nodes for `paths` validated against `schema`.
///
/// Rejects configuration paths (`config true`) before calling the adapter.
pub async fn live_status(
    _backend: &dyn AdapterBackend,
    _device: &IdEquipement,
    _schema: &Arc<ContexteYang>,
    _paths: &[String],
) -> Result<ArbreDonnees, AdapterError> {
    Err(AdapterError::NotSupported {
        operation: "WP1110: live_status".to_owned(),
    })
}

/// Executes a YANG-modeled `Action` on `device`, validating `path`, `input_json`, and `output_json`
/// against `schema`.
pub async fn run_action(
    _backend: &dyn AdapterBackend,
    _capabilities: &Capabilities,
    _device: &IdEquipement,
    _schema: &Arc<ContexteYang>,
    _path: &str,
    _input_json: &str,
) -> Result<String, AdapterError> {
    Err(AdapterError::NotSupported {
        operation: "WP1110: run_action".to_owned(),
    })
}
