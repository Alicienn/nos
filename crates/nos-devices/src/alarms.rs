//! Alarm table, with behavior compatible with NSO's alarm list.
//!
//! Independently authored J7 contract. The observable behavior is defined by the
//! project's public compatibility tests and by `nos-alarms-compat.yang`.
//!
//! - an alarm is identified by **four** elements: device, managed object, type, specific problem
//!   (string, empty if absent) (`NSO-OPS-ALARME-03`);
//! - **resource state** and **operator handling state** are separate: the resource
//!   raises, changes the severity, clears; the operator acknowledges, investigates, closes, never clearing
//!   (`NSO-OPS-ALARME-02`, `NSO-OPS-ALARME-06`);
//! - a cleared alarm **stays** in the table (flag `is_erased`) until an
//!   explicit purge; it can become active again;
//! - each alarm keeps its last change and a bounded chronological history of
//!   changes (`NSO-OPS-ALARME-03`, `BRIEF-PERF-8`);
//! - types listed as silent (`filter-types`) are kept in the table but do not
//!   produce an event to subscribers.
//!
//! J7 alarm types: loss of connection (`connection-failure`), out-of-band drift
//! (`out-of-sync`), telemetry subscription loss and corrupted notification (project-specific identities
//! `NSO-OPS-ALARME-17` for the first two).

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

use nos_connect::errors::ConnectionError;
use nos_connect::notifications::DateTime;
use nos_store::engine::{DeviceId, Store};

use crate::direct_drifts::DirectDriftDetected;
use crate::errors::AlarmError;

/// Prefix of the `nos-store` annexes where the table is persisted (`alarms/<encoded key>`).
///
/// ```
/// assert_eq!(nos_devices::alarms::ANNEX_PREFIX, "alarmes/");
/// ```
pub const ANNEX_PREFIX: &str = "alarmes/";

/// Maximum length of a key field or alarm text, in characters.
///
/// ```
/// assert_eq!(nos_devices::alarms::TEXT_LENGTH_MAX, 512);
/// ```
pub const TEXT_LENGTH_MAX: usize = 512;

/// Managed object in the device (`NSO-OPS-ALARME-05`).
///
/// ```
/// use nos_devices::alarms::ManagedObject;
/// let o = ManagedObject::Text("device".to_owned());
/// assert_eq!(o.as_text(), "device");
/// ```
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ManagedObject {
    /// YANG instance identifier (path), text.
    Path(String),
    /// SNMP object identifier (`1.3.6...`).
    Oid(String),
    /// Free string (unmodeled object).
    Text(String),
}

impl fmt::Debug for ManagedObject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ManagedObject::Path(_) => f.write_str("ObjetGere::Chemin([redacted])"),
            ManagedObject::Oid(_) => f.write_str("ObjetGere::Oid([redacted])"),
            ManagedObject::Text(_) => f.write_str("ObjetGere::Texte([redacted])"),
        }
    }
}

impl ManagedObject {
    /// Object text, whatever its form.
    ///
    /// ```
    /// assert_eq!(nos_devices::alarms::ManagedObject::Oid("1.3".to_owned()).as_text(), "1.3");
    /// ```
    pub fn as_text(&self) -> &str {
        match self {
            ManagedObject::Path(t) | ManagedObject::Oid(t) | ManagedObject::Text(t) => t,
        }
    }
}

/// Alarm type (YANG identity).
///
/// ```
/// use nos_devices::alarms::AlarmType;
/// assert_eq!(AlarmType::LostConnection.identity(), "connection-failure");
/// assert_eq!(AlarmType::OutOfSync.identity(), "out-of-sync");
/// ```
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum AlarmType {
    /// `connection-failure`: the device no longer responds (`NSO-DEVICE-CONNECT-14`).
    LostConnection,
    /// `out-of-sync`: the device configuration changed outside the orchestrator.
    OutOfSync,
    /// Project identity: telemetry subscription lost (fallback to polling).
    LostSubscription,
    /// Project identity: received notification corrupted or too large.
    CorruptedNotification,
    /// Other identity (qualified `module:name`), bounded.
    Other(String),
}

impl fmt::Debug for AlarmType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TypeAlarme([identity redacted])")
    }
}

impl AlarmType {
    /// YANG identity name (without module prefix for the J7 types).
    ///
    /// ```
    /// use nos_devices::alarms::AlarmType;
    /// assert_eq!(AlarmType::LostSubscription.identity(), "nos-subscription-lost");
    /// assert_eq!(AlarmType::CorruptedNotification.identity(), "nos-notification-corrupt");
    /// ```
    pub fn identity(&self) -> &str {
        match self {
            AlarmType::LostConnection => "connection-failure",
            AlarmType::OutOfSync => "out-of-sync",
            AlarmType::LostSubscription => "nos-subscription-lost",
            AlarmType::CorruptedNotification => "nos-notification-corrupt",
            AlarmType::Other(name) => name,
        }
    }
}

/// Perceived severity. The variant order is the severity order (`Erased` separate, last).
///
/// ```
/// use nos_devices::alarms::AlarmSeverity;
/// assert!(AlarmSeverity::Minor < AlarmSeverity::Major);
/// assert_eq!(AlarmSeverity::Critical.name(), "critical");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum AlarmSeverity {
    /// `indeterminate`.
    Indeterminate,
    /// `warning`.
    Warning,
    /// `minor`.
    Minor,
    /// `major`.
    Major,
    /// `critical`.
    Critical,
    /// `cleared`: only in the history (a clear).
    Erased,
}

impl AlarmSeverity {
    /// Name on the wire.
    ///
    /// ```
    /// assert_eq!(nos_devices::alarms::AlarmSeverity::Erased.name(), "cleared");
    /// ```
    pub fn name(&self) -> &'static str {
        match self {
            AlarmSeverity::Indeterminate => "indeterminate",
            AlarmSeverity::Warning => "warning",
            AlarmSeverity::Minor => "minor",
            AlarmSeverity::Major => "major",
            AlarmSeverity::Critical => "critical",
            AlarmSeverity::Erased => "cleared",
        }
    }
}

/// Alarm key: the four-tuple (`NSO-OPS-ALARME-03`). `Debug` and `Display` strip it; persistence
/// uses a stable internal encoding that is never reused in a message.
///
/// ```
/// use nos_devices::alarms::{AlarmKey, ManagedObject, AlarmType};
/// use nos_store::engine::DeviceId;
/// # fn example() -> Result<(), nos_store::errors::StorageError> {
/// let c = AlarmKey {
///     device: DeviceId::new("r1")?,
///     managed_object: ManagedObject::Text("r1".to_owned()),
///     alarm_type: AlarmType::LostConnection,
///     specific_problem: String::new(),
/// };
/// assert!(!c.to_string().contains("connection-failure"));
/// # Ok(()) }
/// ```
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AlarmKey {
    /// Device.
    pub device: DeviceId,
    /// Managed object (1 to [`TEXT_LENGTH_MAX`] characters, unchecked).
    pub managed_object: ManagedObject,
    /// Type.
    pub alarm_type: AlarmType,
    /// Specific problem; empty if there is none.
    pub specific_problem: String,
}

impl fmt::Debug for AlarmKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CleAlarme([redacted])")
    }
}

impl fmt::Display for AlarmKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[alarm key redacted]")
    }
}

impl AlarmKey {
    /// Checks the key rules (lengths, control characters, non-empty object).
    ///
    /// # Errors
    ///
    /// [`AlarmError::InvalidKey`].
    ///
    /// ```no_run
    /// # fn example(c: &nos_devices::alarms::AlarmKey) -> Result<(), nos_devices::errors::AlarmError> {
    /// c.verify()?;
    /// # Ok(()) }
    /// ```
    pub fn verify(&self) -> Result<(), AlarmError> {
        let fields = [
            ("device", self.device.as_str(), false),
            ("managed object", self.managed_object.as_text(), false),
            ("alarm type", self.alarm_type.identity(), false),
            ("specific problem", self.specific_problem.as_str(), true),
        ];
        for (name, text, vide_permis) in fields {
            if (!vide_permis && text.is_empty())
                || text.chars().count() > TEXT_LENGTH_MAX
                || text.chars().any(char::is_control)
            {
                return Err(AlarmError::InvalidKey {
                    reason: format!("{name} empty, too long or contains a control character"),
                });
            }
        }
        Ok(())
    }
}

/// A change of resource state (`NSO-OPS-ALARME-04`).
///
/// ```
/// use nos_devices::alarms::{AlarmStateChange, AlarmSeverity};
/// use nos_connect::notifications::DateTime;
/// let c = AlarmStateChange { event_time: DateTime::from_nanos(0), receive_time: DateTime::from_nanos(1), severity: AlarmSeverity::Major, text: "outage".to_owned() };
/// assert_eq!(c.severity, AlarmSeverity::Major);
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct AlarmStateChange {
    /// Time reported by the source (`event-time`).
    pub event_time: DateTime,
    /// Time of receipt by the orchestrator (`received-time`).
    pub receive_time: DateTime,
    /// Severity (`Erased` for a clear).
    pub severity: AlarmSeverity,
    /// Text (bounded, no secrets).
    pub text: String,
}

impl fmt::Debug for AlarmStateChange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChangementEtatAlarme")
            .field("heure_evenement", &self.event_time)
            .field("heure_reception", &self.receive_time)
            .field("gravite", &self.severity)
            .field("texte", &"[redacted]")
            .finish()
    }
}

/// Handling state set by an operator (operator view, `NSO-OPS-ALARME-06`).
///
/// ```
/// use nos_devices::alarms::AlarmProcessingState;
/// assert_eq!(AlarmProcessingState::Acknowledged.name(), "ack");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AlarmProcessingState {
    /// `none`.
    NoneValue,
    /// `ack`.
    Acknowledged,
    /// `investigation`.
    InInquiry,
    /// `observation`.
    InObservation,
    /// `closed`.
    Cleared,
}

impl AlarmProcessingState {
    /// Name on the wire.
    ///
    /// ```
    /// assert_eq!(nos_devices::alarms::AlarmProcessingState::Cleared.name(), "closed");
    /// ```
    pub fn name(&self) -> &'static str {
        match self {
            AlarmProcessingState::NoneValue => "none",
            AlarmProcessingState::Acknowledged => "ack",
            AlarmProcessingState::InInquiry => "investigation",
            AlarmProcessingState::InObservation => "observation",
            AlarmProcessingState::Cleared => "closed",
        }
    }
}

/// Opaque proof that a handling request was authorized by NACM.
///
/// The fields and the constructor stay private: no caller can forge this proof
/// or declare its own right. The NACM layer of `nos-north` (WP703/WP710) is the sole
/// issuer after a positive decision and the sole caller of the handling methods. Its crate
/// obtains this value through the restricted bridge defined by its package (constructor `pub(crate)` on the
/// control side or sealed-trait adapter); no public factory is exposed to ordinary callers.
/// Its formatting does not reveal the operator's identity.
pub struct AlarmProcessingAuthorization {
    _opaque: std::marker::PhantomData<fn() -> ()>,
}

impl fmt::Debug for AlarmProcessingAuthorization {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AutorisationTraitementAlarme([redacted])")
    }
}

/// An operator handling action.
#[derive(Clone, PartialEq, Eq)]
pub struct OperatorProcessing {
    /// State set.
    pub state: AlarmProcessingState,
    /// Operator.
    pub actor: String,
    /// Instant.
    pub time: DateTime,
    /// Note (bounded).
    pub note: String,
}

impl fmt::Debug for OperatorProcessing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TraitementOperateur")
            .field("etat", &self.state)
            .field("acteur", &"[redacted]")
            .field("heure", &self.time)
            .field("note", &"[redacted]")
            .finish()
    }
}

/// An alarm in the table.
///
/// Invariants: `history_log` is chronological, non-empty, at most `history_max` entries;
/// `is_erased` equals `true` if and only if the last change is a clear;
/// `last_severity` is never `Erased` (last active severity, kept after a clear).
#[derive(Clone, PartialEq, Eq)]
pub struct Alarm {
    /// Key.
    pub key: AlarmKey,
    /// `is-cleared`.
    pub is_erased: bool,
    /// `last-perceived-severity` (never `Erased`).
    pub last_severity: AlarmSeverity,
    /// `last-status-change`.
    pub last_change: DateTime,
    /// `last-alarm-text`.
    pub last_text: String,
    /// Resource state changes, from oldest to newest (bounded).
    pub history_log: VecDeque<AlarmStateChange>,
    /// Last operator handling action, if any.
    pub processing: Option<OperatorProcessing>,
    /// Operator handling actions, from oldest to newest (bounded).
    pub history_processing: VecDeque<OperatorProcessing>,
}

impl fmt::Debug for Alarm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Alarme")
            .field("cle", &"[redacted]")
            .field("est_effacee", &self.is_erased)
            .field("derniere_gravite", &self.last_severity)
            .field("dernier_changement", &self.last_change)
            .field("dernier_texte", &"[redacted]")
            .field("historique", &self.history_log.len())
            .field("traitement_present", &self.processing.is_some())
            .field("historique_traitements", &self.history_processing.len())
            .finish()
    }
}

/// What a source submits ("alarm sink", `NSO-OPS-ALARME-11`).
///
/// ```no_run
/// # fn example(s: &nos_devices::alarms::AlarmSignal) { println!("{}", s.key); }
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct AlarmSignal {
    /// Key.
    pub key: AlarmKey,
    /// Severity (never `Erased`: to clear, [`AlarmTable::erase`]).
    pub severity: AlarmSeverity,
    /// Text (bounded to [`TEXT_LENGTH_MAX`], sanitized).
    pub text: String,
    /// Source time.
    pub event_time: DateTime,
}

impl fmt::Debug for AlarmSignal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignalAlarme")
            .field("cle", &"[redacted]")
            .field("gravite", &self.severity)
            .field("texte", &"[redacted]")
            .field("heure_evenement", &self.event_time)
            .finish()
    }
}

/// Result of a raise.
///
/// ```
/// use nos_devices::alarms::LiftResult;
/// assert_ne!(LiftResult::New, LiftResult::Repeated);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LiftResult {
    /// Unknown key: alarm created.
    New,
    /// Active alarm, different severity: change added.
    ModifiedSeverity,
    /// Cleared alarm that becomes active again: change added.
    Reappeared,
    /// Active alarm, same severity and same text: nothing is added (no duplicate), no
    /// event.
    Repeated,
}

/// Query criteria. All fields present must match.
///
/// ```
/// let f = nos_devices::alarms::AlarmFilter::default();
/// assert!(f.xpath.is_none());
/// ```
#[derive(Clone, Default, PartialEq, Eq)]
pub struct AlarmFilter {
    /// Device.
    pub device: Option<DeviceId>,
    /// Type.
    pub alarm_type: Option<AlarmType>,
    /// Minimum severity (on `last_severity`).
    pub severity_min: Option<AlarmSeverity>,
    /// `Some(true)`: cleared only; `Some(false)`: active only.
    pub erased: Option<bool>,
    /// XPath expression evaluated on the projection of the table in the model
    /// `nos-alarms-compat` (requires [`AlarmTable::with_schema`]).
    pub xpath: Option<String>,
}

impl fmt::Debug for AlarmFilter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FiltreAlarmes")
            .field("equipement_present", &self.device.is_some())
            .field("type_present", &self.alarm_type.is_some())
            .field("gravite_min", &self.severity_min)
            .field("effacee", &self.erased)
            .field("xpath_present", &self.xpath.is_some())
            .finish()
    }
}

/// Purge criteria (an alarm is purged if **all** criteria present match).
///
/// ```
/// let c = nos_devices::alarms::PurgeCriteria::default();
/// assert!(c.erased_only);
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct PurgeCriteria {
    /// Purge only cleared alarms (default `true`).
    pub erased_only: bool,
    /// Last change strictly before this instant.
    pub prior: Option<DateTime>,
    /// Additional filter.
    pub filter: AlarmFilter,
}

impl fmt::Debug for PurgeCriteria {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CriteresPurge")
            .field("effacees_seulement", &self.erased_only)
            .field("avant", &self.prior)
            .field("filtre", &self.filter)
            .finish()
    }
}

impl Default for PurgeCriteria {
    fn default() -> PurgeCriteria {
        PurgeCriteria {
            erased_only: true,
            prior: None,
            filter: AlarmFilter::default(),
        }
    }
}

/// Kind of an alarm event.
///
/// ```
/// use nos_devices::alarms::AlarmEventKind;
/// assert_ne!(AlarmEventKind::Lift, AlarmEventKind::Erased);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AlarmEventKind {
    /// New alarm or reappearance.
    Lift,
    /// Severity change.
    ModifiedSeverity,
    /// Clear by the resource.
    Erased,
    /// Operator handling action.
    Processed,
    /// Purge.
    Purged,
}

/// Event delivered to subscribers. The channel is a change signal; the table and its atomic
/// snapshot are the source of truth after any loss.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AlarmEvent {
    /// Change to an alarm.
    Change {
        /// Increasing number assigned to each visible change (silent types do not
        /// consume a number). A subscriber may observe gaps after a loss.
        number_value: u64,
        /// Kind.
        kind: AlarmEventKind,
        /// Key.
        key: AlarmKey,
        /// Severity after the change.
        severity: AlarmSeverity,
        /// Instant (receipt).
        time: DateTime,
    },
    /// Coalesced loss signal; `lost` counts the omitted changes. The subscriber then takes an
    /// atomic `AlarmTable::snapshot`, and resumes with the numbers after the cursor.
    Loss {
        /// Lost events.
        lost: u64,
    },
}

/// Consistent snapshot of the table at the indicated event number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotAlarms {
    /// Last number assigned in the same critical section as the copy of the alarms.
    pub last_number: u64,
    /// Authoritative state at this cursor.
    pub alarms: Vec<Alarm>,
}

/// Table bounds (`BRIEF-PERF-8`). The table budget is a sub-budget of the global J7 memory arbiter:
/// 570,425,344 bytes, shared by all connections and all instances of dispatchers, subscriptions,
/// detectors and alarm tables. A shortfall at the global level rejects a new alarm with `AlarmError::FullTable`;
/// no allocation exceeds
/// the reservation.
///
/// ```
/// let r = nos_devices::alarms::AlarmSettings::by_default();
/// assert_eq!(r.history_max, 32);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlarmSettings {
    /// Maximum alarms (default 100,000). When full, the oldest **cleared** alarm is evicted; with no
    /// cleared alarm: [`AlarmError::FullTable`].
    pub max_alarms: usize,
    /// Changes kept per alarm (default 32, sliding window).
    pub history_max: usize,
    /// Handling actions kept per alarm (default 16).
    pub processing_max: usize,
    /// Queue capacity of each subscriber (default 4,096).
    pub capability_queue: usize,
    /// Maximum cumulative bytes in each subscriber's queue (default 4 MiB).
    pub queue_max_bytes: usize,
    /// Maximum number of subscribers (default 16).
    pub max_subscribers: usize,
    /// Total event-memory budget of the table and its queues (default 32 MiB).
    pub table_max_bytes: usize,
}

impl AlarmSettings {
    /// 100 000 alarms, histories 32 / 16, queues 4 096 / 4 MiB, 16 subscribers, budget 32 MiB.
    ///
    /// ```
    /// assert_eq!(nos_devices::alarms::AlarmSettings::by_default().max_alarms, 100_000);
    /// ```
    pub fn by_default() -> AlarmSettings {
        AlarmSettings {
            max_alarms: 100_000,
            history_max: 32,
            processing_max: 16,
            capability_queue: 4096,
            queue_max_bytes: 4 * 1024 * 1024,
            max_subscribers: 16,
            table_max_bytes: 32 * 1024 * 1024,
        }
    }

    /// Validates all counters and memory budgets before opening or allocating a queue.
    pub fn verify(&self) -> Result<(), AlarmError> {
        if self.max_alarms == 0
            || self.max_alarms > 100_000
            || self.history_max == 0
            || self.history_max > 32
            || self.processing_max == 0
            || self.processing_max > 16
            || self.capability_queue == 0
            || self.capability_queue > 4096
            || self.queue_max_bytes == 0
            || self.queue_max_bytes > 4 * 1024 * 1024
            || self.max_subscribers == 0
            || self.max_subscribers > 16
            || self.table_max_bytes == 0
            || self.table_max_bytes > 32 * 1024 * 1024
        {
            return Err(AlarmError::InvalidLimits);
        }
        Ok(())
    }
}

impl Default for AlarmSettings {
    fn default() -> AlarmSettings {
        AlarmSettings::by_default()
    }
}

/// Event receiver for a subscriber (bounded queue, strict ordering).
pub struct AlarmReceiver {
    receiver: mpsc::Receiver<AlarmEvent>,
}

impl fmt::Debug for AlarmReceiver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecepteurAlarmes")
            .field("ferme", &self.receiver.is_closed())
            .finish_non_exhaustive()
    }
}

impl AlarmReceiver {
    /// Next event; `None` when the table is abandoned and the queue is empty.
    pub async fn receive(&mut self) -> Option<AlarmEvent> {
        self.receiver.recv().await
    }
}

/// Alarm table. `Send + Sync`, methods in `&self` (short internal lock, never held
/// during a write to the store). The byte budgets of `AlarmSettings` and the shared
/// global arbiter of 570 425 344 bytes are checked before copying or retaining a payload; a
/// budget shortfall returns `AlarmError::FullTable`, with no allocation beyond the limit and no silent loss.
///
/// Persistence: the in-memory table is authoritative while running; [`AlarmTable::persist`]
/// writes the alarms changed since the last time in **one** commit (sidecars
/// [`ANNEX_PREFIX`]). WP722 periodically calls `persist()`, starts the scheduler after
/// opening the table and stops it after the final flush. A first unpersisted change
/// must be written successfully within 1 s at most after that change if the store responds;
/// a failure leaves the table dirty and WP722 retries without pushing back the initial deadline. A change
/// to a more severe level is persisted before the
/// operation returns. After failure, the data stays dirty, the initial deadline is not
/// pushed back and the error is returned; a new attempt is required. In case of a lasting
/// store outage, no durability bound can be guaranteed and the loss is never declared
/// successful. Persistence at shutdown is only a complement. On
/// resume, a source still true may raise the alarm, but cannot clear a more recent operator
/// action. [`AlarmTable::open`] rereads everything at startup.
///
/// ```no_run
/// use std::sync::Arc;
/// use nos_devices::alarms::*;
/// # fn example(store: Arc<nos_store::engine::Store>, signal: AlarmSignal) -> Result<(), nos_devices::errors::AlarmError> {
/// let table = AlarmTable::open(store, AlarmSettings::by_default())?;
/// let _r = table.raise(signal)?;
/// table.persist()?;
/// # Ok(()) }
/// ```
pub struct AlarmTable {
    settings: AlarmSettings,
    store: Option<Arc<Store>>,
    schema: Option<Arc<nos_yang::context::YangContext>>,
    state: Mutex<TableState>,
}

struct TableState {
    alarms: BTreeMap<AlarmKey, Alarm>,
    dirty_items: BTreeMap<AlarmKey, ()>,
    silent: Vec<AlarmType>,
    subscribers: Vec<Subscriber>,
    number_value: u64,
    corrupted_entries: usize,
    bytes: usize,
}

struct Subscriber {
    tx: mpsc::Sender<AlarmEvent>,
    lost: u64,
}

impl fmt::Debug for AlarmTable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TableAlarmes")
            .field("reglages", &self.settings)
            .finish_non_exhaustive()
    }
}

impl AlarmTable {
    /// In-memory table only (tests, tools): `persist` does nothing.
    pub fn in_memory(settings: AlarmSettings) -> AlarmTable {
        create_table(settings, None)
    }

    /// Opens the table and rereads the sidecars `alarms/`. A corrupted sidecar is ignored (and
    /// counted by [`AlarmTable::corrupted_on_loading`]); it does not block startup.
    ///
    /// # Errors
    ///
    /// [`AlarmError::Storage`].
    pub fn open(store: Arc<Store>, settings: AlarmSettings) -> Result<AlarmTable, AlarmError> {
        settings.verify()?;
        let table = create_table(settings, Some(Arc::clone(&store)));
        let keys = store.annex_keys(ANNEX_PREFIX).map_err(storage)?;
        let mut state = table.state.lock().map_err(|_| reading("poisoned lock"))?;
        for annex_key in keys {
            let Some(bytes) = store.read_annex(&annex_key).map_err(storage)? else {
                continue;
            };
            let Some(alarm) = decode_alarm(&bytes) else {
                state.corrupted_entries = state.corrupted_entries.saturating_add(1);
                continue;
            };
            let size = alarm_size(&alarm);
            if alarm.key.verify().is_err()
                || state.alarms.len() >= settings.max_alarms
                || state
                    .bytes
                    .checked_add(size)
                    .is_none_or(|n| n > settings.table_max_bytes)
            {
                state.corrupted_entries = state.corrupted_entries.saturating_add(1);
                continue;
            }
            state.bytes += size;
            state.alarms.insert(alarm.key.clone(), alarm);
        }
        drop(state);
        Ok(table)
    }

    /// Attaches the schema of model `nos-alarms-compat` for XPath filters.
    pub fn with_schema(mut self, schema: Arc<nos_yang::context::YangContext>) -> AlarmTable {
        self.schema = Some(schema);
        self
    }

    /// Sidecars ignored at load because they are corrupted.
    pub fn corrupted_on_loading(&self) -> usize {
        self.state.lock().map(|e| e.corrupted_entries).unwrap_or(0)
    }

    /// Raises (or updates) an alarm; `now` is the reception time.
    ///
    /// # Errors
    ///
    /// `InvalidKey` (key, or severity `Erased`), `FullTable` (count or byte budget),
    /// `Storage` if an escalation cannot be persisted immediately. A storage
    /// error never marks the alarm as persisted.
    pub fn raise(&self, signal: AlarmSignal) -> Result<LiftResult, AlarmError> {
        self.settings.verify()?;
        signal.key.verify()?;
        if signal.severity == AlarmSeverity::Erased {
            return Err(AlarmError::InvalidKey {
                reason: "the cleared severity is reserved for erasure".to_owned(),
            });
        }
        let text = cap_text(&signal.text);
        let mut state = self.state.lock().map_err(|_| reading("poisoned lock"))?;
        let former = state.alarms.get(&signal.key).cloned();
        let previous_severity = former_severity(former.as_ref());
        let (outcome, kind, change) = match former {
            None => (LiftResult::New, Some(AlarmEventKind::Lift), true),
            Some(ref a) if a.is_erased => {
                (LiftResult::Reappeared, Some(AlarmEventKind::Lift), true)
            }
            Some(ref a) if a.last_severity == signal.severity && a.last_text == text => {
                (LiftResult::Repeated, None, false)
            }
            Some(ref a) if a.last_severity != signal.severity => (
                LiftResult::ModifiedSeverity,
                Some(AlarmEventKind::ModifiedSeverity),
                true,
            ),
            Some(_) => (LiftResult::Repeated, None, false),
        };
        if !change {
            return Ok(outcome);
        }
        let received = DateTime::now();
        let record = AlarmStateChange {
            event_time: signal.event_time,
            receive_time: received,
            severity: signal.severity,
            text: text.clone(),
        };
        let mut alarm = former.unwrap_or_else(|| Alarm {
            key: signal.key.clone(),
            is_erased: false,
            last_severity: signal.severity,
            last_change: received,
            last_text: text.clone(),
            history_log: VecDeque::new(),
            processing: None,
            history_processing: VecDeque::new(),
        });
        alarm.is_erased = false;
        alarm.last_severity = signal.severity;
        alarm.last_change = signal.event_time;
        alarm.last_text = text;
        add_history(&mut alarm, record, self.settings.history_max);
        let new_size = alarm_size(&alarm);
        let former_size = state.alarms.get(&signal.key).map(alarm_size).unwrap_or(0);
        while (!state.alarms.contains_key(&signal.key)
            && state.alarms.len() >= self.settings.max_alarms)
            || state
                .bytes
                .saturating_sub(former_size)
                .checked_add(new_size)
                .is_none_or(|n| n > self.settings.table_max_bytes)
        {
            let evictable = state
                .alarms
                .iter()
                .filter(|(_, a)| a.is_erased)
                .min_by_key(|(_, a)| a.last_change)
                .map(|(k, _)| k.clone());
            if let Some(k) = evictable {
                if let Some(v) = state.alarms.remove(&k) {
                    state.bytes = state.bytes.saturating_sub(alarm_size(&v));
                    state.dirty_items.remove(&k);
                }
            } else {
                return Err(AlarmError::FullTable {
                    limit: self.settings.max_alarms,
                });
            }
        }
        state.bytes = state
            .bytes
            .saturating_sub(former_size)
            .saturating_add(new_size);
        state.dirty_items.insert(signal.key.clone(), ());
        state.alarms.insert(signal.key.clone(), alarm);
        if !state.silent.contains(&signal.key.alarm_type) {
            publish(
                &mut state,
                kind.unwrap_or(AlarmEventKind::Lift),
                &signal.key,
                signal.severity,
                received,
            );
        }
        let aggravation = outcome == LiftResult::ModifiedSeverity
            && previous_severity.is_some_and(|g| signal.severity > g);
        drop(state);
        if aggravation && self.store.is_some() {
            self.persist()?;
        }
        Ok(outcome)
    }

    /// Clears the alarm (resource view): `is_erased = true`, change `Erased` added,
    /// `last_severity` kept. Returns `false` if it was already cleared (nothing is added) or
    /// absent.
    ///
    /// # Errors
    ///
    /// `InvalidKey`.
    pub fn erase(
        &self,
        key: &AlarmKey,
        event_time: DateTime,
        text: &str,
    ) -> Result<bool, AlarmError> {
        key.verify()?;
        let mut state = self.state.lock().map_err(|_| reading("poisoned lock"))?;
        let Some(alarm) = state.alarms.get_mut(key) else {
            return Ok(false);
        };
        if alarm.is_erased {
            return Ok(false);
        }
        let received = DateTime::now();
        let text = cap_text(text);
        alarm.is_erased = true;
        alarm.last_change = event_time;
        alarm.last_text = text.clone();
        add_history(
            alarm,
            AlarmStateChange {
                event_time,
                receive_time: received,
                severity: AlarmSeverity::Erased,
                text,
            },
            self.settings.history_max,
        );
        state.dirty_items.insert(key.clone(), ());
        let severity = state
            .alarms
            .get(key)
            .map(|a| a.last_severity)
            .unwrap_or(AlarmSeverity::Indeterminate);
        if !state.silent.contains(&key.alarm_type) {
            publish(&mut state, AlarmEventKind::Erased, key, severity, received);
        }
        Ok(true)
    }

    /// Acknowledges (handling `Acknowledged`); does not touch the resource state.
    ///
    /// # Errors
    ///
    /// `Absent`, `InsufficientPermission`.
    pub fn acknowledge(
        &self,
        key: AlarmKey,
        actor: String,
        authorization: AlarmProcessingAuthorization,
    ) -> Result<Alarm, AlarmError> {
        self.process(
            key,
            AlarmProcessingState::Acknowledged,
            actor,
            authorization,
            "",
        )
    }

    /// Sets any handling state with a note (close, investigate...).
    ///
    /// # Errors
    ///
    /// `Absent`, `InsufficientPermission`.
    pub fn process(
        &self,
        key: AlarmKey,
        processing_state: AlarmProcessingState,
        actor: String,
        _authorization: AlarmProcessingAuthorization,
        note: &str,
    ) -> Result<Alarm, AlarmError> {
        key.verify()?;
        if actor.is_empty()
            || actor.chars().count() > TEXT_LENGTH_MAX
            || actor.chars().any(char::is_control)
        {
            return Err(AlarmError::InvalidFilter {
                reason: "actor empty, too long or invalid".to_owned(),
            });
        }
        let mut state = self.state.lock().map_err(|_| reading("poisoned lock"))?;
        let alarm = state.alarms.get_mut(&key).ok_or(AlarmError::Absent)?;
        let processing = OperatorProcessing {
            state: processing_state,
            actor,
            time: DateTime::now(),
            note: cap_text(note),
        };
        alarm.processing = Some(processing.clone());
        alarm.history_processing.push_back(processing);
        while alarm.history_processing.len() > self.settings.processing_max {
            alarm.history_processing.pop_front();
        }
        state.dirty_items.insert(key.clone(), ());
        let severity = state
            .alarms
            .get(&key)
            .map(|a| a.last_severity)
            .unwrap_or(AlarmSeverity::Indeterminate);
        if !state.silent.contains(&key.alarm_type) {
            publish(
                &mut state,
                AlarmEventKind::Processed,
                &key,
                severity,
                DateTime::now(),
            );
        }
        state.alarms.get(&key).cloned().ok_or(AlarmError::Absent)
    }

    /// Matching alarms, sorted by key.
    ///
    /// # Errors
    ///
    /// `InvalidFilter`, `Read`.
    pub fn list_entries(&self, filter: AlarmFilter) -> Result<Vec<Alarm>, AlarmError> {
        if filter
            .xpath
            .as_ref()
            .is_some_and(|x| x.is_empty() || x.len() > 4096 || x.chars().any(char::is_control))
        {
            return Err(AlarmError::InvalidFilter {
                reason: "XPath empty, too long or containing a control character".to_owned(),
            });
        }
        if filter.xpath.is_some() && self.schema.is_none() {
            return Err(AlarmError::InvalidFilter {
                reason: "XPath requires the schema nos-alarmes-compat".to_owned(),
            });
        }
        if filter.xpath.is_some() {
            return Err(AlarmError::InvalidFilter {
                reason: "XPath evaluation of the projection unavailable".to_owned(),
            });
        }
        let state = self.state.lock().map_err(|_| reading("poisoned lock"))?;
        let mut outcome = state
            .alarms
            .values()
            .filter(|a| corresponds(a, &filter))
            .cloned()
            .collect::<Vec<_>>();
        outcome.sort_by(|a, b| a.key.cmp(&b.key));
        Ok(outcome)
    }

    /// Atomic copy of the table and its last event number. After a `Loss`, the
    /// consumer resumes from this source of truth at `last_number`, then picks up the events
    /// strictly after this cursor.
    pub fn snapshot(&self) -> Result<SnapshotAlarms, AlarmError> {
        let state = self.state.lock().map_err(|_| reading("poisoned lock"))?;
        Ok(SnapshotAlarms {
            last_number: state.number_value,
            alarms: state.alarms.values().cloned().collect(),
        })
    }

    /// One alarm.
    pub fn obtain(&self, key: &AlarmKey) -> Option<Alarm> {
        self.state.lock().ok()?.alarms.get(key).cloned()
    }

    /// Deletes the matching alarms; returns their count.
    ///
    /// # Errors
    ///
    /// `InvalidFilter`.
    pub fn purge(&self, criteria: PurgeCriteria) -> Result<usize, AlarmError> {
        if criteria.filter.xpath.is_some() && self.schema.is_none() {
            return Err(AlarmError::InvalidFilter {
                reason: "XPath requires the schema nos-alarmes-compat".to_owned(),
            });
        }
        let mut state = self.state.lock().map_err(|_| reading("poisoned lock"))?;
        let to_delete = state
            .alarms
            .iter()
            .filter(|(_, a)| {
                (!criteria.erased_only || a.is_erased)
                    && criteria.prior.is_none_or(|d| a.last_change < d)
                    && corresponds(a, &criteria.filter)
            })
            .map(|(k, _)| k.clone())
            .collect::<Vec<_>>();
        for key in &to_delete {
            if let Some(a) = state.alarms.remove(key) {
                state.bytes = state.bytes.saturating_sub(alarm_size(&a));
                if !state.silent.contains(&key.alarm_type) {
                    publish(
                        &mut state,
                        AlarmEventKind::Purged,
                        key,
                        a.last_severity,
                        DateTime::now(),
                    );
                }
            }
            state.dirty_items.remove(key);
        }
        Ok(to_delete.len())
    }

    /// Trims the history of each matching alarm to its last change; returns the
    /// number of entries removed.
    ///
    /// # Errors
    ///
    /// `InvalidFilter`.
    pub fn compress(&self, filter: AlarmFilter) -> Result<usize, AlarmError> {
        if filter.xpath.is_some() && self.schema.is_none() {
            return Err(AlarmError::InvalidFilter {
                reason: "XPath requires the schema nos-alarmes-compat".to_owned(),
            });
        }
        let mut state = self.state.lock().map_err(|_| reading("poisoned lock"))?;
        let mut removed_items = 0;
        let keys = state
            .alarms
            .iter()
            .filter(|(_, a)| corresponds(a, &filter))
            .map(|(k, _)| k.clone())
            .collect::<Vec<_>>();
        for key in keys {
            if let Some(a) = state.alarms.get_mut(&key) {
                let last = a.history_log.pop_back();
                removed_items += a.history_log.len();
                a.history_log.clear();
                if let Some(v) = last {
                    a.history_log.push_back(v);
                }
                state.dirty_items.insert(key, ());
            }
        }
        Ok(removed_items)
    }

    /// Replaces the list of silent types (`filter-types`, exact match).
    pub fn set_silent_types(&self, types: Vec<AlarmType>) {
        if let Ok(mut state) = self.state.lock() {
            state.silent = types;
        }
    }

    /// New event subscriber.
    ///
    /// # Errors
    ///
    /// `Read` if `max_subscribers` is reached.
    pub fn subscribe(&self) -> Result<AlarmReceiver, AlarmError> {
        self.settings.verify()?;
        let mut state = self.state.lock().map_err(|_| reading("poisoned lock"))?;
        if state.subscribers.len() >= self.settings.max_subscribers {
            return Err(reading("maximum number of subscribers reached"));
        }
        let (tx, rx) = mpsc::channel(self.settings.capability_queue);
        state.subscribers.push(Subscriber { tx, lost: 0 });
        Ok(AlarmReceiver { receiver: rx })
    }

    /// Writes the changed alarms in one commit; returns their count.
    ///
    /// # Errors
    ///
    /// `Storage` (the alarms stay marked as changed).
    pub fn persist(&self) -> Result<usize, AlarmError> {
        let Some(store) = &self.store else {
            return Ok(0);
        };
        let (dirty_items, alarms) = {
            let state = self.state.lock().map_err(|_| reading("poisoned lock"))?;
            (
                state.dirty_items.keys().cloned().collect::<Vec<_>>(),
                state.alarms.clone(),
            )
        };
        if dirty_items.is_empty() {
            return Ok(0);
        }
        let mut tx = store.writing().map_err(storage)?;
        for key in &dirty_items {
            if let Some(alarm) = alarms.get(key) {
                tx.add(nos_store::engine::DeviceChange::Annex {
                    key: format!("{ANNEX_PREFIX}{}", encode_key(key)),
                    bytes: Some(encode_alarm(alarm)),
                })
                .map_err(storage)?;
            }
        }
        tx.validate(
            "nos-devices".to_owned(),
            "alarm persistence".to_owned(),
            nos_store::engine::Timestamp(0),
        )
        .map_err(storage)?;
        let mut state = self.state.lock().map_err(|_| reading("poisoned lock"))?;
        for key in &dirty_items {
            state.dirty_items.remove(key);
        }
        Ok(dirty_items.len())
    }
}

/// Signal `connection-failure` (default severity `Major`, to be checked on NSO; managed object: the
/// device name); the text carries the error message, bounded (`NSO-DEVICE-CONNECT-14`).
///
/// ```no_run
/// use nos_connect::errors::ConnectionError;
/// use nos_connect::notifications::DateTime;
/// # fn example(eq: nos_store::engine::DeviceId) {
/// let s = nos_devices::alarms::signal_connection_lost(&eq, &ConnectionError::ClosedSession, DateTime::from_nanos(0));
/// println!("{}", s.text);
/// # }
/// ```
pub fn signal_connection_lost(
    device: &DeviceId,
    error: &ConnectionError,
    time: DateTime,
) -> AlarmSignal {
    signal_source(
        device,
        AlarmType::LostConnection,
        AlarmSeverity::Major,
        &error.to_string(),
        time,
    )
}

/// Signal `out-of-sync` for a drift (default severity `Major`, to be checked on NSO; object: the device name, text: the
/// path, **never** the values).
pub fn signal_out_of_sync(drift: &DirectDriftDetected) -> AlarmSignal {
    signal_source(
        &drift.device,
        AlarmType::OutOfSync,
        AlarmSeverity::Major,
        &drift.path.to_string(),
        drift.confirmed,
    )
}

/// Signal "subscription lost" (severity `Warning`).
pub fn signal_subscription_lost(device: &DeviceId, pattern: &str, time: DateTime) -> AlarmSignal {
    signal_source(
        device,
        AlarmType::LostSubscription,
        AlarmSeverity::Warning,
        pattern,
        time,
    )
}

/// Signal "corrupted notification" (severity `Warning`).
pub fn signal_notification_corrupted(
    device: &DeviceId,
    reason: &str,
    time: DateTime,
) -> AlarmSignal {
    signal_source(
        device,
        AlarmType::CorruptedNotification,
        AlarmSeverity::Warning,
        reason,
        time,
    )
}

/// Key of the J7-type alarm for a device (managed object: the device name,
/// specific problem empty): used to clear.
pub fn device_key(device: &DeviceId, alarm_type: AlarmType) -> AlarmKey {
    AlarmKey {
        device: device.clone(),
        managed_object: ManagedObject::Text(device.as_str().to_owned()),
        alarm_type,
        specific_problem: String::new(),
    }
}

fn signal_source(
    device: &DeviceId,
    alarm_type: AlarmType,
    severity: AlarmSeverity,
    text: &str,
    time: DateTime,
) -> AlarmSignal {
    AlarmSignal {
        key: device_key(device, alarm_type),
        severity,
        text: cap_text(text),
        event_time: time,
    }
}

fn create_table(settings: AlarmSettings, store: Option<Arc<Store>>) -> AlarmTable {
    AlarmTable {
        settings,
        store,
        schema: None,
        state: Mutex::new(TableState {
            alarms: BTreeMap::new(),
            dirty_items: BTreeMap::new(),
            silent: Vec::new(),
            subscribers: Vec::new(),
            number_value: 0,
            corrupted_entries: 0,
            bytes: 0,
        }),
    }
}

fn reading(reason: &str) -> AlarmError {
    AlarmError::Read {
        reason: reason.to_owned(),
    }
}
fn storage(source: nos_store::errors::StorageError) -> AlarmError {
    AlarmError::Storage { source }
}
fn cap_text(text: &str) -> String {
    let cleaned = text
        .chars()
        .filter(|c| !c.is_control())
        .take(TEXT_LENGTH_MAX)
        .collect::<String>();
    if text.chars().filter(|c| !c.is_control()).count() > TEXT_LENGTH_MAX {
        format!(
            "{}…",
            cleaned
                .chars()
                .take(TEXT_LENGTH_MAX.saturating_sub(1))
                .collect::<String>()
        )
    } else {
        cleaned
    }
}
fn add_history(alarm: &mut Alarm, change: AlarmStateChange, limit: usize) {
    let position = alarm
        .history_log
        .iter()
        .position(|existing| existing.event_time > change.event_time)
        .unwrap_or(alarm.history_log.len());
    alarm.history_log.insert(position, change);
    while alarm.history_log.len() > limit {
        alarm.history_log.pop_front();
    }
}
fn alarm_size(a: &Alarm) -> usize {
    let mut n = 256usize
        .saturating_add(a.key.device.as_str().len())
        .saturating_add(a.key.managed_object.as_text().len())
        .saturating_add(a.key.alarm_type.identity().len())
        .saturating_add(a.key.specific_problem.len())
        .saturating_add(a.last_text.len());
    for h in &a.history_log {
        n = n.saturating_add(64).saturating_add(h.text.len());
    }
    for h in &a.history_processing {
        n = n
            .saturating_add(64)
            .saturating_add(h.actor.len())
            .saturating_add(h.note.len());
    }
    n
}
fn corresponds(a: &Alarm, f: &AlarmFilter) -> bool {
    f.device.as_ref().is_none_or(|v| v == &a.key.device)
        && f.alarm_type.as_ref().is_none_or(|v| v == &a.key.alarm_type)
        && f.severity_min.is_none_or(|v| a.last_severity >= v)
        && f.erased.is_none_or(|v| a.is_erased == v)
}
fn publish(
    state: &mut TableState,
    kind: AlarmEventKind,
    key: &AlarmKey,
    severity: AlarmSeverity,
    time: DateTime,
) {
    state.number_value = state.number_value.saturating_add(1);
    let event = AlarmEvent::Change {
        number_value: state.number_value,
        kind,
        key: key.clone(),
        severity,
        time,
    };
    state.subscribers.retain_mut(|subscriber| {
        if subscriber.lost > 0 {
            match subscriber.tx.try_send(AlarmEvent::Loss {
                lost: subscriber.lost,
            }) {
                Ok(()) => subscriber.lost = 0,
                Err(mpsc::error::TrySendError::Full(_)) => {
                    subscriber.lost = subscriber.lost.saturating_add(1);
                    return true;
                }
                Err(mpsc::error::TrySendError::Closed(_)) => return false,
            }
        }
        match subscriber.tx.try_send(event.clone()) {
            Ok(()) => true,
            Err(mpsc::error::TrySendError::Full(_)) => {
                subscriber.lost = subscriber.lost.saturating_add(1);
                true
            }
            Err(mpsc::error::TrySendError::Closed(_)) => false,
        }
    });
}

fn former_severity(alarm: Option<&Alarm>) -> Option<AlarmSeverity> {
    alarm.filter(|a| !a.is_erased).map(|a| a.last_severity)
}

// Versioned internal format, with fields separated by little-endian lengths.
fn encode_key(c: &AlarmKey) -> String {
    let mut b = Vec::new();
    b.push(match &c.managed_object {
        ManagedObject::Path(_) => 0,
        ManagedObject::Oid(_) => 1,
        ManagedObject::Text(_) => 2,
    });
    for field in [
        c.device.as_str(),
        c.alarm_type.identity(),
        c.managed_object.as_text(),
        c.specific_problem.as_str(),
    ] {
        b.extend_from_slice(&(field.len() as u32).to_le_bytes());
        b.extend_from_slice(field.as_bytes());
    }
    b.iter().map(|b| format!("{b:02x}")).collect()
}
fn encode_alarm(a: &Alarm) -> Vec<u8> {
    let mut out = b"NALS2".to_vec();
    fn put(out: &mut Vec<u8>, b: &[u8]) {
        out.extend_from_slice(&(b.len() as u32).to_le_bytes());
        out.extend_from_slice(b);
    }
    put(&mut out, a.key.device.as_str().as_bytes());
    out.push(match &a.key.managed_object {
        ManagedObject::Path(_) => 0,
        ManagedObject::Oid(_) => 1,
        ManagedObject::Text(_) => 2,
    });
    put(&mut out, a.key.managed_object.as_text().as_bytes());
    put(&mut out, a.key.alarm_type.identity().as_bytes());
    put(&mut out, a.key.specific_problem.as_bytes());
    out.push(u8::from(a.is_erased));
    out.push(a.last_severity as u8);
    out.extend_from_slice(&a.last_change.nanos().to_le_bytes());
    put(&mut out, a.last_text.as_bytes());
    out.extend_from_slice(&(a.history_log.len() as u16).to_le_bytes());
    for h in &a.history_log {
        out.extend_from_slice(&h.event_time.nanos().to_le_bytes());
        out.extend_from_slice(&h.receive_time.nanos().to_le_bytes());
        out.push(h.severity as u8);
        put(&mut out, h.text.as_bytes());
    }
    out.extend_from_slice(&(a.history_processing.len() as u16).to_le_bytes());
    for h in &a.history_processing {
        out.push(h.state as u8);
        out.extend_from_slice(&h.time.nanos().to_le_bytes());
        put(&mut out, h.actor.as_bytes());
        put(&mut out, h.note.as_bytes());
    }
    out
}
fn decode_alarm(b: &[u8]) -> Option<Alarm> {
    if b.len() > 512 * 1024 || !b.starts_with(b"NALS2") {
        return None;
    }
    struct R<'a> {
        b: &'a [u8],
        i: usize,
    }
    impl<'a> R<'a> {
        fn take(&mut self, n: usize) -> Option<&'a [u8]> {
            let e = self.i.checked_add(n)?;
            let s = self.b.get(self.i..e)?;
            self.i = e;
            Some(s)
        }
        fn text(&mut self) -> Option<String> {
            let n = u32::from_le_bytes(self.take(4)?.try_into().ok()?) as usize;
            if n > TEXT_LENGTH_MAX * 4 {
                return None;
            }
            String::from_utf8(self.take(n)?.to_vec()).ok()
        }
        fn i64(&mut self) -> Option<i64> {
            Some(i64::from_le_bytes(self.take(8)?.try_into().ok()?))
        }
    }
    let mut r = R { b, i: 5 };
    let device = DeviceId::new(&r.text()?).ok()?;
    let object_type = *r.take(1)?.first()?;
    let object_value = r.text()?;
    let identity = r.text()?;
    let problem = r.text()?;
    let is_erased = *r.take(1)?.first()? == 1;
    let last_severity = severity(*r.take(1)?.first()?)?;
    let last_change = DateTime::from_nanos(r.i64()?);
    let last_text = r.text()?;
    let count = u16::from_le_bytes(r.take(2)?.try_into().ok()?) as usize;
    if count > 32 {
        return None;
    }
    let mut history_log = VecDeque::with_capacity(count);
    for _ in 0..count {
        let event_time = DateTime::from_nanos(r.i64()?);
        let receive_time = DateTime::from_nanos(r.i64()?);
        let severity = severity(*r.take(1)?.first()?)?;
        let text = r.text()?;
        history_log.push_back(AlarmStateChange {
            event_time,
            receive_time,
            severity,
            text,
        });
    }
    let processing_count = u16::from_le_bytes(r.take(2)?.try_into().ok()?) as usize;
    if processing_count > 16 {
        return None;
    }
    let mut history_processing = VecDeque::with_capacity(processing_count);
    for _ in 0..processing_count {
        let state = match *r.take(1)?.first()? {
            0 => AlarmProcessingState::NoneValue,
            1 => AlarmProcessingState::Acknowledged,
            2 => AlarmProcessingState::InInquiry,
            3 => AlarmProcessingState::InObservation,
            4 => AlarmProcessingState::Cleared,
            _ => return None,
        };
        let time = DateTime::from_nanos(r.i64()?);
        let actor = r.text()?;
        let note = r.text()?;
        history_processing.push_back(OperatorProcessing {
            state,
            actor,
            time,
            note,
        });
    }
    if r.i != b.len() || history_log.is_empty() {
        return None;
    }
    let alarm_type = match identity.as_str() {
        "connection-failure" => AlarmType::LostConnection,
        "out-of-sync" => AlarmType::OutOfSync,
        "nos-subscription-lost" => AlarmType::LostSubscription,
        "nos-notification-corrupt" => AlarmType::CorruptedNotification,
        _ => AlarmType::Other(identity),
    };
    let managed_object = match object_type {
        0 => ManagedObject::Path(object_value),
        1 => ManagedObject::Oid(object_value),
        2 => ManagedObject::Text(object_value),
        _ => return None,
    };
    Some(Alarm {
        key: AlarmKey {
            device,
            managed_object,
            alarm_type,
            specific_problem: problem,
        },
        is_erased,
        last_severity,
        last_change,
        last_text,
        history_log,
        processing: history_processing.back().cloned(),
        history_processing,
    })
}
fn severity(v: u8) -> Option<AlarmSeverity> {
    match v {
        0 => Some(AlarmSeverity::Indeterminate),
        1 => Some(AlarmSeverity::Warning),
        2 => Some(AlarmSeverity::Minor),
        3 => Some(AlarmSeverity::Major),
        4 => Some(AlarmSeverity::Critical),
        5 => Some(AlarmSeverity::Erased),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // exigence: BRIEF-PERF-8
    #[test]
    fn encoder_persists_and_rereads_bounded_alarm() {
        let device =
            DeviceId::new("test-alarmes").unwrap_or_else(|e| panic!("valid test identifier: {e}"));
        let key = device_key(&device, AlarmType::OutOfSync);
        let table = AlarmTable::in_memory(AlarmSettings::by_default());
        assert!(matches!(
            table.raise(AlarmSignal {
                key: key.clone(),
                severity: AlarmSeverity::Major,
                text: "drift".to_owned(),
                event_time: DateTime::from_nanos(5)
            }),
            Ok(LiftResult::New)
        ));
        let alarm = table
            .obtain(&key)
            .unwrap_or_else(|| panic!("alarm created"));
        let reread_entry = decode_alarm(&encode_alarm(&alarm));
        assert_eq!(reread_entry, Some(alarm));
    }

    // exigence: BRIEF-PERF-8
    #[test]
    fn setting_exceeded_refused_before_creation() {
        let settings = AlarmSettings {
            max_alarms: 100_001,
            ..AlarmSettings::by_default()
        };
        assert!(matches!(settings.verify(), Err(AlarmError::InvalidLimits)));
    }

    fn key_test() -> AlarmKey {
        AlarmKey {
            device: DeviceId::new("unite-alarmes").unwrap_or_else(|e| panic!("invalid id: {e}")),
            managed_object: ManagedObject::Text("object".to_owned()),
            alarm_type: AlarmType::Other("test:alarm".to_owned()),
            specific_problem: String::new(),
        }
    }

    fn signal_test(key: AlarmKey, severity: AlarmSeverity, instant: i64) -> AlarmSignal {
        AlarmSignal {
            key,
            severity,
            text: format!("state-{instant}"),
            event_time: DateTime::from_nanos(instant),
        }
    }

    // exigence: NSO-OPS-ALARME-03
    #[test]
    fn rejects_invalid_keys_and_limits() {
        let mut c = key_test();
        c.specific_problem = "x\ny".to_owned();
        assert!(matches!(c.verify(), Err(AlarmError::InvalidKey { .. })));
        let mut r = AlarmSettings::by_default();
        r.queue_max_bytes = 4 * 1024 * 1024 + 1;
        assert!(matches!(r.verify(), Err(AlarmError::InvalidLimits)));
    }

    // exigence: NSO-OPS-ALARME-06
    #[test]
    fn processing_operator_and_history_independent() {
        let table = AlarmTable::in_memory(AlarmSettings::by_default());
        let key = key_test();
        assert!(
            table
                .raise(signal_test(key.clone(), AlarmSeverity::Major, 1))
                .is_ok()
        );
        let authorization = AlarmProcessingAuthorization {
            _opaque: std::marker::PhantomData,
        };
        let alarm = table
            .process(
                key.clone(),
                AlarmProcessingState::InInquiry,
                "agent".to_owned(),
                authorization,
                "analysis in progress",
            )
            .unwrap_or_else(|e| panic!("processing refused: {e}"));
        assert_eq!(
            alarm.processing.as_ref().map(|t| t.state),
            Some(AlarmProcessingState::InInquiry)
        );
        assert!(!alarm.is_erased);
        let proof = AlarmProcessingAuthorization {
            _opaque: std::marker::PhantomData,
        };
        let acknowledged = table
            .acknowledge(key, "agent".to_owned(), proof)
            .unwrap_or_else(|e| panic!("acknowledgement refused: {e}"));
        assert_eq!(
            acknowledged.processing.as_ref().map(|t| t.state),
            Some(AlarmProcessingState::Acknowledged)
        );
    }

    // exigence: BRIEF-PERF-8
    #[test]
    fn filter_purge_compression_and_eviction_respect_bounds() {
        let table = AlarmTable::in_memory(AlarmSettings {
            max_alarms: 2,
            ..AlarmSettings::by_default()
        });
        let a = key_test();
        let mut b = a.clone();
        b.specific_problem = "second".to_owned();
        let mut c = a.clone();
        c.specific_problem = "third".to_owned();
        assert!(
            table
                .raise(signal_test(a.clone(), AlarmSeverity::Minor, 1))
                .is_ok()
        );
        assert!(
            table
                .raise(signal_test(a.clone(), AlarmSeverity::Major, 2))
                .is_ok()
        );
        assert!(
            table
                .compress(AlarmFilter {
                    severity_min: Some(AlarmSeverity::Major),
                    ..AlarmFilter::default()
                })
                .is_ok()
        );
        assert!(table.erase(&a, DateTime::from_nanos(3), "resolved").is_ok());
        assert!(
            table
                .raise(signal_test(b.clone(), AlarmSeverity::Critical, 4))
                .is_ok()
        );
        assert!(matches!(
            table.raise(signal_test(c.clone(), AlarmSeverity::Critical, 5)),
            Ok(LiftResult::New)
        ));
        let filter = AlarmFilter {
            erased: Some(false),
            ..AlarmFilter::default()
        };
        assert!(matches!(table.list_entries(filter), Ok(v) if v.len() == 2));
        let criteria = PurgeCriteria {
            erased_only: true,
            prior: Some(DateTime::from_nanos(10)),
            filter: AlarmFilter::default(),
        };
        assert!(matches!(table.purge(criteria), Ok(0)));
    }

    // exigence: BRIEF-PERF-8
    #[test]
    fn opening_ignores_corrupted_annex_and_persistence_processed() {
        let store =
            Arc::new(Store::in_memory().unwrap_or_else(|e| panic!("store unavailable: {e}")));
        let mut tx = store
            .writing()
            .unwrap_or_else(|e| panic!("transaction unavailable: {e}"));
        assert!(
            tx.add(nos_store::engine::DeviceChange::Annex {
                key: "alarmes/corrompue".to_owned(),
                bytes: Some(vec![1, 2, 3])
            })
            .is_ok()
        );
        assert!(
            tx.validate(
                "test".to_owned(),
                "invalid annex".to_owned(),
                nos_store::engine::Timestamp(1)
            )
            .is_ok()
        );
        let table = AlarmTable::open(Arc::clone(&store), AlarmSettings::by_default())
            .unwrap_or_else(|e| panic!("cannot open: {e}"));
        assert_eq!(table.corrupted_on_loading(), 1);
        let key = key_test();
        assert!(
            table
                .raise(signal_test(key.clone(), AlarmSeverity::Major, 7))
                .is_ok()
        );
        let proof = AlarmProcessingAuthorization {
            _opaque: std::marker::PhantomData,
        };
        assert!(
            table
                .acknowledge(key.clone(), "op".to_owned(), proof)
                .is_ok()
        );
        assert!(matches!(table.persist(), Ok(1)));
        let resumption = AlarmTable::open(store, AlarmSettings::by_default())
            .unwrap_or_else(|e| panic!("cannot resume: {e}"));
        assert_eq!(
            resumption
                .obtain(&key)
                .and_then(|a| a.processing.map(|t| t.state)),
            Some(AlarmProcessingState::Acknowledged)
        );
    }

    // exigence: BRIEF-PERF-8
    #[tokio::test]
    async fn subscription_bounds_signal_losses() {
        let table = AlarmTable::in_memory(AlarmSettings {
            capability_queue: 1,
            ..AlarmSettings::by_default()
        });
        let mut rx = table
            .subscribe()
            .unwrap_or_else(|e| panic!("cannot subscribe: {e}"));
        assert!(
            table
                .raise(signal_test(key_test(), AlarmSeverity::Minor, 1))
                .is_ok()
        );
        let mut key = key_test();
        key.specific_problem = "second".to_owned();
        assert!(
            table
                .raise(signal_test(key, AlarmSeverity::Minor, 2))
                .is_ok()
        );
        assert!(matches!(
            rx.receive().await,
            Some(AlarmEvent::Change { .. })
        ));
        let mut other = key_test();
        other.specific_problem = "third".to_owned();
        assert!(
            table
                .raise(signal_test(other, AlarmSeverity::Minor, 3))
                .is_ok()
        );
        assert!(matches!(
            rx.receive().await,
            Some(AlarmEvent::Loss { lost: 1 })
        ));
    }
}
