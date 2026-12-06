//! Live drift detection: changes pushed by the device (YANG-Push, gNMI)
//! are compared, leaf by leaf, to the expected configuration (copy kept by M3).
//!
//! J7 contract (WP702, section 5). Bodies implemented by WP714.
//!
//! The detector is a **pure state machine**: it does not read the clock (the instant comes from
//! each call), opens no connection and never blocks. Its inputs are the events
//! of `nos_connect::subscriptions` converted to [`ChangeNotification`], the starts and ends of
//! orchestrator transactions, and the passage of time ([`DirectDriftDetector::deadline`]).
//! Its outputs are [`DriftEvent`] (confirmed drift, resolved drift, scheduled resynchronization
//! ). The full state comparison is delegated to a [`Resynchronizer`].
//!
//! Fixed rules:
//!
//! 1. **Zero false drift caused by the orchestrator**: a change under a path of a transaction
//!    that is open, or closed for less than `grace_window`, is set aside; at the end of the window,
//!    the **last** observed value of each set-aside path is compared to the expected value (which
//!    then contains the commit): only true drifts remain.
//! 2. **Damping**: a drift is only confirmed after `damping` without a return to the expected value;
//!    a return within this delay emits nothing.
//! 3. **Idempotence**: an already reported drift is not reported again until it is resolved.
//! 4. **State data ignored**: a `config false` path is never a drift.
//! 5. **Defaults**: an observed value equal to the schema default of a leaf absent from the
//!    kept copy is not a drift (`with-defaults`, RFC 6243).
//! 6. **Any loss triggers a resynchronization**: sequence gap, incomplete update,
//!    queue loss, disconnection, overflow of pending drifts.
//! 7. **Fallback**: a device without pushed telemetry is tracked by spaced polling
//!    ([`ChangeSource::Poll`]), via the same [`Resynchronizer`].

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use nos_connect::notifications::DateTime;
use nos_connect::subscriptions::{ObservedChange, ResynchronizationCause};
use nos_data::path::DataPath;
use nos_data::tree::DataTree;
use nos_data::value::DataValue;
use nos_store::engine::DeviceId;

use crate::errors::DriftError;

/// What the device offers to be tracked, as read at connection (NETCONF capabilities,
/// announced modules, `Capabilities` gNMI).
///
/// ```
/// use nos_devices::direct_drifts::TelemetryOffer;
/// let o = TelemetryOffer::default();
/// assert!(!o.yang_push_on_change);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TelemetryOffer {
    /// YANG-Push `on-change` (modules `ietf-subscribed-notifications`, `ietf-yang-push` with the
    /// function `on-change`, and `:interleave`).
    pub yang_push_on_change: bool,
    /// Periodic YANG-Push only.
    pub yang_periodic_push: bool,
    /// gNMI `Subscribe` `ON_CHANGE`.
    pub gnmi_on_change: bool,
    /// gNMI `Subscribe` `SAMPLE`.
    pub gnmi_sample: bool,
}

/// Source of changes for a tracked device.
///
/// ```
/// use nos_devices::direct_drifts::ChangeSource;
/// let s = ChangeSource::Poll { period: std::time::Duration::from_secs(300) };
/// assert!(matches!(s, ChangeSource::Poll { .. }));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeSource {
    /// YANG-Push `on-change` on `running`.
    YangPushOnChange,
    /// Periodic YANG-Push on `running` (period in centiseconds).
    YangPushPeriodic {
        /// Period, in centiseconds.
        period_cs: u32,
    },
    /// gNMI `ON_CHANGE`.
    GnmiOnChange,
    /// gNMI `SAMPLE`.
    GnmiSample {
        /// Interval.
        interval: Duration,
    },
    /// Fallback: full re-read scheduled every `period`.
    Poll {
        /// Period between two re-reads.
        period: Duration,
    },
}

/// Chooses the source, in this order of preference: YANG-Push `on-change`, gNMI `ON_CHANGE`,
/// periodic YANG-Push, gNMI `SAMPLE`, polling. The periods come from `settings`
/// (`period_sample`, `period_poll`). Pure.
///
/// ```no_run
/// use nos_devices::direct_drifts::{choose_source, TelemetryOffer, DetectorSettings, ChangeSource};
/// let s = choose_source(&TelemetryOffer::default(), &DetectorSettings::by_default());
/// assert!(matches!(s, ChangeSource::Poll { .. }));
/// ```
pub fn choose_source(offer: &TelemetryOffer, settings: &DetectorSettings) -> ChangeSource {
    if offer.yang_push_on_change {
        ChangeSource::YangPushOnChange
    } else if offer.gnmi_on_change {
        ChangeSource::GnmiOnChange
    } else if offer.yang_periodic_push {
        ChangeSource::YangPushPeriodic {
            period_cs: u32::try_from(settings.period_sample.as_millis() / 10).unwrap_or(u32::MAX),
        }
    } else if offer.gnmi_sample {
        ChangeSource::GnmiSample {
            interval: settings.period_sample,
        }
    } else {
        ChangeSource::Poll {
            period: settings.period_poll,
        }
    }
}

/// Content of a change notification.
#[derive(Clone)]
pub enum ChangeContent {
    /// Changes leaf by leaf (`push-change-update`, gNMI updates).
    Delta(Vec<ObservedChange>),
    /// Complete view of the selection (`push-update`, gNMI initial state): compared with the expected
    /// **under the selection only**.
    Complete(DataTree),
    /// The source reports a loss: full resynchronization.
    Resynchronize(ResynchronizationCause),
    /// The source is lost (subscription ended, refused, permanent cut): the detector
    /// switches the device to polling and schedules a re-read.
    LostSource {
        /// Short reason, without secret.
        reason: String,
    },
}

impl fmt::Debug for ChangeContent {
    /// Without values: number of changes or of nodes.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ChangeContent::Delta(c) => f.debug_tuple("Delta").field(&c.len()).finish(),
            ChangeContent::Complete(a) => f.debug_tuple("Complete").field(&a.size()).finish(),
            ChangeContent::Resynchronize(c) => f.debug_tuple("Resynchronize").field(c).finish(),
            ChangeContent::LostSource { reason } => f
                .debug_struct("LostSource")
                .field("raison", reason)
                .finish(),
        }
    }
}

/// One input of the detector.
///
/// ```no_run
/// # fn example(n: &nos_devices::direct_drifts::ChangeNotification) {
/// println!("{} {}", n.device, n.received);
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct ChangeNotification {
    /// Device.
    pub device: DeviceId,
    /// Reception instant (orchestrator clock; used as "now").
    pub received: DateTime,
    /// Content.
    pub content: ChangeContent,
}

/// Expected value of a leaf, read from the guarded copy.
///
/// ```
/// use nos_devices::direct_drifts::ExpectedValue;
/// assert_eq!(ExpectedValue::Absent, ExpectedValue::Absent);
/// ```
#[derive(Clone, PartialEq, Eq)]
pub enum ExpectedValue {
    /// The leaf does not exist and has no default.
    Absent,
    /// Explicit value.
    Explicit(DataValue),
    /// Absent from the copy, but the schema gives this
    /// default (an observation equal to it is not a drift).
    DefaultValue(DataValue),
}

impl fmt::Debug for ExpectedValue {
    /// Without the value (it may be secret).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ExpectedValue::Absent => f.write_str("Absent"),
            ExpectedValue::Explicit(_) => f.write_str("Explicit(…)"),
            ExpectedValue::DefaultValue(_) => f.write_str("Default(…)"),
        }
    }
}

/// Access to the expected configuration (copy guarded by M3,
/// schema by M1). Implemented by WP714 on `nos-store`; the tests provide
/// one in memory. Must be fast (no network): a branch or leaf
/// fingerprint read, never a full copy of the tree (`BRIEF-PERF-8`).
pub trait ExpectedConfiguration: Send + Sync {
    /// Expected value of leaf `path`.
    ///
    /// # Errors
    ///
    /// [`DriftError::ReadConfiguration`], [`DriftError::InvalidData`] (out of schema).
    fn value_expected(
        &self,
        device: &DeviceId,
        path: &DataPath,
    ) -> Result<ExpectedValue, DriftError>;

    /// `true` if `path` is configuration (`config true`); `false` for state.
    fn is_configuration(&self, device: &DeviceId, path: &DataPath) -> bool;
}

/// Reason for a full re-read.
///
/// ```
/// use nos_devices::direct_drifts::ResynchronizationPattern;
/// assert!(matches!(ResynchronizationPattern::Poll, ResynchronizationPattern::Poll));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResynchronizationPattern {
    /// Reported by the source.
    Source(ResynchronizationCause),
    /// Deadline of the fallback polling.
    Poll,
    /// Source lost, switch to polling.
    LostSource,
    /// Too many pending drifts for this device.
    Overflow,
    /// Requested by the caller ([`DirectDriftDetector::resynchronize`]).
    Requested,
}

/// Schedules a full comparison of the state **without waiting** for
/// it to be done. The caller calls [`DirectDriftDetector::resynchronization_terminated`] again when it is. Two
/// requests for the same device before it ends count as one.
pub trait Resynchronizer: Send + Sync {
    /// Schedules the re-read.
    ///
    /// # Errors
    ///
    /// [`DriftError::Application`] (queue full, scheduler stopped).
    fn schedule_at(
        &self,
        device: &DeviceId,
        pattern: ResynchronizationPattern,
    ) -> Result<(), DriftError>;
}

/// Identifier of an orchestrator transaction, as given
/// by M4 (the detector does not depend on `nos-txn`).
///
/// ```
/// use nos_devices::direct_drifts::LocalTransactionId;
/// assert_eq!(LocalTransactionId(4).0, 4);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LocalTransactionId(pub u64);

/// A confirmed drift. `Debug` does **not** show the values (a configuration value may be a
/// secret): only their presence.
#[derive(Clone, PartialEq, Eq)]
pub struct DirectDriftDetected {
    /// Device.
    pub device: DeviceId,
    /// Leaf (or deleted node).
    pub path: DataPath,
    /// Expected value (`None`: absent).
    pub expected: Option<DataValue>,
    /// Observed value (`None`: deleted).
    pub observe: Option<DataValue>,
    /// First observation.
    pub first_seen: DateTime,
    /// Confirmation (end of damping).
    pub confirmed: DateTime,
    /// Source.
    pub source: ChangeSource,
}

impl fmt::Debug for DirectDriftDetected {
    /// Without the values.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EcartDirectDetecte")
            .field("equipement", &self.device)
            .field("chemin", &self.path)
            .field("attendu_present", &self.expected.is_some())
            .field("observe_present", &self.observe.is_some())
            .field("premier_vu", &self.first_seen)
            .field("confirme", &self.confirmed)
            .field("source", &self.source)
            .finish()
    }
}

/// Output of the detector, in order of production.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DriftEvent {
    /// Confirmed drift (once per path until it is resolved).
    Drift(DirectDriftDetected),
    /// A reported drift has disappeared (value back to expected, or re-read in phase).
    Resolved {
        /// Device.
        device: DeviceId,
        /// Path.
        path: DataPath,
        /// Instant.
        a: DateTime,
    },
    /// A full re-read has been scheduled.
    ScheduledResynchronization {
        /// Device.
        device: DeviceId,
        /// Reason.
        pattern: ResynchronizationPattern,
    },
}

/// Detector settings (`BRIEF-PERF-8`: everything is bounded per device, nothing depends on the
/// total number of devices except `max_devices`). The local sub-budgets are also subject to the
/// global memory arbiter J7: 570 425 344 bytes shared among all connections and all
/// dispatchers, subscriptions, detectors and alarm tables. Any load is reserved
/// before allocation; at the global ceiling, the change is dropped, counted as a
/// loss, and triggers a resynchronization without additional allocation.
///
/// ```
/// let r = nos_devices::direct_drifts::DetectorSettings::by_default();
/// assert_eq!(r.damping, std::time::Duration::from_millis(500));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DetectorSettings {
    /// Damping before confirmation (default 500 ms).
    pub damping: Duration,
    /// Grace window after the end of an orchestrator transaction (default 2 s).
    pub grace_window: Duration,
    /// Period of the fallback polling (default 300 s).
    pub period_poll: Duration,
    /// gNMI sampling interval or YANG-Push period when only the periodic offer
    /// exists (default 60 s).
    pub period_sample: Duration,
    /// Devices tracked at most (default 20 000).
    pub max_devices: usize,
    /// Pending drifts (damping or window) per device; beyond that: everything is forgotten and
    /// a re-read is scheduled (default 1 024).
    pub pending_max: usize,
    /// Bytes of pending changes per device (default 8 MiB).
    pub max_wait_bytes: usize,
    /// Unresolved reported drifts kept per device; beyond that: re-read (default 4 096).
    pub signaled_max: usize,
    /// Bytes of reported drifts per device (default 16 MiB).
    pub signaled_max_bytes: usize,
    /// Total byte budget of the changes tracked by this detector (default 128 MiB).
    pub detector_max_bytes: usize,
}

impl DetectorSettings {
    /// Durations 500 ms, 2 s, 300 s, 60 s; 20 000 devices; 1 024 / 8 MiB pending per device,
    /// 4 096 / 16 MiB reported per device, 128 MiB cumulative.
    ///
    /// ```
    /// let r = nos_devices::direct_drifts::DetectorSettings::by_default();
    /// assert_eq!(r.max_devices, 20_000);
    /// ```
    pub fn by_default() -> DetectorSettings {
        DetectorSettings {
            damping: Duration::from_millis(500),
            grace_window: Duration::from_secs(2),
            period_poll: Duration::from_secs(300),
            period_sample: Duration::from_secs(60),
            max_devices: 20_000,
            pending_max: 1024,
            max_wait_bytes: 8 * 1024 * 1024,
            signaled_max: 4096,
            signaled_max_bytes: 16 * 1024 * 1024,
            detector_max_bytes: 128 * 1024 * 1024,
        }
    }

    /// Rejects a zero period, any duration above 24 h, and settings whose composed deadline
    /// overflows. Deadlines are computed with `checked_add`; an overflow returns
    /// `InvalidSettings`, never a panic nor an implicitly saturated deadline.
    pub fn verify(&self) -> Result<(), DriftError> {
        let day = Duration::from_secs(24 * 60 * 60);
        let invalid = self.damping > day
            || self.grace_window > day
            || self.period_poll.is_zero()
            || self.period_poll > day
            || self.period_sample.is_zero()
            || self.period_sample > day
            || self.max_devices == 0
            || self.pending_max == 0
            || self.max_wait_bytes == 0
            || self.signaled_max == 0
            || self.signaled_max_bytes == 0
            || self.detector_max_bytes == 0
            || self.detector_max_bytes > 128 * 1024 * 1024
            || self.max_wait_bytes > self.detector_max_bytes
            || self.signaled_max_bytes > self.detector_max_bytes;
        if invalid {
            return Err(DriftError::InvalidSettings {
                reason: "duration or budget outside the J7 limits".to_owned(),
            });
        }
        let max_nanos = i64::MAX as u128;
        for duration in [
            self.damping,
            self.grace_window,
            self.period_poll,
            self.period_sample,
        ] {
            if duration.as_nanos() > max_nanos {
                return Err(DriftError::InvalidSettings {
                    reason: "deadline not representable".to_owned(),
                });
            }
        }
        Ok(())
    }
}

impl Default for DetectorSettings {
    fn default() -> DetectorSettings {
        DetectorSettings::by_default()
    }
}

/// Live drift detector for a whole fleet. `Send`; methods
/// in `&mut self` (one owner; to parallelize, the caller
/// spreads the devices across several detectors).
///
/// ```no_run
/// use std::sync::Arc;
/// use nos_devices::direct_drifts::*;
/// # fn example(expected_value: Arc<dyn ExpectedConfiguration>, resync: Arc<dyn Resynchronizer>,
/// #     eq: nos_store::engine::DeviceId, n: ChangeNotification) -> Result<(), nos_devices::errors::DriftError> {
/// let mut d = DirectDriftDetector::new(DetectorSettings::by_default(), expected_value, resync);
/// d.start(eq, ChangeSource::YangPushOnChange)?;
/// for event in d.process(n)? {
///     println!("{event:?}");
/// }
/// # Ok(()) }
/// ```
pub struct DirectDriftDetector {
    settings: DetectorSettings,
    expected_value: Arc<dyn ExpectedConfiguration>,
    resynchronizer: Arc<dyn Resynchronizer>,
    devices: HashMap<DeviceId, DeviceState>,
    guarded_bytes: usize,
}

#[derive(Clone)]
struct PendingChange {
    observe: Option<DataValue>,
    expected: Option<DataValue>,
    first_seen: DateTime,
    deadline: DateTime,
}

#[derive(Clone)]
struct GraceWindow {
    path: DataPath,
    deadline: DateTime,
}

struct DeviceState {
    source: ChangeSource,
    next_deadline: DateTime,
    transactions: HashMap<LocalTransactionId, Vec<DataPath>>,
    grace: Vec<GraceWindow>,
    deferred_items: HashMap<DataPath, (Option<DataValue>, DateTime)>,
    waiting: HashMap<DataPath, PendingChange>,
    signaled: HashMap<DataPath, DirectDriftDetected>,
    resynchronization_in_progress: bool,
}

impl fmt::Debug for DirectDriftDetector {
    /// Settings only.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DetecteurEcartsDirect")
            .field("reglages", &self.settings)
            .field("equipements", &self.devices.len())
            .finish_non_exhaustive()
    }
}

impl DirectDriftDetector {
    /// Empty detector.
    pub fn new(
        settings: DetectorSettings,
        expected_value: Arc<dyn ExpectedConfiguration>,
        resynchronizer: Arc<dyn Resynchronizer>,
    ) -> DirectDriftDetector {
        DirectDriftDetector {
            settings,
            expected_value,
            resynchronizer,
            devices: HashMap::new(),
            guarded_bytes: 0,
        }
    }

    /// Starts tracking a device with this source. For `Poll`, the first re-read is due at the first
    /// [`DirectDriftDetector::deadline`] following `period`.
    ///
    /// # Errors
    ///
    /// `AlreadyTracked`, `LimitReached` (`max_devices`). (`Connection` and `AbsentCapability`
    /// come from the setup of the source by the caller, which wraps them.)
    pub fn start(&mut self, device: DeviceId, source: ChangeSource) -> Result<(), DriftError> {
        self.settings.verify()?;
        if self.devices.contains_key(&device) {
            return Err(DriftError::AlreadyTracked { device });
        }
        if self.devices.len() >= self.settings.max_devices {
            return Err(DriftError::LimitReached {
                what: "tracked devices".to_owned(),
                limit: self.settings.max_devices,
            });
        }
        let zero = DateTime::from_nanos(0);
        let next_deadline = match source {
            ChangeSource::Poll { period } => {
                add_duration(zero, period).ok_or_else(|| DriftError::InvalidSettings {
                    reason: "first polling deadline not representable".to_owned(),
                })?
            }
            _ => zero,
        };
        self.devices.insert(
            device,
            DeviceState {
                source,
                next_deadline,
                transactions: HashMap::new(),
                grace: Vec::new(),
                deferred_items: HashMap::new(),
                waiting: HashMap::new(),
                signaled: HashMap::new(),
                resynchronization_in_progress: false,
            },
        );
        Ok(())
    }

    /// Stops tracking and frees all the state of the device
    /// (pending drifts, reported drifts, windows).
    ///
    /// # Errors
    ///
    /// `UnknownDevice`.
    pub fn stop(&mut self, device: &DeviceId) -> Result<(), DriftError> {
        let state = self
            .devices
            .remove(device)
            .ok_or_else(|| DriftError::UnknownDevice {
                device: device.clone(),
            })?;
        self.guarded_bytes = self.guarded_bytes.saturating_sub(occupancy_state(&state));
        Ok(())
    }

    /// Processes a notification; `notification.received` serves as "now"
    /// (expired deadlines are processed first).
    ///
    /// # Errors
    ///
    /// `UnknownDevice`, `InvalidData`, `ReadConfiguration`; `Application` if the requested
    /// re-read could not be scheduled. On error, the detector state for
    /// this device is unchanged.
    pub fn process(
        &mut self,
        notification: ChangeNotification,
    ) -> Result<Vec<DriftEvent>, DriftError> {
        let eq = notification.device.clone();
        if !self.devices.contains_key(&eq) {
            return Err(DriftError::UnknownDevice { device: eq });
        }
        let mut events = self.deadline(notification.received);
        match notification.content {
            ChangeContent::Delta(changes) => {
                for change in changes {
                    self.process_delta(&eq, change, notification.received, &mut events)?;
                }
            }
            ChangeContent::Complete(tree) => {
                for (path, node) in tree.browse() {
                    if let Some(value) = node.value()
                        && self.expected_value.is_configuration(&eq, &path)
                    {
                        self.process_delta(
                            &eq,
                            ObservedChange {
                                path,
                                value: Some(value.clone()),
                            },
                            notification.received,
                            &mut events,
                        )?;
                    }
                }
            }
            ChangeContent::Resynchronize(cause) => {
                self.request_resynchronization(
                    &eq,
                    ResynchronizationPattern::Source(cause),
                    &mut events,
                )?;
            }
            ChangeContent::LostSource { .. } => {
                let period = self.settings.period_poll;
                let next_entry =
                    add_duration(notification.received, period).unwrap_or(notification.received);
                if let Some(state) = self.devices.get_mut(&eq) {
                    state.source = ChangeSource::Poll { period };
                    state.next_deadline = next_entry;
                }
                self.request_resynchronization(
                    &eq,
                    ResynchronizationPattern::LostSource,
                    &mut events,
                )?;
            }
        }
        Ok(events)
    }

    /// Lets time pass: confirms the drifts whose damping has ended, closes the expired grace
    /// windows (targeted comparison), schedules the polls that are due.
    pub fn deadline(&mut self, now: DateTime) -> Vec<DriftEvent> {
        let ids: Vec<DeviceId> = self.devices.keys().cloned().collect();
        let mut results = Vec::new();
        for eq in ids {
            let expires: Vec<DataPath> = self
                .devices
                .get(&eq)
                .map(|e| {
                    e.grace
                        .iter()
                        .filter(|f| f.deadline <= now)
                        .map(|f| f.path.clone())
                        .collect()
                })
                .unwrap_or_default();
            if let Some(state) = self.devices.get_mut(&eq) {
                state.grace.retain(|f| f.deadline > now);
            }
            let deferred_to_recheck: Vec<(DataPath, Option<DataValue>, DateTime)> =
                if expires.is_empty() {
                    Vec::new()
                } else if let Some(state) = self.devices.get_mut(&eq) {
                    let matching_keys: Vec<DataPath> = state
                        .deferred_items
                        .keys()
                        .filter(|leaf_path| expires.iter().any(|p| paths_overlap(p, leaf_path)))
                        .cloned()
                        .collect();
                    let mut extracted = Vec::with_capacity(matching_keys.len());
                    for key in matching_keys {
                        if let Some((value, received)) = state.deferred_items.remove(&key) {
                            extracted.push((key, value, received));
                        }
                    }
                    extracted
                } else {
                    Vec::new()
                };
            for (path, value, received) in deferred_to_recheck {
                let _ =
                    self.process_delta(&eq, ObservedChange { path, value }, received, &mut results);
            }
            let due: Vec<(DataPath, PendingChange)> = self
                .devices
                .get(&eq)
                .map(|e| {
                    e.waiting
                        .iter()
                        .filter(|(_, v)| v.deadline <= now)
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect()
                })
                .unwrap_or_default();
            for (path, waiting) in due {
                let can_signal = self.devices.get(&eq).is_some_and(|state| {
                    state.signaled.contains_key(&path)
                        || (state.signaled.len() < self.settings.signaled_max
                            && change_cost(&path, &waiting.observe)
                                .saturating_add(value_cost(waiting.expected.as_ref()))
                                <= self
                                    .settings
                                    .signaled_max_bytes
                                    .saturating_sub(occupancy_signaled(state)))
                });
                if !can_signal {
                    let mut events = Vec::new();
                    let _ = self.request_resynchronization(
                        &eq,
                        ResynchronizationPattern::Overflow,
                        &mut events,
                    );
                    results.extend(events);
                    continue;
                }
                if let Some(state) = self.devices.get_mut(&eq) {
                    state.waiting.remove(&path);
                    let source = state.source;
                    let drift = DirectDriftDetected {
                        device: eq.clone(),
                        path: path.clone(),
                        expected: waiting.expected,
                        observe: waiting.observe,
                        first_seen: waiting.first_seen,
                        confirmed: waiting.deadline,
                        source,
                    };
                    state.signaled.insert(path, drift.clone());
                    results.push(DriftEvent::Drift(drift));
                }
            }
            let poll = self.devices.get(&eq).is_some_and(|e| {
                matches!(e.source, ChangeSource::Poll { .. }) && e.next_deadline <= now
            });
            if poll {
                let period = self.settings.period_poll;
                if let Some(state) = self.devices.get_mut(&eq) {
                    state.next_deadline = add_duration(now, period).unwrap_or(now);
                }
                let _ = self.schedule_resync_without_error(
                    &eq,
                    ResynchronizationPattern::Poll,
                    &mut results,
                );
            }
        }
        self.guarded_bytes = self.recalculate_bytes();
        results
    }

    /// An orchestrator transaction starts on these paths (subtrees) of the device.
    ///
    /// # Errors
    ///
    /// `UnknownDevice`.
    pub fn transaction_start(
        &mut self,
        device: &DeviceId,
        transaction: LocalTransactionId,
        paths: Vec<DataPath>,
        _now: DateTime,
    ) -> Result<(), DriftError> {
        let state = self
            .devices
            .get_mut(device)
            .ok_or_else(|| DriftError::UnknownDevice {
                device: device.clone(),
            })?;
        state.transactions.insert(transaction, paths);
        Ok(())
    }

    /// The transaction is finished (committed or aborted): the grace window starts.
    ///
    /// # Errors
    ///
    /// `UnknownDevice`.
    pub fn transaction_end(
        &mut self,
        device: &DeviceId,
        transaction: LocalTransactionId,
        now: DateTime,
    ) -> Result<(), DriftError> {
        let paths = self
            .devices
            .get_mut(device)
            .ok_or_else(|| DriftError::UnknownDevice {
                device: device.clone(),
            })?
            .transactions
            .remove(&transaction)
            .ok_or_else(|| DriftError::InvalidData {
                device: device.clone(),
                reason: "unknown transaction end".to_owned(),
            })?;
        let deadline = add_duration(now, self.settings.grace_window).ok_or_else(|| {
            DriftError::InvalidSettings {
                reason: "grace deadline not representable".to_owned(),
            }
        })?;
        let state = self
            .devices
            .get_mut(device)
            .ok_or_else(|| DriftError::UnknownDevice {
                device: device.clone(),
            })?;
        for path in paths {
            state.grace.push(GraceWindow { path, deadline });
        }
        Ok(())
    }

    /// Schedules a full re-read of the device (reason
    /// `Requested`) and forgets its pending drifts.
    ///
    /// # Errors
    ///
    /// `UnknownDevice`, `Application`.
    pub fn resynchronize(&mut self, device: &DeviceId) -> Result<(), DriftError> {
        let mut events = Vec::new();
        self.request_resynchronization(device, ResynchronizationPattern::Requested, &mut events)
    }

    /// The full re-read is done. `in_phase`: the guarded copy and the device are equal (then each
    /// reported drift becomes `Resolved`); otherwise the reported drifts are kept (the full report
    /// comes from `drifts::verify_drifts`, not from the detector).
    ///
    /// # Errors
    ///
    /// `UnknownDevice`.
    pub fn resynchronization_terminated(
        &mut self,
        device: &DeviceId,
        in_phase: bool,
        now: DateTime,
    ) -> Result<Vec<DriftEvent>, DriftError> {
        let state = self
            .devices
            .get_mut(device)
            .ok_or_else(|| DriftError::UnknownDevice {
                device: device.clone(),
            })?;
        state.resynchronization_in_progress = false;
        let mut results = Vec::new();
        if in_phase {
            let paths: Vec<_> = state.signaled.keys().cloned().collect();
            for path in paths {
                state.signaled.remove(&path);
                results.push(DriftEvent::Resolved {
                    device: device.clone(),
                    path,
                    a: now,
                });
            }
        }
        self.guarded_bytes = self.recalculate_bytes();
        Ok(results)
    }

    /// Current source of the device (after any switch to polling).
    pub fn source(&self, device: &DeviceId) -> Option<ChangeSource> {
        self.devices.get(device).map(|e| e.source)
    }

    /// Number of tracked devices.
    pub fn tracked_count(&self) -> usize {
        self.devices.len()
    }
}

impl DirectDriftDetector {
    fn process_delta(
        &mut self,
        eq: &DeviceId,
        change: ObservedChange,
        received: DateTime,
        outputs: &mut Vec<DriftEvent>,
    ) -> Result<(), DriftError> {
        if !self.expected_value.is_configuration(eq, &change.path) {
            return Ok(());
        }
        let retained = self.devices.get(eq).is_some_and(|state| {
            state
                .transactions
                .values()
                .flatten()
                .any(|p| paths_overlap(p, &change.path))
                || state
                    .grace
                    .iter()
                    .any(|g| g.deadline > received && paths_overlap(&g.path, &change.path))
        });
        if retained {
            let cost = change_cost(&change.path, &change.value);
            self.verify_budget(eq, cost, true)?;
            let state = self
                .devices
                .get_mut(eq)
                .ok_or_else(|| DriftError::UnknownDevice { device: eq.clone() })?;
            state
                .deferred_items
                .insert(change.path, (change.value, received));
            self.guarded_bytes = self.recalculate_bytes();
            return Ok(());
        }
        let value_expected = self.expected_value.value_expected(eq, &change.path)?;
        let (expected, identical) = match value_expected {
            ExpectedValue::Absent => (None, change.value.is_none()),
            ExpectedValue::Explicit(v) => (Some(v.clone()), change.value.as_ref() == Some(&v)),
            ExpectedValue::DefaultValue(v) => (
                Some(v.clone()),
                change.value.as_ref().is_none_or(|observe| observe == &v),
            ),
        };
        if identical {
            if let Some(state) = self.devices.get_mut(eq) {
                state.waiting.remove(&change.path);
                if state.signaled.remove(&change.path).is_some() {
                    outputs.push(DriftEvent::Resolved {
                        device: eq.clone(),
                        path: change.path,
                        a: received,
                    });
                }
            }
            self.guarded_bytes = self.recalculate_bytes();
            return Ok(());
        }
        if self
            .devices
            .get(eq)
            .is_some_and(|e| e.signaled.contains_key(&change.path))
        {
            return Ok(());
        }
        if let Some(existing) = self
            .devices
            .get_mut(eq)
            .and_then(|e| e.waiting.get_mut(&change.path))
        {
            existing.observe = change.value;
        } else {
            let deadline = add_duration(received, self.settings.damping).ok_or_else(|| {
                DriftError::InvalidSettings {
                    reason: "damping deadline not representable".to_owned(),
                }
            })?;
            let cost = change_cost(&change.path, &change.value)
                .saturating_add(value_cost(expected.as_ref()));
            self.verify_budget(eq, cost, false)?;
            let state = self
                .devices
                .get_mut(eq)
                .ok_or_else(|| DriftError::UnknownDevice { device: eq.clone() })?;
            state.waiting.insert(
                change.path.clone(),
                PendingChange {
                    observe: change.value,
                    expected,
                    first_seen: received,
                    deadline,
                },
            );
        }
        self.guarded_bytes = self.recalculate_bytes();
        if self.settings.damping.is_zero() {
            outputs.extend(self.deadline(received));
        }
        Ok(())
    }

    fn verify_budget(
        &mut self,
        eq: &DeviceId,
        addition: usize,
        deferred: bool,
    ) -> Result<(), DriftError> {
        let state = self
            .devices
            .get(eq)
            .ok_or_else(|| DriftError::UnknownDevice { device: eq.clone() })?;
        let device_bytes = occupancy_wait(state);
        let exceeded = if deferred {
            state.deferred_items.len() >= self.settings.pending_max
                || addition > self.settings.max_wait_bytes.saturating_sub(device_bytes)
        } else {
            state.waiting.len() >= self.settings.pending_max
                || addition > self.settings.max_wait_bytes.saturating_sub(device_bytes)
        };
        if self.guarded_bytes.saturating_add(addition) > self.settings.detector_max_bytes
            || exceeded
        {
            let mut evnt = Vec::new();
            self.request_resynchronization(eq, ResynchronizationPattern::Overflow, &mut evnt)?;
            if let Some(state) = self.devices.get_mut(eq) {
                state.waiting.clear();
                state.deferred_items.clear();
            }
            self.guarded_bytes = self.recalculate_bytes();
            return Err(DriftError::LimitReached {
                what: "pending changes".to_owned(),
                limit: self.settings.detector_max_bytes,
            });
        }
        Ok(())
    }

    fn request_resynchronization(
        &mut self,
        eq: &DeviceId,
        pattern: ResynchronizationPattern,
        outputs: &mut Vec<DriftEvent>,
    ) -> Result<(), DriftError> {
        let state = self
            .devices
            .get_mut(eq)
            .ok_or_else(|| DriftError::UnknownDevice { device: eq.clone() })?;
        state.waiting.clear();
        if !state.resynchronization_in_progress {
            self.resynchronizer.schedule_at(eq, pattern.clone())?;
            state.resynchronization_in_progress = true;
            outputs.push(DriftEvent::ScheduledResynchronization {
                device: eq.clone(),
                pattern,
            });
        }
        self.guarded_bytes = self.recalculate_bytes();
        Ok(())
    }

    fn schedule_resync_without_error(
        &mut self,
        eq: &DeviceId,
        pattern: ResynchronizationPattern,
        outputs: &mut Vec<DriftEvent>,
    ) -> Result<(), DriftError> {
        self.request_resynchronization(eq, pattern, outputs)
    }

    fn recalculate_bytes(&self) -> usize {
        self.devices
            .values()
            .map(occupancy_state)
            .fold(0usize, usize::saturating_add)
    }
}

fn add_duration(time: DateTime, duration: Duration) -> Option<DateTime> {
    let nanos = i64::try_from(duration.as_nanos()).ok()?;
    time.nanos().checked_add(nanos).map(DateTime::from_nanos)
}

fn paths_overlap(a: &DataPath, b: &DataPath) -> bool {
    a.is_prefix_of(b) || b.is_prefix_of(a)
}

fn value_cost(value: Option<&DataValue>) -> usize {
    match value {
        None => 0,
        Some(DataValue::Chain(s) | DataValue::Enumeration(s)) => s.len(),
        Some(DataValue::Binary(b)) => b.len(),
        Some(DataValue::Bits(bits)) => bits
            .iter()
            .map(String::len)
            .fold(0usize, usize::saturating_add),
        Some(DataValue::InstanceIdentifier(c)) => display_length(c),
        Some(DataValue::Identityref(i)) => display_length(i),
        Some(_) => std::mem::size_of::<DataValue>(),
    }
}

fn change_cost(path: &DataPath, value: &Option<DataValue>) -> usize {
    display_length(path)
        .saturating_add(value_cost(value.as_ref()))
        .saturating_add(std::mem::size_of::<PendingChange>())
}

struct DisplayCounter(usize);

impl fmt::Write for DisplayCounter {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        self.0 = self.0.saturating_add(text.len());
        Ok(())
    }
}

fn display_length<T: fmt::Display>(value: &T) -> usize {
    use fmt::Write as _;
    let mut counter = DisplayCounter(0);
    let _ = write!(&mut counter, "{value}");
    counter.0
}

fn occupancy_state(state: &DeviceState) -> usize {
    occupancy_wait(state).saturating_add(occupancy_signaled(state))
}

fn occupancy_wait(state: &DeviceState) -> usize {
    state
        .waiting
        .iter()
        .map(|(c, v)| change_cost(c, &v.observe).saturating_add(value_cost(v.expected.as_ref())))
        .chain(
            state
                .deferred_items
                .iter()
                .map(|(c, (v, _))| change_cost(c, v)),
        )
        .fold(0usize, usize::saturating_add)
}

fn occupancy_signaled(state: &DeviceState) -> usize {
    state
        .signaled
        .values()
        .map(|e| change_cost(&e.path, &e.observe).saturating_add(value_cost(e.expected.as_ref())))
        .fold(0usize, usize::saturating_add)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Mutex;

    #[derive(Default)]
    struct ExpectedMemory(Mutex<HashMap<(DeviceId, DataPath), ExpectedValue>>);

    impl ExpectedConfiguration for ExpectedMemory {
        fn value_expected(
            &self,
            device: &DeviceId,
            path: &DataPath,
        ) -> Result<ExpectedValue, DriftError> {
            Ok(self
                .0
                .lock()
                .map_err(|_| DriftError::ReadConfiguration {
                    device: device.clone(),
                    reason: "test lock poisoned".to_owned(),
                })?
                .get(&(device.clone(), path.clone()))
                .cloned()
                .unwrap_or(ExpectedValue::Absent))
        }

        fn is_configuration(&self, _device: &DeviceId, _path: &DataPath) -> bool {
            true
        }
    }

    #[derive(Default)]
    struct MemoryResync(Mutex<usize>);

    impl Resynchronizer for MemoryResync {
        fn schedule_at(
            &self,
            device: &DeviceId,
            _pattern: ResynchronizationPattern,
        ) -> Result<(), DriftError> {
            let mut calls = self.0.lock().map_err(|_| DriftError::Application {
                device: device.clone(),
                reason: "test lock poisoned".to_owned(),
            })?;
            *calls += 1;
            Ok(())
        }
    }

    fn device_test() -> DeviceId {
        DeviceId::new("unit").unwrap_or_else(|e| panic!("valid test name: {e:?}"))
    }

    fn test_path(name: &str) -> DataPath {
        DataPath::parse(&format!("/test:interfaces/interface[nom='eth0']/{name}"))
            .unwrap_or_else(|e| panic!("valid test path: {e:?}"))
    }

    fn date_test(ms: i64) -> DateTime {
        DateTime::from_nanos(ms * 1_000_000)
    }

    fn build_detector(damping: Duration) -> (DirectDriftDetector, Arc<ExpectedMemory>) {
        let expected_value = Arc::new(ExpectedMemory::default());
        let resync = Arc::new(MemoryResync::default());
        let mut settings = DetectorSettings::by_default();
        settings.damping = damping;
        (
            DirectDriftDetector::new(settings, expected_value.clone(), resync),
            expected_value,
        )
    }

    #[test]
    fn choose_source_respects_preference_order() {
        let offer = TelemetryOffer {
            yang_push_on_change: true,
            gnmi_on_change: true,
            yang_periodic_push: true,
            gnmi_sample: true,
        };
        assert_eq!(
            choose_source(&offer, &DetectorSettings::by_default()),
            ChangeSource::YangPushOnChange
        );
    }

    #[test]
    fn settings_refuse_null_period() {
        let mut settings = DetectorSettings::by_default();
        settings.period_poll = Duration::ZERO;
        assert!(matches!(
            settings.verify(),
            Err(DriftError::InvalidSettings { .. })
        ));
    }

    #[test]
    fn duration_date_bounded_by_i64() {
        assert_eq!(
            add_duration(DateTime::from_nanos(i64::MAX), Duration::from_nanos(1)),
            None
        );
    }

    #[test]
    fn detects_multiple_paths_in_same_device() {
        let (mut detector, expected_value) = build_detector(Duration::ZERO);
        let device = device_test();
        let path_a = test_path("mtu");
        let path_b = test_path("description");
        if let Ok(mut values) = expected_value.0.lock() {
            values.insert(
                (device.clone(), path_a.clone()),
                ExpectedValue::Explicit(DataValue::Uint16(1500)),
            );
            values.insert(
                (device.clone(), path_b.clone()),
                ExpectedValue::Explicit(DataValue::Chain("expected".to_owned())),
            );
        }
        assert!(
            detector
                .start(device.clone(), ChangeSource::GnmiOnChange)
                .is_ok()
        );
        let events = detector.process(ChangeNotification {
            device,
            received: date_test(1_000),
            content: ChangeContent::Delta(vec![
                ObservedChange {
                    path: path_a,
                    value: Some(DataValue::Uint16(9000)),
                },
                ObservedChange {
                    path: path_b,
                    value: Some(DataValue::Chain("observed".to_owned())),
                },
            ]),
        });
        assert!(matches!(events, Ok(ref e) if e.len() == 2));
    }

    #[test]
    fn close_grace_window_and_compare_deferred_change() {
        let (mut detector, expected_value) = build_detector(Duration::ZERO);
        let device = device_test();
        let path = test_path("mtu");
        if let Ok(mut values) = expected_value.0.lock() {
            values.insert(
                (device.clone(), path.clone()),
                ExpectedValue::Explicit(DataValue::Uint16(9000)),
            );
        }
        assert!(
            detector
                .start(device.clone(), ChangeSource::YangPushOnChange)
                .is_ok()
        );
        let transaction = LocalTransactionId(7);
        assert!(
            detector
                .transaction_start(&device, transaction, vec![path.clone()], date_test(100))
                .is_ok()
        );
        assert!(
            detector
                .transaction_end(&device, transaction, date_test(200))
                .is_ok()
        );
        let during_grace = detector.process(ChangeNotification {
            device: device.clone(),
            received: date_test(300),
            content: ChangeContent::Delta(vec![ObservedChange {
                path: path.clone(),
                value: Some(DataValue::Uint16(8000)),
            }]),
        });
        assert!(matches!(during_grace, Ok(ref e) if e.is_empty()));
        let after_grace = detector.deadline(date_test(2_200));
        assert!(matches!(after_grace.as_slice(), [DriftEvent::Drift(e)] if e.path == path));
    }

    #[test]
    fn rejects_already_tracked_device_and_applies_limit() {
        let (mut detector, _) = build_detector(Duration::ZERO);
        let device = device_test();
        detector.settings.max_devices = 1;
        assert!(
            detector
                .start(device.clone(), ChangeSource::GnmiOnChange)
                .is_ok()
        );
        assert!(matches!(
            detector.start(device.clone(), ChangeSource::GnmiOnChange),
            Err(DriftError::AlreadyTracked { .. })
        ));
        assert!(matches!(
            detector.start(
                DeviceId::new("second").unwrap_or_else(|e| panic!("valid id: {e:?}")),
                ChangeSource::GnmiOnChange
            ),
            Err(DriftError::LimitReached { .. })
        ));
        assert!(detector.stop(&device).is_ok());
        assert_eq!(detector.tracked_count(), 0);
    }

    #[test]
    fn source_lost_passes_to_poll_and_resumption_in_phase_resolves() {
        let (mut detector, expected_value) = build_detector(Duration::ZERO);
        let device = device_test();
        let path = test_path("mtu");
        if let Ok(mut values) = expected_value.0.lock() {
            values.insert(
                (device.clone(), path.clone()),
                ExpectedValue::Explicit(DataValue::Uint16(1500)),
            );
        }
        assert!(
            detector
                .start(device.clone(), ChangeSource::GnmiOnChange)
                .is_ok()
        );
        let drift = detector.process(ChangeNotification {
            device: device.clone(),
            received: date_test(100),
            content: ChangeContent::Delta(vec![ObservedChange {
                path: path.clone(),
                value: Some(DataValue::Uint16(9000)),
            }]),
        });
        assert!(matches!(drift, Ok(ref e) if e.len() == 1));
        assert!(
            detector
                .process(ChangeNotification {
                    device: device.clone(),
                    received: date_test(200),
                    content: ChangeContent::LostSource {
                        reason: "stream ended".to_owned(),
                    },
                })
                .is_ok()
        );
        assert!(matches!(
            detector.source(&device),
            Some(ChangeSource::Poll { .. })
        ));
        let resolved_items = detector.resynchronization_terminated(&device, true, date_test(300));
        assert!(
            matches!(resolved_items, Ok(ref e) if e.len() == 1 && matches!(e[0], DriftEvent::Resolved { .. }))
        );
        assert!(detector.resynchronize(&device).is_ok());
    }

    #[test]
    fn source_choice_covers_fallback_modes() {
        let settings = DetectorSettings::by_default();
        let mut offer = TelemetryOffer {
            gnmi_on_change: true,
            ..TelemetryOffer::default()
        };
        assert_eq!(choose_source(&offer, &settings), ChangeSource::GnmiOnChange);
        offer.gnmi_on_change = false;
        offer.yang_periodic_push = true;
        assert_eq!(
            choose_source(&offer, &settings),
            ChangeSource::YangPushPeriodic { period_cs: 6000 }
        );
        offer.yang_periodic_push = false;
        offer.gnmi_sample = true;
        assert_eq!(
            choose_source(&offer, &settings),
            ChangeSource::GnmiSample {
                interval: settings.period_sample
            }
        );
    }

    #[test]
    fn south03_grace_expiry_rechecks_descendant_deferred_leaf_paths() {
        let (mut detector, expected_value) = build_detector(Duration::ZERO);
        let device = device_test();
        let subtree_res = DataPath::parse("/m:interfaces");
        let leaf_res = DataPath::parse("/m:interfaces/interface[name='eth0']/mtu");
        assert!(subtree_res.is_ok() && leaf_res.is_ok());
        let (Ok(subtree), Ok(leaf)) = (subtree_res, leaf_res) else {
            return;
        };
        if let Ok(mut values) = expected_value.0.lock() {
            values.insert(
                (device.clone(), leaf.clone()),
                ExpectedValue::Explicit(DataValue::Uint16(1500)),
            );
        }
        assert!(
            detector
                .start(device.clone(), ChangeSource::GnmiOnChange)
                .is_ok()
        );
        // Transaction touches parent subtree `/m:interfaces`, then ends to open grace window.
        assert!(
            detector
                .transaction_start(
                    &device,
                    LocalTransactionId(7),
                    vec![subtree],
                    date_test(100),
                )
                .is_ok()
        );
        assert!(
            detector
                .transaction_end(&device, LocalTransactionId(7), date_test(200))
                .is_ok()
        );
        // Leaf change inside `/m:interfaces` arrives during grace window -> deferred under `leaf`.
        let during_grace = detector.process(ChangeNotification {
            device: device.clone(),
            received: date_test(250),
            content: ChangeContent::Delta(vec![ObservedChange {
                path: leaf.clone(),
                value: Some(DataValue::Uint16(9000)),
            }]),
        });
        assert!(matches!(during_grace, Ok(ref ev) if ev.is_empty()));

        // Advance past grace_window (default 5s = 5_000_000_000 ns): descendant leaf must be purged
        // from `deferred_items` and evaluated as a drift!
        let after_grace = detector.deadline(date_test(6_000_000_000));
        assert!(
            after_grace
                .iter()
                .any(|e| matches!(e, DriftEvent::Drift(d) if d.path == leaf)),
            "deferred leaf under expired parent grace path must be re-evaluated on deadline"
        );
        let remaining_deferred = detector
            .devices
            .get(&device)
            .map(|s| s.deferred_items.len())
            .unwrap_or(usize::MAX);
        assert_eq!(remaining_deferred, 0);
    }
}
