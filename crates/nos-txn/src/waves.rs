//! Staged deployment with health checks (J7; contract WP701 §5, body WP718).
//!
//! A deployment is split into waves ([`WaveDeployment::build`], pure). Each wave is
//! **one** M4 transaction applied as a **confirmed commit** (`RFC6241-8.4.1-MUST-1`: without
//! confirmation, the device reverts by itself), then observed, checked ([`HealthControl`]), and
//! confirmed only if healthy. **No wave N+1 starts before wave N is confirmed**
//! (`BRIEF-PRUD-1`). A failure triggers the rollback according to [`FailurePolicy`] (default
//! `WholeDeployment`): `<cancel-commit>` of the current wave, then **selective** rollback of the
//! confirmed waves, from newest to oldest (`NSO-TXN-ROLLBACK-06`).
//!
//! The deployment state is persisted (annex `waves/<id>` of the store) **before** each send;
//! if it cannot be persisted, nothing is sent.
//!
//! Spans `tracing`: [`WAVES_SCOPE`], [`WAVE_SCOPE`], [`HEALTH_CONTROL_SCOPE`],
//! [`WAVE_DECISION_SCOPE`].
//!
//! ```
//! use nos_txn::waves::{WaveOptions, FailurePolicy};
//!
//! let o = WaveOptions::default();
//! assert_eq!(o.policy, FailurePolicy::WholeDeployment);
//! assert_eq!(o.threshold_tolerance, 0);
//! ```

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use nos_connect::netconf_client::Connector;
use nos_store::audit::{ActorIdentity, AuditLog};
use nos_store::engine::{DeviceId, Store, Timestamp};

use crate::errors::WavesError;
use crate::plan::ModificationTarget;
use crate::rules::RuleSet;
use crate::tracked::IdTransaction;
use crate::transaction::TransactionContext;

/// Span of a whole deployment (fields `deployment`, `strategy`).
pub const WAVES_SCOPE: &str = "vagues";
/// Span of a wave (fields `number_value`, `devices`).
pub const WAVE_SCOPE: &str = "vague";
/// Span of a probe (fields `device`, `probe`, `outcome`).
pub const HEALTH_CONTROL_SCOPE: &str = "controle_sante";
/// Span of the decision (confirm or roll back).
pub const WAVE_DECISION_SCOPE: &str = "decision_vague";
/// Prefix of the deployment state annexes.
pub const WAVE_ANNEX_PREFIX: &str = "vagues/";
/// Maximum number of devices in a deployment.
pub const DEVICES_MAX: usize = 10_000;
/// Maximum number of waves.
pub const WAVES_MAX: usize = 1000;
/// Maximum encoded size of the persistent reverse plan, in bytes per wave.
pub const MAX_INVERSE_PLAN_BYTES: usize = 64 * 1024 * 1024;
/// Maximum length in bytes of the persisted failure reason after masking.
pub const FAILURE_REASON_MAX_BYTES: usize = 1024;

/// Splitting into waves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WavesStrategy {
    /// 1 device, then 25% of the rest (rounded up), then the remainder.
    Canary,
    /// Waves of `n` devices (n ≥ 1).
    FixedSize(usize),
    /// Waves of ⌈p % of the total⌉ devices (p from 1 to 100), at least 1.
    Percentage(u8),
    /// Explicit groups, in the given order.
    Groups(Vec<Vec<DeviceId>>),
}

/// One wave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wave {
    /// Number (1, 2, ...).
    pub number_value: usize,
    /// Devices of the wave.
    pub devices: Vec<DeviceId>,
}

/// The split: each device in exactly one wave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WavePlan {
    /// Deployment identifier.
    pub id: IdTransaction,
    /// Strategy used.
    pub strategy: WavesStrategy,
    /// Waves in execution order.
    pub waves: Vec<Wave>,
}

/// Full reverse plan kept before the first network send of a wave.
#[derive(Clone)]
pub struct PersistentInversePlan {
    /// Deployment to which this plan belongs.
    pub deployment: IdTransaction,
    /// Wave whose previous configuration it restores.
    pub wave: usize,
    /// Recorded phase that allows or forbids replay after a stop.
    pub fallback_phase: PersistentFallbackPhase,
    /// Inverse changes, indexed by device.
    pub modifications_inverse: BTreeMap<DeviceId, ModificationTarget>,
}

/// Persisted phase that decides whether the reverse plan of a device without a confirmed commit is replayed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PersistentFallbackPhase {
    /// The application has started; after an abrupt stop, the rollback must be resumed.
    ApplicationInProgress,
    /// The application failed or the operator cancelled; the rollback must be executed.
    FailureOrCancel,
    /// The wave succeeded and was validated; no automatic rollback must be executed.
    Success,
    /// The rollback was confirmed.
    RollbackConfirmed,
}

impl std::fmt::Debug for PersistentInversePlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PlanInversePersistant")
            .field("deploiement", &self.deployment)
            .field("vague", &self.wave)
            .field("nombre_equipements", &self.modifications_inverse.len())
            .finish()
    }
}

/// What to do when a wave fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailurePolicy {
    /// Cancel the current wave and undo all
    /// confirmed waves (default, maximum caution).
    WholeDeployment,
    /// Cancel the current wave only; confirmed waves remain.
    WaveCurrent,
}

/// Deployment settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WaveOptions {
    /// `<confirm-timeout>` of each wave (1 s to 1 h; default 600 s).
    pub confirmation_timeout: Duration,
    /// Wait before the probes (0 to 1 h; default 30 s).
    pub observation_timeout: Duration,
    /// Probe timeout (1 ms to 10 min; default 30 s); exceeded: failure.
    pub health_timeout: Duration,
    /// Network/application execution bound of a wave before confirmation (1 ms to 1 h).
    pub max_application_timeout: Duration,
    /// Bound of the rollback and of any cancellation/reapplication (1 ms to 1 h).
    pub max_resumption_timeout: Duration,
    /// Cumulative bound of the confirmation/cancel RPCs (1 ms to 1 min).
    pub max_rpc_confirmation_timeout: Duration,
    /// Concurrent probes (1 to 256; default 16).
    pub parallelism_health: usize,
    /// Percentage of unhealthy devices tolerated in a wave (0 to 100; default 0).
    pub threshold_tolerance: u8,
    /// Failure policy.
    pub policy: FailurePolicy,
    /// Wait `resume` between two waves.
    pub pause_between_waves: bool,
}

impl Default for WaveOptions {
    fn default() -> WaveOptions {
        WaveOptions {
            confirmation_timeout: Duration::from_secs(600),
            observation_timeout: Duration::from_secs(30),
            health_timeout: Duration::from_secs(30),
            max_application_timeout: Duration::from_secs(120),
            max_resumption_timeout: Duration::from_secs(120),
            max_rpc_confirmation_timeout: Duration::from_secs(30),
            parallelism_health: 16,
            threshold_tolerance: 0,
            policy: FailurePolicy::WholeDeployment,
            pause_between_waves: false,
        }
    }
}

impl WaveOptions {
    /// Checks the bounds and verifies with checked
    /// additions that the conservative window `observation + ceil(n/parallelism)*probe + application + resumption + confirmation`
    /// fits strictly within `confirmation_timeout` for a wave of `device_count`.
    ///
    /// # Errors
    ///
    /// [`WavesError::InvalidStrategy`] naming the field.
    pub fn verify(&self, device_count: usize) -> Result<(), WavesError> {
        let invalid = |field: &str, reason: &str| WavesError::InvalidStrategy {
            field: field.to_owned(),
            reason: reason.to_owned(),
        };
        if self.confirmation_timeout < Duration::from_secs(1)
            || self.confirmation_timeout > Duration::from_secs(3600)
        {
            return Err(invalid("delai_confirmation", "must be between 1 s and 1 h"));
        }
        if self.observation_timeout > Duration::from_secs(3600) {
            return Err(invalid("delai_observation", "must be between 0 and 1 h"));
        }
        if self.health_timeout < Duration::from_millis(1)
            || self.health_timeout > Duration::from_secs(600)
        {
            return Err(invalid("delai_sante", "must be between 1 ms and 10 min"));
        }
        for (field, value) in [
            ("delai_application_max", self.max_application_timeout),
            ("delai_reprise_max", self.max_resumption_timeout),
        ] {
            if value < Duration::from_millis(1) || value > Duration::from_secs(3600) {
                return Err(invalid(field, "must be between 1 ms and 1 h"));
            }
        }
        if self.max_rpc_confirmation_timeout < Duration::from_millis(1)
            || self.max_rpc_confirmation_timeout > Duration::from_secs(60)
        {
            return Err(invalid(
                "delai_confirmation_rpc_max",
                "must be between 1 ms and 1 min",
            ));
        }
        if !(1..=256).contains(&self.parallelism_health) {
            return Err(invalid("parallelisme_sante", "must be between 1 and 256"));
        }
        if self.threshold_tolerance > 100 {
            return Err(invalid("seuil_tolerance", "must be between 0 and 100"));
        }
        if !(1..=DEVICES_MAX).contains(&device_count) {
            return Err(invalid(
                "nombre_equipements",
                "must be between 1 and 10,000",
            ));
        }
        let waves = device_count / self.parallelism_health
            + usize::from(!device_count.is_multiple_of(self.parallelism_health));
        let probes_duration = self
            .health_timeout
            .checked_mul(
                u32::try_from(waves).map_err(|_| {
                    invalid("delai_confirmation", "duration computation out of bounds")
                })?,
            )
            .ok_or_else(|| invalid("delai_confirmation", "duration computation out of bounds"))?;
        let duration = self
            .observation_timeout
            .checked_add(probes_duration)
            .and_then(|v| v.checked_add(self.max_application_timeout))
            .and_then(|v| v.checked_add(self.max_resumption_timeout))
            .and_then(|v| v.checked_add(self.max_rpc_confirmation_timeout))
            .ok_or_else(|| invalid("delai_confirmation", "duration computation out of bounds"))?;
        if duration >= self.confirmation_timeout {
            return Err(invalid(
                "delai_confirmation",
                "must strictly exceed the observation, application and resumption window",
            ));
        }
        Ok(())
    }
}

/// Result of a probe (detail masked and bounded to 1,024 bytes by the executor).
#[derive(Clone, PartialEq, Eq)]
pub struct HealthResult {
    /// `true`: healthy. Any probe in error, expired or malformed must be `false`.
    pub healthy: bool,
    /// Probe name.
    pub probe: String,
    /// Detail masked and bounded to 1,024 bytes before storage, audit or rendering.
    pub detail: String,
}

impl std::fmt::Debug for HealthResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResultatSante")
            .field("sain", &self.healthy)
            .field("sonde", &"[redacted]")
            .field("detail", &"[redacted]")
            .finish()
    }
}

/// Typed error of a health check. All variants count as a health failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HealthError {
    /// Network transport failure.
    Transport,
    /// Invalid response or protocol.
    Protocol,
    /// The probe could not produce a valid result.
    Probe,
    /// The contractual timeout expired.
    TimeoutExceeded,
}

/// Future rendered by a probe; a typed error is never treated as valid health.
pub type FutureHealth<'a> =
    Pin<Box<dyn Future<Output = Result<HealthResult, HealthError>> + Send + 'a>>;

/// Health probe supplied by the caller (ping, BGP state by XPath, custom probe...).
pub trait HealthControl: Send + Sync {
    /// Checks one device. The executor bounds the duration by `health_timeout`.
    fn check<'a>(&'a self, device: &'a DeviceId) -> FutureHealth<'a>;
}

/// State of a deployment.
#[derive(Clone, PartialEq, Eq)]
pub enum DeploymentState {
    /// Wave being applied or observed.
    InProgress {
        /// Wave number.
        wave: usize,
    },
    /// Paused between two waves.
    Paused {
        /// Last confirmed wave.
        wave: usize,
    },
    /// All waves confirmed.
    Finished,
    /// Failure (rollback done or not, see the report).
    Failed {
        /// Reason masked and limited to [`FAILURE_REASON_MAX_BYTES`] bytes before persistence.
        reason: String,
    },
    /// Interrupted deployment whose reverse-plan replay failed; state and audit kept.
    Partial {
        /// Identifiers of the devices whose state could not be restored.
        devices: Vec<DeviceId>,
    },
    /// Cancelled by the operator.
    Cancelled,
}

impl std::fmt::Debug for DeploymentState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DeploymentState::InProgress { wave } => {
                f.debug_struct("EnCours").field("vague", wave).finish()
            }
            DeploymentState::Paused { wave } => {
                f.debug_struct("EnPause").field("vague", wave).finish()
            }
            DeploymentState::Finished => f.write_str("Termine"),
            DeploymentState::Failed { .. } => f
                .debug_struct("Echoue")
                .field("raison", &"[redacted]")
                .finish(),
            DeploymentState::Partial { devices } => f
                .debug_struct("Partiel")
                .field("nombre_equipements", &devices.len())
                .finish(),
            DeploymentState::Cancelled => f.write_str("Annule"),
        }
    }
}

/// Operator commands during a deployment. Cloneable, `Send + Sync`.
#[derive(Debug, Clone)]
pub struct WaveDriver {
    _internal: Arc<InternalControl>,
}

#[derive(Debug)]
struct InternalControl {
    pause: AtomicBool,
    cancellation: AtomicBool,
    state: Mutex<DeploymentState>,
    notification: tokio::sync::Notify,
}

impl WaveDriver {
    /// New driver (no pause requested).
    pub fn new() -> WaveDriver {
        WaveDriver {
            _internal: Arc::new(InternalControl {
                pause: AtomicBool::new(false),
                cancellation: AtomicBool::new(false),
                state: Mutex::new(DeploymentState::InProgress { wave: 0 }),
                notification: tokio::sync::Notify::new(),
            }),
        }
    }

    /// Requests a pause after the current wave.
    pub fn pause(&self) {
        self._internal.pause.store(true, Ordering::Release);
        let mut state = match self._internal.state.lock() {
            Ok(state) => state,
            Err(poison) => poison.into_inner(),
        };
        if let DeploymentState::InProgress { wave } = *state {
            *state = DeploymentState::Paused { wave };
        }
        self._internal.notification.notify_one();
    }

    /// Resumes after a pause.
    pub fn resume(&self) {
        self._internal.pause.store(false, Ordering::Release);
        let mut state = match self._internal.state.lock() {
            Ok(state) => state,
            Err(poison) => poison.into_inner(),
        };
        if let DeploymentState::Paused { wave } = *state {
            *state = DeploymentState::InProgress { wave };
        }
        self._internal.notification.notify_one();
    }

    /// Cancels: the current wave is cancelled (`<cancel-commit>`), then the policy applies.
    pub fn cancel(&self) {
        self._internal.cancellation.store(true, Ordering::Release);
        if let Ok(mut state) = self._internal.state.lock() {
            *state = DeploymentState::Cancelled;
        }
        self._internal.notification.notify_one();
    }

    /// Current state.
    pub fn state(&self) -> DeploymentState {
        match self._internal.state.lock() {
            Ok(state) => state.clone(),
            Err(poison) => poison.into_inner().clone(),
        }
    }
}

impl Default for WaveDriver {
    fn default() -> WaveDriver {
        WaveDriver::new()
    }
}

/// Outcome of a device at the end of the deployment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssueDevice {
    /// New config confirmed.
    Confirmed,
    /// Unhealthy below the tolerance threshold: set aside, original config.
    Isolate,
    /// Reverted to the original config.
    Restores,
    /// Never touched (wave not launched).
    NotTouched,
    /// Unknown state (rollback failed).
    Unknown,
}

/// Report of a deployment.
#[derive(Debug, Clone)]
pub struct WavesReport {
    /// Deployment identifier.
    pub id: IdTransaction,
    /// Final state.
    pub state: DeploymentState,
    /// Confirmed waves (numbers).
    pub confirmed_waves: Vec<usize>,
    /// Outcome per device.
    pub devices: BTreeMap<DeviceId, IssueDevice>,
    /// Probe results or errors, per wave then per device.
    pub health: BTreeMap<usize, BTreeMap<DeviceId, Result<HealthResult, HealthError>>>,
}

/// Report of [`WaveDeployment::resume_after_stop`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WavesResumption {
    /// Deployments fully replayed and marked failed after their restoration.
    pub failed_items: Vec<IdTransaction>,
    /// Deployments for which part of the reverse plan could not be replayed.
    pub partials: Vec<IdTransaction>,
}

/// The deployment executor.
pub struct WaveDeployment {
    /// Intended changes, per device.
    pub modifications: BTreeMap<DeviceId, ModificationTarget>,
    /// Settings.
    pub options: WaveOptions,
    /// Rules evaluated on the plan of each wave.
    pub rules: Arc<RuleSet>,
    /// Audit log (start, decision, rollback of each wave).
    pub audit: Option<Arc<AuditLog>>,
    /// Who launches the deployment.
    pub actor: ActorIdentity,
    /// Driver.
    pub driver: WaveDriver,
}

impl std::fmt::Debug for WaveDeployment {
    /// Sizes only.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeploiementVagues")
            .field("equipements", &self.modifications.len())
            .field("options", &self.options)
            .field("acteur", &self.actor)
            .finish_non_exhaustive()
    }
}

impl WaveDeployment {
    /// Splits `devices` (sorted and deduplicated, except `Groups` which keeps its order). Pure.
    ///
    /// # Errors
    ///
    /// An empty plan is returned without any wave. `InvalidStrategy` (size 0, percentage out of
    /// bounds, empty group, duplicate, more than [`DEVICES_MAX`] devices or [`WAVES_MAX`] waves), `UnknownTarget`.
    ///
    /// ```no_run
    /// use nos_txn::waves::{WaveDeployment, WavesStrategy};
    /// # fn example(devs: Vec<nos_store::engine::DeviceId>) -> Result<(), nos_txn::errors::WavesError> {
    /// let plan = WaveDeployment::build(WavesStrategy::Canary, devs)?;
    /// assert_eq!(plan.waves[0].devices.len(), 1);
    /// # Ok(()) }
    /// ```
    pub fn build(strategy: WavesStrategy, devices: Vec<DeviceId>) -> Result<WavePlan, WavesError> {
        let error = |field: &str, reason: &str| WavesError::InvalidStrategy {
            field: field.to_owned(),
            reason: reason.to_owned(),
        };
        if devices.len() > DEVICES_MAX {
            return Err(error("equipements", "more than 10,000 devices"));
        }
        let mut targets = devices;
        targets.sort();
        targets.dedup();
        let set: std::collections::BTreeSet<_> = targets.iter().cloned().collect();
        let groups = match &strategy {
            WavesStrategy::Canary => {
                let mut groups = Vec::new();
                match targets.len() {
                    0 => {}
                    1 => groups.push(targets.clone()),
                    _ => {
                        groups.push(vec![targets[0].clone()]);
                        let remains = targets.len() - 1;
                        let canary = remains / 4 + usize::from(!remains.is_multiple_of(4));
                        groups.push(targets[1..1 + canary].to_vec());
                        if 1 + canary < targets.len() {
                            groups.push(targets[1 + canary..].to_vec());
                        }
                    }
                }
                groups
            }
            WavesStrategy::FixedSize(size) => {
                if *size == 0 {
                    return Err(error("taille", "must be greater than zero"));
                }
                targets.chunks(*size).map(<[DeviceId]>::to_vec).collect()
            }
            WavesStrategy::Percentage(percentage) => {
                if !(1..=100).contains(percentage) {
                    return Err(error("pourcentage", "must be between 1 and 100"));
                }
                if targets.is_empty() {
                    Vec::new()
                } else {
                    let n = targets.len();
                    let size = n / 100 * usize::from(*percentage)
                        + usize::from(!(n % 100 * usize::from(*percentage)).is_multiple_of(100));
                    let size = size.max(1);
                    targets.chunks(size).map(<[DeviceId]>::to_vec).collect()
                }
            }
            WavesStrategy::Groups(list) => {
                let mut seen_items = std::collections::BTreeSet::new();
                let mut groups = Vec::with_capacity(list.len());
                for group in list {
                    if group.is_empty() {
                        return Err(error("groupes", "a group is empty"));
                    }
                    for id in group {
                        if !set.contains(id) {
                            return Err(WavesError::UnknownTarget { device: id.clone() });
                        }
                        if !seen_items.insert(id.clone()) {
                            return Err(error("groupes", "a device is repeated"));
                        }
                    }
                    groups.push(group.clone());
                }
                if seen_items != set {
                    return Err(error("groupes", "the groups do not cover the whole target"));
                }
                groups
            }
        };
        if groups.len() > WAVES_MAX {
            return Err(error("vagues", "more than 1,000 waves"));
        }
        let waves = groups
            .into_iter()
            .enumerate()
            .map(|(i, devices)| Wave {
                number_value: i + 1,
                devices,
            })
            .collect();
        Ok(WavePlan {
            id: IdTransaction::new(),
            strategy,
            waves,
        })
    }

    /// Executes the deployment (sequence of contract §5.2).
    ///
    /// # Errors
    ///
    /// `Application`, `HealthFailure`, `Rollback`, `RollbackFailed`, `Persistence`, `Rule`,
    /// `Rules`, `Cancelled`, `Audit`, `InvalidStrategy`.
    ///
    /// ```no_run
    /// # async fn example<C: nos_connect::netconf_client::Connector>(d: &nos_txn::waves::WaveDeployment, ctx: &nos_txn::transaction::TransactionContext<'_, C>, p: &nos_txn::waves::WavePlan, s: &dyn nos_txn::waves::HealthControl) -> Result<(), nos_txn::errors::WavesError> {
    /// let report = d.execute(ctx, p, s).await?;
    /// println!("{:?}", report.state);
    /// # Ok(()) }
    /// ```
    pub async fn execute<C: Connector>(
        &self,
        ctx: &TransactionContext<'_, C>,
        plan: &WavePlan,
        control: &dyn HealthControl,
    ) -> Result<WavesReport, WavesError> {
        use tracing::Instrument;
        let span = tracing::info_span!(
            WAVES_SCOPE,
            deployment = %plan.id,
            strategy = ?plan.strategy
        );
        self.execute_inner(ctx, plan, control)
            .instrument(span)
            .await
    }

    /// After a restart, resumes only the plans without a confirmed commit persisted
    /// in phase `ApplicationInProgress` or `FailureOrCancel`. Waves marked `Success` are never cancelled. An incomplete
    /// replay is marked `Partial`, audited and returned in `WavesResumption::partials`; no hardware rollback is
    /// announced as successful without effective confirmation. The resumption is
    /// asynchronous and each network call is bounded by the context provided.
    ///
    /// # Errors
    ///
    /// `Persistence`.
    pub async fn resume_after_stop<C: Connector>(
        store: &Store,
        ctx: &TransactionContext<'_, C>,
        audit: &AuditLog,
        now: Timestamp,
    ) -> Result<WavesResumption, WavesError> {
        resume_persisted_waves(store, ctx, audit, now).await
    }
}

const WAVE_RECORD_MAGIC: &[u8] = b"nos-vagues-v1\0";

#[derive(Clone)]
struct PersistedWaveEntry {
    wave: usize,
    has_confirmed_commit: bool,
    fallback_phase: PersistentFallbackPhase,
    inverse_xml: BTreeMap<DeviceId, String>,
}

#[derive(Clone)]
struct PersistedDeployment {
    id: IdTransaction,
    author: String,
    state_tag: u8,
    partial_devices: Vec<DeviceId>,
    waves: Vec<PersistedWaveEntry>,
}

fn wave_annex_key(id: IdTransaction) -> String {
    format!("{WAVE_ANNEX_PREFIX}{id}")
}

fn sanitize_bounded_text(raw: &str) -> String {
    let masked = nos_store::audit::mask_text(raw, &nos_store::audit::MaskingRules::by_default());
    if masked.len() <= FAILURE_REASON_MAX_BYTES {
        return masked;
    }
    let mut end = FAILURE_REASON_MAX_BYTES;
    while end > 0 && !masked.is_char_boundary(end) {
        end -= 1;
    }
    masked[..end].to_owned()
}

fn encode_phase_tag(phase: PersistentFallbackPhase) -> u8 {
    match phase {
        PersistentFallbackPhase::ApplicationInProgress => 0,
        PersistentFallbackPhase::FailureOrCancel => 1,
        PersistentFallbackPhase::Success => 2,
        PersistentFallbackPhase::RollbackConfirmed => 3,
    }
}

fn decode_phase_tag(tag: u8) -> Option<PersistentFallbackPhase> {
    match tag {
        0 => Some(PersistentFallbackPhase::ApplicationInProgress),
        1 => Some(PersistentFallbackPhase::FailureOrCancel),
        2 => Some(PersistentFallbackPhase::Success),
        3 => Some(PersistentFallbackPhase::RollbackConfirmed),
        _ => None,
    }
}

fn push_wave_str(buf: &mut Vec<u8>, s: &str) -> Result<(), WavesError> {
    let n = u32::try_from(s.len()).map_err(|_| WavesError::InversePlanTooBig {
        bytes_size: s.len(),
        maximum: MAX_INVERSE_PLAN_BYTES,
    })?;
    buf.extend_from_slice(&n.to_le_bytes());
    buf.extend_from_slice(s.as_bytes());
    Ok(())
}

fn measured_inverse_wave_bytes(wave_entry: &PersistedWaveEntry) -> Result<usize, WavesError> {
    let mut size = 8usize + 1 + 1 + 4;
    for (dev, xml) in &wave_entry.inverse_xml {
        size = size
            .checked_add(4)
            .and_then(|v| v.checked_add(dev.as_str().len()))
            .and_then(|v| v.checked_add(4))
            .and_then(|v| v.checked_add(xml.len()))
            .ok_or(WavesError::InversePlanTooBig {
                bytes_size: usize::MAX,
                maximum: MAX_INVERSE_PLAN_BYTES,
            })?;
    }
    if size > MAX_INVERSE_PLAN_BYTES {
        return Err(WavesError::InversePlanTooBig {
            bytes_size: size,
            maximum: MAX_INVERSE_PLAN_BYTES,
        });
    }
    Ok(size)
}

fn encode_persisted_deployment(dep: &PersistedDeployment) -> Result<Vec<u8>, WavesError> {
    for w in &dep.waves {
        let _ = measured_inverse_wave_bytes(w)?;
    }
    let mut out = Vec::new();
    out.extend_from_slice(WAVE_RECORD_MAGIC);
    out.extend_from_slice(&dep.id.value().to_le_bytes());
    push_wave_str(&mut out, &dep.author)?;
    out.push(dep.state_tag);
    let p_count = u32::try_from(dep.partial_devices.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&p_count.to_le_bytes());
    for dev in &dep.partial_devices {
        push_wave_str(&mut out, dev.as_str())?;
    }
    let w_count = u32::try_from(dep.waves.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&w_count.to_le_bytes());
    for w in &dep.waves {
        out.extend_from_slice(&(w.wave as u64).to_le_bytes());
        out.push(u8::from(w.has_confirmed_commit));
        out.push(encode_phase_tag(w.fallback_phase));
        let d_count = u32::try_from(w.inverse_xml.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&d_count.to_le_bytes());
        for (dev, xml) in &w.inverse_xml {
            push_wave_str(&mut out, dev.as_str())?;
            push_wave_str(&mut out, xml)?;
        }
    }
    Ok(out)
}

fn read_wave_u32(bytes: &[u8], pos: &mut usize) -> Option<usize> {
    let end = pos.checked_add(4)?;
    let s = bytes.get(*pos..end)?;
    *pos = end;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]) as usize)
}

fn read_wave_u64(bytes: &[u8], pos: &mut usize) -> Option<u64> {
    let end = pos.checked_add(8)?;
    let s = bytes.get(*pos..end)?;
    *pos = end;
    let mut arr = [0u8; 8];
    arr.copy_from_slice(s);
    Some(u64::from_le_bytes(arr))
}

fn read_wave_str(bytes: &[u8], pos: &mut usize) -> Option<String> {
    let len = read_wave_u32(bytes, pos)?;
    let end = pos.checked_add(len)?;
    let raw = bytes.get(*pos..end)?;
    *pos = end;
    String::from_utf8(raw.to_vec()).ok()
}

fn decode_persisted_deployment(bytes: &[u8]) -> Result<PersistedDeployment, WavesError> {
    let corrupted = || {
        WavesError::Persistence(Box::new(nos_store::errors::StorageError::Corrupted {
            table: "annexes".to_owned(),
            key: WAVE_ANNEX_PREFIX.to_owned(),
            reason: "corrupted wave deployment annex".to_owned(),
        }))
    };
    if !bytes.starts_with(WAVE_RECORD_MAGIC) {
        return Err(corrupted());
    }
    let mut pos = WAVE_RECORD_MAGIC.len();
    let id = IdTransaction::from_value(read_wave_u64(bytes, &mut pos).ok_or_else(corrupted)?);
    let author = read_wave_str(bytes, &mut pos).ok_or_else(corrupted)?;
    let state_tag = *bytes.get(pos).ok_or_else(corrupted)?;
    pos += 1;
    let p_count = read_wave_u32(bytes, &mut pos).ok_or_else(corrupted)?;
    if p_count > DEVICES_MAX {
        return Err(corrupted());
    }
    let mut partial_devices = Vec::with_capacity(p_count);
    for _ in 0..p_count {
        let s = read_wave_str(bytes, &mut pos).ok_or_else(corrupted)?;
        let dev = DeviceId::new(&s).map_err(|e| WavesError::Persistence(Box::new(e)))?;
        partial_devices.push(dev);
    }
    let w_count = read_wave_u32(bytes, &mut pos).ok_or_else(corrupted)?;
    if w_count > WAVES_MAX {
        return Err(corrupted());
    }
    let mut waves = Vec::with_capacity(w_count);
    for _ in 0..w_count {
        let wave_u64 = read_wave_u64(bytes, &mut pos).ok_or_else(corrupted)?;
        let wave = usize::try_from(wave_u64).map_err(|_| corrupted())?;
        let hc_byte = *bytes.get(pos).ok_or_else(corrupted)?;
        pos += 1;
        let has_confirmed_commit = match hc_byte {
            0 => false,
            1 => true,
            _ => return Err(corrupted()),
        };
        let phase_byte = *bytes.get(pos).ok_or_else(corrupted)?;
        pos += 1;
        let fallback_phase = decode_phase_tag(phase_byte).ok_or_else(corrupted)?;
        let d_count = read_wave_u32(bytes, &mut pos).ok_or_else(corrupted)?;
        if d_count > DEVICES_MAX {
            return Err(corrupted());
        }
        let mut inverse_xml = BTreeMap::new();
        for _ in 0..d_count {
            let dev_str = read_wave_str(bytes, &mut pos).ok_or_else(corrupted)?;
            let dev = DeviceId::new(&dev_str).map_err(|e| WavesError::Persistence(Box::new(e)))?;
            let xml = read_wave_str(bytes, &mut pos).ok_or_else(corrupted)?;
            inverse_xml.insert(dev, xml);
        }
        waves.push(PersistedWaveEntry {
            wave,
            has_confirmed_commit,
            fallback_phase,
            inverse_xml,
        });
    }
    if pos != bytes.len() {
        return Err(corrupted());
    }
    Ok(PersistedDeployment {
        id,
        author,
        state_tag,
        partial_devices,
        waves,
    })
}

fn persist_deployment_state(
    store: &Store,
    timestamp: Timestamp,
    dep: &PersistedDeployment,
) -> Result<(), WavesError> {
    let encoded = encode_persisted_deployment(dep)?;
    let author = if dep.author.is_empty() {
        "nos-waves".to_owned()
    } else {
        dep.author.clone()
    };
    store
        .validate_commit(nos_store::engine::NewCommit {
            author,
            message: format!("wave state {}", dep.id),
            timestamp,
            changes: vec![nos_store::engine::DeviceChange::Annex {
                key: wave_annex_key(dep.id),
                bytes: Some(encoded),
            }],
        })
        .map(|_| ())
        .map_err(|e| WavesError::Persistence(Box::new(e)))
}

fn set_driver_state(driver: &WaveDriver, state: DeploymentState) {
    let mut guard = match driver._internal.state.lock() {
        Ok(guard) => guard,
        Err(poison) => poison.into_inner(),
    };
    *guard = state;
    driver._internal.notification.notify_waiters();
}

fn record_wave_audit(
    audit: Option<&AuditLog>,
    actor: &ActorIdentity,
    timestamp: Timestamp,
    deployment_id: IdTransaction,
    kind: nos_store::audit::EventKind,
    outcome: nos_store::audit::Outcome,
    detail: &str,
) -> Result<(), WavesError> {
    let Some(log) = audit else {
        return Ok(());
    };
    let mut event = nos_store::audit::AuditEvent::new(timestamp, actor.clone(), kind);
    event.transaction = Some(deployment_id.to_string());
    event.outcome = outcome;
    let cleaned = sanitize_bounded_text(detail);
    if !cleaned.is_empty() {
        event.details.push(cleaned);
    }
    log.record(&event)
        .map(|_| ())
        .map_err(|e| WavesError::Audit(Box::new(e)))
}

fn context_for_wave<'a, C: Connector>(
    ctx: &'a TransactionContext<'a, C>,
    audit: Option<&'a AuditLog>,
) -> TransactionContext<'a, C> {
    TransactionContext {
        store: ctx.store,
        inventory: nos_devices::inventory::Inventory::on(ctx.store),
        connector: ctx.connector,
        locks: ctx.locks,
        provider: ctx.provider,
        clock: ctx.clock,
        master_key: ctx.master_key,
        returned: ctx.returned,
        settings: ctx.settings.clone(),
        rules: None,
        audit,
        participants: ctx.participants.clone(),
    }
}

type InverseApplyFailure = (Option<Box<crate::errors::TxnError>>, Vec<DeviceId>);

async fn apply_inverse_map<C: Connector>(
    wave_ctx: &TransactionContext<'_, C>,
    author: &str,
    message: &str,
    timeout: Duration,
    inverse: &BTreeMap<DeviceId, ModificationTarget>,
) -> Result<(), InverseApplyFailure> {
    if inverse.is_empty() {
        return Ok(());
    }
    let mut txn = crate::transaction::Transaction::new_value();
    for (dev, target) in inverse {
        if let Err(e) = txn.modify(dev.clone(), target.clone()) {
            let all: Vec<DeviceId> = inverse.keys().cloned().collect();
            return Err((Some(Box::new(e)), all));
        }
    }
    let opts = crate::transaction::OptionsTransaction::new_items(author, message);
    let plan = match txn.schedule(wave_ctx, &opts) {
        Ok(plan) => plan,
        Err(e) => {
            let all: Vec<DeviceId> = inverse.keys().cloned().collect();
            return Err((Some(Box::new(e)), all));
        }
    };
    match tokio::time::timeout(timeout, txn.apply(wave_ctx, &plan, &opts)).await {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(crate::errors::TxnError::IncompleteAbandon { devices, cause, .. })) => {
            let mut devs = devices;
            devs.sort();
            devs.dedup();
            Err((Some(cause), devs))
        }
        Ok(Err(e)) => {
            let all: Vec<DeviceId> = inverse.keys().cloned().collect();
            Err((Some(Box::new(e)), all))
        }
        Err(_) => {
            let all: Vec<DeviceId> = inverse.keys().cloned().collect();
            Err((None, all))
        }
    }
}

fn decode_inverse_targets<C: Connector>(
    ctx: &TransactionContext<'_, C>,
    inverse_xml: &BTreeMap<DeviceId, String>,
) -> Result<BTreeMap<DeviceId, ModificationTarget>, Vec<DeviceId>> {
    use nos_data::codec_xml::{DecodingOptions, decoder_xml};
    let mut targets = BTreeMap::new();
    let mut failed = Vec::new();
    for (dev, xml) in inverse_xml {
        let step = (|| -> Result<ModificationTarget, ()> {
            let eq = ctx.inventory.obtain(dev).map_err(|_| ())?.ok_or(())?;
            let schema = ctx.provider.schema(&eq).map_err(|_| ())?;
            let tree = decoder_xml(&schema, xml.as_bytes(), &DecodingOptions::default())
                .map_err(|_| ())?;
            Ok(ModificationTarget::Wanted(tree))
        })();
        match step {
            Ok(target) => {
                targets.insert(dev.clone(), target);
            }
            Err(()) => failed.push(dev.clone()),
        }
    }
    if failed.is_empty() {
        Ok(targets)
    } else {
        failed.sort();
        failed.dedup();
        Err(failed)
    }
}

impl WaveDeployment {
    async fn execute_inner<C: Connector>(
        &self,
        ctx: &TransactionContext<'_, C>,
        plan: &WavePlan,
        control: &dyn HealthControl,
    ) -> Result<WavesReport, WavesError> {
        use nos_data::codec_xml::{EncodingOptions, encoder_xml};
        use nos_store::audit::{EventKind, Outcome};
        use tracing::Instrument;

        let invalid = |field: &str, reason: &str| WavesError::InvalidStrategy {
            field: field.to_owned(),
            reason: reason.to_owned(),
        };

        if self.modifications.len() > DEVICES_MAX {
            return Err(invalid("equipements", "more than 10,000 devices"));
        }
        if plan.waves.len() > WAVES_MAX {
            return Err(invalid("vagues", "more than 1,000 waves"));
        }
        if plan.waves.is_empty() && self.modifications.is_empty() {
            set_driver_state(&self.driver, DeploymentState::Finished);
            return Ok(WavesReport {
                id: plan.id,
                state: DeploymentState::Finished,
                confirmed_waves: Vec::new(),
                devices: BTreeMap::new(),
                health: BTreeMap::new(),
            });
        }
        if plan.waves.is_empty() {
            return Err(invalid("vagues", "wave plan must not be empty"));
        }

        let mut seen = std::collections::BTreeSet::new();
        for (idx, w) in plan.waves.iter().enumerate() {
            if w.number_value != idx + 1 {
                return Err(invalid(
                    "vagues",
                    "waves must be numbered sequentially from 1",
                ));
            }
            if w.devices.is_empty() {
                return Err(invalid("vagues", "a wave must not be empty"));
            }
            for dev in &w.devices {
                if !self.modifications.contains_key(dev) {
                    return Err(WavesError::UnknownTarget {
                        device: dev.clone(),
                    });
                }
                if !seen.insert(dev.clone()) {
                    return Err(invalid("vagues", "duplicate device across waves"));
                }
            }
            self.options.verify(w.devices.len())?;
        }
        if seen.len() != self.modifications.len() {
            return Err(invalid(
                "vagues",
                "wave plan does not cover all deployment devices",
            ));
        }

        let effective_audit: Option<&AuditLog> = self.audit.as_deref().or(ctx.audit);
        let wave_ctx = context_for_wave(ctx, effective_audit);

        let mut device_outcomes: BTreeMap<DeviceId, IssueDevice> = self
            .modifications
            .keys()
            .map(|d| (d.clone(), IssueDevice::NotTouched))
            .collect();
        let mut health_map: BTreeMap<usize, BTreeMap<DeviceId, Result<HealthResult, HealthError>>> =
            BTreeMap::new();
        let mut confirmed_waves: Vec<usize> = Vec::new();
        let mut confirmed_inverses: Vec<(usize, BTreeMap<DeviceId, ModificationTarget>)> =
            Vec::new();

        let mut persisted = PersistedDeployment {
            id: plan.id,
            author: self.actor.user.clone(),
            state_tag: 0,
            partial_devices: Vec::new(),
            waves: Vec::with_capacity(plan.waves.len()),
        };

        for (wave_idx, wave) in plan.waves.iter().enumerate() {
            if self.driver._internal.cancellation.load(Ordering::Acquire) {
                return self
                    .finish_cancellation(
                        &wave_ctx,
                        effective_audit,
                        &mut persisted,
                        &confirmed_inverses,
                        &mut device_outcomes,
                        wave.number_value,
                    )
                    .await;
            }

            set_driver_state(
                &self.driver,
                DeploymentState::InProgress {
                    wave: wave.number_value,
                },
            );

            let wave_span = tracing::info_span!(
                WAVE_SCOPE,
                number_value = wave.number_value,
                devices = wave.devices.len()
            );

            let mut inverse_targets: BTreeMap<DeviceId, ModificationTarget> = BTreeMap::new();
            let mut inverse_xml: BTreeMap<DeviceId, String> = BTreeMap::new();
            let mut all_support_confirmed = true;

            for dev in &wave.devices {
                let eq = ctx
                    .inventory
                    .obtain(dev)
                    .map_err(|e| WavesError::Application {
                        wave: wave.number_value,
                        source: Box::new(crate::errors::TxnError::Device(Box::new(e))),
                    })?
                    .ok_or_else(|| WavesError::Application {
                        wave: wave.number_value,
                        source: Box::new(crate::errors::TxnError::UnknownDevice {
                            device: dev.clone(),
                        }),
                    })?;
                let schema = ctx
                    .provider
                    .schema(&eq)
                    .map_err(|e| WavesError::Application {
                        wave: wave.number_value,
                        source: Box::new(e),
                    })?;
                let settings = ctx
                    .provider
                    .settings(&eq)
                    .map_err(|e| WavesError::Application {
                        wave: wave.number_value,
                        source: Box::new(e),
                    })?;
                let copy = ctx
                    .store
                    .read_config(dev, &schema)
                    .map_err(|e| WavesError::Application {
                        wave: wave.number_value,
                        source: Box::new(crate::errors::TxnError::Storage(e)),
                    })?
                    .ok_or_else(|| WavesError::Application {
                        wave: wave.number_value,
                        source: Box::new(crate::errors::TxnError::DeviceNotSynchronized {
                            device: dev.clone(),
                        }),
                    })?;
                let has_external_participant = ctx
                    .participants
                    .as_ref()
                    .and_then(|r| r.participant_for(dev))
                    .is_some();
                if has_external_participant
                    || !matches!(
                        crate::transaction::mode_protection(&eq, &settings),
                        crate::transaction::ModeProtection::ConfirmedCandidate {
                            with_persist: true
                        }
                    )
                {
                    all_support_confirmed = false;
                }
                let xml = encoder_xml(&copy.tree, &EncodingOptions::default());
                inverse_xml.insert(dev.clone(), xml);
                inverse_targets.insert(dev.clone(), ModificationTarget::Wanted(copy.tree));
            }

            let wave_entry = PersistedWaveEntry {
                wave: wave.number_value,
                has_confirmed_commit: all_support_confirmed,
                fallback_phase: PersistentFallbackPhase::ApplicationInProgress,
                inverse_xml,
            };
            let _ = measured_inverse_wave_bytes(&wave_entry)?;

            let mut txn = crate::transaction::Transaction::new_value();
            for dev in &wave.devices {
                if let Some(target) = self.modifications.get(dev) {
                    txn.modify(dev.clone(), target.clone()).map_err(|e| {
                        WavesError::Application {
                            wave: wave.number_value,
                            source: Box::new(e),
                        }
                    })?;
                }
            }
            let mut txn_opts = crate::transaction::OptionsTransaction::new_items(
                &self.actor.user,
                &format!("wave {}", wave.number_value),
            );
            if all_support_confirmed {
                txn_opts.confirmed = Some(self.options.confirmation_timeout);
            }
            let txn_plan =
                txn.schedule(&wave_ctx, &txn_opts)
                    .map_err(|e| WavesError::Application {
                        wave: wave.number_value,
                        source: Box::new(e),
                    })?;

            let empty_devices = BTreeMap::new();
            let (permissions_ref, devices_ref) = match &ctx.rules {
                Some((_, rctx)) => (rctx.permissions, &rctx.devices),
                None => (None, &empty_devices),
            };
            let rule_ctx = crate::rules::RuleContext {
                actor: Some(&self.actor),
                permissions: permissions_ref,
                mode: crate::rules::DeploymentMode::Waves,
                devices: devices_ref.clone(),
            };
            let verdicts = self
                .rules
                .evaluate(&txn_plan, &rule_ctx)
                .map_err(WavesError::Rules)?;
            let blocking = crate::rules::blocking_rules(&verdicts);
            if !blocking.is_empty() {
                if self.options.policy == FailurePolicy::WholeDeployment
                    && !confirmed_inverses.is_empty()
                {
                    self.rollback_confirmed_waves(
                        &wave_ctx,
                        effective_audit,
                        &mut persisted,
                        &confirmed_inverses,
                        &mut device_outcomes,
                    )
                    .await?;
                }
                set_driver_state(
                    &self.driver,
                    DeploymentState::Failed {
                        reason: sanitize_bounded_text(&format!(
                            "wave {} blocked by rules",
                            wave.number_value
                        )),
                    },
                );
                return Err(WavesError::Rule {
                    wave: wave.number_value,
                    rules: blocking,
                });
            }

            persisted.waves.push(wave_entry);
            persist_deployment_state(ctx.store, ctx.clock.now(), &persisted)?;
            record_wave_audit(
                effective_audit,
                &self.actor,
                ctx.clock.now(),
                plan.id,
                EventKind::Wave,
                Outcome::Success,
                &format!("start wave {}", wave.number_value),
            )?;

            let apply_res = tokio::time::timeout(
                self.options.max_application_timeout,
                txn.apply(&wave_ctx, &txn_plan, &txn_opts)
                    .instrument(wave_span.clone()),
            )
            .await;

            let apply_report = match apply_res {
                Ok(Ok(rep)) => rep,
                Ok(Err(txn_err)) => {
                    if let Some(last) = persisted.waves.last_mut() {
                        last.fallback_phase = PersistentFallbackPhase::FailureOrCancel;
                    }
                    persisted.state_tag = 2;
                    let _ = persist_deployment_state(ctx.store, ctx.clock.now(), &persisted);
                    let _ = record_wave_audit(
                        effective_audit,
                        &self.actor,
                        ctx.clock.now(),
                        plan.id,
                        EventKind::Wave,
                        Outcome::Failure {
                            cause: sanitize_bounded_text(&txn_err.to_string()),
                        },
                        &format!("apply failure wave {}", wave.number_value),
                    );
                    if let crate::errors::TxnError::IncompleteAbandon { ref devices, .. } = txn_err
                    {
                        let mut unknown = devices.clone();
                        unknown.sort();
                        unknown.dedup();
                        for d in &unknown {
                            device_outcomes.insert(d.clone(), IssueDevice::Unknown);
                        }
                        persisted.state_tag = 3;
                        persisted.partial_devices = unknown.clone();
                        let _ = persist_deployment_state(ctx.store, ctx.clock.now(), &persisted);
                        set_driver_state(
                            &self.driver,
                            DeploymentState::Partial {
                                devices: unknown.clone(),
                            },
                        );
                        return Err(WavesError::RollbackFailed { devices: unknown });
                    }
                    if !all_support_confirmed {
                        if let Err((_, failed_devs)) = apply_inverse_map(
                            &wave_ctx,
                            &self.actor.user,
                            &format!("rollback wave {}", wave.number_value),
                            self.options.max_resumption_timeout,
                            &inverse_targets,
                        )
                        .await
                        {
                            persisted.state_tag = 3;
                            persisted.partial_devices = failed_devs.clone();
                            let _ =
                                persist_deployment_state(ctx.store, ctx.clock.now(), &persisted);
                            set_driver_state(
                                &self.driver,
                                DeploymentState::Partial {
                                    devices: failed_devs.clone(),
                                },
                            );
                            return Err(WavesError::RollbackFailed {
                                devices: failed_devs,
                            });
                        }
                        if let Some(last) = persisted.waves.last_mut() {
                            last.fallback_phase = PersistentFallbackPhase::RollbackConfirmed;
                        }
                    }
                    if self.options.policy == FailurePolicy::WholeDeployment
                        && !confirmed_inverses.is_empty()
                    {
                        self.rollback_confirmed_waves(
                            &wave_ctx,
                            effective_audit,
                            &mut persisted,
                            &confirmed_inverses,
                            &mut device_outcomes,
                        )
                        .await?;
                    }
                    set_driver_state(
                        &self.driver,
                        DeploymentState::Failed {
                            reason: sanitize_bounded_text(&txn_err.to_string()),
                        },
                    );
                    return Err(WavesError::Application {
                        wave: wave.number_value,
                        source: Box::new(txn_err),
                    });
                }
                Err(_) => {
                    let timeout_err = crate::errors::TxnError::DeviceFailure {
                        device: wave.devices[0].clone(),
                        step: "apply".to_owned(),
                        source: Box::new(nos_connect::errors::ConnectionError::TimeoutExceeded {
                            operation: "wave_apply".to_owned(),
                            duration: self.options.max_application_timeout,
                        }),
                        effect: crate::errors::EffectOnDevice::Uncertain,
                    };
                    if let Some(last) = persisted.waves.last_mut() {
                        last.fallback_phase = PersistentFallbackPhase::FailureOrCancel;
                    }
                    persisted.state_tag = 2;
                    let _ = persist_deployment_state(ctx.store, ctx.clock.now(), &persisted);
                    if self.options.policy == FailurePolicy::WholeDeployment
                        && !confirmed_inverses.is_empty()
                    {
                        self.rollback_confirmed_waves(
                            &wave_ctx,
                            effective_audit,
                            &mut persisted,
                            &confirmed_inverses,
                            &mut device_outcomes,
                        )
                        .await?;
                    }
                    set_driver_state(
                        &self.driver,
                        DeploymentState::Failed {
                            reason: "wave application timeout exceeded".to_owned(),
                        },
                    );
                    return Err(WavesError::Application {
                        wave: wave.number_value,
                        source: Box::new(timeout_err),
                    });
                }
            };

            let pending_wait_id = match apply_report.outcome {
                crate::transaction::TransactionResult::NothingToDo => {
                    if let Some(last) = persisted.waves.last_mut() {
                        last.fallback_phase = PersistentFallbackPhase::Success;
                    }
                    persist_deployment_state(ctx.store, ctx.clock.now(), &persisted)?;
                    for dev in &wave.devices {
                        device_outcomes.insert(dev.clone(), IssueDevice::Confirmed);
                    }
                    confirmed_waves.push(wave.number_value);
                    confirmed_inverses.push((wave.number_value, BTreeMap::new()));
                    continue;
                }
                crate::transaction::TransactionResult::Waiting { .. } => Some(apply_report.id),
                crate::transaction::TransactionResult::WasApplied { .. } => None,
            };

            if !self.options.observation_timeout.is_zero() {
                let notified = self.driver._internal.notification.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if !self.driver._internal.cancellation.load(Ordering::Acquire) {
                    tokio::select! {
                        _ = tokio::time::sleep(self.options.observation_timeout) => {}
                        _ = &mut notified => {}
                    }
                }
            }

            if self.driver._internal.cancellation.load(Ordering::Acquire) {
                self.cancel_current_wave(
                    &wave_ctx,
                    wave.number_value,
                    pending_wait_id,
                    &inverse_targets,
                    &mut persisted,
                    &mut device_outcomes,
                )
                .await?;
                return self
                    .finish_cancellation(
                        &wave_ctx,
                        effective_audit,
                        &mut persisted,
                        &confirmed_inverses,
                        &mut device_outcomes,
                        wave.number_value,
                    )
                    .await;
            }

            let wave_probes = self.run_wave_probes(&wave.devices, control).await;
            let mut sick: Vec<DeviceId> = wave_probes
                .iter()
                .filter_map(|(dev, res)| match res {
                    Ok(hr) if hr.healthy => None,
                    _ => Some(dev.clone()),
                })
                .collect();
            sick.sort();
            health_map.insert(wave.number_value, wave_probes);

            if self.driver._internal.cancellation.load(Ordering::Acquire) {
                self.cancel_current_wave(
                    &wave_ctx,
                    wave.number_value,
                    pending_wait_id,
                    &inverse_targets,
                    &mut persisted,
                    &mut device_outcomes,
                )
                .await?;
                return self
                    .finish_cancellation(
                        &wave_ctx,
                        effective_audit,
                        &mut persisted,
                        &confirmed_inverses,
                        &mut device_outcomes,
                        wave.number_value,
                    )
                    .await;
            }

            let decision_span = tracing::info_span!(
                WAVE_DECISION_SCOPE,
                wave = wave.number_value,
                decision = tracing::field::Empty
            );
            let within_tolerance = !sick.is_empty()
                && sick.len() < wave.devices.len()
                && sick.len().saturating_mul(100)
                    <= wave
                        .devices
                        .len()
                        .saturating_mul(usize::from(self.options.threshold_tolerance));

            if sick.is_empty() {
                decision_span.record("decision", "confirmer");
                if let Some(wait_id) = pending_wait_id {
                    let confirm_opts =
                        crate::confirmed::OptionsConfirmation::new_items(&self.actor.user);
                    let confirm_res = tokio::time::timeout(
                        self.options.max_rpc_confirmation_timeout,
                        crate::confirmed::confirm(&wave_ctx, Some(wait_id), &confirm_opts)
                            .instrument(decision_span),
                    )
                    .await;
                    match confirm_res {
                        Ok(Ok(_)) => {}
                        Ok(Err(crate::errors::TxnError::IncompleteAbandon { devices, .. })) => {
                            let mut devs = devices;
                            devs.sort();
                            devs.dedup();
                            persisted.state_tag = 3;
                            persisted.partial_devices = devs.clone();
                            let _ =
                                persist_deployment_state(ctx.store, ctx.clock.now(), &persisted);
                            set_driver_state(
                                &self.driver,
                                DeploymentState::Partial {
                                    devices: devs.clone(),
                                },
                            );
                            return Err(WavesError::RollbackFailed { devices: devs });
                        }
                        Ok(Err(e)) => {
                            if let Some(last) = persisted.waves.last_mut() {
                                last.fallback_phase = PersistentFallbackPhase::FailureOrCancel;
                            }
                            let _ =
                                persist_deployment_state(ctx.store, ctx.clock.now(), &persisted);
                            if self.options.policy == FailurePolicy::WholeDeployment
                                && !confirmed_inverses.is_empty()
                            {
                                self.rollback_confirmed_waves(
                                    &wave_ctx,
                                    effective_audit,
                                    &mut persisted,
                                    &confirmed_inverses,
                                    &mut device_outcomes,
                                )
                                .await?;
                            }
                            set_driver_state(
                                &self.driver,
                                DeploymentState::Failed {
                                    reason: sanitize_bounded_text(&e.to_string()),
                                },
                            );
                            return Err(WavesError::Application {
                                wave: wave.number_value,
                                source: Box::new(e),
                            });
                        }
                        Err(_) => {
                            let mut devs = wave.devices.clone();
                            devs.sort();
                            persisted.state_tag = 3;
                            persisted.partial_devices = devs.clone();
                            let _ =
                                persist_deployment_state(ctx.store, ctx.clock.now(), &persisted);
                            set_driver_state(
                                &self.driver,
                                DeploymentState::Partial {
                                    devices: devs.clone(),
                                },
                            );
                            return Err(WavesError::RollbackFailed { devices: devs });
                        }
                    }
                }
                if let Some(last) = persisted.waves.last_mut() {
                    last.fallback_phase = PersistentFallbackPhase::Success;
                }
                persist_deployment_state(ctx.store, ctx.clock.now(), &persisted)?;
                record_wave_audit(
                    effective_audit,
                    &self.actor,
                    ctx.clock.now(),
                    plan.id,
                    EventKind::Wave,
                    Outcome::Success,
                    &format!("confirmed wave {}", wave.number_value),
                )?;
                for dev in &wave.devices {
                    device_outcomes.insert(dev.clone(), IssueDevice::Confirmed);
                }
                confirmed_waves.push(wave.number_value);
                confirmed_inverses.push((wave.number_value, inverse_targets));
            } else if within_tolerance {
                decision_span.record("decision", "isoler_et_reappliquer");
                let sick_set: std::collections::BTreeSet<_> = sick.iter().cloned().collect();
                let healthy_devs: Vec<DeviceId> = wave
                    .devices
                    .iter()
                    .filter(|d| !sick_set.contains(*d))
                    .cloned()
                    .collect();

                if let Some(wait_id) = pending_wait_id {
                    self.cancel_current_wave(
                        &wave_ctx,
                        wave.number_value,
                        Some(wait_id),
                        &inverse_targets,
                        &mut persisted,
                        &mut device_outcomes,
                    )
                    .await?;
                    let mut sub_txn = crate::transaction::Transaction::new_value();
                    for dev in &healthy_devs {
                        if let Some(target) = self.modifications.get(dev) {
                            sub_txn.modify(dev.clone(), target.clone()).map_err(|e| {
                                WavesError::Application {
                                    wave: wave.number_value,
                                    source: Box::new(e),
                                }
                            })?;
                        }
                    }
                    let mut sub_opts = crate::transaction::OptionsTransaction::new_items(
                        &self.actor.user,
                        &format!("wave {} healthy subset", wave.number_value),
                    );
                    sub_opts.confirmed = Some(self.options.confirmation_timeout);
                    let sub_plan = sub_txn.schedule(&wave_ctx, &sub_opts).map_err(|e| {
                        WavesError::Application {
                            wave: wave.number_value,
                            source: Box::new(e),
                        }
                    })?;
                    let sub_rep = tokio::time::timeout(
                        self.options.max_resumption_timeout,
                        sub_txn.apply(&wave_ctx, &sub_plan, &sub_opts),
                    )
                    .await
                    .map_err(|_| WavesError::RollbackFailed {
                        devices: healthy_devs.clone(),
                    })?
                    .map_err(|e| WavesError::Application {
                        wave: wave.number_value,
                        source: Box::new(e),
                    })?;
                    if matches!(
                        sub_rep.outcome,
                        crate::transaction::TransactionResult::Waiting { .. }
                    ) {
                        let confirm_opts =
                            crate::confirmed::OptionsConfirmation::new_items(&self.actor.user);
                        tokio::time::timeout(
                            self.options.max_rpc_confirmation_timeout,
                            crate::confirmed::confirm(&wave_ctx, Some(sub_rep.id), &confirm_opts),
                        )
                        .await
                        .map_err(|_| WavesError::RollbackFailed {
                            devices: healthy_devs.clone(),
                        })?
                        .map_err(|e| WavesError::Application {
                            wave: wave.number_value,
                            source: Box::new(e),
                        })?;
                    }
                } else {
                    let sick_inverse: BTreeMap<DeviceId, ModificationTarget> = inverse_targets
                        .iter()
                        .filter(|(d, _)| sick_set.contains(*d))
                        .map(|(d, t)| (d.clone(), t.clone()))
                        .collect();
                    if let Err((maybe_err, failed_devs)) = apply_inverse_map(
                        &wave_ctx,
                        &self.actor.user,
                        &format!("isolate sick wave {}", wave.number_value),
                        self.options.max_resumption_timeout,
                        &sick_inverse,
                    )
                    .await
                    {
                        for d in &failed_devs {
                            device_outcomes.insert(d.clone(), IssueDevice::Unknown);
                        }
                        persisted.state_tag = 3;
                        persisted.partial_devices = failed_devs.clone();
                        let _ = persist_deployment_state(ctx.store, ctx.clock.now(), &persisted);
                        set_driver_state(
                            &self.driver,
                            DeploymentState::Partial {
                                devices: failed_devs.clone(),
                            },
                        );
                        return match maybe_err {
                            Some(e) if failed_devs.is_empty() => Err(WavesError::Rollback {
                                wave: wave.number_value,
                                source: e,
                            }),
                            _ => Err(WavesError::RollbackFailed {
                                devices: failed_devs,
                            }),
                        };
                    }
                }

                let healthy_inverse: BTreeMap<DeviceId, ModificationTarget> = inverse_targets
                    .into_iter()
                    .filter(|(d, _)| !sick_set.contains(d))
                    .collect();
                if let Some(last) = persisted.waves.last_mut() {
                    last.inverse_xml.retain(|d, _| !sick_set.contains(d));
                    last.fallback_phase = PersistentFallbackPhase::Success;
                }
                persist_deployment_state(ctx.store, ctx.clock.now(), &persisted)?;
                for dev in &sick {
                    device_outcomes.insert(dev.clone(), IssueDevice::Isolate);
                }
                for dev in &healthy_devs {
                    device_outcomes.insert(dev.clone(), IssueDevice::Confirmed);
                }
                confirmed_waves.push(wave.number_value);
                confirmed_inverses.push((wave.number_value, healthy_inverse));
            } else {
                decision_span.record("decision", "retour_arriere");
                if let Some(last) = persisted.waves.last_mut() {
                    last.fallback_phase = PersistentFallbackPhase::FailureOrCancel;
                }
                persisted.state_tag = 2;
                persist_deployment_state(ctx.store, ctx.clock.now(), &persisted)?;
                record_wave_audit(
                    effective_audit,
                    &self.actor,
                    ctx.clock.now(),
                    plan.id,
                    EventKind::Rollback,
                    Outcome::Failure {
                        cause: format!("unhealthy devices in wave {}", wave.number_value),
                    },
                    &format!("rollback wave {}", wave.number_value),
                )?;

                self.cancel_current_wave(
                    &wave_ctx,
                    wave.number_value,
                    pending_wait_id,
                    &inverse_targets,
                    &mut persisted,
                    &mut device_outcomes,
                )
                .await?;

                if self.options.policy == FailurePolicy::WholeDeployment
                    && !confirmed_inverses.is_empty()
                {
                    self.rollback_confirmed_waves(
                        &wave_ctx,
                        effective_audit,
                        &mut persisted,
                        &confirmed_inverses,
                        &mut device_outcomes,
                    )
                    .await?;
                }

                set_driver_state(
                    &self.driver,
                    DeploymentState::Failed {
                        reason: format!("negative health check in wave {}", wave.number_value),
                    },
                );
                return Err(WavesError::HealthFailure {
                    wave: wave.number_value,
                    devices: sick,
                });
            }

            let is_last_wave = wave_idx + 1 == plan.waves.len();
            if !is_last_wave
                && (self.options.pause_between_waves
                    || self.driver._internal.pause.load(Ordering::Acquire))
            {
                self.driver.pause();
                loop {
                    let notified = self.driver._internal.notification.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    if self.driver._internal.cancellation.load(Ordering::Acquire) {
                        return self
                            .finish_cancellation(
                                &wave_ctx,
                                effective_audit,
                                &mut persisted,
                                &confirmed_inverses,
                                &mut device_outcomes,
                                wave.number_value,
                            )
                            .await;
                    }
                    if !self.driver._internal.pause.load(Ordering::Acquire) {
                        break;
                    }
                    notified.await;
                }
            }
        }

        persisted.state_tag = 1;
        persist_deployment_state(ctx.store, ctx.clock.now(), &persisted)?;
        set_driver_state(&self.driver, DeploymentState::Finished);
        Ok(WavesReport {
            id: plan.id,
            state: DeploymentState::Finished,
            confirmed_waves,
            devices: device_outcomes,
            health: health_map,
        })
    }

    async fn run_wave_probes(
        &self,
        devices: &[DeviceId],
        control: &dyn HealthControl,
    ) -> BTreeMap<DeviceId, Result<HealthResult, HealthError>> {
        use tracing::Instrument;
        let semaphore = tokio::sync::Semaphore::new(self.options.parallelism_health.max(1));
        let timeout = self.options.health_timeout;
        let mut futs = Vec::with_capacity(devices.len());
        for dev in devices {
            let semaphore = &semaphore;
            futs.push(async move {
                let Ok(_permit) = semaphore.acquire().await else {
                    return (dev.clone(), Err(HealthError::Probe));
                };
                let span = tracing::info_span!(
                    HEALTH_CONTROL_SCOPE,
                    device = %dev,
                    probe = tracing::field::Empty,
                    outcome = tracing::field::Empty
                );
                let outcome = match tokio::time::timeout(timeout, control.check(dev))
                    .instrument(span.clone())
                    .await
                {
                    Ok(Ok(mut res)) => {
                        res.probe = sanitize_bounded_text(&res.probe);
                        res.detail = sanitize_bounded_text(&res.detail);
                        span.record("probe", res.probe.as_str());
                        span.record("outcome", if res.healthy { "sain" } else { "malsain" });
                        Ok(res)
                    }
                    Ok(Err(err)) => {
                        span.record("outcome", "erreur");
                        Err(err)
                    }
                    Err(_) => {
                        span.record("outcome", "delai_depasse");
                        Err(HealthError::TimeoutExceeded)
                    }
                };
                (dev.clone(), outcome)
            });
        }
        let mut out = BTreeMap::new();
        for fut in futs {
            let (dev, res) = fut.await;
            out.insert(dev, res);
        }
        out
    }

    async fn cancel_current_wave<C: Connector>(
        &self,
        wave_ctx: &TransactionContext<'_, C>,
        wave_number: usize,
        pending_wait_id: Option<IdTransaction>,
        inverse_targets: &BTreeMap<DeviceId, ModificationTarget>,
        persisted: &mut PersistedDeployment,
        device_outcomes: &mut BTreeMap<DeviceId, IssueDevice>,
    ) -> Result<(), WavesError> {
        if let Some(wait_id) = pending_wait_id {
            let cancel_opts = crate::confirmed::OptionsConfirmation::new_items(&self.actor.user);
            let res = tokio::time::timeout(
                self.options.max_resumption_timeout,
                crate::confirmed::cancel(wave_ctx, Some(wait_id), &cancel_opts),
            )
            .await;
            match res {
                Ok(Ok(_)) => {
                    for dev in inverse_targets.keys() {
                        device_outcomes.insert(dev.clone(), IssueDevice::Restores);
                    }
                    if let Some(last) = persisted.waves.last_mut() {
                        last.fallback_phase = PersistentFallbackPhase::RollbackConfirmed;
                    }
                    persist_deployment_state(wave_ctx.store, wave_ctx.clock.now(), persisted)?;
                    Ok(())
                }
                Ok(Err(crate::errors::TxnError::IncompleteAbandon { devices, .. })) => {
                    let mut devs = devices;
                    devs.sort();
                    devs.dedup();
                    for dev in &devs {
                        device_outcomes.insert(dev.clone(), IssueDevice::Unknown);
                    }
                    persisted.state_tag = 3;
                    persisted.partial_devices = devs.clone();
                    let _ =
                        persist_deployment_state(wave_ctx.store, wave_ctx.clock.now(), persisted);
                    set_driver_state(
                        &self.driver,
                        DeploymentState::Partial {
                            devices: devs.clone(),
                        },
                    );
                    Err(WavesError::RollbackFailed { devices: devs })
                }
                Ok(Err(e)) => {
                    let mut devs: Vec<DeviceId> = inverse_targets.keys().cloned().collect();
                    devs.sort();
                    for dev in &devs {
                        device_outcomes.insert(dev.clone(), IssueDevice::Unknown);
                    }
                    persisted.state_tag = 3;
                    persisted.partial_devices = devs.clone();
                    let _ =
                        persist_deployment_state(wave_ctx.store, wave_ctx.clock.now(), persisted);
                    set_driver_state(&self.driver, DeploymentState::Partial { devices: devs });
                    Err(WavesError::Rollback {
                        wave: wave_number,
                        source: Box::new(e),
                    })
                }
                Err(_) => {
                    let mut devs: Vec<DeviceId> = inverse_targets.keys().cloned().collect();
                    devs.sort();
                    for dev in &devs {
                        device_outcomes.insert(dev.clone(), IssueDevice::Unknown);
                    }
                    persisted.state_tag = 3;
                    persisted.partial_devices = devs.clone();
                    let _ =
                        persist_deployment_state(wave_ctx.store, wave_ctx.clock.now(), persisted);
                    set_driver_state(
                        &self.driver,
                        DeploymentState::Partial {
                            devices: devs.clone(),
                        },
                    );
                    Err(WavesError::RollbackFailed { devices: devs })
                }
            }
        } else {
            match apply_inverse_map(
                wave_ctx,
                &self.actor.user,
                &format!("rollback wave {wave_number}"),
                self.options.max_resumption_timeout,
                inverse_targets,
            )
            .await
            {
                Ok(()) => {
                    for dev in inverse_targets.keys() {
                        device_outcomes.insert(dev.clone(), IssueDevice::Restores);
                    }
                    if let Some(last) = persisted.waves.last_mut() {
                        last.fallback_phase = PersistentFallbackPhase::RollbackConfirmed;
                    }
                    persist_deployment_state(wave_ctx.store, wave_ctx.clock.now(), persisted)?;
                    Ok(())
                }
                Err((maybe_err, failed_devs)) => {
                    for dev in &failed_devs {
                        device_outcomes.insert(dev.clone(), IssueDevice::Unknown);
                    }
                    persisted.state_tag = 3;
                    persisted.partial_devices = failed_devs.clone();
                    let _ =
                        persist_deployment_state(wave_ctx.store, wave_ctx.clock.now(), persisted);
                    set_driver_state(
                        &self.driver,
                        DeploymentState::Partial {
                            devices: failed_devs.clone(),
                        },
                    );
                    if let Some(e) = maybe_err
                        && failed_devs.is_empty()
                    {
                        Err(WavesError::Rollback {
                            wave: wave_number,
                            source: e,
                        })
                    } else {
                        Err(WavesError::RollbackFailed {
                            devices: failed_devs,
                        })
                    }
                }
            }
        }
    }

    async fn rollback_confirmed_waves<C: Connector>(
        &self,
        wave_ctx: &TransactionContext<'_, C>,
        effective_audit: Option<&AuditLog>,
        persisted: &mut PersistedDeployment,
        confirmed_inverses: &[(usize, BTreeMap<DeviceId, ModificationTarget>)],
        device_outcomes: &mut BTreeMap<DeviceId, IssueDevice>,
    ) -> Result<(), WavesError> {
        use nos_store::audit::{EventKind, Outcome};
        let mut unknown_devices = Vec::new();
        for (wave_num, inv_map) in confirmed_inverses.iter().rev() {
            if inv_map.is_empty() {
                continue;
            }
            match apply_inverse_map(
                wave_ctx,
                &self.actor.user,
                &format!("selective rollback wave {wave_num}"),
                self.options.max_resumption_timeout,
                inv_map,
            )
            .await
            {
                Ok(()) => {
                    for dev in inv_map.keys() {
                        device_outcomes.insert(dev.clone(), IssueDevice::Restores);
                    }
                    for w in &mut persisted.waves {
                        if w.wave == *wave_num {
                            w.fallback_phase = PersistentFallbackPhase::RollbackConfirmed;
                        }
                    }
                    persist_deployment_state(wave_ctx.store, wave_ctx.clock.now(), persisted)?;
                    record_wave_audit(
                        effective_audit,
                        &self.actor,
                        wave_ctx.clock.now(),
                        persisted.id,
                        EventKind::Rollback,
                        Outcome::Success,
                        &format!("selective rollback confirmed wave {wave_num}"),
                    )?;
                }
                Err((_, failed_devs)) => {
                    for dev in &failed_devs {
                        device_outcomes.insert(dev.clone(), IssueDevice::Unknown);
                        unknown_devices.push(dev.clone());
                    }
                }
            }
        }
        if !unknown_devices.is_empty() {
            unknown_devices.sort();
            unknown_devices.dedup();
            persisted.state_tag = 3;
            persisted.partial_devices = unknown_devices.clone();
            let _ = persist_deployment_state(wave_ctx.store, wave_ctx.clock.now(), persisted);
            set_driver_state(
                &self.driver,
                DeploymentState::Partial {
                    devices: unknown_devices.clone(),
                },
            );
            return Err(WavesError::RollbackFailed {
                devices: unknown_devices,
            });
        }
        Ok(())
    }

    async fn finish_cancellation<C: Connector>(
        &self,
        wave_ctx: &TransactionContext<'_, C>,
        effective_audit: Option<&AuditLog>,
        persisted: &mut PersistedDeployment,
        confirmed_inverses: &[(usize, BTreeMap<DeviceId, ModificationTarget>)],
        device_outcomes: &mut BTreeMap<DeviceId, IssueDevice>,
        wave_number: usize,
    ) -> Result<WavesReport, WavesError> {
        use nos_store::audit::{EventKind, Outcome};
        if self.options.policy == FailurePolicy::WholeDeployment && !confirmed_inverses.is_empty() {
            self.rollback_confirmed_waves(
                wave_ctx,
                effective_audit,
                persisted,
                confirmed_inverses,
                device_outcomes,
            )
            .await?;
        }
        persisted.state_tag = 4;
        persist_deployment_state(wave_ctx.store, wave_ctx.clock.now(), persisted)?;
        record_wave_audit(
            effective_audit,
            &self.actor,
            wave_ctx.clock.now(),
            persisted.id,
            EventKind::Wave,
            Outcome::Failure {
                cause: format!("cancelled at wave {wave_number}"),
            },
            &format!("cancelled wave {wave_number}"),
        )?;
        set_driver_state(&self.driver, DeploymentState::Cancelled);
        Err(WavesError::Cancelled { wave: wave_number })
    }
}

async fn resume_persisted_waves<C: Connector>(
    store: &Store,
    ctx: &TransactionContext<'_, C>,
    audit: &AuditLog,
    now: Timestamp,
) -> Result<WavesResumption, WavesError> {
    use nos_store::audit::{ActorIdentity, EntryListener, EventKind, Outcome};

    let keys = store
        .annex_keys(WAVE_ANNEX_PREFIX)
        .map_err(|e| WavesError::Persistence(Box::new(e)))?;
    let mut failed_items = Vec::new();
    let mut partials = Vec::new();
    let wave_ctx = context_for_wave(ctx, Some(audit));

    for key in keys {
        let Some(bytes) = store
            .read_annex(&key)
            .map_err(|e| WavesError::Persistence(Box::new(e)))?
        else {
            continue;
        };
        let mut dep = decode_persisted_deployment(&bytes)?;
        let eligible_indices: Vec<usize> = dep
            .waves
            .iter()
            .enumerate()
            .filter_map(|(i, w)| {
                (!w.has_confirmed_commit
                    && matches!(
                        w.fallback_phase,
                        PersistentFallbackPhase::ApplicationInProgress
                            | PersistentFallbackPhase::FailureOrCancel
                    ))
                .then_some(i)
            })
            .collect();
        if eligible_indices.is_empty() {
            continue;
        }

        let actor_name = if dep.author.is_empty() {
            "nos-waves"
        } else {
            dep.author.as_str()
        };
        let actor = ActorIdentity::new_value(actor_name, EntryListener::Internal)
            .map_err(|e| WavesError::Audit(Box::new(e)))?;
        let mut unrecovered = Vec::new();
        let timeout = ctx
            .settings
            .decision_timeout
            .max(ctx.settings.prepare_timeout);

        for idx in eligible_indices.into_iter().rev() {
            let xml_map = dep.waves[idx].inverse_xml.clone();
            let wave_num = dep.waves[idx].wave;
            match decode_inverse_targets(&wave_ctx, &xml_map) {
                Ok(targets) => {
                    match apply_inverse_map(
                        &wave_ctx,
                        actor_name,
                        &format!("resume rollback wave {wave_num}"),
                        timeout,
                        &targets,
                    )
                    .await
                    {
                        Ok(()) => {
                            dep.waves[idx].fallback_phase =
                                PersistentFallbackPhase::RollbackConfirmed;
                        }
                        Err((_, devs)) => {
                            unrecovered.extend(devs);
                        }
                    }
                }
                Err(devs) => {
                    unrecovered.extend(devs);
                }
            }
        }

        if unrecovered.is_empty() {
            dep.state_tag = 2;
            dep.partial_devices.clear();
            persist_deployment_state(store, now, &dep)?;
            record_wave_audit(
                Some(audit),
                &actor,
                now,
                dep.id,
                EventKind::Rollback,
                Outcome::Success,
                "resumed wave rollback after stop",
            )?;
            failed_items.push(dep.id);
        } else {
            unrecovered.sort();
            unrecovered.dedup();
            dep.state_tag = 3;
            dep.partial_devices = unrecovered;
            persist_deployment_state(store, now, &dep)?;
            record_wave_audit(
                Some(audit),
                &actor,
                now,
                dep.id,
                EventKind::Rollback,
                Outcome::Failure {
                    cause: "partial wave rollback replay after stop".to_owned(),
                },
                "partial resumption after stop",
            )?;
            partials.push(dep.id);
        }
    }

    Ok(WavesResumption {
        failed_items,
        partials,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_store::audit::EntryListener;

    // exigence: BRIEF-SIG-1
    fn ids(count: usize) -> Vec<DeviceId> {
        (0..count)
            .map(|i| match DeviceId::new(&format!("unit-{i:04}")) {
                Ok(id) => id,
                Err(_) => DeviceId::new("invalid-test-id")
                    .unwrap_or_else(|_| unreachable!("valid constant identifier")),
            })
            .collect()
    }

    // exigence: BRIEF-PRUD-1
    #[test]
    fn partition_thousand_targets_without_duplicate() {
        let outcome = WaveDeployment::build(WavesStrategy::FixedSize(50), ids(1000));
        assert!(outcome.is_ok());
        if let Ok(plan) = outcome {
            let targets: Vec<_> = plan
                .waves
                .iter()
                .flat_map(|v| v.devices.iter().cloned())
                .collect();
            assert_eq!(plan.waves.len(), 20);
            assert_eq!(targets.len(), 1000);
            assert_eq!(
                targets
                    .into_iter()
                    .collect::<std::collections::BTreeSet<_>>()
                    .len(),
                1000
            );
        }
    }

    // exigence: BRIEF-PERF-8
    #[test]
    fn measure_partitioning_at_contract_limit() {
        let targets = ids(DEVICES_MAX);
        let start = std::time::Instant::now();
        let outcome = WaveDeployment::build(WavesStrategy::FixedSize(50), targets);
        let duration = start.elapsed();
        assert!(outcome.is_ok());
        if let Ok(plan) = outcome {
            assert_eq!(plan.waves.len(), DEVICES_MAX / 50);
            eprintln!(
                "partitioning measurement {} devices: {:?}",
                DEVICES_MAX, duration
            );
        }
    }

    // exigence: BRIEF-PRUD-1
    #[test]
    fn canary_covers_small_fleets_and_waves_are_ordered() {
        for (n, sizes) in [
            (0, vec![]),
            (1, vec![1]),
            (2, vec![1, 1]),
            (20, vec![1, 5, 14]),
        ] {
            let outcome = WaveDeployment::build(WavesStrategy::Canary, ids(n));
            assert!(outcome.is_ok());
            if let Ok(plan) = outcome {
                assert_eq!(
                    plan.waves
                        .iter()
                        .map(|v| v.devices.len())
                        .collect::<Vec<_>>(),
                    sizes
                );
                assert!(
                    plan.waves
                        .iter()
                        .enumerate()
                        .all(|(i, v)| v.number_value == i + 1)
                );
            }
        }
    }

    // exigence: BRIEF-PRUD-1
    #[test]
    fn rejects_incomplete_or_ambiguous_strategies() {
        let ids = ids(2);
        assert!(matches!(
            WaveDeployment::build(WavesStrategy::FixedSize(0), ids.clone()),
            Err(WavesError::InvalidStrategy { .. })
        ));
        assert!(matches!(
            WaveDeployment::build(WavesStrategy::Percentage(0), ids.clone()),
            Err(WavesError::InvalidStrategy { .. })
        ));
        assert!(matches!(
            WaveDeployment::build(WavesStrategy::Groups(vec![vec![]]), ids.clone()),
            Err(WavesError::InvalidStrategy { .. })
        ));
        assert!(matches!(
            WaveDeployment::build(
                WavesStrategy::Groups(vec![
                    vec![ids[0].clone()],
                    vec![ids[0].clone(), ids[1].clone()]
                ]),
                ids
            ),
            Err(WavesError::InvalidStrategy { .. })
        ));
    }

    // exigence: BRIEF-PRUD-1
    #[test]
    fn valid_window_and_health_bounds() {
        assert!(WaveOptions::default().verify(1).is_ok());
        let parallelism_invalid = WaveOptions {
            parallelism_health: 0,
            ..WaveOptions::default()
        };
        assert!(matches!(
            parallelism_invalid.verify(1),
            Err(WavesError::InvalidStrategy { .. })
        ));
        let invalid_tolerance = WaveOptions {
            threshold_tolerance: 101,
            ..WaveOptions::default()
        };
        assert!(matches!(
            invalid_tolerance.verify(1),
            Err(WavesError::InvalidStrategy { .. })
        ));
        assert!(matches!(
            WaveOptions::default().verify(10_000),
            Err(WavesError::InvalidStrategy { .. })
        ));
    }

    // exigence: BRIEF-PRUD-1
    #[test]
    fn refuse_each_timeout_out_of_bounds() {
        let case = [
            WaveOptions {
                confirmation_timeout: Duration::ZERO,
                ..WaveOptions::default()
            },
            WaveOptions {
                confirmation_timeout: Duration::from_secs(3601),
                ..WaveOptions::default()
            },
            WaveOptions {
                observation_timeout: Duration::from_secs(3601),
                ..WaveOptions::default()
            },
            WaveOptions {
                health_timeout: Duration::ZERO,
                ..WaveOptions::default()
            },
            WaveOptions {
                health_timeout: Duration::from_secs(601),
                ..WaveOptions::default()
            },
            WaveOptions {
                max_application_timeout: Duration::ZERO,
                ..WaveOptions::default()
            },
            WaveOptions {
                max_application_timeout: Duration::from_secs(3601),
                ..WaveOptions::default()
            },
            WaveOptions {
                max_resumption_timeout: Duration::ZERO,
                ..WaveOptions::default()
            },
            WaveOptions {
                max_resumption_timeout: Duration::from_secs(3601),
                ..WaveOptions::default()
            },
            WaveOptions {
                max_rpc_confirmation_timeout: Duration::ZERO,
                ..WaveOptions::default()
            },
            WaveOptions {
                max_rpc_confirmation_timeout: Duration::from_secs(61),
                ..WaveOptions::default()
            },
        ];
        assert!(
            case.iter().all(|options| matches!(
                options.verify(1),
                Err(WavesError::InvalidStrategy { .. })
            ))
        );
        assert!(matches!(
            WaveOptions::default().verify(0),
            Err(WavesError::InvalidStrategy { .. })
        ));
    }

    // exigence: BRIEF-PRUD-1
    #[test]
    fn covers_debug_masked_and_splits_explicitly_invalid() {
        let id = IdTransaction::new();
        let inverse = PersistentInversePlan {
            deployment: id,
            wave: 2,
            fallback_phase: PersistentFallbackPhase::ApplicationInProgress,
            modifications_inverse: BTreeMap::new(),
        };
        let rendered_inverse = format!("{inverse:?}");
        assert!(rendered_inverse.contains("nombre_equipements: 0"));

        let outcome = HealthResult {
            healthy: false,
            probe: "sensitive-probe".to_owned(),
            detail: "sensitive-value".to_owned(),
        };
        let rendered_result = format!("{outcome:?}");
        assert!(!rendered_result.contains("sensitive"));

        for state in [
            DeploymentState::InProgress { wave: 3 },
            DeploymentState::Paused { wave: 3 },
            DeploymentState::Finished,
            DeploymentState::Failed {
                reason: "secret".to_owned(),
            },
            DeploymentState::Partial { devices: ids(1) },
            DeploymentState::Cancelled,
        ] {
            let rendered = format!("{state:?}");
            assert!(!rendered.contains("secret"));
        }

        let targets = ids(3);
        assert!(WaveDeployment::build(WavesStrategy::Percentage(50), targets.clone()).is_ok());
        assert!(WaveDeployment::build(WavesStrategy::Percentage(100), targets.clone()).is_ok());
        assert!(WaveDeployment::build(WavesStrategy::Percentage(101), targets.clone()).is_err());
        assert!(
            WaveDeployment::build(
                WavesStrategy::Groups(vec![vec![targets[0].clone()]]),
                targets.clone()
            )
            .is_err()
        );
        let absent = match DeviceId::new("out-of-target") {
            Ok(id) => id,
            Err(_) => targets[0].clone(),
        };
        assert!(matches!(
            WaveDeployment::build(WavesStrategy::Groups(vec![vec![absent]]), targets.clone()),
            Err(WavesError::UnknownTarget { .. })
        ));
        let size = DEVICES_MAX + 1;
        assert!(matches!(
            WaveDeployment::build(WavesStrategy::Canary, ids(size)),
            Err(WavesError::InvalidStrategy { .. })
        ));
        let wave_target = ids(WAVES_MAX + 1);
        let groups = wave_target.iter().cloned().map(|id| vec![id]).collect();
        assert!(matches!(
            WaveDeployment::build(WavesStrategy::Groups(groups), wave_target),
            Err(WavesError::InvalidStrategy { .. })
        ));
    }

    // exigence: BRIEF-SEC-5
    #[test]
    fn debug_deployment_displayed_only_metadata() {
        let actor = ActorIdentity::new_value("test-operator", EntryListener::Internal);
        assert!(actor.is_ok());
        if let Ok(actor) = actor {
            let deployment = WaveDeployment {
                modifications: BTreeMap::new(),
                options: WaveOptions::default(),
                rules: Arc::new(RuleSet::empty()),
                audit: None,
                actor,
                driver: WaveDriver::new(),
            };
            let rendered = format!("{deployment:?}");
            assert!(rendered.contains("equipements: 0"));
            assert!(!rendered.contains("test-operator"));
        }
    }

    // exigence: BRIEF-PRUD-1
    #[test]
    fn driver_records_pause_resume_and_cancel() {
        let driver = WaveDriver::new();
        assert_eq!(driver.state(), DeploymentState::InProgress { wave: 0 });
        driver.pause();
        assert!(driver._internal.pause.load(Ordering::Acquire));
        assert_eq!(driver.state(), DeploymentState::Paused { wave: 0 });
        driver.resume();
        assert!(!driver._internal.pause.load(Ordering::Acquire));
        assert_eq!(driver.state(), DeploymentState::InProgress { wave: 0 });
        driver.cancel();
        assert!(driver._internal.cancellation.load(Ordering::Acquire));
        assert_eq!(driver.state(), DeploymentState::Cancelled);
    }

    // exigence: BRIEF-PRUD-1
    #[tokio::test]
    async fn signal_cancel_wakes_driver_wait() {
        let driver = WaveDriver::new();
        let notification = driver._internal.notification.notified();
        driver.cancel();
        assert!(
            tokio::time::timeout(Duration::from_millis(20), notification)
                .await
                .is_ok()
        );
        assert_eq!(driver.state(), DeploymentState::Cancelled);
    }

    #[tokio::test]
    async fn execute_and_resume_after_stop_handle_waves_rollback_and_persistence() {
        let Ok(store) = Store::in_memory() else {
            panic!("in-memory store");
        };
        let store = Arc::new(store);
        let Ok(audit) =
            AuditLog::open(Arc::clone(&store), nos_store::audit::ConfigAudit::default())
        else {
            panic!("audit log");
        };
        let audit = Arc::new(audit);
        let Ok(builder) = nos_yang::context::ContextBuilder::new().add_module_text(
            r#"
            module wave-test {
              yang-version 1.1;
              namespace "urn:nos:test:wave";
              prefix wt;
              container system {
                leaf hostname { type string; }
              }
            }
            "#,
            nos_yang::context::FormatSource::Yang,
        ) else {
            panic!("valid yang");
        };
        let Ok(compiled) = builder.compile() else {
            panic!("compiled yang");
        };
        let schema = Arc::new(compiled);

        struct WaveTestClock;
        impl crate::transaction::Clock for WaveTestClock {
            fn now(&self) -> Timestamp {
                Timestamp(1_900_000_000_000)
            }
        }
        struct WaveTestProvider(
            Arc<nos_yang::context::YangContext>,
            nos_connect::profile::EffectiveSettings,
        );
        impl crate::transaction::DeviceProvider for WaveTestProvider {
            fn schema(
                &self,
                _device: &nos_devices::inventory::Device,
            ) -> Result<Arc<nos_yang::context::YangContext>, crate::errors::TxnError> {
                Ok(Arc::clone(&self.0))
            }
            fn settings(
                &self,
                _device: &nos_devices::inventory::Device,
            ) -> Result<nos_connect::profile::EffectiveSettings, crate::errors::TxnError>
            {
                Ok(self.1.clone())
            }
        }
        struct MemParticipant(DeviceId);
        impl crate::participant::ExternalParticipant for MemParticipant {
            fn device(&self) -> &DeviceId {
                &self.0
            }
            fn guarantee(&self) -> crate::participant::Guarantee {
                crate::participant::Guarantee::TwoPhase
            }
            fn check_in_sync(
                &self,
            ) -> crate::participant::ParticipantFuture<
                '_,
                Result<bool, crate::errors::ExternalTxnError>,
            > {
                Box::pin(async { Ok(true) })
            }
            fn prepare<'a>(
                &'a self,
                _tx_id: IdTransaction,
                _desired: &'a nos_data::tree::DataTree,
                _diff: &'a nos_data::diff::Difference,
                _dry_run: bool,
            ) -> crate::participant::ParticipantFuture<
                'a,
                Result<crate::participant::PreparedExternal, crate::errors::ExternalTxnError>,
            > {
                Box::pin(async move {
                    Ok(crate::participant::PreparedExternal {
                        device: self.0.clone(),
                        token: "tok".to_owned(),
                        native_plan: vec![crate::participant::NativeStep {
                            text: "apply".to_owned(),
                            sensitive: false,
                        }],
                        nothing_to_do: false,
                        warnings: Vec::new(),
                    })
                })
            }
            fn commit<'a>(
                &'a self,
                _tx_id: IdTransaction,
                _prepared: &'a crate::participant::PreparedExternal,
            ) -> crate::participant::ParticipantFuture<
                'a,
                Result<crate::participant::CommitExternal, crate::errors::ExternalTxnError>,
            > {
                Box::pin(async move {
                    Ok(crate::participant::CommitExternal {
                        device: self.0.clone(),
                        revert_token: "rev".to_owned(),
                        steps_applied: 1,
                        fingerprint: None,
                    })
                })
            }
            fn abort<'a>(
                &'a self,
                _tx_id: IdTransaction,
                _prepared: &'a crate::participant::PreparedExternal,
            ) -> crate::participant::ParticipantFuture<
                'a,
                Result<(), crate::errors::ExternalTxnError>,
            > {
                Box::pin(async { Ok(()) })
            }
            fn revert<'a>(
                &'a self,
                _tx_id: IdTransaction,
                _committed: &'a crate::participant::CommitExternal,
            ) -> crate::participant::ParticipantFuture<
                'a,
                Result<(), crate::errors::ExternalTxnError>,
            > {
                Box::pin(async { Ok(()) })
            }
        }
        struct MapRegistry(BTreeMap<DeviceId, Arc<dyn crate::participant::ExternalParticipant>>);
        impl crate::participant::ParticipantRegistry for MapRegistry {
            fn participant_for(
                &self,
                device: &DeviceId,
            ) -> Option<Arc<dyn crate::participant::ExternalParticipant>> {
                self.0.get(device).cloned()
            }
        }
        struct SelectiveHealth(Option<DeviceId>);
        impl HealthControl for SelectiveHealth {
            fn check<'a>(&'a self, device: &'a DeviceId) -> FutureHealth<'a> {
                let healthy = self.0.as_ref() != Some(device);
                Box::pin(async move {
                    Ok(HealthResult {
                        healthy,
                        probe: "bgp".to_owned(),
                        detail: if healthy {
                            "established".to_owned()
                        } else {
                            "peer down password=topsecret".to_owned()
                        },
                    })
                })
            }
        }

        let Ok(profile) = nos_connect::profile::DeviceProfile::from_yaml(
            "name: wave-prof\nbrand: ex\nmodel: m\nfamily: test\nsupport_level: simulateur\nrecognition:\n  - \"urn:ietf:params:netconf:base:1.0\"\nmodules:\n  source: get-schema\n  departure: [\"wave-test\"]\ntarget_datastore: running\nread_filters:\n  - '<system xmlns=\"urn:nos:test:wave\"/>'\n",
        ) else {
            panic!("profile");
        };
        let Ok(caps) = nos_connect::netconf_client::Capabilities::from_uris(&[
            "urn:ietf:params:netconf:base:1.0".to_owned(),
            "urn:ietf:params:netconf:capability:writable-running:1.0".to_owned(),
        ]) else {
            panic!("caps");
        };
        let Ok(settings) = profile.effective_settings(&caps) else {
            panic!("settings");
        };

        let devs = ids(2);
        let mut init_xml_map = BTreeMap::new();
        let Ok(path) = nos_data::path::DataPath::parse("/wave-test:system/hostname") else {
            panic!("path");
        };
        for dev in &devs {
            let Ok(device) = nos_devices::inventory::Device::new(
                dev.as_str(),
                "127.0.0.1",
                "wave-prof",
                nos_devices::inventory::CredentialsSource::Environment {
                    user: "NOS_TEST_USER".to_owned(),
                    password: "NOS_TEST_PASSWORD".to_owned(),
                },
                "SHA256:wave",
            ) else {
                panic!("device");
            };
            let device = device.with_capabilities(vec![
                "urn:ietf:params:netconf:base:1.0".to_owned(),
                "urn:ietf:params:netconf:capability:writable-running:1.0".to_owned(),
            ]);
            assert!(
                nos_devices::inventory::Inventory::on(&store)
                    .add(device, &["wave-prof".to_owned()], "op", Timestamp(1))
                    .is_ok()
            );
            let mut base_tree = nos_data::tree::DataTree::new(Arc::clone(&schema));
            assert!(base_tree.define_text(&path, "initial").is_ok());
            let empty = nos_data::tree::DataTree::new(Arc::clone(&schema));
            let Ok(d) = nos_data::diff::diff(&empty, &base_tree) else {
                panic!("diff");
            };
            assert!(
                store
                    .validate_commit(nos_store::engine::NewCommit {
                        author: "op".to_owned(),
                        message: "init".to_owned(),
                        timestamp: Timestamp(2),
                        changes: vec![nos_store::engine::DeviceChange::Config {
                            device: dev.clone(),
                            base: None,
                            difference: d,
                        }],
                    })
                    .is_ok()
            );
            let xml = nos_data::codec_xml::encoder_xml(
                &base_tree,
                &nos_data::codec_xml::EncodingOptions::default(),
            );
            init_xml_map.insert(dev.clone(), xml.into_bytes());
        }

        let mut part_map: BTreeMap<DeviceId, Arc<dyn crate::participant::ExternalParticipant>> =
            BTreeMap::new();
        for dev in &devs {
            part_map.insert(dev.clone(), Arc::new(MemParticipant(dev.clone())));
        }
        let _ = init_xml_map;
        let registry: Arc<dyn crate::participant::ParticipantRegistry> =
            Arc::new(MapRegistry(part_map));
        let provider = WaveTestProvider(Arc::clone(&schema), settings);
        let connector = nos_connect::netconf_client::NetconfConnector::new();
        let locks = crate::locks::LockManager::new();
        let clock = WaveTestClock;
        let ctx = TransactionContext::new(&store, &connector, &locks, &provider, &clock)
            .with_participants(registry)
            .with_audit(&audit);

        let mut mods = BTreeMap::new();
        for dev in &devs {
            let mut next_tree = nos_data::tree::DataTree::new(Arc::clone(&schema));
            assert!(next_tree.define_text(&path, "deployed-v1").is_ok());
            mods.insert(dev.clone(), ModificationTarget::Wanted(next_tree));
        }
        let Ok(actor) = ActorIdentity::new_value("wave-op", EntryListener::Internal) else {
            panic!("actor");
        };
        let fast_opts = WaveOptions {
            confirmation_timeout: Duration::from_secs(30),
            observation_timeout: Duration::ZERO,
            health_timeout: Duration::from_millis(50),
            max_application_timeout: Duration::from_secs(2),
            max_resumption_timeout: Duration::from_secs(2),
            max_rpc_confirmation_timeout: Duration::from_secs(1),
            ..WaveOptions::default()
        };
        let Ok(plan1) = WaveDeployment::build(WavesStrategy::FixedSize(1), devs.clone()) else {
            panic!("plan1");
        };
        let dep1 = WaveDeployment {
            modifications: mods,
            options: fast_opts.clone(),
            rules: Arc::new(RuleSet::empty()),
            audit: Some(Arc::clone(&audit)),
            actor: actor.clone(),
            driver: WaveDriver::new(),
        };
        let Ok(rep1) = dep1.execute(&ctx, &plan1, &SelectiveHealth(None)).await else {
            panic!("healthy wave deployment succeeds");
        };
        assert_eq!(rep1.state, DeploymentState::Finished);
        assert_eq!(rep1.confirmed_waves, vec![1, 2]);
        assert_eq!(rep1.devices.get(&devs[0]), Some(&IssueDevice::Confirmed));
        assert_eq!(rep1.devices.get(&devs[1]), Some(&IssueDevice::Confirmed));

        // Second deployment: wave 2 fails health check -> WholeDeployment rolls back wave 1 + wave 2!
        let mut mods2 = BTreeMap::new();
        for dev in &devs {
            let mut next_tree = nos_data::tree::DataTree::new(Arc::clone(&schema));
            assert!(next_tree.define_text(&path, "deployed-v2").is_ok());
            mods2.insert(dev.clone(), ModificationTarget::Wanted(next_tree));
        }
        let Ok(plan2) = WaveDeployment::build(WavesStrategy::FixedSize(1), devs.clone()) else {
            panic!("plan2");
        };
        let dep2 = WaveDeployment {
            modifications: mods2,
            options: fast_opts,
            rules: Arc::new(RuleSet::empty()),
            audit: Some(Arc::clone(&audit)),
            actor,
            driver: WaveDriver::new(),
        };
        let err2 = dep2
            .execute(&ctx, &plan2, &SelectiveHealth(Some(devs[1].clone())))
            .await;
        assert!(matches!(
            err2,
            Err(WavesError::HealthFailure { wave: 2, .. })
        ));
        for dev in &devs {
            let Ok(Some(stored)) = store.read_config(dev, &schema) else {
                panic!("stored config present");
            };
            let xml = nos_data::codec_xml::encoder_xml(
                &stored.tree,
                &nos_data::codec_xml::EncodingOptions::default(),
            );
            assert!(
                xml.contains("deployed-v1"),
                "WholeDeployment must restore wave 1 and wave 2 back to deployed-v1, got {xml}"
            );
        }

        // Simulate abrupt stop during an unconfirmed wave (`ApplicationInProgress`) and verify `resume_after_stop`:
        let mut crashed_tree = nos_data::tree::DataTree::new(Arc::clone(&schema));
        assert!(crashed_tree.define_text(&path, "crashed-mid-wave").is_ok());
        let mut pre_crash_tree = nos_data::tree::DataTree::new(Arc::clone(&schema));
        assert!(pre_crash_tree.define_text(&path, "deployed-v1").is_ok());
        let pre_crash_xml = nos_data::codec_xml::encoder_xml(
            &pre_crash_tree,
            &nos_data::codec_xml::EncodingOptions::default(),
        );
        let mut crash_txn = crate::transaction::Transaction::new_value();
        assert!(
            crash_txn
                .modify(devs[0].clone(), ModificationTarget::Wanted(crashed_tree))
                .is_ok()
        );
        let crash_opts = crate::transaction::OptionsTransaction::new_items("op", "crash");
        let Ok(crash_plan) = crash_txn.schedule(&ctx, &crash_opts) else {
            panic!("crash plan");
        };
        assert!(
            crash_txn
                .apply(&ctx, &crash_plan, &crash_opts)
                .await
                .is_ok()
        );
        let crash_id = IdTransaction::new();
        let crash_dep = PersistedDeployment {
            id: crash_id,
            author: "wave-op".to_owned(),
            state_tag: 0,
            partial_devices: Vec::new(),
            waves: vec![PersistedWaveEntry {
                wave: 1,
                has_confirmed_commit: false,
                fallback_phase: PersistentFallbackPhase::ApplicationInProgress,
                inverse_xml: BTreeMap::from([(devs[0].clone(), pre_crash_xml)]),
            }],
        };
        assert!(persist_deployment_state(&store, Timestamp(3), &crash_dep).is_ok());
        let Ok(resumption) =
            WaveDeployment::resume_after_stop(&store, &ctx, &audit, Timestamp(4)).await
        else {
            panic!("resume_after_stop succeeds");
        };
        assert_eq!(resumption.failed_items, vec![crash_id]);
        assert!(resumption.partials.is_empty());
        let Ok(Some(restored)) = store.read_config(&devs[0], &schema) else {
            panic!("restored config");
        };
        let restored_xml = nos_data::codec_xml::encoder_xml(
            &restored.tree,
            &nos_data::codec_xml::EncodingOptions::default(),
        );
        assert!(restored_xml.contains("deployed-v1"));
    }

    // exigence: BRIEF-PRUD-1, BRIEF-SEC-5
    #[test]
    fn persisted_wave_codec_and_bounded_masking_reject_corrupted_inputs() {
        let long_utf8 = format!("password=mysecret {}", "é".repeat(700));
        let masked = sanitize_bounded_text(&long_utf8);
        assert!(masked.len() <= FAILURE_REASON_MAX_BYTES);
        assert!(!masked.contains("mysecret"));

        for (phase, tag) in [
            (PersistentFallbackPhase::ApplicationInProgress, 0),
            (PersistentFallbackPhase::FailureOrCancel, 1),
            (PersistentFallbackPhase::Success, 2),
            (PersistentFallbackPhase::RollbackConfirmed, 3),
        ] {
            assert_eq!(encode_phase_tag(phase), tag);
            assert_eq!(decode_phase_tag(tag), Some(phase));
        }
        assert_eq!(decode_phase_tag(99), None);

        let devs = ids(2);
        let dep = PersistedDeployment {
            id: IdTransaction::from_value(77),
            author: String::new(),
            state_tag: 3,
            partial_devices: vec![devs[0].clone()],
            waves: vec![
                PersistedWaveEntry {
                    wave: 1,
                    has_confirmed_commit: true,
                    fallback_phase: PersistentFallbackPhase::Success,
                    inverse_xml: BTreeMap::from([(devs[0].clone(), "<sys/>".to_owned())]),
                },
                PersistedWaveEntry {
                    wave: 2,
                    has_confirmed_commit: false,
                    fallback_phase: PersistentFallbackPhase::RollbackConfirmed,
                    inverse_xml: BTreeMap::from([(devs[1].clone(), "<sys/>".to_owned())]),
                },
            ],
        };
        let Ok(encoded) = encode_persisted_deployment(&dep) else {
            panic!("valid persisted deployment encodes");
        };
        let Ok(decoded) = decode_persisted_deployment(&encoded) else {
            panic!("valid persisted deployment decodes");
        };
        assert_eq!(decoded.id, dep.id);
        assert_eq!(decoded.partial_devices, dep.partial_devices);
        assert_eq!(decoded.waves.len(), 2);
        assert!(decoded.waves[0].has_confirmed_commit);
        assert!(!decoded.waves[1].has_confirmed_commit);

        assert!(decode_persisted_deployment(b"bad-magic").is_err());
        for cut in [
            WAVE_RECORD_MAGIC.len(),
            WAVE_RECORD_MAGIC.len() + 8,
            encoded.len() - 1,
        ] {
            assert!(decode_persisted_deployment(&encoded[..cut]).is_err());
        }
        let mut with_trailing = encoded.clone();
        with_trailing.push(0);
        assert!(decode_persisted_deployment(&with_trailing).is_err());

        // Corrupt hc_byte and phase_byte in single-wave encoding
        let single = PersistedDeployment {
            id: IdTransaction::from_value(1),
            author: "op".to_owned(),
            state_tag: 0,
            partial_devices: Vec::new(),
            waves: vec![PersistedWaveEntry {
                wave: 1,
                has_confirmed_commit: false,
                fallback_phase: PersistentFallbackPhase::ApplicationInProgress,
                inverse_xml: BTreeMap::new(),
            }],
        };
        let Ok(single_bytes) = encode_persisted_deployment(&single) else {
            panic!("single encodes");
        };
        // Layout at end: wave(8) + hc(1) + phase(1) + d_count(4)
        let hc_offset = single_bytes.len() - 6;
        let phase_offset = single_bytes.len() - 5;
        let mut bad_hc = single_bytes.clone();
        bad_hc[hc_offset] = 2;
        assert!(decode_persisted_deployment(&bad_hc).is_err());
        let mut bad_phase = single_bytes;
        bad_phase[phase_offset] = 9;
        assert!(decode_persisted_deployment(&bad_phase).is_err());
    }

    // exigence: BRIEF-PRUD-1, NSO-TXN-ROLLBACK-06
    #[tokio::test]
    async fn execute_covers_validation_pause_cancel_tolerance_rules_and_partial_resume() {
        let Ok(store) = Store::in_memory() else {
            panic!("in-memory store");
        };
        let store = Arc::new(store);
        let Ok(audit) =
            AuditLog::open(Arc::clone(&store), nos_store::audit::ConfigAudit::default())
        else {
            panic!("audit log");
        };
        let audit = Arc::new(audit);
        let Ok(builder) = nos_yang::context::ContextBuilder::new().add_module_text(
            r#"
            module wave-cov {
              yang-version 1.1;
              namespace "urn:nos:test:wave-cov";
              prefix wc;
              container system {
                leaf hostname { type string; }
              }
            }
            "#,
            nos_yang::context::FormatSource::Yang,
        ) else {
            panic!("valid yang");
        };
        let Ok(compiled) = builder.compile() else {
            panic!("compiled yang");
        };
        let schema = Arc::new(compiled);

        struct CovClock;
        impl crate::transaction::Clock for CovClock {
            fn now(&self) -> Timestamp {
                Timestamp(1_950_000_000_000)
            }
        }
        struct CovProvider(
            Arc<nos_yang::context::YangContext>,
            nos_connect::profile::EffectiveSettings,
        );
        impl crate::transaction::DeviceProvider for CovProvider {
            fn schema(
                &self,
                _device: &nos_devices::inventory::Device,
            ) -> Result<Arc<nos_yang::context::YangContext>, crate::errors::TxnError> {
                Ok(Arc::clone(&self.0))
            }
            fn settings(
                &self,
                _device: &nos_devices::inventory::Device,
            ) -> Result<nos_connect::profile::EffectiveSettings, crate::errors::TxnError>
            {
                Ok(self.1.clone())
            }
        }
        struct FallibleParticipant {
            dev: DeviceId,
            fail_commit: Arc<AtomicBool>,
        }
        impl crate::participant::ExternalParticipant for FallibleParticipant {
            fn device(&self) -> &DeviceId {
                &self.dev
            }
            fn guarantee(&self) -> crate::participant::Guarantee {
                crate::participant::Guarantee::TwoPhase
            }
            fn check_in_sync(
                &self,
            ) -> crate::participant::ParticipantFuture<
                '_,
                Result<bool, crate::errors::ExternalTxnError>,
            > {
                Box::pin(async { Ok(true) })
            }
            fn prepare<'a>(
                &'a self,
                _tx_id: IdTransaction,
                _desired: &'a nos_data::tree::DataTree,
                _diff: &'a nos_data::diff::Difference,
                _dry_run: bool,
            ) -> crate::participant::ParticipantFuture<
                'a,
                Result<crate::participant::PreparedExternal, crate::errors::ExternalTxnError>,
            > {
                Box::pin(async move {
                    Ok(crate::participant::PreparedExternal {
                        device: self.dev.clone(),
                        token: "t".to_owned(),
                        native_plan: vec![crate::participant::NativeStep {
                            text: "step".to_owned(),
                            sensitive: false,
                        }],
                        nothing_to_do: false,
                        warnings: Vec::new(),
                    })
                })
            }
            fn commit<'a>(
                &'a self,
                _tx_id: IdTransaction,
                _prepared: &'a crate::participant::PreparedExternal,
            ) -> crate::participant::ParticipantFuture<
                'a,
                Result<crate::participant::CommitExternal, crate::errors::ExternalTxnError>,
            > {
                let fail = self.fail_commit.load(Ordering::Acquire);
                Box::pin(async move {
                    if fail {
                        return Err(crate::errors::ExternalTxnError::ExternalCommitFailed {
                            device: self.dev.clone(),
                            reason: "simulated commit error".to_owned(),
                            effect: crate::errors::EffectOnDevice::Unchanged,
                        });
                    }
                    Ok(crate::participant::CommitExternal {
                        device: self.dev.clone(),
                        revert_token: "rev".to_owned(),
                        steps_applied: 1,
                        fingerprint: None,
                    })
                })
            }
            fn abort<'a>(
                &'a self,
                _tx_id: IdTransaction,
                _prepared: &'a crate::participant::PreparedExternal,
            ) -> crate::participant::ParticipantFuture<
                'a,
                Result<(), crate::errors::ExternalTxnError>,
            > {
                Box::pin(async { Ok(()) })
            }
            fn revert<'a>(
                &'a self,
                _tx_id: IdTransaction,
                _committed: &'a crate::participant::CommitExternal,
            ) -> crate::participant::ParticipantFuture<
                'a,
                Result<(), crate::errors::ExternalTxnError>,
            > {
                Box::pin(async { Ok(()) })
            }
        }
        struct CovRegistry(BTreeMap<DeviceId, Arc<dyn crate::participant::ExternalParticipant>>);
        impl crate::participant::ParticipantRegistry for CovRegistry {
            fn participant_for(
                &self,
                device: &DeviceId,
            ) -> Option<Arc<dyn crate::participant::ExternalParticipant>> {
                self.0.get(device).cloned()
            }
        }
        enum ProbeBehavior {
            Healthy,
            TransportErr(DeviceId),
            SlowTimeout,
        }
        impl HealthControl for ProbeBehavior {
            fn check<'a>(&'a self, device: &'a DeviceId) -> FutureHealth<'a> {
                match self {
                    Self::Healthy => Box::pin(async {
                        Ok(HealthResult {
                            healthy: true,
                            probe: "ok".to_owned(),
                            detail: "healthy".to_owned(),
                        })
                    }),
                    Self::TransportErr(bad) => {
                        let is_bad = bad == device;
                        Box::pin(async move {
                            if is_bad {
                                Err(HealthError::Transport)
                            } else {
                                Ok(HealthResult {
                                    healthy: true,
                                    probe: "ok".to_owned(),
                                    detail: "healthy".to_owned(),
                                })
                            }
                        })
                    }
                    Self::SlowTimeout => Box::pin(async {
                        tokio::time::sleep(Duration::from_millis(80)).await;
                        Ok(HealthResult {
                            healthy: true,
                            probe: "slow".to_owned(),
                            detail: "late".to_owned(),
                        })
                    }),
                }
            }
        }

        let Ok(profile) = nos_connect::profile::DeviceProfile::from_yaml(
            "name: wc-prof\nbrand: ex\nmodel: m\nfamily: test\nsupport_level: simulateur\nrecognition:\n  - \"urn:ietf:params:netconf:base:1.0\"\nmodules:\n  source: get-schema\n  departure: [\"wave-cov\"]\ntarget_datastore: running\nread_filters:\n  - '<system xmlns=\"urn:nos:test:wave-cov\"/>'\n",
        ) else {
            panic!("profile");
        };
        let Ok(caps) = nos_connect::netconf_client::Capabilities::from_uris(&[
            "urn:ietf:params:netconf:base:1.0".to_owned(),
            "urn:ietf:params:netconf:capability:writable-running:1.0".to_owned(),
        ]) else {
            panic!("caps");
        };
        let Ok(settings) = profile.effective_settings(&caps) else {
            panic!("settings");
        };
        let devs = ids(2);
        let Ok(path) = nos_data::path::DataPath::parse("/wave-cov:system/hostname") else {
            panic!("path");
        };
        let fail_second = Arc::new(AtomicBool::new(false));
        let mut part_map: BTreeMap<DeviceId, Arc<dyn crate::participant::ExternalParticipant>> =
            BTreeMap::new();
        for (idx, dev) in devs.iter().enumerate() {
            let Ok(device) = nos_devices::inventory::Device::new(
                dev.as_str(),
                "127.0.0.1",
                "wc-prof",
                nos_devices::inventory::CredentialsSource::Environment {
                    user: "NOS_TEST_USER".to_owned(),
                    password: "NOS_TEST_PASSWORD".to_owned(),
                },
                "SHA256:wc",
            ) else {
                panic!("device");
            };
            let device = device.with_capabilities(vec![
                "urn:ietf:params:netconf:base:1.0".to_owned(),
                "urn:ietf:params:netconf:capability:writable-running:1.0".to_owned(),
            ]);
            assert!(
                nos_devices::inventory::Inventory::on(&store)
                    .add(device, &["wc-prof".to_owned()], "op", Timestamp(1))
                    .is_ok()
            );
            let mut base_tree = nos_data::tree::DataTree::new(Arc::clone(&schema));
            assert!(base_tree.define_text(&path, "base").is_ok());
            let empty = nos_data::tree::DataTree::new(Arc::clone(&schema));
            let Ok(d) = nos_data::diff::diff(&empty, &base_tree) else {
                panic!("diff");
            };
            assert!(
                store
                    .validate_commit(nos_store::engine::NewCommit {
                        author: "op".to_owned(),
                        message: "init".to_owned(),
                        timestamp: Timestamp(2),
                        changes: vec![nos_store::engine::DeviceChange::Config {
                            device: dev.clone(),
                            base: None,
                            difference: d,
                        }],
                    })
                    .is_ok()
            );
            part_map.insert(
                dev.clone(),
                Arc::new(FallibleParticipant {
                    dev: dev.clone(),
                    fail_commit: if idx == 1 {
                        Arc::clone(&fail_second)
                    } else {
                        Arc::new(AtomicBool::new(false))
                    },
                }),
            );
        }
        let provider = CovProvider(Arc::clone(&schema), settings);
        let connector = nos_connect::netconf_client::NetconfConnector::new();
        let locks = crate::locks::LockManager::new();
        let clock = CovClock;
        let ctx = TransactionContext::new(&store, &connector, &locks, &provider, &clock)
            .with_participants(Arc::new(CovRegistry(part_map)))
            .with_audit(&audit);
        let Ok(actor) = ActorIdentity::new_value("cov-op", EntryListener::Internal) else {
            panic!("actor");
        };
        let fast_opts = WaveOptions {
            confirmation_timeout: Duration::from_secs(30),
            observation_timeout: Duration::ZERO,
            health_timeout: Duration::from_millis(15),
            max_application_timeout: Duration::from_secs(2),
            max_resumption_timeout: Duration::from_secs(2),
            max_rpc_confirmation_timeout: Duration::from_secs(1),
            ..WaveOptions::default()
        };

        // 1. Empty plan & malformed plans validation
        let empty_dep = WaveDeployment {
            modifications: BTreeMap::new(),
            options: fast_opts.clone(),
            rules: Arc::new(RuleSet::empty()),
            audit: None,
            actor: actor.clone(),
            driver: WaveDriver::default(),
        };
        let empty_plan = WavePlan {
            id: IdTransaction::new(),
            strategy: WavesStrategy::Canary,
            waves: Vec::new(),
        };
        let Ok(empty_rep) = empty_dep
            .execute(&ctx, &empty_plan, &ProbeBehavior::Healthy)
            .await
        else {
            panic!("empty deployment succeeds");
        };
        assert_eq!(empty_rep.state, DeploymentState::Finished);

        let make_mods = |val: &str| {
            let mut m = BTreeMap::new();
            for dev in &devs {
                let mut t = nos_data::tree::DataTree::new(Arc::clone(&schema));
                assert!(t.define_text(&path, val).is_ok());
                m.insert(dev.clone(), ModificationTarget::Wanted(t));
            }
            m
        };
        let dep_check = WaveDeployment {
            modifications: make_mods("v-check"),
            options: fast_opts.clone(),
            rules: Arc::new(RuleSet::empty()),
            audit: Some(Arc::clone(&audit)),
            actor: actor.clone(),
            driver: WaveDriver::new(),
        };
        assert!(
            dep_check
                .execute(&ctx, &empty_plan, &ProbeBehavior::Healthy)
                .await
                .is_err()
        );
        for bad_waves in [
            vec![Wave {
                number_value: 2,
                devices: devs.clone(),
            }],
            vec![Wave {
                number_value: 1,
                devices: Vec::new(),
            }],
            vec![Wave {
                number_value: 1,
                devices: vec![devs[0].clone(), devs[0].clone()],
            }],
            vec![Wave {
                number_value: 1,
                devices: vec![devs[0].clone()],
            }],
        ] {
            let bad_plan = WavePlan {
                id: IdTransaction::new(),
                strategy: WavesStrategy::FixedSize(1),
                waves: bad_waves,
            };
            assert!(
                dep_check
                    .execute(&ctx, &bad_plan, &ProbeBehavior::Healthy)
                    .await
                    .is_err()
            );
        }

        // 2. NothingToDo wave (desired matches current "base")
        let Ok(plan_seq) = WaveDeployment::build(WavesStrategy::FixedSize(1), devs.clone()) else {
            panic!("plan_seq");
        };
        let noop_dep = WaveDeployment {
            modifications: make_mods("base"),
            options: fast_opts.clone(),
            rules: Arc::new(RuleSet::empty()),
            audit: Some(Arc::clone(&audit)),
            actor: actor.clone(),
            driver: WaveDriver::new(),
        };
        let Ok(noop_rep) = noop_dep
            .execute(&ctx, &plan_seq, &ProbeBehavior::Healthy)
            .await
        else {
            panic!("noop deployment succeeds");
        };
        assert_eq!(noop_rep.confirmed_waves, vec![1, 2]);

        // 3. Pre-cancelled driver
        let cancel_driver = WaveDriver::new();
        cancel_driver.cancel();
        let pre_cancel_dep = WaveDeployment {
            modifications: make_mods("v-precancel"),
            options: fast_opts.clone(),
            rules: Arc::new(RuleSet::empty()),
            audit: Some(Arc::clone(&audit)),
            actor: actor.clone(),
            driver: cancel_driver,
        };
        assert!(matches!(
            pre_cancel_dep
                .execute(&ctx, &plan_seq, &ProbeBehavior::Healthy)
                .await,
            Err(WavesError::Cancelled { wave: 1 })
        ));

        // 4. Pause & resume between waves, then pause & cancel
        let pause_driver = WaveDriver::new();
        let pause_clone = pause_driver.clone();
        tokio::spawn(async move {
            for _ in 0..40 {
                if matches!(pause_clone.state(), DeploymentState::Paused { wave: 1 }) {
                    pause_clone.resume();
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });
        let pause_dep = WaveDeployment {
            modifications: make_mods("v-paused"),
            options: WaveOptions {
                pause_between_waves: true,
                ..fast_opts.clone()
            },
            rules: Arc::new(RuleSet::empty()),
            audit: Some(Arc::clone(&audit)),
            actor: actor.clone(),
            driver: pause_driver,
        };
        let Ok(pause_rep) = pause_dep
            .execute(&ctx, &plan_seq, &ProbeBehavior::Healthy)
            .await
        else {
            panic!("pause & resume succeeds");
        };
        assert_eq!(pause_rep.state, DeploymentState::Finished);

        let pause_cancel_driver = WaveDriver::new();
        let pc_clone = pause_cancel_driver.clone();
        tokio::spawn(async move {
            for _ in 0..40 {
                if matches!(pc_clone.state(), DeploymentState::Paused { wave: 1 }) {
                    pc_clone.cancel();
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });
        let pc_dep = WaveDeployment {
            modifications: make_mods("v-pause-cancel"),
            options: WaveOptions {
                pause_between_waves: true,
                ..fast_opts.clone()
            },
            rules: Arc::new(RuleSet::empty()),
            audit: Some(Arc::clone(&audit)),
            actor: actor.clone(),
            driver: pause_cancel_driver,
        };
        assert!(matches!(
            pc_dep
                .execute(&ctx, &plan_seq, &ProbeBehavior::Healthy)
                .await,
            Err(WavesError::Cancelled { wave: 1 })
        ));

        // 5. Cancellation during observation window
        let obs_driver = WaveDriver::new();
        let obs_clone = obs_driver.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(15)).await;
            obs_clone.cancel();
        });
        let obs_dep = WaveDeployment {
            modifications: make_mods("v-obs-cancel"),
            options: WaveOptions {
                observation_timeout: Duration::from_millis(400),
                ..fast_opts.clone()
            },
            rules: Arc::new(RuleSet::empty()),
            audit: Some(Arc::clone(&audit)),
            actor: actor.clone(),
            driver: obs_driver,
        };
        assert!(matches!(
            obs_dep
                .execute(&ctx, &plan_seq, &ProbeBehavior::Healthy)
                .await,
            Err(WavesError::Cancelled { wave: 1 })
        ));

        // 6. Within tolerance (1 of 2 devices fails health check with Transport error -> Isolate + Confirmed)
        let Ok(single_wave_plan) = WaveDeployment::build(WavesStrategy::FixedSize(2), devs.clone())
        else {
            panic!("single wave plan");
        };
        let tol_dep = WaveDeployment {
            modifications: make_mods("v-tolerated"),
            options: WaveOptions {
                threshold_tolerance: 50,
                ..fast_opts.clone()
            },
            rules: Arc::new(RuleSet::empty()),
            audit: Some(Arc::clone(&audit)),
            actor: actor.clone(),
            driver: WaveDriver::new(),
        };
        let Ok(tol_rep) = tol_dep
            .execute(
                &ctx,
                &single_wave_plan,
                &ProbeBehavior::TransportErr(devs[1].clone()),
            )
            .await
        else {
            panic!("tolerance isolates sick device and finishes");
        };
        assert_eq!(tol_rep.devices.get(&devs[0]), Some(&IssueDevice::Confirmed));
        assert_eq!(tol_rep.devices.get(&devs[1]), Some(&IssueDevice::Isolate));

        // 7. Probe timeout triggers rollback and HealthFailure
        let timeout_dep = WaveDeployment {
            modifications: make_mods("v-probe-timeout"),
            options: fast_opts.clone(),
            rules: Arc::new(RuleSet::empty()),
            audit: Some(Arc::clone(&audit)),
            actor: actor.clone(),
            driver: WaveDriver::new(),
        };
        assert!(matches!(
            timeout_dep
                .execute(&ctx, &plan_seq, &ProbeBehavior::SlowTimeout)
                .await,
            Err(WavesError::HealthFailure { wave: 1, .. })
        ));

        // 8. Wave 2 commit failure rolls back confirmed wave 1
        fail_second.store(true, Ordering::Release);
        let app_fail_dep = WaveDeployment {
            modifications: make_mods("v-wave2-fail"),
            options: fast_opts.clone(),
            rules: Arc::new(RuleSet::empty()),
            audit: Some(Arc::clone(&audit)),
            actor: actor.clone(),
            driver: WaveDriver::new(),
        };
        assert!(matches!(
            app_fail_dep
                .execute(&ctx, &plan_seq, &ProbeBehavior::Healthy)
                .await,
            Err(WavesError::Application { wave: 2, .. })
        ));
        fail_second.store(false, Ordering::Release);

        // 9. Security rule: without device context -> WavesError::Rules; with device context -> WavesError::Rule
        let Ok(blocking_rules) = RuleSet::compile(vec![crate::rules::RuleDefinition {
            name: "block-hostname".to_owned(),
            description: "block hostname change".to_owned(),
            severity: crate::rules::SeverityLevel::Blocked,
            kind: "touch".to_owned(),
            pattern: Some("/wave-cov:system/hostname".to_owned()),
            operations: vec!["create".to_owned(), "modify".to_owned()],
            values: Vec::new(),
            threshold: None,
            permission_exemption: None,
            permission_waiver: None,
        }]) else {
            panic!("rule compiles");
        };
        let rule_dep = WaveDeployment {
            modifications: make_mods("v-blocked"),
            options: fast_opts,
            rules: Arc::new(blocking_rules),
            audit: Some(Arc::clone(&audit)),
            actor,
            driver: WaveDriver::new(),
        };
        assert!(matches!(
            rule_dep
                .execute(&ctx, &plan_seq, &ProbeBehavior::Healthy)
                .await,
            Err(WavesError::Rules(_))
        ));
        let dev_ctxs: BTreeMap<DeviceId, crate::rules::DeviceContext> = devs
            .iter()
            .map(|d| (d.clone(), crate::rules::DeviceContext::default()))
            .collect();
        let mut ctx_with_rules = context_for_wave(&ctx, Some(&audit));
        ctx_with_rules = ctx_with_rules.with_rules(
            Arc::new(crate::rules::RuleRegistry::new(RuleSet::empty())),
            crate::rules::RuleContext {
                actor: None,
                permissions: None,
                mode: crate::rules::DeploymentMode::Waves,
                devices: dev_ctxs,
            },
        );
        assert!(matches!(
            rule_dep
                .execute(&ctx_with_rules, &plan_seq, &ProbeBehavior::Healthy)
                .await,
            Err(WavesError::Rule { wave: 1, .. })
        ));

        // 10. Partial resume_after_stop when persisted XML refers to an unknown device
        let Ok(ghost) = DeviceId::new("ghost-dev") else {
            panic!("ghost id");
        };
        let partial_id = IdTransaction::new();
        let partial_dep = PersistedDeployment {
            id: partial_id,
            author: String::new(),
            state_tag: 0,
            partial_devices: Vec::new(),
            waves: vec![PersistedWaveEntry {
                wave: 1,
                has_confirmed_commit: false,
                fallback_phase: PersistentFallbackPhase::FailureOrCancel,
                inverse_xml: BTreeMap::from([(ghost, "<not-in-inventory/>".to_owned())]),
            }],
        };
        assert!(persist_deployment_state(&store, Timestamp(9), &partial_dep).is_ok());
        let Ok(partial_res) =
            WaveDeployment::resume_after_stop(&store, &ctx, &audit, Timestamp(10)).await
        else {
            panic!("resume_after_stop handles partial devices");
        };
        assert_eq!(partial_res.partials, vec![partial_id]);
    }
}
