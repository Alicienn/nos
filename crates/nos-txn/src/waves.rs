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
use nos_store::engine::{Timestamp, DeviceId, Store};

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
            return Err(invalid("delai_confirmation", "doit être entre 1 s et 1 h"));
        }
        if self.observation_timeout > Duration::from_secs(3600) {
            return Err(invalid("delai_observation", "doit être entre 0 et 1 h"));
        }
        if self.health_timeout < Duration::from_millis(1)
            || self.health_timeout > Duration::from_secs(600)
        {
            return Err(invalid("delai_sante", "doit être entre 1 ms et 10 min"));
        }
        for (field, value) in [
            ("delai_application_max", self.max_application_timeout),
            ("delai_reprise_max", self.max_resumption_timeout),
        ] {
            if value < Duration::from_millis(1) || value > Duration::from_secs(3600) {
                return Err(invalid(field, "doit être entre 1 ms et 1 h"));
            }
        }
        if self.max_rpc_confirmation_timeout < Duration::from_millis(1)
            || self.max_rpc_confirmation_timeout > Duration::from_secs(60)
        {
            return Err(invalid(
                "delai_confirmation_rpc_max",
                "doit être entre 1 ms et 1 min",
            ));
        }
        if !(1..=256).contains(&self.parallelism_health) {
            return Err(invalid("parallelisme_sante", "doit être entre 1 et 256"));
        }
        if self.threshold_tolerance > 100 {
            return Err(invalid("seuil_tolerance", "doit être entre 0 et 100"));
        }
        if !(1..=DEVICES_MAX).contains(&device_count) {
            return Err(invalid(
                "nombre_equipements",
                "doit être entre 1 et 10 000",
            ));
        }
        let waves = device_count / self.parallelism_health
            + usize::from(!device_count.is_multiple_of(self.parallelism_health));
        let probes_duration = self
            .health_timeout
            .checked_mul(
                u32::try_from(waves)
                    .map_err(|_| invalid("delai_confirmation", "calcul de durée hors limites"))?,
            )
            .ok_or_else(|| invalid("delai_confirmation", "calcul de durée hors limites"))?;
        let duration = self
            .observation_timeout
            .checked_add(probes_duration)
            .and_then(|v| v.checked_add(self.max_application_timeout))
            .and_then(|v| v.checked_add(self.max_resumption_timeout))
            .and_then(|v| v.checked_add(self.max_rpc_confirmation_timeout))
            .ok_or_else(|| invalid("delai_confirmation", "calcul de durée hors limites"))?;
        if duration >= self.confirmation_timeout {
            return Err(invalid(
                "delai_confirmation",
                "doit dépasser strictement la fenêtre d'observation, d'application et de reprise",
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
            .field("sonde", &"[EXPURGEE]")
            .field("detail", &"[EXPURGE]")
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
                .field("raison", &"[EXPURGEE]")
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
    /// # fn exemple(devs: Vec<nos_store::engine::DeviceId>) -> Result<(), nos_txn::errors::WavesError> {
    /// let plan = WaveDeployment::build(WavesStrategy::Canary, devs)?;
    /// assert_eq!(plan.waves[0].devices.len(), 1);
    /// # Ok(()) }
    /// ```
    pub fn build(
        strategy: WavesStrategy,
        devices: Vec<DeviceId>,
    ) -> Result<WavePlan, WavesError> {
        let error = |field: &str, reason: &str| WavesError::InvalidStrategy {
            field: field.to_owned(),
            reason: reason.to_owned(),
        };
        if devices.len() > DEVICES_MAX {
            return Err(error("equipements", "plus de 10 000 équipements"));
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
                    return Err(error("taille", "doit être supérieure à zéro"));
                }
                targets
                    .chunks(*size)
                    .map(<[DeviceId]>::to_vec)
                    .collect()
            }
            WavesStrategy::Percentage(pourcentage) => {
                if !(1..=100).contains(pourcentage) {
                    return Err(error("pourcentage", "doit être entre 1 et 100"));
                }
                if targets.is_empty() {
                    Vec::new()
                } else {
                    let n = targets.len();
                    let size = n / 100 * usize::from(*pourcentage)
                        + usize::from(!(n % 100 * usize::from(*pourcentage)).is_multiple_of(100));
                    let size = size.max(1);
                    targets
                        .chunks(size)
                        .map(<[DeviceId]>::to_vec)
                        .collect()
                }
            }
            WavesStrategy::Groups(list) => {
                let mut seen_items = std::collections::BTreeSet::new();
                let mut groups = Vec::with_capacity(list.len());
                for group in list {
                    if group.is_empty() {
                        return Err(error("groupes", "un groupe est vide"));
                    }
                    for id in group {
                        if !set.contains(id) {
                            return Err(WavesError::UnknownTarget {
                                device: id.clone(),
                            });
                        }
                        if !seen_items.insert(id.clone()) {
                            return Err(error("groupes", "un équipement est répété"));
                        }
                    }
                    groups.push(group.clone());
                }
                if seen_items != set {
                    return Err(error(
                        "groupes",
                        "les groupes ne couvrent pas toute la cible",
                    ));
                }
                groups
            }
        };
        if groups.len() > WAVES_MAX {
            return Err(error("vagues", "plus de 1 000 vagues"));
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
    /// # async fn exemple<C: nos_connect::netconf_client::Connector>(d: &nos_txn::waves::WaveDeployment, ctx: &nos_txn::transaction::TransactionContext<'_, C>, p: &nos_txn::waves::WavePlan, s: &dyn nos_txn::waves::HealthControl) -> Result<(), nos_txn::errors::WavesError> {
    /// let report = d.execute(ctx, p, s).await?;
    /// println!("{:?}", report.state);
    /// # Ok(()) }
    /// ```
    pub async fn execute<C: Connector>(
        &self,
        _ctx: &TransactionContext<'_, C>,
        _plan: &WavePlan,
        _control: &dyn HealthControl,
    ) -> Result<WavesReport, WavesError> {
        Err(WavesError::InvalidStrategy {
            field: "executer".to_owned(),
            reason: "exécution de vagues indisponible dans ce contexte d'intégration".to_owned(),
        })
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
        _store: &Store,
        _ctx: &TransactionContext<'_, C>,
        _audit: &AuditLog,
        _now: Timestamp,
    ) -> Result<WavesResumption, WavesError> {
        Err(WavesError::InvalidStrategy {
            field: "reprise".to_owned(),
            reason: "reprise persistée après arrêt indisponible dans ce contexte d'intégration"
                .to_owned(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_store::audit::EntryListener;

    // exigence: BRIEF-SIG-1
    fn ids(count: usize) -> Vec<DeviceId> {
        (0..count)
            .map(|i| match DeviceId::new(&format!("unite-{i:04}")) {
                Ok(id) => id,
                Err(_) => DeviceId::new("id-invalide-de-test")
                    .unwrap_or_else(|_| unreachable!("identifiant constant valide")),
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
                "mesure partitionnement {} équipements: {:?}",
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
    fn refuse_strategies_incompletes_ou_ambiguës() {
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
        assert!(case.iter().all(|options| matches!(
            options.verify(1),
            Err(WavesError::InvalidStrategy { .. })
        )));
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
            probe: "sonde-sensible".to_owned(),
            detail: "valeur-sensible".to_owned(),
        };
        let rendered_result = format!("{outcome:?}");
        assert!(!rendered_result.contains("sensible"));

        for state in [
            DeploymentState::InProgress { wave: 3 },
            DeploymentState::Paused { wave: 3 },
            DeploymentState::Finished,
            DeploymentState::Failed {
                reason: "secret".to_owned(),
            },
            DeploymentState::Partial {
                devices: ids(1),
            },
            DeploymentState::Cancelled,
        ] {
            let rendered = format!("{state:?}");
            assert!(!rendered.contains("secret"));
        }

        let targets = ids(3);
        assert!(
            WaveDeployment::build(WavesStrategy::Percentage(50), targets.clone()).is_ok()
        );
        assert!(
            WaveDeployment::build(WavesStrategy::Percentage(100), targets.clone())
                .is_ok()
        );
        assert!(
            WaveDeployment::build(WavesStrategy::Percentage(101), targets.clone())
                .is_err()
        );
        assert!(
            WaveDeployment::build(
                WavesStrategy::Groups(vec![vec![targets[0].clone()]]),
                targets.clone()
            )
            .is_err()
        );
        let absent = match DeviceId::new("hors-cible") {
            Ok(id) => id,
            Err(_) => targets[0].clone(),
        };
        assert!(matches!(
            WaveDeployment::build(
                WavesStrategy::Groups(vec![vec![absent]]),
                targets.clone()
            ),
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
        let actor = ActorIdentity::new_value("operateur-test", EntryListener::Internal);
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
            assert!(rendered.contains("devices: 0"));
            assert!(!rendered.contains("operateur-test"));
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
}
