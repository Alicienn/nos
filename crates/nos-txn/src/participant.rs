//! Trait and types for non-NETCONF external transaction participants (`nos-txn`).
//!
//! External devices managed through an adapter enter atomic multi-device transactions alongside
//! NETCONF devices by implementing [`ExternalParticipant`] and registering in [`ParticipantRegistry`].

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nos_connect::profile::EffectiveSettings;
use nos_data::diff::{ChangeKind, Difference, diff};
use nos_data::tree::DataTree;
use nos_devices::inventory::Device;
use nos_store::engine::{ConfigStored, DeviceChange, DeviceId};
use nos_yang::context::YangContext;
use nos_yang::schema::{NodeKind, NodeSchema};
use sha2::{Digest, Sha256};

use crate::errors::{ExternalTxnError, TxnError};
use crate::plan::{Plan, PlanFingerprint, PlanStep};
use crate::tracked::IdTransaction;
use crate::transaction::{DevicePlan, DeviceSequence, ModeProtection};

/// Boxed `Send` future returned by [`ExternalParticipant`] methods.
pub type ParticipantFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Rollback mechanism declared by an external participant.
///
/// ```
/// use nos_txn::participant::RollbackStrategy;
///
/// assert_eq!(RollbackStrategy::Native.as_str(), "native");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RollbackStrategy {
    /// No rollback support.
    None,
    /// Native checkpoint or device transaction rollback.
    Native,
    /// Adapter computes and sends inverse commands for applied steps.
    InverseCommands,
    /// Adapter captures and restores a pre-commit configuration snapshot.
    SnapshotRestore,
}

impl RollbackStrategy {
    /// Stable lowercase identifier for transaction reports and logs.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Native => "native",
            Self::InverseCommands => "inverse_commands",
            Self::SnapshotRestore => "snapshot_restore",
        }
    }
}

/// Transactional guarantee provided by an external participant.
///
/// ```
/// use nos_txn::participant::{Guarantee, RollbackStrategy};
///
/// assert_eq!(Guarantee::TwoPhase.report_label(), "transactional");
/// assert_eq!(Guarantee::BestEffort.report_label(), "best-effort");
/// assert_eq!(
///     Guarantee::Revertible(RollbackStrategy::Native).report_label(),
///     "revertible (native)"
/// );
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Guarantee {
    /// Two-phase `prepare` + `commit` + `abort` (atomic commit).
    TwoPhase,
    /// Non-atomic commit that can be undone via [`RollbackStrategy`].
    Revertible(RollbackStrategy),
    /// Neither atomic commit nor rollback; refused unless `allow_best_effort` is enabled.
    BestEffort,
}

impl Guarantee {
    /// Human-readable label included in transaction reports (`transactional`, `revertible (...)`, `best-effort`).
    pub fn report_label(self) -> String {
        match self {
            Self::TwoPhase => "transactional".to_owned(),
            Self::Revertible(strategy) => format!("revertible ({})", strategy.as_str()),
            Self::BestEffort => "best-effort".to_owned(),
        }
    }

    /// Relative commit order rank: easiest to undo first (`0`), hardest to undo last (`5`).
    ///
    /// Committing the hardest-to-undo device last ensures that if it fails, nothing needs to be
    /// undone for it while all previously committed participants can be reverted.
    pub fn undo_difficulty(self) -> u8 {
        match self {
            Self::TwoPhase => 0,
            Self::Revertible(RollbackStrategy::Native) => 1,
            Self::Revertible(RollbackStrategy::SnapshotRestore) => 2,
            Self::Revertible(RollbackStrategy::InverseCommands) => 3,
            Self::Revertible(RollbackStrategy::None) => 4,
            Self::BestEffort => 5,
        }
    }
}

/// Single native step produced by an external participant during `prepare`.
#[derive(Clone, PartialEq, Eq)]
pub struct NativeStep {
    /// Native command or protocol step text.
    pub text: String,
    /// Whether this step contains sensitive values that must be masked (`***`) in display/logs.
    pub sensitive: bool,
}

impl NativeStep {
    /// Returns `"***"` when `sensitive` is true, or `&self.text` otherwise.
    ///
    /// ```
    /// use nos_txn::participant::NativeStep;
    ///
    /// let step = NativeStep { text: "secret".to_owned(), sensitive: true };
    /// assert_eq!(step.display_text(), "***");
    /// ```
    pub fn display_text(&self) -> &str {
        if self.sensitive { "***" } else { &self.text }
    }
}

impl std::fmt::Debug for NativeStep {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NativeStep")
            .field("text", &self.display_text())
            .field("sensitive", &self.sensitive)
            .finish()
    }
}

/// Output of [`ExternalParticipant::prepare`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedExternal {
    /// Target device identifier.
    pub device: DeviceId,
    /// Opaque prepare token passed back to `commit` or `abort`.
    pub token: String,
    /// Native steps in exact application order.
    pub native_plan: Vec<NativeStep>,
    /// `true` if the participant determined no change is needed on the device.
    pub nothing_to_do: bool,
    /// Sanitized warnings emitted during preparation.
    pub warnings: Vec<String>,
}

/// Output of [`ExternalParticipant::commit`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitExternal {
    /// Target device identifier.
    pub device: DeviceId,
    /// Opaque rollback token passed to `revert` if a later participant fails.
    pub revert_token: String,
    /// Number of native steps applied.
    pub steps_applied: u32,
    /// Updated device fingerprint to store in the `adapter/fingerprint/<device>` annex, if supported.
    pub fingerprint: Option<String>,
}

/// Non-NETCONF participant in an atomic multi-device transaction.
///
/// Implementations must ensure that `abort` and `revert` are **idempotent**.
pub trait ExternalParticipant: Send + Sync {
    /// Device inventory identifier owned by this participant.
    fn device(&self) -> &DeviceId;

    /// Transactional guarantee offered by this participant.
    fn guarantee(&self) -> Guarantee;

    /// Checks whether the device is currently in sync with the stored copy (`true` = in-sync).
    fn check_in_sync(&self) -> ParticipantFuture<'_, Result<bool, ExternalTxnError>>;

    /// Prepares the transaction on the device (or computes a dry-run native plan without side effects).
    fn prepare<'a>(
        &'a self,
        tx_id: IdTransaction,
        desired: &'a DataTree,
        diff: &'a Difference,
        dry_run: bool,
    ) -> ParticipantFuture<'a, Result<PreparedExternal, ExternalTxnError>>;

    /// Applies the previously prepared transaction on the device.
    fn commit<'a>(
        &'a self,
        tx_id: IdTransaction,
        prepared: &'a PreparedExternal,
    ) -> ParticipantFuture<'a, Result<CommitExternal, ExternalTxnError>>;

    /// Idempotently aborts a prepared (uncommitted) transaction.
    fn abort<'a>(
        &'a self,
        tx_id: IdTransaction,
        prepared: &'a PreparedExternal,
    ) -> ParticipantFuture<'a, Result<(), ExternalTxnError>>;

    /// Idempotently reverts a committed transaction using the token from [`CommitExternal`].
    fn revert<'a>(
        &'a self,
        tx_id: IdTransaction,
        committed: &'a CommitExternal,
    ) -> ParticipantFuture<'a, Result<(), ExternalTxnError>>;

    /// Reads the current device configuration as a validated tree in `schema`, when supported.
    fn read_config<'a>(
        &'a self,
        _schema: &'a Arc<YangContext>,
    ) -> ParticipantFuture<'a, Result<Option<DataTree>, ExternalTxnError>> {
        Box::pin(async { Ok(None) })
    }

    /// Reads the current device fingerprint, if supported.
    fn read_fingerprint(&self) -> ParticipantFuture<'_, Result<Option<String>, ExternalTxnError>> {
        Box::pin(async { Ok(None) })
    }
}

/// Registry resolving an equipment identifier to its [`ExternalParticipant`], if managed by an adapter.
pub trait ParticipantRegistry: Send + Sync {
    /// Returns the participant for `device`, or `None` for standard NETCONF devices.
    fn participant_for(&self, device: &DeviceId) -> Option<Arc<dyn ExternalParticipant>>;
}

/// Simple thread-safe in-memory [`ParticipantRegistry`] implementation for tests and server wiring.
///
/// ```
/// use nos_txn::participant::{InMemoryParticipantRegistry, ParticipantRegistry};
/// use nos_store::engine::DeviceId;
///
/// # fn example() -> Result<(), nos_store::errors::StorageError> {
/// let reg = InMemoryParticipantRegistry::new();
/// assert!(reg.participant_for(&DeviceId::nouveau("r1")?).is_none());
/// # Ok(()) }
/// ```
#[derive(Default)]
pub struct InMemoryParticipantRegistry {
    entries: Mutex<BTreeMap<DeviceId, Arc<dyn ExternalParticipant>>>,
}

impl InMemoryParticipantRegistry {
    /// Creates an empty participant registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers or replaces the participant for its `device()`.
    pub fn register(&self, participant: Arc<dyn ExternalParticipant>) {
        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.insert(participant.device().clone(), participant);
    }
}

impl ParticipantRegistry for InMemoryParticipantRegistry {
    fn participant_for(&self, device: &DeviceId) -> Option<Arc<dyn ExternalParticipant>> {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(device)
            .cloned()
    }
}

// ---------------------------------------------------------------------------------------
// Engine of the external path of `Transaction::schedule` and `Transaction::apply` (WP1107)
// ---------------------------------------------------------------------------------------

/// First characters of the native text of a plan of an external device (marks such a plan).
const EXTERNAL_LOAD_PREFIX: &str = "garantie : ";

/// `true` when the plan of a device was built by [`plan_external`]: no NETCONF sequence and a
/// native text that starts with the guarantee line.
pub(crate) fn is_external_plan(plan: &DevicePlan) -> bool {
    plan.sequence.preparation.is_empty()
        && plan.sequence.decision.is_empty()
        && plan.sequence.end.is_empty()
        && plan.plan.load.starts_with(EXTERNAL_LOAD_PREFIX.as_bytes())
}

/// Error for a device planned as external whose participant is no longer registered.
pub(crate) fn missing_participant(device: &DeviceId) -> TxnError {
    TxnError::InvalidSettings {
        field: "participant".to_owned(),
        reason: format!("device {device}: no external participant is registered"),
    }
}

/// With a registry installed, a device without participant must be a NETCONF device: its SSH
/// host key fingerprint is then in OpenSSH format. Anything else is an adapter-managed device whose
/// participant is missing, refused at planning (before any connection).
pub(crate) fn require_ssh_host_key(device: &Device) -> Result<(), TxnError> {
    if device.fingerprint_host.starts_with("SHA256:") {
        return Ok(());
    }
    Err(TxnError::InvalidSettings {
        field: "participant".to_owned(),
        reason: format!(
            "device {}: no external participant is registered and the SSH host key fingerprint is not in OpenSSH format",
            device.id
        ),
    })
}

fn native_plan_text(guarantee: Guarantee, steps: &[NativeStep], warnings: &[String]) -> String {
    let mut text = format!("{EXTERNAL_LOAD_PREFIX}{}\n", guarantee.report_label());
    if guarantee == Guarantee::BestEffort {
        text.push_str("warning: no rollback possible (best-effort)\n");
    }
    for step in steps {
        text.push_str(step.display_text());
        text.push('\n');
    }
    for warning in warnings {
        text.push_str("avertissement : ");
        text.push_str(warning);
        text.push('\n');
    }
    text
}

/// Fingerprint of the plan of an external device. It covers the raw native steps (masked ones
/// included, as a digest only), so that what `apply` prepares is compared with what was shown.
fn external_fingerprint(
    plan: &Plan,
    guarantee: Guarantee,
    steps: &[NativeStep],
) -> Result<PlanFingerprint, TxnError> {
    let xml = nos_data::codec_xml::encoder_edition_xml(
        &plan.revision_sent,
        &nos_data::codec_xml::EncodingOptions::default(),
    )
    .map_err(TxnError::Data)?;
    let mut hash = Sha256::new();
    hash.update(b"nos-txn-external-plan-v1");
    hash.update((plan.device.as_str().len() as u32).to_le_bytes());
    hash.update(plan.device.as_str().as_bytes());
    hash.update(plan.version_base.0.to_le_bytes());
    let label = guarantee.report_label();
    hash.update((label.len() as u32).to_le_bytes());
    hash.update(label.as_bytes());
    hash.update((xml.len() as u64).to_le_bytes());
    hash.update(xml.as_bytes());
    hash.update((steps.len() as u32).to_le_bytes());
    for step in steps {
        hash.update((step.text.len() as u64).to_le_bytes());
        hash.update(step.text.as_bytes());
        hash.update([u8::from(step.sensitive)]);
    }
    Ok(PlanFingerprint::from_bytes(hash.finalize().into()))
}

/// Runs a participant future to completion from synchronous code (`schedule`), on a scoped
/// thread with its own runtime, so that it works inside or outside a Tokio runtime.
fn run_blocking<T: Send>(
    future: ParticipantFuture<'_, T>,
    timeout: Duration,
) -> Result<Result<T, ()>, String> {
    std::thread::scope(|scope| {
        let handle = std::thread::Builder::new()
            .spawn_scoped(scope, move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|_| "cannot start a runtime for the dry-run".to_owned())?;
                Ok(runtime.block_on(async move {
                    tokio::time::timeout(timeout, future).await.map_err(|_| ())
                }))
            })
            .map_err(|_| "cannot start a thread for the dry-run".to_owned())?;
        handle
            .join()
            .unwrap_or_else(|_| Err("the dry-run stopped unexpectedly".to_owned()))
    })
}

/// What `plan_external` needs from the transaction.
pub(crate) struct ExternalRequest<'a> {
    pub(crate) participant: &'a Arc<dyn ExternalParticipant>,
    pub(crate) device: &'a DeviceId,
    pub(crate) transaction: IdTransaction,
    pub(crate) allow_best_effort: bool,
    pub(crate) copy: &'a ConfigStored,
    pub(crate) desired: &'a DataTree,
    pub(crate) settings: &'a EffectiveSettings,
    pub(crate) timeout: Duration,
}

/// Builds the plan of an external device at planning time: difference without `prepare_plan`,
/// dry-run `prepare` (no effect) for the native plan, guarantee and fingerprint.
pub(crate) fn plan_external(request: &ExternalRequest<'_>) -> Result<DevicePlan, TxnError> {
    let ExternalRequest {
        participant,
        device,
        transaction,
        allow_best_effort,
        copy,
        desired,
        settings,
        timeout,
    } = request;
    let guarantee = participant.guarantee();
    if guarantee == Guarantee::BestEffort && !allow_best_effort {
        return Err(ExternalTxnError::BestEffortRefused {
            device: (*device).clone(),
            guarantee: guarantee.report_label(),
        }
        .into_txn_error());
    }
    let difference = diff(&copy.tree, desired).map_err(TxnError::Data)?;
    let revision_sent = difference.in_revision(settings.deletion);
    let mut native = Vec::new();
    let mut warnings = Vec::new();
    let mut nothing_to_do = difference.is_empty();
    if !nothing_to_do {
        let failure = |reason: &str| {
            ExternalTxnError::ExternalPrepareFailed {
                device: (*device).clone(),
                reason: reason.to_owned(),
            }
            .into_txn_error()
        };
        let outcome = run_blocking(
            participant.prepare(*transaction, desired, &difference, true),
            *timeout,
        )
        .map_err(|reason| failure(&reason))?
        .map_err(|()| failure("the dry-run timed out"))?;
        let prepared = outcome.map_err(ExternalTxnError::into_txn_error)?;
        if prepared.device != **device {
            return Err(failure("the participant answered for another device"));
        }
        nothing_to_do = prepared.nothing_to_do;
        native = prepared.native_plan;
        warnings = prepared.warnings;
    }
    let (load, steps) = if nothing_to_do {
        native.clear();
        (Vec::new(), Vec::new())
    } else {
        (
            native_plan_text(guarantee, &native, &warnings).into_bytes(),
            vec![PlanStep::Edit(settings.target)],
        )
    };
    let mut plan = Plan {
        id: *transaction,
        device: (*device).clone(),
        version_base: copy.version,
        target: settings.target,
        difference,
        desired: (*desired).clone(),
        revision_sent,
        load,
        steps,
        fingerprint: PlanFingerprint::from_bytes([0; 32]),
        default_operation: settings.default_operation,
        fingerprint_schema: copy.fingerprint_schema,
        defaults_mode: settings.defaults_mode,
    };
    plan.fingerprint = external_fingerprint(&plan, guarantee, &native)?;
    Ok(DevicePlan {
        plan,
        sequence: DeviceSequence {
            device: (*device).clone(),
            mode: ModeProtection::RunningOnly,
            preparation: Vec::new(),
            decision: Vec::new(),
            end: Vec::new(),
        },
    })
}

/// One external device taking part in an `apply`.
pub(crate) struct ExternalLine {
    pub(crate) plan: DevicePlan,
    pub(crate) participant: Arc<dyn ExternalParticipant>,
    pub(crate) copy: ConfigStored,
    pub(crate) schema: Arc<YangContext>,
}

enum Phase {
    Prepared(PreparedExternal),
    Committing,
    Committed {
        commit: CommitExternal,
        sequence: usize,
    },
    Closed,
}

struct Entry {
    participant: Arc<dyn ExternalParticipant>,
    phase: Phase,
    result: Option<(Difference, Option<String>)>,
}

#[derive(Default)]
struct BookState {
    entries: BTreeMap<DeviceId, Entry>,
    commits: usize,
}

/// State of the external participants during one `apply`. Dropping it while participants are
/// still prepared or committed (cancellation of the future) aborts or reverts them in the
/// background; a participant whose `commit` was in flight is left as it is (uncertain).
pub(crate) struct ExternalBook {
    transaction: IdTransaction,
    state: Arc<Mutex<BookState>>,
}

enum Cleanup {
    Abort(Arc<dyn ExternalParticipant>, PreparedExternal),
    Revert(Arc<dyn ExternalParticipant>, CommitExternal),
}

impl ExternalBook {
    pub(crate) fn new_value(transaction: IdTransaction) -> ExternalBook {
        ExternalBook {
            transaction,
            state: Arc::new(Mutex::new(BookState::default())),
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, BookState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Marks every participant as handled: nothing is aborted or reverted any more.
    pub(crate) fn release(&self) {
        for entry in self.state().entries.values_mut() {
            entry.phase = Phase::Closed;
        }
    }

    /// Takes the work left to do and closes the entries; `uncertain` receives the devices whose
    /// `commit` was in flight.
    fn take_cleanup(&self, uncertain: &mut BTreeSet<DeviceId>) -> Vec<Cleanup> {
        let mut state = self.state();
        let mut aborts = Vec::new();
        let mut reverts = Vec::new();
        for (device, entry) in &mut state.entries {
            match std::mem::replace(&mut entry.phase, Phase::Closed) {
                Phase::Prepared(prepared) => {
                    aborts.push(Cleanup::Abort(Arc::clone(&entry.participant), prepared));
                }
                Phase::Committing => {
                    uncertain.insert(device.clone());
                }
                Phase::Committed { commit, sequence } => {
                    reverts.push((
                        sequence,
                        Cleanup::Revert(Arc::clone(&entry.participant), commit),
                    ));
                }
                Phase::Closed => {}
            }
        }
        reverts.sort_by_key(|(sequence, _)| std::cmp::Reverse(*sequence));
        aborts.extend(reverts.into_iter().map(|(_, cleanup)| cleanup));
        aborts
    }
}

impl Drop for ExternalBook {
    fn drop(&mut self) {
        let mut uncertain = BTreeSet::new();
        let work = self.take_cleanup(&mut uncertain);
        for device in &uncertain {
            tracing::error!(
                transaction_id = %self.transaction,
                equipement = %device,
                effet = "incertain",
                "external participant left in an uncertain state"
            );
        }
        if work.is_empty() {
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            tracing::error!(
                transaction_id = %self.transaction,
                "transaction aborted without an executor: external participants not undone"
            );
            return;
        };
        let transaction = self.transaction;
        handle.spawn(async move {
            for cleanup in work {
                match cleanup {
                    Cleanup::Abort(participant, prepared) => {
                        let _ = participant.abort(transaction, &prepared).await;
                    }
                    Cleanup::Revert(participant, commit) => {
                        let _ = participant.revert(transaction, &commit).await;
                    }
                }
            }
        });
    }
}

fn timed_out(device: &DeviceId, step: &str) -> String {
    format!("device {device}: {step} timed out")
}

async fn prepare_one(
    book: &ExternalBook,
    line: &ExternalLine,
    timeout: Duration,
) -> Result<(), ExternalTxnError> {
    let device = &line.plan.plan.device;
    let outcome = tokio::time::timeout(
        timeout,
        line.participant.prepare(
            book.transaction,
            &line.plan.plan.desired,
            &line.plan.plan.difference,
            false,
        ),
    )
    .await;
    let prepared = match outcome {
        Ok(result) => result?,
        Err(_) => {
            return Err(ExternalTxnError::ExternalPrepareFailed {
                device: device.clone(),
                reason: timed_out(device, "prepare"),
            });
        }
    };
    // Registered at once: a cancellation from now on aborts it.
    book.state().entries.insert(
        device.clone(),
        Entry {
            participant: Arc::clone(&line.participant),
            phase: Phase::Prepared(prepared.clone()),
            result: None,
        },
    );
    let same = prepared.device == *device
        && external_fingerprint(
            &line.plan.plan,
            line.participant.guarantee(),
            &prepared.native_plan,
        )
        .is_ok_and(|fingerprint| fingerprint == line.plan.plan.fingerprint);
    if !same {
        return Err(ExternalTxnError::ExternalPrepareFailed {
            device: device.clone(),
            reason: "the prepared native plan differs from the plan that was shown".to_owned(),
        });
    }
    Ok(())
}

/// Checks the synchronization of the external devices, in device order.
pub(crate) async fn check_externals_in_sync(
    lines: &[ExternalLine],
    timeout: Duration,
) -> Result<(), TxnError> {
    for line in lines {
        let device = &line.plan.plan.device;
        let answer = tokio::time::timeout(timeout, line.participant.check_in_sync()).await;
        let error = match answer {
            Ok(Ok(true)) => continue,
            Ok(Ok(false)) => ExternalTxnError::ExternalOutOfSync {
                device: device.clone(),
                reason: "the device differs from the stored copy".to_owned(),
            },
            Ok(Err(error)) => error,
            Err(_) => ExternalTxnError::ExternalOutOfSync {
                device: device.clone(),
                reason: timed_out(device, "check_sync"),
            },
        };
        return Err(error.into_txn_error());
    }
    Ok(())
}

/// Prepares every external device in parallel; one result per device, in device order.
pub(crate) async fn prepare_externals(
    book: &ExternalBook,
    lines: &[ExternalLine],
    timeout: Duration,
) -> Vec<Result<(), ExternalTxnError>> {
    crate::transaction::join_everything(
        lines
            .iter()
            .map(|line| prepare_one(book, line, timeout))
            .collect(),
    )
    .await
}

/// `true` for a leaf the model marks as sensitive: its type is a `crypt-hash` (RFC 7317) or it
/// carries the extension `nacm:default-deny-all`. Such a leaf is written but never read back by
/// most devices.
fn is_sensitive_leaf(node: &NodeSchema<'_>) -> bool {
    node.kind() == NodeKind::Leaf
        && (node
            .leaf_type()
            .and_then(|leaf_type| leaf_type.typedef_name())
            .is_some_and(|name| name.ends_with("crypt-hash"))
            || node.extension("nacm", "default-deny-all").is_some())
}

/// `true` when the read-back differs from the wanted tree only by sensitive leaves that the
/// device did not show (a write-only secret). Any other difference, and a sensitive leaf that
/// came back with another value, is a real difference.
fn only_unread_secrets(drift: &Difference, schema: &YangContext) -> bool {
    drift.changes().iter().all(|change| {
        matches!(change.kind, ChangeKind::Deleted { .. })
            && change
                .path
                .resolve(schema)
                .is_ok_and(|(_, node)| is_sensitive_leaf(&node))
    })
}

async fn read_back(
    line: &ExternalLine,
    commit: &CommitExternal,
    timeout: Duration,
) -> Result<(Difference, Option<String>), ExternalTxnError> {
    let device = &line.plan.plan.device;
    let failed = |reason: &str| ExternalTxnError::ExternalCommitFailed {
        device: device.clone(),
        reason: reason.to_owned(),
        effect: crate::errors::EffectOnDevice::Modified,
    };
    let read = tokio::time::timeout(timeout, line.participant.read_config(&line.schema))
        .await
        .map_err(|_| failed("the read-back timed out"))?
        .map_err(|_| failed("the read-back failed"))?;
    let new_tree = match &read {
        Some(tree) => {
            let drift = nos_devices::drifts::compare(
                &line.plan.plan.desired,
                tree,
                line.plan.plan.defaults_mode,
            );
            // A sensitive leaf that the device never shows is not a difference (as in NSO).
            if !drift.is_ok_and(|d| only_unread_secrets(&d, &line.schema)) {
                return Err(failed(
                    "the configuration read back differs from the requested one",
                ));
            }
            tree
        }
        None => &line.plan.plan.desired,
    };
    let difference =
        diff(&line.copy.tree, new_tree).map_err(|_| failed("the read-back cannot be compared"))?;
    let fingerprint = match &commit.fingerprint {
        Some(fingerprint) => Some(fingerprint.clone()),
        None => tokio::time::timeout(timeout, line.participant.read_fingerprint())
            .await
            .ok()
            .and_then(Result::ok)
            .flatten(),
    };
    Ok((difference, fingerprint))
}

/// Commits the external devices, easiest to undo first (then by device name). On the first
/// failure nothing else is committed; the caller rolls back with [`rollback_externals`].
pub(crate) async fn commit_externals(
    book: &ExternalBook,
    lines: &[ExternalLine],
    timeout: Duration,
) -> Result<(), ExternalTxnError> {
    let mut order: Vec<&ExternalLine> = lines.iter().collect();
    order.sort_by_key(|line| {
        (
            line.participant.guarantee().undo_difficulty(),
            line.plan.plan.device.clone(),
        )
    });
    for line in order {
        let device = &line.plan.plan.device;
        let not_prepared = || ExternalTxnError::ExternalCommitFailed {
            device: device.clone(),
            reason: "the participant is not prepared".to_owned(),
            effect: crate::errors::EffectOnDevice::Unchanged,
        };
        let prepared = {
            let mut state = book.state();
            let entry = state.entries.get_mut(device).ok_or_else(not_prepared)?;
            match std::mem::replace(&mut entry.phase, Phase::Committing) {
                Phase::Prepared(prepared) => prepared,
                other => {
                    entry.phase = other;
                    return Err(not_prepared());
                }
            }
        };
        let outcome = tokio::time::timeout(
            timeout,
            line.participant.commit(book.transaction, &prepared),
        )
        .await;
        let commit = match outcome {
            Ok(Ok(commit)) => commit,
            Ok(Err(error)) => {
                if error.effect_on_device() == crate::errors::EffectOnDevice::Unchanged {
                    // Nothing was applied: it can still be aborted.
                    if let Some(entry) = book.state().entries.get_mut(device) {
                        entry.phase = Phase::Prepared(prepared);
                    }
                }
                return Err(error);
            }
            Err(_) => {
                return Err(ExternalTxnError::ExternalCommitFailed {
                    device: device.clone(),
                    reason: timed_out(device, "commit"),
                    effect: crate::errors::EffectOnDevice::Uncertain,
                });
            }
        };
        {
            let mut state = book.state();
            state.commits += 1;
            let sequence = state.commits;
            if let Some(entry) = state.entries.get_mut(device) {
                entry.phase = Phase::Committed {
                    commit: commit.clone(),
                    sequence,
                };
            }
        }
        let result = read_back(line, &commit, timeout).await?;
        if let Some(entry) = book.state().entries.get_mut(device) {
            entry.result = Some(result);
        }
    }
    Ok(())
}

/// Aborts the prepared external devices and reverts the committed ones in reverse commit
/// order. Returns the devices whose state is not safe (revert failed, commit in flight).
pub(crate) async fn rollback_externals(book: &ExternalBook, timeout: Duration) -> Vec<DeviceId> {
    let mut unsafe_devices = BTreeSet::new();
    let work = book.take_cleanup(&mut unsafe_devices);
    for cleanup in work {
        match cleanup {
            Cleanup::Abort(participant, prepared) => {
                let answer =
                    tokio::time::timeout(timeout, participant.abort(book.transaction, &prepared))
                        .await;
                if !matches!(answer, Ok(Ok(()))) {
                    tracing::warn!(
                        transaction_id = %book.transaction,
                        equipement = %prepared.device,
                        "giving up on the failed external participant"
                    );
                }
            }
            Cleanup::Revert(participant, commit) => {
                let answer =
                    tokio::time::timeout(timeout, participant.revert(book.transaction, &commit))
                        .await;
                if !matches!(answer, Ok(Ok(()))) {
                    unsafe_devices.insert(commit.device.clone());
                }
            }
        }
    }
    unsafe_devices.into_iter().collect()
}

/// Store changes and fingerprint annexes of the committed external devices.
pub(crate) type ExternalChanges = (Vec<DeviceChange>, BTreeMap<String, Vec<u8>>);

/// Store changes of the committed external devices: the configuration copies and the
/// `adapter/fingerprint/<device>` annexes, written in the single final commit.
pub(crate) fn external_changes(
    book: &ExternalBook,
    lines: &[ExternalLine],
) -> Result<ExternalChanges, TxnError> {
    let mut changes = Vec::new();
    let mut annexes = BTreeMap::new();
    let mut state = book.state();
    for line in lines {
        let device = &line.plan.plan.device;
        let result = state
            .entries
            .get_mut(device)
            .and_then(|entry| entry.result.take())
            .ok_or_else(|| TxnError::UnverifiedApplication {
                device: device.clone(),
                source: Box::new(nos_devices::errors::DeviceError::InventoryInvalid {
                    reason: "relecture absente".into(),
                }),
            })?;
        changes.push(DeviceChange::Config {
            device: device.clone(),
            base: Some(line.plan.plan.version_base),
            difference: result.0,
        });
        if let Some(fingerprint) = result.1 {
            annexes.insert(
                format!("adapter/fingerprint/{device}"),
                fingerprint.into_bytes(),
            );
        }
    }
    Ok((changes, annexes))
}
