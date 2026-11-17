//! Trait and types for non-NETCONF external transaction participants (`nos-txn`).
//!
//! External devices managed through an adapter enter atomic multi-device transactions alongside
//! NETCONF devices by implementing [`ExternalParticipant`] and registering in [`RegistreParticipants`].

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use nos_data::arbre::ArbreDonnees;
use nos_data::diff::Difference;
use nos_store::moteur::IdEquipement;
use nos_yang::contexte::ContexteYang;

use crate::erreurs::ExternalTxnError;
use crate::suivi::IdTransaction;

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
    pub device: IdEquipement,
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
    pub device: IdEquipement,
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
    fn device(&self) -> &IdEquipement;

    /// Transactional guarantee offered by this participant.
    fn guarantee(&self) -> Guarantee;

    /// Checks whether the device is currently in sync with the stored copy (`true` = in-sync).
    fn check_in_sync(&self) -> ParticipantFuture<'_, Result<bool, ExternalTxnError>>;

    /// Prepares the transaction on the device (or computes a dry-run native plan without side effects).
    fn prepare<'a>(
        &'a self,
        tx_id: IdTransaction,
        desired: &'a ArbreDonnees,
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
        _schema: &'a Arc<ContexteYang>,
    ) -> ParticipantFuture<'a, Result<Option<ArbreDonnees>, ExternalTxnError>> {
        Box::pin(async { Ok(None) })
    }

    /// Reads the current device fingerprint, if supported.
    fn read_fingerprint(&self) -> ParticipantFuture<'_, Result<Option<String>, ExternalTxnError>> {
        Box::pin(async { Ok(None) })
    }
}

/// Registry resolving an equipment identifier to its [`ExternalParticipant`], if managed by an adapter.
pub trait RegistreParticipants: Send + Sync {
    /// Returns the participant for `device`, or `None` for standard NETCONF devices.
    fn participant_for(&self, device: &IdEquipement) -> Option<Arc<dyn ExternalParticipant>>;
}

/// Simple thread-safe in-memory [`RegistreParticipants`] implementation for tests and server wiring.
///
/// ```
/// use nos_txn::participant::{InMemoryParticipantRegistry, RegistreParticipants};
/// use nos_store::moteur::IdEquipement;
///
/// # fn example() -> Result<(), nos_store::erreurs::ErreurStockage> {
/// let reg = InMemoryParticipantRegistry::new();
/// assert!(reg.participant_for(&IdEquipement::nouveau("r1")?).is_none());
/// # Ok(()) }
/// ```
#[derive(Default)]
pub struct InMemoryParticipantRegistry {
    entries: Mutex<BTreeMap<IdEquipement, Arc<dyn ExternalParticipant>>>,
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

impl RegistreParticipants for InMemoryParticipantRegistry {
    fn participant_for(&self, device: &IdEquipement) -> Option<Arc<dyn ExternalParticipant>> {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(device)
            .cloned()
    }
}
