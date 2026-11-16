//! Cross-stage `sync-from`, `check-sync`, and `compare-config` for Layered Service Architecture.
//!
//! Contract: `WP1001` §7. Implementation: `WP1017`. Tests: `WP1016T` (`tests/lsa_sync.rs`).
//!
//! Operates in two modes:
//! - Standard (shallow): compares/syncs the top node's stored copy of a lower node's service-model
//!   configuration against the lower node's running service-model data.
//! - Deep (`use-lsa`): additionally invokes `lsa-devices-action` on the lower node and reports
//!   device results under `<lower_node>/<device>`, kept strictly separate from the lower node's
//!   own sync status.

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use nos_data::defauts::ModeDefauts;
use nos_data::diff::ResumeDifference;
use nos_store::erreurs::ErreurStockage;
use nos_store::moteur::{Horodatage, IdEquipement, Magasin, NumeroCommit};
use nos_yang::contexte::ContexteYang;
use thiserror::Error;

use crate::ecarts::EtatSynchro;
use crate::erreurs::ErreurEquipement;
use crate::lsa::{LowerNodeId, LsaError};

/// Maximum sanitized byte length for remote reason strings stored or displayed in sync reports.
pub const MAX_SYNC_REASON_BYTES: usize = 256;

/// Synchronization state of a lower node or a lower-managed device.
///
/// ```
/// use nos_devices::lsa_sync::LowerSyncStatus;
///
/// assert_eq!(LowerSyncStatus::InSync.as_str(), "in-sync");
/// assert_eq!(LowerSyncStatus::OutOfSync.as_str(), "out-of-sync");
/// assert_eq!(LowerSyncStatus::Unknown.as_str(), "unknown");
/// assert_eq!(LowerSyncStatus::Locked.as_str(), "locked");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LowerSyncStatus {
    /// Stored copy matches the live target (`in-sync`).
    InSync,
    /// Stored copy differs from the live target (`out-of-sync`).
    OutOfSync,
    /// Target has never been synced or is currently unreachable (`unknown`).
    Unknown,
    /// Target is currently locked and was skipped by an `all` action (`locked`).
    Locked,
}

impl LowerSyncStatus {
    /// Returns the canonical NETCONF/NSO label (`in-sync`, `out-of-sync`, `unknown`, `locked`).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::InSync => "in-sync",
            Self::OutOfSync => "out-of-sync",
            Self::Unknown => "unknown",
            Self::Locked => "locked",
        }
    }
}

impl From<EtatSynchro> for LowerSyncStatus {
    /// Maps a J1 [`EtatSynchro`] value into [`LowerSyncStatus`].
    fn from(value: EtatSynchro) -> Self {
        match value {
            EtatSynchro::EnPhase => Self::InSync,
            EtatSynchro::Ecart => Self::OutOfSync,
            EtatSynchro::JamaisSynchronise => Self::Unknown,
        }
    }
}

/// Device-level action forwarded to a lower node via the `lsa-devices-action` RPC.
///
/// ```
/// use nos_devices::lsa_sync::LowerDeviceActionKind;
///
/// assert_eq!(LowerDeviceActionKind::CheckSync.as_str(), "check-sync");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LowerDeviceActionKind {
    /// `check-sync` on devices managed by the lower node.
    CheckSync,
    /// `compare-config` on devices managed by the lower node.
    CompareConfig,
    /// `sync-from` on devices managed by the lower node.
    SyncFrom,
}

impl LowerDeviceActionKind {
    /// Returns the YANG enum wire string for `lsa-devices-action`.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::CheckSync => "check-sync",
            Self::CompareConfig => "compare-config",
            Self::SyncFrom => "sync-from",
        }
    }
}

/// Per-device outcome returned by a lower node's `lsa-devices-action` RPC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LowerDeviceActionResult {
    /// Original device name on the lower node (never prefixed).
    pub device: String,
    /// Reported synchronization status of that device.
    pub status: LowerSyncStatus,
    /// Optional `compare-config` diff lines for that device.
    pub diff_text: Option<String>,
    /// Optional sanitized reason when `status` is `Unknown` or `Locked`.
    pub reason: Option<String>,
}

/// Lower node target description passed to [`LsaSync`] operations.
#[derive(Clone)]
pub struct LowerSyncTarget {
    /// Logical lower node identifier.
    pub lower_node: LowerNodeId,
    /// Top inventory device identifier corresponding to this lower node.
    pub device_id: IdEquipement,
    /// Compiled YANG schema context of the lower node's service models.
    pub schema: Arc<ContexteYang>,
    /// Subtree XML filter covering the lower node's service models.
    pub service_filter_xml: String,
    /// Effective `with-defaults` comparison mode.
    pub default_mode: ModeDefauts,
    /// Whether this lower node is currently locked by an operator or stopped queue item.
    pub locked: bool,
}

impl fmt::Debug for LowerSyncTarget {
    /// Omits schema internals and filter payloads from debug output.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LowerSyncTarget")
            .field("lower_node", &self.lower_node)
            .field("device_id", &self.device_id)
            .field("default_mode", &self.default_mode)
            .field("locked", &self.locked)
            .finish()
    }
}

/// Object-safe NETCONF boundary used by [`LsaSync`] to query and synchronize lower nodes.
///
/// Implemented over SSH/NETCONF by `WP1018` and by scripted doubles in `WP1016T`.
pub trait LowerSyncClient: Send + Sync {
    /// Reads the lower node's `running` configuration for its service models (`filter_xml`).
    fn read_lower_service_config<'a>(
        &'a self,
        node: &'a LowerNodeId,
        filter_xml: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, LsaSyncError>> + Send + 'a>>;

    /// Invokes the `lsa-devices-action` RPC on `node` for `devices` (empty means all lower devices).
    fn devices_action<'a>(
        &'a self,
        node: &'a LowerNodeId,
        action: LowerDeviceActionKind,
        devices: &'a [String],
    ) -> Pin<Box<dyn Future<Output = Result<Vec<LowerDeviceActionResult>, LsaSyncError>> + Send + 'a>>;
}

/// Options controlling cross-stage sync, check, and compare operations.
#[derive(Debug, Clone)]
pub struct SyncOptions {
    /// Enables deep (`use-lsa`) propagation to the lower nodes' own managed devices.
    pub deep: bool,
    /// Simulates `sync-from` without committing changes to the top store or lower devices.
    pub dry_run: bool,
    /// Caller identity recorded as the commit author in the top store.
    pub author: String,
    /// Timestamp recorded on top store commits.
    pub timestamp: Horodatage,
    /// Optional per-node device subset for deep actions (absent or empty = all devices on node).
    pub lower_devices: BTreeMap<LowerNodeId, Vec<String>>,
    /// `true` when operating on all lower nodes (locked nodes are skipped with `Locked` status).
    pub selection_all: bool,
}

impl Default for SyncOptions {
    /// Shallow, non-dry-run defaults with `"system"` author.
    fn default() -> Self {
        Self {
            deep: false,
            dry_run: false,
            author: "system".to_owned(),
            timestamp: Horodatage(0),
            lower_devices: BTreeMap::new(),
            selection_all: false,
        }
    }
}

/// Synchronization outcome for one lower node's own service-model tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeSyncResult {
    /// Lower node identifier.
    pub lower_node: LowerNodeId,
    /// Status of the lower node itself (`InSync`, `OutOfSync`, `Unknown`, or `Locked`).
    pub status: LowerSyncStatus,
    /// Top store commit written by `sync-from`, if any (`None` for dry-run or unchanged).
    pub commit: Option<NumeroCommit>,
    /// `true` when the top copy already matched the lower node's service configuration.
    pub unchanged: bool,
    /// Counters of created, deleted, modified, and moved nodes.
    pub summary: ResumeDifference,
    /// Optional sanitized reason when `status` is `Unknown` or `Locked`.
    pub reason: Option<String>,
}

/// Deep check/sync entry for one device managed by a lower node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeepDeviceCheckEntry {
    /// Qualified display name `<lower_node>/<device>`.
    pub qualified_name: String,
    /// Owning lower node identifier.
    pub lower_node: LowerNodeId,
    /// Original device name on the lower node.
    pub device: String,
    /// Synchronization status of that lower device.
    pub status: LowerSyncStatus,
    /// Optional sanitized reason when `status` is `Unknown` or `Locked`.
    pub reason: Option<String>,
}

/// Combined `sync-from` report across lower nodes and (when `deep`) their managed devices.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DeepSyncReport {
    /// Per-lower-node synchronization outcomes, kept distinct from lower device outcomes.
    pub nodes: Vec<NodeSyncResult>,
    /// Per-lower-device outcomes (`<lower_node>/<device>`), populated when `deep` is `true`.
    pub devices: Vec<DeepDeviceCheckEntry>,
}

/// Combined `check-sync` report across lower nodes and (when `deep`) their managed devices.
///
/// The status of a lower node (`nodes`) is kept strictly separate from the status of its
/// managed devices (`devices`): an out-of-sync lower device never marks its lower node `OutOfSync`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DeepCheckReport {
    /// Per-lower-node `check-sync` outcomes.
    pub nodes: Vec<NodeSyncResult>,
    /// Per-lower-device outcomes (`<lower_node>/<device>`), populated when `deep` is `true`.
    pub devices: Vec<DeepDeviceCheckEntry>,
}

impl DeepCheckReport {
    /// Formats node and `<node>/<device>` status lines deterministically.
    pub fn format_lines(&self) -> String {
        unimplemented!("WP1017")
    }
}

/// `compare-config` outcome for one lower node's own service-model tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeCompareResult {
    /// Lower node identifier.
    pub lower_node: LowerNodeId,
    /// Status of the lower node (`InSync`, `OutOfSync`, `Unknown`, or `Locked`).
    pub status: LowerSyncStatus,
    /// Diff lines formatted from top copy toward lower node (`-` top only, `+` lower only).
    pub diff_text: String,
    /// Optional sanitized reason when `status` is `Unknown` or `Locked`.
    pub reason: Option<String>,
}

/// Deep `compare-config` entry for one device managed by a lower node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeepDeviceCompareEntry {
    /// Qualified display name `<lower_node>/<device>`.
    pub qualified_name: String,
    /// Owning lower node identifier.
    pub lower_node: LowerNodeId,
    /// Original device name on the lower node.
    pub device: String,
    /// Status of that lower device.
    pub status: LowerSyncStatus,
    /// Diff lines prefixed/attributed to `<lower_node>/<device>`.
    pub diff_text: String,
    /// Optional sanitized reason when `status` is `Unknown` or `Locked`.
    pub reason: Option<String>,
}

/// Combined `compare-config` report across lower nodes and (when `deep`) their managed devices.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DeepCompareReport {
    /// Per-lower-node diffs.
    pub nodes: Vec<NodeCompareResult>,
    /// Per-lower-device diffs prefixed with `<lower_node>/<device>`, populated when `deep` is `true`.
    pub devices: Vec<DeepDeviceCompareEntry>,
}

impl DeepCompareReport {
    /// Formats node and `<node>/<device>` diff blocks deterministically.
    pub fn format_text(&self) -> String {
        unimplemented!("WP1017")
    }
}

/// Coordinator for cross-stage `sync-from`, `check-sync`, and `compare-config` operations.
///
/// All multi-node operations run concurrently across lower nodes without holding a transaction
/// lock (`NSO-DEVICE-SYNCFROM-11`).
///
/// ```no_run
/// use std::sync::Arc;
/// use nos_devices::lsa_sync::LsaSync;
/// use nos_store::moteur::Magasin;
///
/// # fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let store = Arc::new(Magasin::en_memoire()?);
/// let _sync = LsaSync::new(store);
/// # Ok(()) }
/// ```
pub struct LsaSync {
    store: Arc<Magasin>,
}

impl LsaSync {
    /// Creates an [`LsaSync`] backed by the top node's configuration store.
    pub fn new(store: Arc<Magasin>) -> Self {
        Self { store }
    }

    /// Returns a reference to the backing configuration store.
    pub fn store(&self) -> &Arc<Magasin> {
        &self.store
    }

    /// Synchronizes the top node's copy of each target lower node's service configuration.
    ///
    /// When `options.deep` is `true` and `options.dry_run` is `false`, lower devices are synced
    /// first via `lsa-devices-action(sync-from)` before reading the lower service config and
    /// committing to the top store. Unreachable lower nodes produce `Unknown` without failing other
    /// nodes; when `options.selection_all` is `true`, locked nodes are skipped with `Locked`.
    ///
    /// # Errors
    ///
    /// Returns [`LsaSyncError::Storage`] or [`LsaSyncError::InvalidData`] on top-store or decoding
    /// failures.
    pub async fn sync_from(
        &self,
        _client: &dyn LowerSyncClient,
        _targets: &[LowerSyncTarget],
        _options: &SyncOptions,
    ) -> Result<DeepSyncReport, LsaSyncError> {
        unimplemented!("WP1017")
    }

    /// Checks whether the top node's copy matches each lower node (and lower devices if `deep`).
    ///
    /// # Errors
    ///
    /// Returns [`LsaSyncError::Storage`] or [`LsaSyncError::InvalidData`] on local store or schema
    /// mismatch failures.
    pub async fn check_sync(
        &self,
        _client: &dyn LowerSyncClient,
        _targets: &[LowerSyncTarget],
        _options: &SyncOptions,
    ) -> Result<DeepCheckReport, LsaSyncError> {
        unimplemented!("WP1017")
    }

    /// Computes `compare-config` diffs from the top copy toward each lower node (and lower devices
    /// if `deep`, prefixed with `<lower_node>/<device>`).
    ///
    /// # Errors
    ///
    /// Returns [`LsaSyncError::Storage`] or [`LsaSyncError::InvalidData`] on local store or schema
    /// mismatch failures.
    pub async fn compare_config(
        &self,
        _client: &dyn LowerSyncClient,
        _targets: &[LowerSyncTarget],
        _options: &SyncOptions,
    ) -> Result<DeepCompareReport, LsaSyncError> {
        unimplemented!("WP1017")
    }
}

/// Typed errors for cross-stage LSA synchronization operations.
#[derive(Debug, Error)]
pub enum LsaSyncError {
    /// Requested lower node does not exist in the top inventory or map.
    #[error("unknown lower node '{node}'")]
    UnknownLowerNode {
        /// Unknown lower node identifier.
        node: LowerNodeId,
    },

    /// Lower node is unreachable or returned a transport/RPC failure.
    #[error("lower node '{node}' unreachable: {reason}")]
    Unreachable {
        /// Lower node identifier.
        node: LowerNodeId,
        /// Sanitized error reason (at most 256 bytes, no secrets).
        reason: String,
    },

    /// Explicit operation rejected because the lower node is locked.
    #[error("lower node '{node}' is locked")]
    Locked {
        /// Locked lower node identifier.
        node: LowerNodeId,
    },

    /// Received service configuration XML failed schema decoding or comparison.
    #[error("invalid data from lower node '{node}': {reason}")]
    InvalidData {
        /// Lower node identifier.
        node: LowerNodeId,
        /// Sanitized decoding or schema error.
        reason: String,
    },

    /// Top store failure while reading or writing a lower node's stored copy.
    #[error("storage error for lower node '{node}': {source}")]
    Storage {
        /// Lower node identifier.
        node: LowerNodeId,
        /// Underlying store error.
        #[source]
        source: ErreurStockage,
    },

    /// Existing M5 device error wrapper.
    #[error("device error: {source}")]
    Device {
        /// Underlying M5 error.
        #[source]
        source: Box<ErreurEquipement>,
    },

    /// Placement or LSA map error wrapper.
    #[error("LSA placement error: {source}")]
    Lsa {
        /// Underlying LSA map error.
        #[source]
        source: LsaError,
    },
}
