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
use std::task::Poll;

use nos_data::codec_xml::{DecodingOptions, decoder_xml};
use nos_data::defaults::DefaultMode;
use nos_data::diff::{DiffSummary, Difference, diff};
use nos_data::errors::DataError;
use nos_data::tree::DataTree;
use nos_store::engine::{CommitNumber, DeviceChange, DeviceId, Store, Timestamp};
use nos_store::errors::StorageError;
use nos_yang::context::YangContext;
use thiserror::Error;

use crate::drifts::{DriftReport, SyncState, compare};
use crate::errors::DeviceError;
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

impl From<SyncState> for LowerSyncStatus {
    /// Maps a J1 [`SyncState`] value into [`LowerSyncStatus`].
    fn from(value: SyncState) -> Self {
        match value {
            SyncState::InPhase => Self::InSync,
            SyncState::Drift => Self::OutOfSync,
            SyncState::NeverSynced => Self::Unknown,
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
    pub device_id: DeviceId,
    /// Compiled YANG schema context of the lower node's service models.
    pub schema: Arc<YangContext>,
    /// Subtree XML filter covering the lower node's service models.
    pub service_filter_xml: String,
    /// Effective `with-defaults` comparison mode.
    pub default_mode: DefaultMode,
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
    pub timestamp: Timestamp,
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
            timestamp: Timestamp(0),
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
    pub commit: Option<CommitNumber>,
    /// `true` when the top copy already matched the lower node's service configuration.
    pub unchanged: bool,
    /// Counters of created, deleted, modified, and moved nodes.
    pub summary: DiffSummary,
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
        let mut out = String::new();
        for node in &self.nodes {
            push_status_line(
                &mut out,
                node.lower_node.as_str(),
                node.status,
                node.reason.as_deref(),
            );
        }
        for device in &self.devices {
            push_status_line(
                &mut out,
                &device.qualified_name,
                device.status,
                device.reason.as_deref(),
            );
        }
        out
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
        let mut out = String::new();
        for node in &self.nodes {
            push_status_line(
                &mut out,
                node.lower_node.as_str(),
                node.status,
                node.reason.as_deref(),
            );
            push_diff_block(&mut out, &node.diff_text);
        }
        for device in &self.devices {
            push_status_line(
                &mut out,
                &device.qualified_name,
                device.status,
                device.reason.as_deref(),
            );
            push_diff_block(&mut out, &device.diff_text);
        }
        out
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
/// use nos_store::engine::Store;
///
/// # fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let store = Arc::new(Store::in_memory()?);
/// let _sync = LsaSync::new(store);
/// # Ok(()) }
/// ```
pub struct LsaSync {
    store: Arc<Store>,
}

impl LsaSync {
    /// Creates an [`LsaSync`] backed by the top node's configuration store.
    pub fn new(store: Arc<Store>) -> Self {
        Self { store }
    }

    /// Returns a reference to the backing configuration store.
    pub fn store(&self) -> &Arc<Store> {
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
        client: &dyn LowerSyncClient,
        targets: &[LowerSyncTarget],
        options: &SyncOptions,
    ) -> Result<DeepSyncReport, LsaSyncError> {
        let tasks: Vec<NodeTask<'_, (NodeSyncResult, Vec<DeepDeviceCheckEntry>)>> = targets
            .iter()
            .map(|target| Box::pin(self.sync_node(client, target, options)) as NodeTask<'_, _>)
            .collect();
        let mut report = DeepSyncReport::default();
        for outcome in join_all(tasks).await {
            let (node, devices) = outcome?;
            report.nodes.push(node);
            report.devices.extend(devices);
        }
        Ok(report)
    }

    /// Checks whether the top node's copy matches each lower node (and lower devices if `deep`).
    ///
    /// # Errors
    ///
    /// Returns [`LsaSyncError::Storage`] or [`LsaSyncError::InvalidData`] on local store or schema
    /// mismatch failures.
    pub async fn check_sync(
        &self,
        client: &dyn LowerSyncClient,
        targets: &[LowerSyncTarget],
        options: &SyncOptions,
    ) -> Result<DeepCheckReport, LsaSyncError> {
        let tasks: Vec<NodeTask<'_, (NodeSyncResult, Vec<DeepDeviceCheckEntry>)>> = targets
            .iter()
            .map(|target| Box::pin(self.check_node(client, target, options)) as NodeTask<'_, _>)
            .collect();
        let mut report = DeepCheckReport::default();
        for outcome in join_all(tasks).await {
            let (node, devices) = outcome?;
            report.nodes.push(node);
            report.devices.extend(devices);
        }
        Ok(report)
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
        client: &dyn LowerSyncClient,
        targets: &[LowerSyncTarget],
        options: &SyncOptions,
    ) -> Result<DeepCompareReport, LsaSyncError> {
        let tasks: Vec<NodeTask<'_, (NodeCompareResult, Vec<DeepDeviceCompareEntry>)>> = targets
            .iter()
            .map(|target| Box::pin(self.compare_node(client, target, options)) as NodeTask<'_, _>)
            .collect();
        let mut report = DeepCompareReport::default();
        for outcome in join_all(tasks).await {
            let (node, devices) = outcome?;
            report.nodes.push(node);
            report.devices.extend(devices);
        }
        Ok(report)
    }

    /// `sync-from` of one lower node: devices below first (deep), then the top copy.
    async fn sync_node(
        &self,
        client: &dyn LowerSyncClient,
        target: &LowerSyncTarget,
        options: &SyncOptions,
    ) -> Result<(NodeSyncResult, Vec<DeepDeviceCheckEntry>), LsaSyncError> {
        let node = &target.lower_node;
        if let Some(reason) = lock_gate(target, options)? {
            return Ok((
                skipped_node(node, LowerSyncStatus::Locked, reason),
                Vec::new(),
            ));
        }
        let record = self
            .store
            .read_record(&target.device_id)
            .map_err(|e| storage_error(node, e))?;
        if record.is_none() {
            return Err(LsaSyncError::UnknownLowerNode { node: node.clone() });
        }

        // Devices below first: the lower node's own state is read afterwards.
        let mut devices = Vec::new();
        if options.deep && !options.dry_run {
            let reply = client
                .devices_action(
                    node,
                    LowerDeviceActionKind::SyncFrom,
                    device_subset(options, node),
                )
                .await;
            match classify(reply)? {
                Remote::Value(results) => devices = check_entries(node, results),
                Remote::Skipped(status, reason) => {
                    return Ok((skipped_node(node, status, reason), Vec::new()));
                }
            }
        }

        let kept = self
            .store
            .read_config(&target.device_id, &target.schema)
            .map_err(|e| storage_error(node, e))?;
        let lower_tree = match read_lower_tree(client, target).await? {
            Remote::Value(tree) => tree,
            Remote::Skipped(status, reason) => {
                return Ok((skipped_node(node, status, reason), devices));
            }
        };

        let empty;
        let (base, reference) = match &kept {
            Some(copy) => (Some(copy.version), &copy.tree),
            None => {
                empty = DataTree::new(Arc::clone(&target.schema));
                (None, &empty)
            }
        };
        let difference = diff(reference, &lower_tree).map_err(|e| data_error(node, &e))?;
        let summary = difference.summary();
        let unchanged = kept.is_some() && difference.is_empty();

        let mut result = NodeSyncResult {
            lower_node: node.clone(),
            status: LowerSyncStatus::InSync,
            commit: None,
            unchanged,
            summary,
            reason: None,
        };
        if unchanged {
            return Ok((result, devices));
        }
        if options.dry_run {
            result.status = LowerSyncStatus::OutOfSync;
            return Ok((result, devices));
        }

        // The transaction is held only for the commit itself, never across a network call.
        let mut tx = self.store.writing().map_err(|e| storage_error(node, e))?;
        tx.add(DeviceChange::Config {
            device: target.device_id.clone(),
            base,
            difference,
        })
        .map_err(|e| storage_error(node, e))?;
        let message = format!(
            "sync-from {node}: {} created, {} deleted, {} modified, {} moved",
            summary.created_items, summary.deleted_items, summary.modifies, summary.moved
        );
        let number = tx
            .validate(options.author.clone(), message, options.timestamp)
            .map_err(|e| storage_error(node, e))?;
        result.commit = Some(number);
        Ok((result, devices))
    }

    /// `check-sync` of one lower node (and of the devices below if deep).
    async fn check_node(
        &self,
        client: &dyn LowerSyncClient,
        target: &LowerSyncTarget,
        options: &SyncOptions,
    ) -> Result<(NodeSyncResult, Vec<DeepDeviceCheckEntry>), LsaSyncError> {
        let node = &target.lower_node;
        if let Some(reason) = lock_gate(target, options)? {
            return Ok((
                skipped_node(node, LowerSyncStatus::Locked, reason),
                Vec::new(),
            ));
        }
        let result = match self.drift_of(client, target).await? {
            Drift::Compared {
                state, difference, ..
            } => NodeSyncResult {
                lower_node: node.clone(),
                status: state.into(),
                commit: None,
                unchanged: state == SyncState::InPhase,
                summary: difference.summary(),
                reason: None,
            },
            Drift::Skipped(status, reason) => skipped_node(node, status, reason),
        };
        let mut devices = Vec::new();
        if options.deep {
            let reply = client
                .devices_action(
                    node,
                    LowerDeviceActionKind::CheckSync,
                    device_subset(options, node),
                )
                .await;
            if let Remote::Value(results) = classify(reply)? {
                devices = check_entries(node, results);
            }
        }
        Ok((result, devices))
    }

    /// `compare-config` of one lower node (and of the devices below if deep).
    async fn compare_node(
        &self,
        client: &dyn LowerSyncClient,
        target: &LowerSyncTarget,
        options: &SyncOptions,
    ) -> Result<(NodeCompareResult, Vec<DeepDeviceCompareEntry>), LsaSyncError> {
        let node = &target.lower_node;
        if let Some(reason) = lock_gate(target, options)? {
            let result = NodeCompareResult {
                lower_node: node.clone(),
                status: LowerSyncStatus::Locked,
                diff_text: String::new(),
                reason: Some(reason),
            };
            return Ok((result, Vec::new()));
        }
        let result = match self.drift_of(client, target).await? {
            Drift::Compared {
                state,
                difference,
                version,
            } => {
                let report = DriftReport {
                    state,
                    difference,
                    version_reference: Some(version),
                };
                NodeCompareResult {
                    lower_node: node.clone(),
                    status: state.into(),
                    diff_text: report.text(),
                    reason: None,
                }
            }
            Drift::Skipped(status, reason) => NodeCompareResult {
                lower_node: node.clone(),
                status,
                diff_text: String::new(),
                reason: Some(reason),
            },
        };
        let mut devices = Vec::new();
        if options.deep {
            let reply = client
                .devices_action(
                    node,
                    LowerDeviceActionKind::CompareConfig,
                    device_subset(options, node),
                )
                .await;
            if let Remote::Value(results) = classify(reply)? {
                devices = results
                    .into_iter()
                    .map(|r| DeepDeviceCompareEntry {
                        qualified_name: format!("{node}/{}", r.device),
                        lower_node: node.clone(),
                        device: r.device,
                        status: r.status,
                        diff_text: r.diff_text.unwrap_or_default(),
                        reason: r.reason.as_deref().map(sanitize_reason),
                    })
                    .collect();
            }
        }
        Ok((result, devices))
    }

    /// Compares the kept top copy with the live service data of one lower node (read-only).
    async fn drift_of(
        &self,
        client: &dyn LowerSyncClient,
        target: &LowerSyncTarget,
    ) -> Result<Drift, LsaSyncError> {
        let node = &target.lower_node;
        let kept = self
            .store
            .read_config(&target.device_id, &target.schema)
            .map_err(|e| storage_error(node, e))?;
        let Some(kept) = kept else {
            return Ok(Drift::Skipped(
                LowerSyncStatus::Unknown,
                "never synchronized".to_owned(),
            ));
        };
        let lower_tree = match read_lower_tree(client, target).await? {
            Remote::Value(tree) => tree,
            Remote::Skipped(status, reason) => return Ok(Drift::Skipped(status, reason)),
        };
        let difference = compare(&kept.tree, &lower_tree, target.default_mode)
            .map_err(|e| data_error(node, &e))?;
        let state = if difference.is_empty() {
            SyncState::InPhase
        } else {
            SyncState::Drift
        };
        Ok(Drift::Compared {
            state,
            difference,
            version: kept.version,
        })
    }
}

/// Boxed per-node future, polled concurrently by [`join_all`].
type NodeTask<'a, T> = Pin<Box<dyn Future<Output = Result<T, LsaSyncError>> + Send + 'a>>;

/// Outcome of a call to a lower node: a value, or a node left out with a status and reason.
enum Remote<T> {
    Value(T),
    Skipped(LowerSyncStatus, String),
}

/// Result of comparing the kept copy with the live lower service data.
enum Drift {
    Compared {
        state: SyncState,
        difference: Difference,
        version: CommitNumber,
    },
    Skipped(LowerSyncStatus, String),
}

/// Turns client failures that concern one node only into a `Skipped` outcome.
fn classify<T>(reply: Result<T, LsaSyncError>) -> Result<Remote<T>, LsaSyncError> {
    match reply {
        Ok(value) => Ok(Remote::Value(value)),
        Err(LsaSyncError::Unreachable { reason, .. }) => Ok(Remote::Skipped(
            LowerSyncStatus::Unknown,
            sanitize_reason(&reason),
        )),
        Err(LsaSyncError::Locked { .. }) => Ok(Remote::Skipped(
            LowerSyncStatus::Locked,
            "lower node is locked".to_owned(),
        )),
        Err(other) => Err(other),
    }
}

/// Reads and decodes the lower node's service data against its own schema.
async fn read_lower_tree(
    client: &dyn LowerSyncClient,
    target: &LowerSyncTarget,
) -> Result<Remote<DataTree>, LsaSyncError> {
    let node = &target.lower_node;
    let reply = client
        .read_lower_service_config(node, &target.service_filter_xml)
        .await;
    match classify(reply)? {
        // A lower node with no service data answers with nothing (the echo of the filter is dropped).
        Remote::Value(bytes) if bytes.iter().all(|byte| byte.is_ascii_whitespace()) => {
            Ok(Remote::Value(DataTree::new(Arc::clone(&target.schema))))
        }
        Remote::Value(bytes) => {
            let tree = decoder_xml(&target.schema, &bytes, &DecodingOptions::default())
                .map_err(|e| data_error(node, &e))?;
            Ok(Remote::Value(tree))
        }
        Remote::Skipped(status, reason) => Ok(Remote::Skipped(status, reason)),
    }
}

/// Locked targets: skipped by an `all` selection, rejected when named explicitly.
fn lock_gate(
    target: &LowerSyncTarget,
    options: &SyncOptions,
) -> Result<Option<String>, LsaSyncError> {
    if !target.locked {
        return Ok(None);
    }
    if options.selection_all {
        return Ok(Some(
            "lower node is locked; skipped by the all selection".to_owned(),
        ));
    }
    Err(LsaSyncError::Locked {
        node: target.lower_node.clone(),
    })
}

/// Device subset requested for `node` (empty means all devices of the node).
fn device_subset<'a>(options: &'a SyncOptions, node: &LowerNodeId) -> &'a [String] {
    options.lower_devices.get(node).map_or(&[], Vec::as_slice)
}

/// Node result for a node that was not synchronized or compared.
fn skipped_node(node: &LowerNodeId, status: LowerSyncStatus, reason: String) -> NodeSyncResult {
    NodeSyncResult {
        lower_node: node.clone(),
        status,
        commit: None,
        unchanged: false,
        summary: DiffSummary::default(),
        reason: Some(reason),
    }
}

/// Maps lower device results to `<lower_node>/<device>` entries.
fn check_entries(
    node: &LowerNodeId,
    results: Vec<LowerDeviceActionResult>,
) -> Vec<DeepDeviceCheckEntry> {
    results
        .into_iter()
        .map(|r| DeepDeviceCheckEntry {
            qualified_name: format!("{node}/{}", r.device),
            lower_node: node.clone(),
            device: r.device,
            status: r.status,
            reason: r.reason.as_deref().map(sanitize_reason),
        })
        .collect()
}

fn storage_error(node: &LowerNodeId, source: StorageError) -> LsaSyncError {
    LsaSyncError::Storage {
        node: node.clone(),
        source,
    }
}

fn data_error(node: &LowerNodeId, error: &DataError) -> LsaSyncError {
    LsaSyncError::InvalidData {
        node: node.clone(),
        reason: sanitize_reason(&error.to_string()),
    }
}

/// Replaces control characters and cuts the text to [`MAX_SYNC_REASON_BYTES`] bytes.
fn sanitize_reason(raw: &str) -> String {
    let mut out = String::new();
    for c in raw.chars() {
        let c = if c.is_control() { ' ' } else { c };
        if out.len() + c.len_utf8() > MAX_SYNC_REASON_BYTES {
            break;
        }
        out.push(c);
    }
    out
}

/// Appends `<name>: <status>[ (<reason>)]` and a newline.
fn push_status_line(out: &mut String, name: &str, status: LowerSyncStatus, reason: Option<&str>) {
    out.push_str(name);
    out.push_str(": ");
    out.push_str(status.as_str());
    if let Some(reason) = reason {
        out.push_str(" (");
        out.push_str(reason);
        out.push(')');
    }
    out.push('\n');
}

/// Appends a diff block, making sure it ends with a newline.
fn push_diff_block(out: &mut String, text: &str) {
    if text.is_empty() {
        return;
    }
    out.push_str(text);
    if !text.ends_with('\n') {
        out.push('\n');
    }
}

/// Polls all futures concurrently on the current task and returns their outputs in input order.
async fn join_all<T>(futures: Vec<Pin<Box<dyn Future<Output = T> + Send + '_>>>) -> Vec<T> {
    let mut slots: Vec<Option<Pin<Box<dyn Future<Output = T> + Send + '_>>>> =
        futures.into_iter().map(Some).collect();
    let mut outputs: Vec<Option<T>> = slots.iter().map(|_| None).collect();
    std::future::poll_fn(|cx| {
        let mut pending = false;
        for (slot, output) in slots.iter_mut().zip(outputs.iter_mut()) {
            if let Some(future) = slot {
                match future.as_mut().poll(cx) {
                    Poll::Ready(value) => {
                        *output = Some(value);
                        *slot = None;
                    }
                    Poll::Pending => pending = true,
                }
            }
        }
        if pending {
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    })
    .await;
    outputs.into_iter().flatten().collect()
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
        source: StorageError,
    },

    /// Existing M5 device error wrapper.
    #[error("device error: {source}")]
    Device {
        /// Underlying M5 error.
        #[source]
        source: Box<DeviceError>,
    },

    /// Placement or LSA map error wrapper.
    #[error("LSA placement error: {source}")]
    Lsa {
        /// Underlying LSA map error.
        #[source]
        source: LsaError,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lsa_sync_reason_is_cut_on_a_char_boundary_and_stripped_of_controls() {
        let long = "\u{e9}\n".repeat(MAX_SYNC_REASON_BYTES);
        let cleaned = sanitize_reason(&long);
        assert!(cleaned.len() <= MAX_SYNC_REASON_BYTES);
        assert!(!cleaned.contains('\n'));
        assert!(cleaned.starts_with('\u{e9}'));
    }

    #[test]
    fn lsa_sync_status_lines_show_reason_and_qualified_device() {
        let node = LowerNodeId::new("low-1");
        let Ok(node) = node else {
            assert!(node.is_ok());
            return;
        };
        let report = DeepCheckReport {
            nodes: vec![skipped_node(
                &node,
                LowerSyncStatus::Unknown,
                "down".to_owned(),
            )],
            devices: vec![DeepDeviceCheckEntry {
                qualified_name: "low-1/dev".to_owned(),
                lower_node: node,
                device: "dev".to_owned(),
                status: LowerSyncStatus::OutOfSync,
                reason: None,
            }],
        };
        assert_eq!(
            report.format_lines(),
            "low-1: unknown (down)\nlow-1/dev: out-of-sync\n"
        );
    }

    #[test]
    fn lsa_sync_diff_block_always_ends_with_a_newline() {
        let mut out = String::new();
        push_diff_block(&mut out, "");
        push_diff_block(&mut out, "+ /a");
        assert_eq!(out, "+ /a\n");
    }

    #[tokio::test]
    async fn lsa_sync_join_all_keeps_the_input_order() {
        let futures: Vec<Pin<Box<dyn Future<Output = u32> + Send>>> = vec![
            Box::pin(async {
                tokio::task::yield_now().await;
                1
            }),
            Box::pin(async { 2 }),
        ];
        assert_eq!(join_all(futures).await, vec![1, 2]);
    }

    #[test]
    fn lsa_sync_state_maps_to_the_node_status() {
        assert_eq!(
            LowerSyncStatus::from(SyncState::NeverSynced),
            LowerSyncStatus::Unknown
        );
        assert_eq!(
            LowerSyncStatus::from(SyncState::Drift),
            LowerSyncStatus::OutOfSync
        );
    }
}
