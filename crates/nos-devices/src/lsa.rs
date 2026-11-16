//! Lower-node placement map and top-inventory validation for Layered Service Architecture (LSA).
//!
//! Contract: `WP1001` §4. Implementation: `WP1011`. Tests: `WP1010T` (`tests/lsa_map.rs`).
//!
//! Each device managed through the top CFS node must map to **exactly one** lower RFS node via
//! declarative rules in `lsa.yaml`. The top node inventory contains only lower nodes with profile
//! [`NOS_LOWER_PROFILE`], never direct network devices.

use std::fmt;
use std::path::Path;
use std::str::FromStr;
use std::sync::{Arc, RwLock};

use nos_store::moteur::IdEquipement;
use thiserror::Error;

use crate::inventaire::Equipement;

/// Profile name reserved for lower NOS nodes mounted as NETCONF devices in the top node inventory.
pub const NOS_LOWER_PROFILE: &str = "nos-lower";

/// Maximum accepted byte size for a `lsa.yaml` map file (1 MiB).
pub const MAX_MAP_YAML_BYTES: usize = 1_048_576;

/// Maximum number of lower nodes declared in a single map.
pub const MAX_LOWER_NODES: usize = 1_024;

/// Maximum number of device placement rules per lower node.
pub const MAX_RULES_PER_NODE: usize = 10_000;

/// Validated identifier of a lower NOS node (1 to 64 ASCII characters in `[A-Za-z0-9._-]`).
///
/// ```no_run
/// use nos_devices::lsa::LowerNodeId;
///
/// # fn example() -> Result<(), nos_devices::lsa::LsaError> {
/// let id = LowerNodeId::new("lower-1")?;
/// assert_eq!(id.as_str(), "lower-1");
/// # Ok(()) }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LowerNodeId(String);

impl LowerNodeId {
    /// Validates and constructs a [`LowerNodeId`].
    ///
    /// # Errors
    ///
    /// Returns [`LsaError::InvalidLowerNodeId`] if empty, longer than 64 bytes, or containing any
    /// character outside `[A-Za-z0-9._-]`.
    pub fn new(_name: &str) -> Result<Self, LsaError> {
        unimplemented!("WP1011")
    }

    /// Returns the raw identifier string.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Converts this identifier into an inventory [`IdEquipement`].
    ///
    /// # Errors
    ///
    /// Returns [`LsaError::InvalidLowerNodeId`] if the identifier violates `IdEquipement` rules.
    pub fn to_device_id(&self) -> Result<IdEquipement, LsaError> {
        unimplemented!("WP1011")
    }
}

impl fmt::Display for LowerNodeId {
    /// Writes the lower node identifier as-is.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for LowerNodeId {
    type Err = LsaError;

    /// Parses and validates a [`LowerNodeId`].
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

impl AsRef<str> for LowerNodeId {
    /// Borrows the identifier as `&str`.
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// Declarative rule assigning network device names to a lower node.
///
/// ```
/// use nos_devices::lsa::DeviceRule;
///
/// let exact = DeviceRule::Exact("pe1".to_owned());
/// let prefix = DeviceRule::Prefix("edge-".to_owned());
/// let pattern = DeviceRule::Pattern("core-?".to_owned());
/// assert_ne!(exact, prefix);
/// assert_ne!(prefix, pattern);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum DeviceRule {
    /// Matches a single exact device name.
    Exact(String),
    /// Matches any device name starting with the given prefix.
    Prefix(String),
    /// Matches a glob pattern supporting `*` (zero or more chars) and `?` (one char).
    Pattern(String),
}

impl DeviceRule {
    /// Returns `true` if `device_name` matches this rule.
    pub fn matches(&self, _device_name: &str) -> bool {
        unimplemented!("WP1011")
    }
}

/// Entry describing one lower NOS node in [`LowerNodeMap`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LowerNodeEntry {
    /// Logical identifier of the lower node.
    pub id: LowerNodeId,
    /// Inventory device identifier on the top node (defaults to `id` when `device` is omitted).
    pub inventory_device: IdEquipement,
    /// Optional management host/IP recorded in `lsa.yaml`.
    pub address: Option<String>,
    /// Expected Raft cluster name of the lower node (must differ from the top cluster name).
    pub cluster: String,
    /// Device placement rules owned by this lower node, in YAML declaration order.
    pub rules: Vec<DeviceRule>,
    /// Optional module include patterns overriding the `nos-lower` profile defaults.
    pub service_models: Vec<String>,
}

/// Result of grouping target devices by their assigned lower node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Placement {
    /// Target lower node identifier.
    pub lower_node: LowerNodeId,
    /// Original network device identifiers assigned to this lower node, in order of first appearance.
    pub devices: Vec<IdEquipement>,
}

/// Declarative placement map associating network devices with lower NOS nodes.
///
/// Declaration order from `lsa.yaml` is preserved deterministically.
///
/// ```no_run
/// use nos_devices::lsa::LowerNodeMap;
///
/// # fn example() -> Result<(), nos_devices::lsa::LsaError> {
/// let yaml = "lower_nodes:\n  - name: lower-1\n    cluster: c1\n    devices:\n      - prefix: pe-\n";
/// let map = LowerNodeMap::from_yaml(yaml)?;
/// assert_eq!(map.nodes().len(), 1);
/// # Ok(()) }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LowerNodeMap {
    nodes: Vec<LowerNodeEntry>,
}

impl LowerNodeMap {
    /// Parses and validates a `lsa.yaml` document (at most [`MAX_MAP_YAML_BYTES`]).
    ///
    /// Rejects duplicate node names, unknown keys, missing required fields, and any secret-bearing
    /// key (`password`, `secret`, `token`, `key`, `mot_de_passe`, `private_key`, `passphrase`)
    /// without echoing secret values in errors.
    ///
    /// # Errors
    ///
    /// Returns [`LsaError::ForbiddenSecretKey`], [`LsaError::DuplicateLowerNode`], or
    /// [`LsaError::InvalidMap`].
    pub fn from_yaml(_yaml: &str) -> Result<Self, LsaError> {
        unimplemented!("WP1011")
    }

    /// Reads and validates a `lsa.yaml` file from disk.
    ///
    /// # Errors
    ///
    /// Returns [`LsaError::Io`] on read failure or any validation error from [`Self::from_yaml`].
    pub fn from_yaml_file(_path: &Path) -> Result<Self, LsaError> {
        unimplemented!("WP1011")
    }

    /// Returns all lower node entries in YAML declaration order.
    pub fn nodes(&self) -> &[LowerNodeEntry] {
        &self.nodes
    }

    /// Looks up a lower node entry by its identifier.
    pub fn node(&self, _id: &LowerNodeId) -> Option<&LowerNodeEntry> {
        unimplemented!("WP1011")
    }

    /// Resolves the unique lower node responsible for `device`.
    ///
    /// # Errors
    ///
    /// Returns [`LsaError::NoLowerNode`] if no lower node matches `device`, or
    /// [`LsaError::AmbiguousPlacement`] if two or more lower nodes match `device`.
    pub fn lower_node_for(&self, _device: &IdEquipement) -> Result<&LowerNodeEntry, LsaError> {
        unimplemented!("WP1011")
    }

    /// Groups `devices` by lower node while preserving the order of first appearance of both
    /// lower nodes and devices (deduplicating repeated device identifiers).
    ///
    /// # Errors
    ///
    /// Fails atomically with [`LsaError::NoLowerNode`] or [`LsaError::AmbiguousPlacement`] if any
    /// device cannot be uniquely placed.
    pub fn group_by_lower_node(
        &self,
        _devices: &[IdEquipement],
    ) -> Result<Vec<Placement>, LsaError> {
        unimplemented!("WP1011")
    }

    /// Atomically replaces `self` with the map parsed from `yaml`.
    ///
    /// If `yaml` is invalid, `self` remains completely unchanged.
    ///
    /// # Errors
    ///
    /// Returns any error produced by [`Self::from_yaml`] without mutating `self`.
    pub fn reload_from_yaml(&mut self, _yaml: &str) -> Result<(), LsaError> {
        unimplemented!("WP1011")
    }
}

/// Thread-safe holder supporting atomic runtime reloads of [`LowerNodeMap`] (e.g., on `SIGHUP`).
///
/// ```no_run
/// use nos_devices::lsa::{LowerNodeMap, ReloadableLowerNodeMap};
///
/// let holder = ReloadableLowerNodeMap::new(LowerNodeMap::default());
/// assert!(holder.reload_from_yaml("invalid: [").is_err());
/// ```
#[derive(Debug, Clone)]
pub struct ReloadableLowerNodeMap {
    _inner: Arc<RwLock<LowerNodeMap>>,
}

impl ReloadableLowerNodeMap {
    /// Creates a reloadable holder initialized with `initial`.
    pub fn new(initial: LowerNodeMap) -> Self {
        Self {
            _inner: Arc::new(RwLock::new(initial)),
        }
    }

    /// Returns a snapshot of the currently active [`LowerNodeMap`].
    pub fn current(&self) -> LowerNodeMap {
        unimplemented!("WP1011")
    }

    /// Validates `yaml` and atomically swaps the active map on success; keeps the old map on error.
    ///
    /// # Errors
    ///
    /// Returns any parsing/validation error from [`LowerNodeMap::from_yaml`].
    pub fn reload_from_yaml(&self, _yaml: &str) -> Result<(), LsaError> {
        unimplemented!("WP1011")
    }

    /// Reads `path`, validates it, and atomically swaps the active map on success.
    ///
    /// # Errors
    ///
    /// Returns [`LsaError::Io`] or any validation error from [`LowerNodeMap::from_yaml`].
    pub fn reload_from_file(&self, _path: &Path) -> Result<(), LsaError> {
        unimplemented!("WP1011")
    }
}

/// Verifies that the top node inventory contains only lower NOS nodes (`profile == "nos-lower"`).
///
/// # Errors
///
/// Returns [`LsaError::DirectDeviceInTopInventory`] on the first device with a different profile.
pub fn validate_top_inventory(_devices: &[Equipement]) -> Result<(), LsaError> {
    unimplemented!("WP1011")
}

/// Verifies that `top_cluster` is non-empty and differs from every lower node cluster name in `map`.
///
/// # Errors
///
/// Returns [`LsaError::InvalidMap`] if `top_cluster` is empty, or [`LsaError::DuplicateClusterName`]
/// if a lower node declares the same cluster name as `top_cluster`.
pub fn check_cluster_names(_top_cluster: &str, _map: &LowerNodeMap) -> Result<(), LsaError> {
    unimplemented!("WP1011")
}

/// Typed errors for LSA placement maps, inventory rules, and cluster checks.
///
/// Never embeds secret values or device configuration payloads.
#[derive(Debug, Error)]
pub enum LsaError {
    /// Invalid lower node identifier.
    #[error("invalid lower node identifier '{value}': {reason}")]
    InvalidLowerNodeId {
        /// Rejected identifier value.
        value: String,
        /// Validation rule violated.
        reason: String,
    },

    /// Malformed or structurally invalid `lsa.yaml` map.
    #[error("invalid LSA map field '{field}': {reason}")]
    InvalidMap {
        /// YAML field or section in error.
        field: String,
        /// Reason the map was rejected.
        reason: String,
    },

    /// Forbidden secret-bearing key found in `lsa.yaml` (the secret value is never printed).
    #[error("forbidden secret key '{key}' in LSA map (credentials must come from environment)")]
    ForbiddenSecretKey {
        /// Key name that was rejected.
        key: String,
    },

    /// Duplicate lower node name declared in `lsa.yaml`.
    #[error("duplicate lower node '{lower_node}' in LSA map")]
    DuplicateLowerNode {
        /// Duplicated lower node name.
        lower_node: String,
    },

    /// Target device matched no lower node rule.
    #[error("device '{device}' has no matching lower node in LSA map")]
    NoLowerNode {
        /// Unplaced device identifier.
        device: IdEquipement,
    },

    /// Target device matched multiple lower nodes.
    #[error("device '{device}' matches multiple lower nodes: '{first}' and '{second}'")]
    AmbiguousPlacement {
        /// Ambiguous device identifier.
        device: IdEquipement,
        /// First matching lower node.
        first: LowerNodeId,
        /// Second matching lower node.
        second: LowerNodeId,
    },

    /// Top node inventory contains a direct network device instead of a `nos-lower` node.
    #[error(
        "top inventory refuses direct device '{device}' with profile '{profile}' (expected 'nos-lower')"
    )]
    DirectDeviceInTopInventory {
        /// Offending device identifier.
        device: IdEquipement,
        /// Configured profile of that device.
        profile: String,
    },

    /// Top cluster name collides with a lower node's expected cluster name.
    #[error("cluster name '{cluster}' collides between top node and lower node '{lower_node}'")]
    DuplicateClusterName {
        /// Colliding cluster name.
        cluster: String,
        /// Lower node sharing that cluster name.
        lower_node: LowerNodeId,
    },

    /// File read or metadata failure when loading `lsa.yaml`.
    #[error("failed to read LSA map '{path}': {reason}")]
    Io {
        /// File path attempted.
        path: String,
        /// Sanitized I/O error reason.
        reason: String,
    },
}
