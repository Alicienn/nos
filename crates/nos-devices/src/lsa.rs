//! Lower-node placement map and top-inventory validation for Layered Service Architecture (LSA).
//!
//! Contract: `WP1001` §4. Implementation: `WP1011`. Tests: `WP1010T` (`tests/lsa_map.rs`).
//!
//! Each device managed through the top CFS node must map to **exactly one** lower RFS node via
//! declarative rules in `lsa.yaml`. The top node inventory contains only lower nodes with profile
//! [`NOS_LOWER_PROFILE`], never direct network devices.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::Path;
use std::str::FromStr;
use std::sync::{Arc, RwLock};

use nos_store::engine::DeviceId;
use thiserror::Error;

use crate::inventory::Device;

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
    pub fn new(name: &str) -> Result<Self, LsaError> {
        if name.is_empty() || name.len() > 64 {
            return Err(invalid_lower_id(
                name,
                "length must be between 1 and 64 bytes",
            ));
        }
        if let Some(c) = name
            .chars()
            .find(|c| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')))
        {
            return Err(invalid_lower_id(
                name,
                &format!(
                    "character '{}' is not allowed (expected [A-Za-z0-9._-])",
                    c.escape_debug()
                ),
            ));
        }
        Ok(Self(name.to_owned()))
    }

    /// Returns the raw identifier string.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Converts this identifier into an inventory [`DeviceId`].
    ///
    /// # Errors
    ///
    /// Returns [`LsaError::InvalidLowerNodeId`] if the identifier violates `DeviceId` rules.
    pub fn to_device_id(&self) -> Result<DeviceId, LsaError> {
        DeviceId::new(&self.0)
            .map_err(|_| invalid_lower_id(&self.0, "not a valid inventory device identifier"))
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
    pub fn matches(&self, device_name: &str) -> bool {
        match self {
            Self::Exact(name) => name == device_name,
            Self::Prefix(prefix) => device_name.starts_with(prefix.as_str()),
            Self::Pattern(pattern) => glob_matches(pattern, device_name),
        }
    }
}

/// Entry describing one lower NOS node in [`LowerNodeMap`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LowerNodeEntry {
    /// Logical identifier of the lower node.
    pub id: LowerNodeId,
    /// Inventory device identifier on the top node (defaults to `id` when `device` is omitted).
    pub inventory_device: DeviceId,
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
    pub devices: Vec<DeviceId>,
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
    /// key (`password`, `secret`, `token`, `key`, `private_key`, `passphrase`)
    /// without echoing secret values in errors.
    ///
    /// # Errors
    ///
    /// Returns [`LsaError::ForbiddenSecretKey`], [`LsaError::DuplicateLowerNode`], or
    /// [`LsaError::InvalidMap`].
    pub fn from_yaml(yaml: &str) -> Result<Self, LsaError> {
        Ok(Self {
            nodes: parse_map(yaml)?,
        })
    }

    /// Reads and validates a `lsa.yaml` file from disk.
    ///
    /// # Errors
    ///
    /// Returns [`LsaError::Io`] on read failure or any validation error from [`Self::from_yaml`].
    pub fn from_yaml_file(path: &Path) -> Result<Self, LsaError> {
        let text = read_map_file(path)?;
        Self::from_yaml(&text)
    }

    /// Returns all lower node entries in YAML declaration order.
    pub fn nodes(&self) -> &[LowerNodeEntry] {
        &self.nodes
    }

    /// Looks up a lower node entry by its identifier.
    pub fn node(&self, id: &LowerNodeId) -> Option<&LowerNodeEntry> {
        self.nodes.iter().find(|entry| &entry.id == id)
    }

    /// Resolves the unique lower node responsible for `device`.
    ///
    /// # Errors
    ///
    /// Returns [`LsaError::NoLowerNode`] if no lower node matches `device`, or
    /// [`LsaError::AmbiguousPlacement`] if two or more lower nodes match `device`.
    pub fn lower_node_for(&self, device: &DeviceId) -> Result<&LowerNodeEntry, LsaError> {
        let mut matching = self
            .nodes
            .iter()
            .filter(|entry| entry.rules.iter().any(|rule| rule.matches(device.as_str())));
        let first = matching.next().ok_or_else(|| LsaError::NoLowerNode {
            device: device.clone(),
        })?;
        match matching.next() {
            None => Ok(first),
            Some(second) => Err(LsaError::AmbiguousPlacement {
                device: device.clone(),
                first: first.id.clone(),
                second: second.id.clone(),
            }),
        }
    }

    /// Groups `devices` by lower node while preserving the order of first appearance of both
    /// lower nodes and devices (deduplicating repeated device identifiers).
    ///
    /// # Errors
    ///
    /// Fails atomically with [`LsaError::NoLowerNode`] or [`LsaError::AmbiguousPlacement`] if any
    /// device cannot be uniquely placed.
    pub fn group_by_lower_node(&self, devices: &[DeviceId]) -> Result<Vec<Placement>, LsaError> {
        let mut placements: Vec<Placement> = Vec::new();
        let mut position: HashMap<&LowerNodeId, usize> = HashMap::new();
        let mut seen: HashSet<&DeviceId> = HashSet::new();
        for device in devices {
            let entry = self.lower_node_for(device)?;
            if !seen.insert(device) {
                continue;
            }
            let index = *position.entry(&entry.id).or_insert_with(|| {
                placements.push(Placement {
                    lower_node: entry.id.clone(),
                    devices: Vec::new(),
                });
                placements.len() - 1
            });
            if let Some(placement) = placements.get_mut(index) {
                placement.devices.push(device.clone());
            }
        }
        Ok(placements)
    }

    /// Atomically replaces `self` with the map parsed from `yaml`.
    ///
    /// If `yaml` is invalid, `self` remains completely unchanged.
    ///
    /// # Errors
    ///
    /// Returns any error produced by [`Self::from_yaml`] without mutating `self`.
    pub fn reload_from_yaml(&mut self, yaml: &str) -> Result<(), LsaError> {
        let next = Self::from_yaml(yaml)?;
        *self = next;
        Ok(())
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
    inner: Arc<RwLock<LowerNodeMap>>,
}

impl ReloadableLowerNodeMap {
    /// Creates a reloadable holder initialized with `initial`.
    pub fn new(initial: LowerNodeMap) -> Self {
        Self {
            inner: Arc::new(RwLock::new(initial)),
        }
    }

    /// Returns a snapshot of the currently active [`LowerNodeMap`].
    pub fn current(&self) -> LowerNodeMap {
        self.inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Validates `yaml` and atomically swaps the active map on success; keeps the old map on error.
    ///
    /// # Errors
    ///
    /// Returns any parsing/validation error from [`LowerNodeMap::from_yaml`].
    pub fn reload_from_yaml(&self, yaml: &str) -> Result<(), LsaError> {
        let next = LowerNodeMap::from_yaml(yaml)?;
        *self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = next;
        Ok(())
    }

    /// Reads `path`, validates it, and atomically swaps the active map on success.
    ///
    /// # Errors
    ///
    /// Returns [`LsaError::Io`] or any validation error from [`LowerNodeMap::from_yaml`].
    pub fn reload_from_file(&self, path: &Path) -> Result<(), LsaError> {
        let text = read_map_file(path)?;
        self.reload_from_yaml(&text)
    }
}

/// Verifies that the top node inventory contains only lower NOS nodes (`profile == "nos-lower"`).
///
/// # Errors
///
/// Returns [`LsaError::DirectDeviceInTopInventory`] on the first device with a different profile.
pub fn validate_top_inventory(devices: &[Device]) -> Result<(), LsaError> {
    match devices
        .iter()
        .find(|device| device.profile != NOS_LOWER_PROFILE)
    {
        None => Ok(()),
        Some(device) => Err(LsaError::DirectDeviceInTopInventory {
            device: device.id.clone(),
            profile: device.profile.clone(),
        }),
    }
}

/// Verifies that `top_cluster` is non-empty and differs from every lower node cluster name in `map`.
///
/// # Errors
///
/// Returns [`LsaError::InvalidMap`] if `top_cluster` is empty, or [`LsaError::DuplicateClusterName`]
/// if a lower node declares the same cluster name as `top_cluster`.
pub fn check_cluster_names(top_cluster: &str, map: &LowerNodeMap) -> Result<(), LsaError> {
    if top_cluster.is_empty() {
        return Err(invalid_map("top_cluster", "cluster name must not be empty"));
    }
    match map.nodes.iter().find(|entry| entry.cluster == top_cluster) {
        None => Ok(()),
        Some(entry) => Err(LsaError::DuplicateClusterName {
            cluster: top_cluster.to_owned(),
            lower_node: entry.id.clone(),
        }),
    }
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
        device: DeviceId,
    },

    /// Target device matched multiple lower nodes.
    #[error("device '{device}' matches multiple lower nodes: '{first}' and '{second}'")]
    AmbiguousPlacement {
        /// Ambiguous device identifier.
        device: DeviceId,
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
        device: DeviceId,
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

// ---------------------------------------------------------------------------------------------
// Private helpers: error constructors, glob matching, file reading and the `lsa.yaml` reader.
//
// The map uses a deliberately small YAML subset (block mappings, block lists, `[]`, plain and
// quoted scalars, comments). Anchors, aliases, tags, multi-line scalars and flow collections other
// than `[]` are refused. No new dependency is needed and no value is ever echoed in an error.
// ---------------------------------------------------------------------------------------------

/// Keys that may never appear in a map (compared case-insensitively).
const SECRET_KEYS: [&str; 6] = [
    "password",
    "secret",
    "token",
    "key",
    "private_key",
    "passphrase",
];

fn invalid_lower_id(value: &str, reason: &str) -> LsaError {
    LsaError::InvalidLowerNodeId {
        value: value.chars().take(64).collect(),
        reason: reason.to_owned(),
    }
}

fn invalid_map(field: &str, reason: &str) -> LsaError {
    LsaError::InvalidMap {
        field: field.to_owned(),
        reason: reason.to_owned(),
    }
}

/// Key names are echoed in errors only when they look like plain identifiers.
fn printable_key(key: &str) -> String {
    let plain = key.len() <= 64
        && !key.is_empty()
        && key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    if plain {
        key.to_owned()
    } else {
        "<key>".to_owned()
    }
}

/// Matches `text` entirely against `pattern` (`*` = zero or more characters, `?` = exactly one).
fn glob_matches(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut i, mut j) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    while j < t.len() {
        match p.get(i) {
            Some('*') => {
                star = Some((i, j));
                i += 1;
            }
            Some(c) if *c == '?' || Some(c) == t.get(j) => {
                i += 1;
                j += 1;
            }
            _ => match star {
                Some((star_i, star_j)) => {
                    i = star_i + 1;
                    j = star_j + 1;
                    star = Some((star_i, star_j + 1));
                }
                None => return false,
            },
        }
    }
    while p.get(i) == Some(&'*') {
        i += 1;
    }
    i == p.len()
}

/// Reads a map file, refusing files above [`MAX_MAP_YAML_BYTES`] before reading them.
fn read_map_file(path: &Path) -> Result<String, LsaError> {
    let io_error = |e: std::io::Error| LsaError::Io {
        path: path.display().to_string(),
        reason: e.kind().to_string(),
    };
    let size = std::fs::metadata(path).map_err(io_error)?.len();
    if size > MAX_MAP_YAML_BYTES as u64 {
        return Err(invalid_map(
            "lsa.yaml",
            "file is larger than the allowed size",
        ));
    }
    let bytes = std::fs::read(path).map_err(io_error)?;
    String::from_utf8(bytes).map_err(|_| invalid_map("lsa.yaml", "file is not valid UTF-8"))
}

/// One significant line of the document.
#[derive(Debug)]
struct Line {
    number: usize,
    indent: usize,
    /// `true` when the line starts a list item (`- ...`).
    item: bool,
    /// Column where the content after `- ` starts (equals `indent` for non-items).
    col: usize,
    key: Option<String>,
    /// Raw text after the key (or the whole scalar for key-less lines).
    value: String,
}

/// Interpreted right-hand side of a key or list item.
enum Value {
    Empty,
    EmptyList,
    Scalar(String),
}

/// Parses a quoted scalar starting at `text` (first character is the quote) and returns the
/// decoded text with the unread remainder.
fn parse_quoted(text: &str, number: usize) -> Result<(String, &str), LsaError> {
    let bad = || invalid_map(&format!("line {number}"), "malformed quoted string");
    let mut chars = text.char_indices();
    let quote = match chars.next() {
        Some((_, q @ ('"' | '\''))) => q,
        _ => return Err(bad()),
    };
    let mut out = String::new();
    while let Some((index, c)) = chars.next() {
        if c == quote {
            if quote == '\'' && text.get(index + 1..).is_some_and(|r| r.starts_with('\'')) {
                out.push('\'');
                chars.next();
                continue;
            }
            return Ok((out, text.get(index + 1..).unwrap_or("")));
        }
        if c == '\\' && quote == '"' {
            match chars.next() {
                Some((_, e @ ('\\' | '"'))) => out.push(e),
                _ => return Err(bad()),
            }
        } else {
            out.push(c);
        }
    }
    Err(bad())
}

/// Splits `rest` into an optional mapping key and the raw value text.
fn split_key(rest: &str, number: usize) -> Result<(Option<String>, String), LsaError> {
    if rest.starts_with('"') || rest.starts_with('\'') {
        let (text, after) = parse_quoted(rest, number)?;
        let after = after.trim_start();
        if let Some(value) = after.strip_prefix(':')
            && (value.is_empty() || value.starts_with(' '))
        {
            return Ok((Some(text), value.trim().to_owned()));
        }
        return Ok((None, rest.to_owned()));
    }
    let bytes = rest.as_bytes();
    for (index, byte) in bytes.iter().enumerate() {
        if *byte == b':' && bytes.get(index + 1).is_none_or(|next| *next == b' ') {
            let key = rest.get(..index).unwrap_or("").trim_end();
            if key.is_empty() {
                return Err(invalid_map(&format!("line {number}"), "empty key"));
            }
            let value = rest.get(index + 1..).unwrap_or("").trim();
            return Ok((Some(key.to_owned()), value.to_owned()));
        }
    }
    Ok((None, rest.to_owned()))
}

/// Cuts the document into significant lines and rejects secret-bearing keys wherever they are.
fn tokenize(yaml: &str) -> Result<Vec<Line>, LsaError> {
    let mut lines = Vec::new();
    for (index, raw) in yaml.lines().enumerate() {
        let number = index + 1;
        let stripped = raw.trim_start_matches(' ');
        let indent = raw.len() - stripped.len();
        if stripped.starts_with('\t') {
            return Err(invalid_map(
                &format!("line {number}"),
                "tabs are not allowed for indentation",
            ));
        }
        let content = stripped.trim_end();
        if content.is_empty() || content.starts_with('#') {
            continue;
        }
        if indent == 0 && (content == "---" || content == "...") {
            continue;
        }
        let (item, col, rest) = if content == "-" {
            (true, indent + 2, "")
        } else if let Some(after) = content.strip_prefix("- ") {
            let inner = after.trim_start_matches(' ');
            (true, indent + 2 + (after.len() - inner.len()), inner)
        } else {
            (false, indent, content)
        };
        let (key, value) = split_key(rest, number)?;
        if let Some(name) = &key {
            let lowered = name.to_ascii_lowercase();
            if SECRET_KEYS.contains(&lowered.as_str()) {
                return Err(LsaError::ForbiddenSecretKey { key: lowered });
            }
        }
        lines.push(Line {
            number,
            indent,
            item,
            col,
            key,
            value,
        });
    }
    Ok(lines)
}

/// Interprets a raw value: empty, `[]` or a scalar (plain or quoted, optional trailing comment).
fn read_value(raw: &str, number: usize) -> Result<Value, LsaError> {
    let text = raw.trim();
    let field = format!("line {number}");
    if text.is_empty() || text.starts_with('#') {
        return Ok(Value::Empty);
    }
    if text.starts_with('"') || text.starts_with('\'') {
        let (decoded, after) = parse_quoted(text, number)?;
        let after = after.trim();
        if !after.is_empty() && !after.starts_with('#') {
            return Err(invalid_map(&field, "unexpected text after quoted string"));
        }
        return Ok(Value::Scalar(decoded));
    }
    let plain = match text.find(" #") {
        Some(cut) => text.get(..cut).unwrap_or("").trim_end(),
        None => text,
    };
    if plain == "[]" {
        return Ok(Value::EmptyList);
    }
    if plain == "~" || plain == "null" {
        return Ok(Value::Empty);
    }
    let first = plain.chars().next().unwrap_or(' ');
    if "[{&*!|>%@`".contains(first) || plain.starts_with("- ") || plain.starts_with("? ") {
        return Err(invalid_map(
            &field,
            "unsupported YAML construct (use a plain or quoted scalar)",
        ));
    }
    Ok(Value::Scalar(plain.to_owned()))
}

/// Reads a mandatory non-empty scalar.
fn read_scalar(line: &Line, field: &str) -> Result<String, LsaError> {
    match read_value(&line.value, line.number)? {
        Value::Scalar(text) if !text.is_empty() => Ok(text),
        _ => Err(invalid_map(field, "expected a non-empty value")),
    }
}

/// Forward-only reader over the significant lines.
struct Cursor<'a> {
    lines: &'a [Line],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn peek(&self) -> Option<&'a Line> {
        self.lines.get(self.pos)
    }

    fn take(&mut self) -> Option<&'a Line> {
        let line = self.lines.get(self.pos);
        self.pos += 1;
        line
    }

    /// Collects the list items of a block sequence owned by a key at column `key_col`.
    fn items(
        &mut self,
        key_col: usize,
        field: &str,
        limit: usize,
    ) -> Result<Vec<&'a Line>, LsaError> {
        let mut items: Vec<&'a Line> = Vec::new();
        let mut indent = None;
        while let Some(line) = self.peek() {
            if !line.item || line.indent < key_col {
                break;
            }
            if *indent.get_or_insert(line.indent) != line.indent {
                return Err(invalid_map(field, "inconsistent list indentation"));
            }
            if items.len() >= limit {
                return Err(invalid_map(field, "too many entries"));
            }
            items.push(line);
            self.pos += 1;
        }
        Ok(items)
    }
}

/// Fields collected while reading one node.
#[derive(Default)]
struct RawNode {
    name: Option<String>,
    device: Option<String>,
    address: Option<String>,
    cluster: Option<String>,
    service_models: Option<Vec<String>>,
    rules: Option<Vec<DeviceRule>>,
}

fn set_once<T>(slot: &mut Option<T>, value: T, field: &str) -> Result<(), LsaError> {
    if slot.is_some() {
        return Err(invalid_map(field, "duplicate key"));
    }
    *slot = Some(value);
    Ok(())
}

fn read_entry(
    raw: &mut RawNode,
    line: &Line,
    cursor: &mut Cursor<'_>,
    col: usize,
) -> Result<(), LsaError> {
    let key = line
        .key
        .as_deref()
        .ok_or_else(|| invalid_map(&format!("line {}", line.number), "expected 'key: value'"))?;
    match key {
        "name" => set_once(&mut raw.name, read_scalar(line, "name")?, "name"),
        "device" => set_once(&mut raw.device, read_scalar(line, "device")?, "device"),
        "address" => set_once(&mut raw.address, read_scalar(line, "address")?, "address"),
        "cluster" => set_once(&mut raw.cluster, read_scalar(line, "cluster")?, "cluster"),
        "service_models" => {
            let mut models = Vec::new();
            match read_value(&line.value, line.number)? {
                Value::EmptyList => {}
                Value::Empty => {
                    for item in cursor.items(col, "service_models", MAX_RULES_PER_NODE)? {
                        if item.key.is_some() {
                            return Err(invalid_map(
                                "service_models",
                                "expected a list of scalars",
                            ));
                        }
                        models.push(read_scalar(item, "service_models")?);
                    }
                }
                Value::Scalar(_) => {
                    return Err(invalid_map("service_models", "expected a list"));
                }
            }
            set_once(&mut raw.service_models, models, "service_models")
        }
        "devices" => {
            let mut rules = Vec::new();
            match read_value(&line.value, line.number)? {
                Value::EmptyList => {}
                Value::Empty => {
                    for item in cursor.items(col, "devices", MAX_RULES_PER_NODE)? {
                        rules.push(read_rule(item)?);
                    }
                }
                Value::Scalar(_) => return Err(invalid_map("devices", "expected a list of rules")),
            }
            set_once(&mut raw.rules, rules, "devices")
        }
        other => Err(invalid_map(&printable_key(other), "unknown key")),
    }
}

fn read_rule(item: &Line) -> Result<DeviceRule, LsaError> {
    let kind = item
        .key
        .as_deref()
        .ok_or_else(|| invalid_map("devices", "expected 'exact', 'prefix' or 'pattern'"))?;
    match kind {
        "exact" => Ok(DeviceRule::Exact(read_scalar(item, "devices.exact")?)),
        "prefix" => Ok(DeviceRule::Prefix(read_scalar(item, "devices.prefix")?)),
        "pattern" => Ok(DeviceRule::Pattern(read_scalar(item, "devices.pattern")?)),
        other => Err(invalid_map(&printable_key(other), "unknown rule kind")),
    }
}

/// Reads one `- name: ...` node and the entries that follow at the same column.
fn read_node(cursor: &mut Cursor<'_>) -> Result<LowerNodeEntry, LsaError> {
    let Some(first) = cursor.take() else {
        return Err(invalid_map("lower_nodes", "expected a list entry"));
    };
    let col = first.col;
    let mut raw = RawNode::default();
    let mut line = first;
    loop {
        read_entry(&mut raw, line, cursor, col)?;
        match cursor.peek() {
            Some(next) if !next.item && next.indent == col => {
                line = next;
                cursor.pos += 1;
            }
            _ => break,
        }
    }
    let name = raw
        .name
        .ok_or_else(|| invalid_map("name", "missing required field"))?;
    let id = LowerNodeId::new(&name)?;
    let cluster = raw
        .cluster
        .ok_or_else(|| invalid_map("cluster", "missing required field"))?;
    let rules = raw
        .rules
        .ok_or_else(|| invalid_map("devices", "missing required field"))?;
    let inventory_device = match raw.device {
        Some(text) => DeviceId::new(&text)
            .map_err(|_| invalid_map("device", "not a valid inventory device identifier"))?,
        None => id.to_device_id()?,
    };
    Ok(LowerNodeEntry {
        id,
        inventory_device,
        address: raw.address,
        cluster,
        rules,
        service_models: raw.service_models.unwrap_or_default(),
    })
}

/// Reads the whole document into validated entries.
fn parse_map(yaml: &str) -> Result<Vec<LowerNodeEntry>, LsaError> {
    if yaml.len() > MAX_MAP_YAML_BYTES {
        return Err(invalid_map(
            "lsa.yaml",
            "document is larger than the allowed size",
        ));
    }
    let lines = tokenize(yaml)?;
    let mut cursor = Cursor {
        lines: &lines,
        pos: 0,
    };
    let mut nodes: Option<Vec<LowerNodeEntry>> = None;
    while let Some(line) = cursor.peek() {
        let key = match (&line.key, line.item, line.indent) {
            (Some(key), false, 0) => key,
            _ => {
                return Err(invalid_map(
                    &format!("line {}", line.number),
                    "expected a top-level key",
                ));
            }
        };
        if key != "lower_nodes" {
            return Err(invalid_map(&printable_key(key), "unknown key"));
        }
        if nodes.is_some() {
            return Err(invalid_map("lower_nodes", "duplicate key"));
        }
        cursor.pos += 1;
        let mut entries: Vec<LowerNodeEntry> = Vec::new();
        match read_value(&line.value, line.number)? {
            Value::EmptyList => {}
            Value::Scalar(_) => return Err(invalid_map("lower_nodes", "expected a list")),
            Value::Empty => {
                let mut seen: HashSet<String> = HashSet::new();
                let mut base = None;
                while let Some(next) = cursor.peek() {
                    if !next.item && next.indent == 0 {
                        break;
                    }
                    if !next.item || *base.get_or_insert(next.indent) != next.indent {
                        return Err(invalid_map(
                            &format!("line {}", next.number),
                            "expected a lower node list entry",
                        ));
                    }
                    if entries.len() >= MAX_LOWER_NODES {
                        return Err(invalid_map("lower_nodes", "too many lower nodes"));
                    }
                    let entry = read_node(&mut cursor)?;
                    if !seen.insert(entry.id.as_str().to_owned()) {
                        return Err(LsaError::DuplicateLowerNode {
                            lower_node: entry.id.as_str().to_owned(),
                        });
                    }
                    entries.push(entry);
                }
            }
        }
        nodes = Some(entries);
    }
    nodes.ok_or_else(|| invalid_map("lower_nodes", "missing required field"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dev(name: &str) -> DeviceId {
        DeviceId::new(name).unwrap()
    }

    #[test]
    fn lsa_placement_glob_star_and_question_mark() {
        assert!(glob_matches("core-?", "core-1"));
        assert!(!glob_matches("core-?", "core-"));
        assert!(!glob_matches("core-?", "core-12"));
        assert!(glob_matches("a*c", "abbbc"));
        assert!(glob_matches("a*c", "ac"));
        assert!(!glob_matches("a*c", "acb"));
        assert!(glob_matches("*", ""));
        assert!(glob_matches("*-?-*", "x-1-y"));
    }

    #[test]
    fn lsa_placement_lower_node_id_rules() {
        assert!(LowerNodeId::new("lower-1.a_b").is_ok());
        assert!(LowerNodeId::new("").is_err());
        assert!(LowerNodeId::new(&"x".repeat(65)).is_err());
        assert!(LowerNodeId::new("bad name").is_err());
        assert!(LowerNodeId::new("lower-1").unwrap().to_device_id().is_ok());
    }

    #[test]
    fn lsa_placement_quotes_comments_and_optional_fields() {
        let yaml = "# header\nlower_nodes:\n  - name: 'l-1' # comment\n    device: inv-1\n    \
                    cluster: \"c 1\"\n    service_models:\n      - \"example-*\"\n    devices:\n      \
                    - exact: \"pe#1\"\n      - pattern: 'a''b*'\n";
        let map = LowerNodeMap::from_yaml(yaml).unwrap();
        let node = &map.nodes()[0];
        assert_eq!(node.inventory_device.as_str(), "inv-1");
        assert_eq!(node.cluster, "c 1");
        assert_eq!(node.service_models, vec!["example-*".to_owned()]);
        assert_eq!(
            node.rules,
            vec![
                DeviceRule::Exact("pe#1".to_owned()),
                DeviceRule::Pattern("a'b*".to_owned())
            ]
        );
    }

    #[test]
    fn lsa_placement_rejects_malformed_documents() {
        for yaml in [
            "",
            "lower_nodes:\n  - name: a\n    devices: []\n",
            "lower_nodes:\n  - name: a\n    cluster: c\n",
            "lower_nodes:\n\t- name: a\n",
            "lower_nodes:\n  - name: a\n    cluster: c\n    devices:\n      - regex: x\n",
            "lower_nodes:\n  - name: a\n    cluster: c\n    cluster: d\n    devices: []\n",
            "lower_nodes:\n  - name: \"bad name\"\n    cluster: c\n    devices: []\n",
            "lower_nodes: [a]\n",
            "other: 1\n",
        ] {
            assert!(LowerNodeMap::from_yaml(yaml).is_err(), "accepted: {yaml:?}");
        }
        assert!(
            LowerNodeMap::from_yaml("lower_nodes: []\n")
                .unwrap()
                .nodes()
                .is_empty()
        );
    }

    #[test]
    fn lsa_placement_secret_keys_are_forbidden_at_any_depth() {
        let yaml = "lower_nodes:\n  - name: a\n    cluster: c\n    devices:\n      - Private_Key: hidden-value\n";
        match LowerNodeMap::from_yaml(yaml) {
            Err(e @ LsaError::ForbiddenSecretKey { .. }) => {
                assert!(!format!("{e} {e:?}").contains("hidden-value"));
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn lsa_placement_limits_are_enforced() {
        let mut yaml = String::from("lower_nodes:\n");
        for i in 0..=MAX_LOWER_NODES {
            yaml.push_str(&format!(
                "  - name: n{i}\n    cluster: c\n    devices: []\n"
            ));
        }
        assert!(LowerNodeMap::from_yaml(&yaml).is_err());
        let big = format!("# {}\nlower_nodes: []\n", "x".repeat(MAX_MAP_YAML_BYTES));
        assert!(LowerNodeMap::from_yaml(&big).is_err());
    }

    #[test]
    fn lsa_placement_same_node_matching_twice_is_not_ambiguous() {
        let yaml = "lower_nodes:\n  - name: a\n    cluster: c\n    devices:\n      - exact: pe1\n      - prefix: pe\n";
        let map = LowerNodeMap::from_yaml(yaml).unwrap();
        assert_eq!(map.lower_node_for(&dev("pe1")).unwrap().id.as_str(), "a");
    }

    #[test]
    fn lsa_placement_reload_from_file_swaps_or_keeps() {
        let dir = std::env::temp_dir().join(format!("lsa-placement-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let good = dir.join("good.yaml");
        let bad = dir.join("bad.yaml");
        std::fs::write(
            &good,
            "lower_nodes:\n  - name: n1\n    cluster: c\n    devices: []\n",
        )
        .unwrap();
        std::fs::write(&bad, "lower_nodes: nonsense\n").unwrap();
        let holder = ReloadableLowerNodeMap::new(LowerNodeMap::default());
        holder.reload_from_file(&good).unwrap();
        assert_eq!(holder.current().nodes().len(), 1);
        assert!(holder.reload_from_file(&bad).is_err());
        assert!(holder.reload_from_file(&dir.join("absent.yaml")).is_err());
        assert_eq!(holder.current().nodes().len(), 1);
        assert_eq!(
            LowerNodeMap::from_yaml_file(&good).unwrap().nodes().len(),
            1
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
