//! Storage format on disk, versioned and deterministic, ready for Raft replication.
//!
//! The **log** is the object that will be replicated (J8, BRIEF-TECH-8): a sequence
//! of numbered entries `(index, term)`, without gaps, appended only at the end. The **current
//! state** (tables `configs` and `records`) is the deterministic result of applying, in order,
//! all entries from an empty state (invariant **S1**): [`AppliedState::apply`] is the only function that
//! defines this result, both for writing a commit and for replay.
//!
//! The encoding is hand-written (no extra dependency), **deterministic**
//! (same data, same bytes, on all machines: little-endian integers,
//! explicit lengths, no hash-table order) and protected by a checksum. A
//! corrupted entry gives [`StorageError::Corrupted`], never a `panic!`. The byte-by-byte description
//! is in the WP103 contract proposal (§4).
//!
//! ```no_run
//! use nos_store::format::{decode_entry, encode_entry, LogEntry};
//! # fn example(entry: LogEntry, schemas: &dyn nos_store::format::SchemasProvider)
//! #     -> Result<(), nos_store::errors::StorageError> {
//! let bytes = encode_entry(&entry)?;
//! let reread_entry = decode_entry(&bytes, schemas)?;
//! assert_eq!(reread_entry.index, entry.index);
//! # Ok(()) }
//! ```

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

use nos_data::diff::{Change, ChangeKind, Difference};
use nos_data::path::{DataPath, Predicate};
use nos_data::tree::{DataTree, NodeView, Position, Subtree};
use nos_data::value::DataValue;
use nos_yang::context::{SchemaFingerprint, YangContext};
use nos_yang::schema::{NodeKind, TypeKind};

use crate::engine::{
    CommitNumber, ConfigStored, DeviceChange, DeviceId, NewCommit, Store, Timestamp,
};
use crate::errors::StorageError;
use crate::history_log::CommitSummary;

/// Format version on disk written by this code (2 bytes
/// in table `meta` and in the header of each record). An
/// unknown version when opening gives [`StorageError::UnknownFormat`].
pub const VERSION_FORMAT: u16 = 1;

/// Label of the schema fingerprint algorithm (WP101: SHA-256 of the canonical
/// text `nos-yang-fingerprint-v1`), written as text before each 32-byte fingerprint on disk.
pub const FINGERPRINT_LABEL: &str = "nos-yang-empreinte-v1";
/// Name of the log table: index `u64` → framed entry (see [`encode_entry`]).
pub const LOG_TABLE: &str = "journal";
/// Name of the current configs table: device
/// identifier → config record (see [`encoder_config`]).
pub const TABLE_CONFIGS: &str = "configs";
/// Name of the inventory records table: device identifier → record bytes.
pub const RECORD_TABLE: &str = "fiches";
/// Name of the metadata table: text
/// key → bytes (see [`META_VERSION_FORMAT`] and [`META_LAST_INDEX`]).
pub const TABLE_META: &str = "meta";
/// Name of the version index table: (device identifier, commit index) → mark
/// (see the proposal, §4.4). Added to the spec list, to bound the cost of `read_version`.
pub const TABLE_VERSIONS: &str = "versions";
/// Name of the current annexes table: key → opaque bytes.
pub const TABLE_ANNEXES: &str = "annexes";
/// Name of the table holding the number of the last commit that wrote each present annex.
pub const TABLE_ANNEXES_VERSIONS: &str = "annexes_versions";
/// Key of `meta`: format version, `u16` little-endian (2 bytes).
pub const META_VERSION_FORMAT: &str = "version_format";
/// Key of `meta`: index of the last applied commit, `u64`
/// little-endian (8 bytes). Absent while the log is empty.
pub const META_LAST_INDEX: &str = "dernier_index";

/// Provides the YANG context matching a schema fingerprint.
///
/// The log keeps the schema fingerprint of each config change; to
/// re-read it (commit detail, replay, `read_version`), the context must be found.
/// `Arc<YangContext>` implements this trait for the single-schema case (J1).
///
/// ```no_run
/// # use std::sync::Arc;
/// # use nos_store::format::SchemasProvider;
/// # use nos_yang::context::YangContext;
/// # fn example(schema: Arc<YangContext>) {
/// let provider: &dyn SchemasProvider = &schema;
/// let found = provider.schema(schema.fingerprint());
/// # let _ = found;
/// # }
/// ```
pub trait SchemasProvider {
    /// The context whose fingerprint is `fingerprint`, or `None` if it is unknown.
    fn schema(&self, fingerprint: SchemaFingerprint) -> Option<Arc<YangContext>>;
}

impl SchemasProvider for Arc<YangContext> {
    /// Returns this context if its fingerprint is `fingerprint`, `None` otherwise.
    fn schema(&self, fingerprint: SchemaFingerprint) -> Option<Arc<YangContext>> {
        if self.fingerprint() == fingerprint {
            Some(Arc::clone(self))
        } else {
            None
        }
    }
}

/// A change as written to the log.
///
/// Same content as [`crate::engine::DeviceChange`], but the schema is
/// replaced by its fingerprint.
///
/// ```no_run
/// # use nos_store::format::RecordedChange;
/// # fn example(c: &RecordedChange) {
/// println!("{}", c.device());
/// # }
/// ```
#[derive(Debug, Clone, PartialEq)]
pub enum RecordedChange {
    /// Config change.
    Config {
        /// Device targeted.
        device: DeviceId,
        /// Version on which the diff relied.
        base: Option<CommitNumber>,
        /// Fingerprint of the diff's schema.
        fingerprint_schema: SchemaFingerprint,
        /// What changed.
        difference: Difference,
    },
    /// Record (`Some`) or removal (`None`) of an inventory record.
    Record {
        /// Device targeted.
        device: DeviceId,
        /// New record, or `None` to remove the device.
        record: Option<Vec<u8>>,
    },
}

impl RecordedChange {
    /// The device targeted by this change.
    ///
    /// ```no_run
    /// # use nos_store::format::RecordedChange;
    /// # fn example(c: &RecordedChange) {
    /// let _dev = c.device();
    /// # }
    /// ```
    pub fn device(&self) -> &DeviceId {
        match self {
            RecordedChange::Config { device, .. } | RecordedChange::Record { device, .. } => device,
        }
    }
}

/// Content of a commit as written to the log: the content
/// of [`NewCommit`] plus, per config change, the schema fingerprint.
///
/// ```no_run
/// # use nos_store::format::RecordedCommit;
/// # use nos_store::engine::NewCommit;
/// # fn example(commit: &NewCommit) {
/// let recorded = RecordedCommit::from_commit(commit);
/// println!("{} : {}", recorded.author, recorded.message);
/// # }
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct RecordedCommit {
    /// Who.
    pub author: String,
    /// Pourquoi.
    pub message: String,
    /// When.
    pub timestamp: Timestamp,
    /// The changes, in order of application.
    pub changes: Vec<RecordedChange>,
}

impl RecordedCommit {
    /// Converts a commit to record (the schema of
    /// each config change becomes its fingerprint).
    ///
    /// ```no_run
    /// # use nos_store::format::RecordedCommit;
    /// # use nos_store::engine::NewCommit;
    /// # fn example(commit: &NewCommit) {
    /// let _enregistre = RecordedCommit::from_commit(commit);
    /// # }
    /// ```
    pub fn from_commit(commit: &NewCommit) -> RecordedCommit {
        let changes = commit
            .changes
            .iter()
            .filter_map(|c| match c {
                DeviceChange::Config {
                    device,
                    base,
                    difference,
                } => Some(RecordedChange::Config {
                    device: device.clone(),
                    base: *base,
                    fingerprint_schema: difference.fingerprint_schema(),
                    difference: difference.clone(),
                }),
                DeviceChange::Record { device, record } => Some(RecordedChange::Record {
                    device: device.clone(),
                    record: record.clone(),
                }),
                // Annexes are not device changes: see `RecordedAnnex`.
                DeviceChange::Annex { .. } => None,
            })
            .collect();

        RecordedCommit {
            author: commit.author.clone(),
            message: commit.message.clone(),
            timestamp: commit.timestamp,
            changes,
        }
    }
}

/// An annex as written to the log
/// (WP325T): same meaning as [`crate::engine::DeviceChange::Annex`].
///
/// **Shape choice** (deviation from the WP325T spec, which added a
/// variant `RecordedChange::Annex`): `RecordedChange`, `RecordedCommit`, `LogEntry` and `DetailCommit` are built by tests locked in J1
/// and by `nos-north` (`match` exhaustive, structure literals); adding a variant or
/// a field would break those files, which are not part of this WP. The
/// annexes of a commit therefore form a **separate list**, in the order
/// they appeared in the commit, written after the device changes (new
/// end-of-body marker, see [`encode_entry_with_annexes`]). `VERSION_FORMAT` stays 1.
///
/// ```no_run
/// # use nos_store::format::RecordedAnnex;
/// let a = RecordedAnnex { key: "service_memoire/a".to_owned(), bytes: Some(vec![1]) };
/// assert_eq!(a.bytes, Some(vec![1]));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedAnnex {
    /// Annex key.
    pub key: String,
    /// New bytes, or `None` for a removal.
    pub bytes: Option<Vec<u8>>,
}

impl RecordedAnnex {
    /// The annexes of a commit to record, in commit
    /// order (other changes are ignored).
    ///
    /// ```no_run
    /// # use nos_store::format::RecordedAnnex;
    /// # use nos_store::engine::NewCommit;
    /// # fn example(commit: &NewCommit) {
    /// let _annexes = RecordedAnnex::from_commit(commit);
    /// # }
    /// ```
    pub fn from_commit(commit: &NewCommit) -> Vec<RecordedAnnex> {
        commit
            .changes
            .iter()
            .filter_map(|change| match change {
                DeviceChange::Annex { key, bytes } => Some(RecordedAnnex {
                    key: key.clone(),
                    bytes: bytes.clone(),
                }),
                _ => None,
            })
            .collect()
    }
}

/// A log entry: the object that will be replicated by Raft.
///
/// `index` is the commit number (1, 2, 3… without gaps). `term` is 0 in J1 (reserved for Raft).
///
/// ```no_run
/// # use nos_store::format::{RecordedCommit, LogEntry};
/// # fn example(commit: RecordedCommit) {
/// let entry = LogEntry { index: 1, term: 0, commit };
/// # let _ = entry;
/// # }
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct LogEntry {
    /// Commit number.
    pub index: u64,
    /// Raft term (0 in J1).
    pub term: u64,
    /// Content.
    pub commit: RecordedCommit,
}

/// CRC-32 checksum (ISO-HDLC variant, the one of zlib:
/// reflected polynomial `0xEDB88320`, initial and final value
/// `0xFFFFFFFF`). Test vector: the 9 bytes `123456789` give `0xCBF43926`.
///
/// ```no_run
/// use nos_store::format::checksum_control;
/// assert_eq!(checksum_control(b"123456789"), 0xCBF4_3926);
/// ```
pub fn checksum_control(bytes: &[u8]) -> u32 {
    static TABLE: OnceLock<[[u32; 256]; 8]> = OnceLock::new();
    let table = TABLE.get_or_init(|| {
        let mut t = [[0u32; 256]; 8];
        for (i, item) in t[0].iter_mut().enumerate() {
            let mut c = i as u32;
            for _ in 0..8 {
                if c & 1 != 0 {
                    c = 0xEDB8_8320 ^ (c >> 1);
                } else {
                    c >>= 1;
                }
            }
            *item = c;
        }
        for k in 1..8 {
            for i in 0..256 {
                let prev = t[k - 1][i];
                t[k][i] = t[0][(prev & 0xFF) as usize] ^ (prev >> 8);
            }
        }
        t
    });

    let mut crc = 0xFFFF_FFFFu32;
    let (blocks, remains) = bytes.as_chunks::<8>();
    for block in blocks {
        let low = u32::from_le_bytes([block[0], block[1], block[2], block[3]]) ^ crc;
        crc = table[7][(low & 0xFF) as usize]
            ^ table[6][((low >> 8) & 0xFF) as usize]
            ^ table[5][((low >> 16) & 0xFF) as usize]
            ^ table[4][(low >> 24) as usize]
            ^ table[3][block[4] as usize]
            ^ table[2][block[5] as usize]
            ^ table[1][block[6] as usize]
            ^ table[0][block[7] as usize];
    }
    for &b in remains {
        let idx = ((crc ^ (b as u32)) & 0xFF) as usize;
        crc = table[0][idx] ^ (crc >> 8);
    }
    crc ^ 0xFFFF_FFFF
}

// --- Low-level binary serialization ---

fn write_u8(buf: &mut Vec<u8>, v: u8) {
    buf.push(v);
}

fn write_u16(buf: &mut Vec<u8>, v: u16) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn write_u32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn write_u64(buf: &mut Vec<u8>, v: u64) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn write_bytes(buf: &mut Vec<u8>, slice: &[u8]) -> Result<(), StorageError> {
    if slice.len() > u32::MAX as usize {
        return Err(StorageError::InsufficientSpace {
            message: "bytes field exceeding u32::MAX".to_owned(),
        });
    }
    write_u32(buf, slice.len() as u32);
    buf.extend_from_slice(slice);
    Ok(())
}

fn write_text(buf: &mut Vec<u8>, s: &str) -> Result<(), StorageError> {
    write_bytes(buf, s.as_bytes())
}

fn write_position(buf: &mut Vec<u8>, pos: &Position) -> Result<(), StorageError> {
    match pos {
        Position::First => {
            write_u8(buf, 0);
        }
        Position::Last => {
            write_u8(buf, 1);
        }
        Position::Before(pred) => {
            write_u8(buf, 2);
            write_predicate(buf, pred)?;
        }
        Position::After(pred) => {
            write_u8(buf, 3);
            write_predicate(buf, pred)?;
        }
    }
    Ok(())
}

fn write_predicate(buf: &mut Vec<u8>, pred: &Predicate) -> Result<(), StorageError> {
    match pred {
        Predicate::NoneValue => {
            write_u8(buf, 0);
        }
        Predicate::Keys(keys) => {
            write_u8(buf, 1);
            if keys.len() > u32::MAX as usize {
                return Err(StorageError::InsufficientSpace {
                    message: "key list exceeding u32::MAX".to_owned(),
                });
            }
            write_u32(buf, keys.len() as u32);
            for (key, val) in keys {
                write_text(buf, key)?;
                write_text(buf, val)?;
            }
        }
        Predicate::DataValue(v) => {
            write_u8(buf, 2);
            write_text(buf, v)?;
        }
    }
    Ok(())
}

fn add_predicate_literal(output: &mut String, value: &str) {
    if value.contains('\'') {
        output.push('"');
        for c in value.chars() {
            if c == '\\' || c == '"' {
                output.push('\\');
            }
            output.push(c);
        }
        output.push('"');
    } else {
        output.push('\'');
        output.push_str(value);
        output.push('\'');
    }
}

fn add_path_step(output: &mut String, view: NodeView<'_>, module_parent: Option<&str>) {
    output.push('/');
    let module = view.module();
    if module_parent != Some(module) {
        output.push_str(module);
        output.push(':');
    }
    output.push_str(view.name());
    if matches!(view.schema().kind(), NodeKind::List | NodeKind::LeavesList) {
        match view.step().predicate {
            Predicate::NoneValue => {}
            Predicate::DataValue(v) => {
                output.push_str("[.=");
                add_predicate_literal(output, &v);
                output.push(']');
            }
            Predicate::Keys(pairs) => {
                for (key, v) in &pairs {
                    output.push('[');
                    output.push_str(key);
                    output.push('=');
                    add_predicate_literal(output, v);
                    output.push(']');
                }
            }
        }
    }
}

/// Option flag of a tree value that must be read back as a `string` (see [`is_pinned_string`]).
/// Flags 0 (no value) and 1 (value read by its lexical form) are the original ones.
const FLAG_PINNED_STRING: u8 = 0x10;
/// Change tag of a value modification whose values must be read back as `string`s.
const TAG_MODIFIED_VALUE_PINNED: u8 = 0x05;

/// `true` for a `string` value of a `union` leaf that the lexical reading (`from_lexical`) would
/// turn into another member (`"42"` is a `uint8` there): the variant is the union member, and the
/// canonical text does not say which one it is.
fn is_pinned_string(node: nos_yang::schema::NodeSchema<'_>, value: &DataValue) -> bool {
    let DataValue::Chain(text) = value else {
        return false;
    };
    node.leaf_type()
        .is_some_and(|leaf_type| leaf_type.kind() == TypeKind::Union)
        && DataValue::from_lexical(node, text).is_ok_and(|read| read != *value)
}

fn encode_node_view(
    view: NodeView<'_>,
    module_parent: Option<&str>,
    path: &mut String,
    buf: &mut Vec<u8>,
    counter: &mut u64,
) -> Result<(), StorageError> {
    let size_before = path.len();
    add_path_step(path, view, module_parent);

    let kind = view.schema().kind();
    let skip = match kind {
        NodeKind::Container { presence } => !presence,
        NodeKind::Leaf => view.schema().is_key(),
        _ => false,
    };

    if !skip {
        *counter += 1;
        write_text(buf, path)?;
        if matches!(kind, NodeKind::Leaf) {
            let is_empty = view
                .schema()
                .leaf_type()
                .is_some_and(|t| t.kind() == TypeKind::Empty);
            if is_empty {
                write_u8(buf, 0);
            } else if let Some(val) = view.value() {
                // A union leaf can hold the string form of a text that another member would
                // read as a number: the canonical text alone would lose that member.
                write_u8(
                    buf,
                    if is_pinned_string(view.schema(), val) {
                        FLAG_PINNED_STRING
                    } else {
                        1
                    },
                );
                write_text(buf, &val.canonical_form())?;
            } else {
                write_u8(buf, 0);
            }
        } else {
            write_u8(buf, 0);
        }
    }

    let mod_current = Some(view.module());
    for child in view.children() {
        encode_node_view(child, mod_current, path, buf, counter)?;
    }

    path.truncate(size_before);
    Ok(())
}

fn encode_sub_tree_body(sa: &Subtree, buf: &mut Vec<u8>) -> Result<(), StorageError> {
    let pos_counter = buf.len();
    write_u32(buf, 0);
    let origin = sa.path();
    let parent_opt = origin.parent().filter(|p| !p.is_root());
    let mut path = parent_opt
        .as_ref()
        .map(ToString::to_string)
        .unwrap_or_default();
    let module_parent = parent_opt
        .as_ref()
        .and_then(|p| p.last_step())
        .and_then(|e| e.module.as_deref());
    let mut counter = 0u64;
    encode_node_view(sa.view(), module_parent, &mut path, buf, &mut counter)?;
    if counter > u32::MAX as u64 {
        return Err(StorageError::InsufficientSpace {
            message: "subtree containing more than u32::MAX nodes".to_owned(),
        });
    }
    let bytes_count = (counter as u32).to_le_bytes();
    if let Some(slice) = buf.get_mut(pos_counter..pos_counter + 4) {
        slice.copy_from_slice(&bytes_count);
    }
    Ok(())
}

fn frame_body(body: &[u8]) -> Result<Vec<u8>, StorageError> {
    if body.len() > u32::MAX as usize {
        return Err(StorageError::InsufficientSpace {
            message: "record body exceeding u32::MAX bytes".to_owned(),
        });
    }
    let mut res = Vec::with_capacity(body.len() + 10);
    write_u16(&mut res, VERSION_FORMAT);
    write_u32(&mut res, body.len() as u32);
    res.extend_from_slice(body);
    let crc = checksum_control(&res);
    write_u32(&mut res, crc);
    Ok(res)
}

// --- Low-level binary deserialization ---

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
    table: &'static str,
    key: String,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8], table: &'static str, key: String) -> Self {
        Reader {
            bytes,
            pos: 0,
            table,
            key,
        }
    }

    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    fn corrupted(&self, reason: impl Into<String>) -> StorageError {
        StorageError::Corrupted {
            table: self.table.to_owned(),
            key: self.key.clone(),
            reason: reason.into(),
        }
    }

    fn read_u8(&mut self) -> Result<u8, StorageError> {
        if self.remaining() < 1 {
            return Err(self.corrupted("unexpected end while reading a byte"));
        }
        let b = self.bytes[self.pos];
        self.pos += 1;
        Ok(b)
    }

    #[cfg(test)]
    fn read_u16(&mut self) -> Result<u16, StorageError> {
        if self.remaining() < 2 {
            return Err(self.corrupted("unexpected end while reading a u16"));
        }
        let b = [self.bytes[self.pos], self.bytes[self.pos + 1]];
        self.pos += 2;
        Ok(u16::from_le_bytes(b))
    }

    fn read_u32(&mut self) -> Result<u32, StorageError> {
        if self.remaining() < 4 {
            return Err(self.corrupted("unexpected end while reading a u32"));
        }
        let b = [
            self.bytes[self.pos],
            self.bytes[self.pos + 1],
            self.bytes[self.pos + 2],
            self.bytes[self.pos + 3],
        ];
        self.pos += 4;
        Ok(u32::from_le_bytes(b))
    }

    fn read_u64(&mut self) -> Result<u64, StorageError> {
        if self.remaining() < 8 {
            return Err(self.corrupted("unexpected end while reading a u64"));
        }
        let mut b = [0u8; 8];
        b.copy_from_slice(&self.bytes[self.pos..self.pos + 8]);
        self.pos += 8;
        Ok(u64::from_le_bytes(b))
    }

    fn read_borrowed_bytes(&mut self) -> Result<&'a [u8], StorageError> {
        let len = self.read_u32()? as usize;
        if len > self.remaining() {
            return Err(self.corrupted("announced length above remaining bytes"));
        }
        let slice = &self.bytes[self.pos..self.pos + len];
        self.pos += len;
        Ok(slice)
    }

    fn read_text(&mut self) -> Result<&'a str, StorageError> {
        let bytes = self.read_borrowed_bytes()?;
        std::str::from_utf8(bytes).map_err(|_| self.corrupted("invalid UTF-8 text"))
    }

    fn read_option<T>(
        &mut self,
        f: impl FnOnce(&mut Self) -> Result<T, StorageError>,
    ) -> Result<Option<T>, StorageError> {
        let b = self.read_u8()?;
        match b {
            0 => Ok(None),
            1 => f(self).map(Some),
            _ => Err(self.corrupted("invalid option tag")),
        }
    }

    fn read_pinned_flag(&mut self) -> Result<bool, StorageError> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(self.corrupted("invalid pinned-string flag")),
        }
    }

    fn read_position(&mut self) -> Result<Position, StorageError> {
        let tag = self.read_u8()?;
        match tag {
            0 => Ok(Position::First),
            1 => Ok(Position::Last),
            2 => {
                let pred = self.read_predicate()?;
                Ok(Position::Before(pred))
            }
            3 => {
                let pred = self.read_predicate()?;
                Ok(Position::After(pred))
            }
            _ => Err(self.corrupted("unknown position tag")),
        }
    }

    fn read_predicate(&mut self) -> Result<Predicate, StorageError> {
        let tag = self.read_u8()?;
        match tag {
            0 => Ok(Predicate::NoneValue),
            1 => {
                let count = self.read_u32()? as usize;
                if count > self.remaining() {
                    return Err(self.corrupted("number of keys above remaining bytes"));
                }
                let mut keys = Vec::with_capacity(count);
                for _ in 0..count {
                    let k = self.read_text()?.to_owned();
                    let v = self.read_text()?.to_owned();
                    keys.push((k, v));
                }
                Ok(Predicate::Keys(keys))
            }
            2 => {
                let val = self.read_text()?.to_owned();
                Ok(Predicate::DataValue(val))
            }
            _ => Err(self.corrupted("unknown predicate tag")),
        }
    }

    /// Value of a tree node: option flag 0 (none), 1 (lexical text) or [`FLAG_PINNED_STRING`]
    /// (text of a `string` member of a union, remembered in `pinned` to be set after the build).
    fn read_node_value(
        &mut self,
        route: &'a str,
        pinned: &mut Vec<(&'a str, &'a str)>,
    ) -> Result<Option<&'a str>, StorageError> {
        match self.read_u8()? {
            0 => Ok(None),
            1 => self.read_text().map(Some),
            FLAG_PINNED_STRING => {
                let text = self.read_text()?;
                pinned.push((route, text));
                Ok(Some(text))
            }
            _ => Err(self.corrupted("invalid option tag")),
        }
    }

    fn read_subtree(
        &mut self,
        expected_path: &DataPath,
        schema: &Arc<YangContext>,
    ) -> Result<Subtree, StorageError> {
        let count = self.read_u32()? as usize;
        if count > self.remaining() {
            return Err(self.corrupted("number of nodes above remaining bytes"));
        }
        let mut tree_temp = DataTree::new(Arc::clone(schema));
        tree_temp.reserve(count.min(self.remaining() / 8));
        let mut pinned = Vec::new();
        {
            let mut builder = tree_temp.builder();
            for _ in 0..count {
                let route_txt = self.read_text()?;
                let val_opt = self.read_node_value(route_txt, &mut pinned)?;
                builder
                    .insert(route_txt, val_opt)
                    .map_err(StorageError::Data)?;
            }
        }
        apply_pinned_strings(&mut tree_temp, &pinned)?;
        tree_temp
            .sub_tree(expected_path)
            .ok_or_else(|| self.corrupted("subtree absent at the given path"))
    }

    fn decode_config_block(
        &mut self,
        schemas: &dyn SchemasProvider,
        len_block: usize,
    ) -> Result<(Option<CommitNumber>, SchemaFingerprint, Difference), StorageError> {
        let pos_start = self.pos;
        let base = self.read_option(|l| Ok(CommitNumber(l.read_u64()?)))?;

        let label = self.read_text()?;
        if label != FINGERPRINT_LABEL {
            return Err(self.corrupted("unknown fingerprint label"));
        }
        if self.remaining() < 32 {
            return Err(self.corrupted("fingerprint truncated"));
        }
        let mut fp_bytes = [0u8; 32];
        fp_bytes.copy_from_slice(&self.bytes[self.pos..self.pos + 32]);
        self.pos += 32;
        let fingerprint = SchemaFingerprint::from_bytes(fp_bytes);

        let schema = match schemas.schema(fingerprint) {
            Some(s) => s,
            None => return Err(StorageError::SchemaAbsent { fingerprint }),
        };
        if schema.fingerprint() != fingerprint {
            return Err(self.corrupted("schema fingerprint inconsistent"));
        }

        let n_sc = self.read_u32()? as usize;
        if n_sc > self.remaining() {
            return Err(self.corrupted("number of changes in the difference too large"));
        }
        let mut sub_changes = Vec::with_capacity(n_sc);
        for _ in 0..n_sc {
            let route_txt = self.read_text()?;
            let path = DataPath::parse(route_txt).map_err(StorageError::Data)?;
            let tag_kind = self.read_u8()?;
            let kind = match tag_kind {
                0x01 => {
                    let content = self.read_subtree(&path, &schema)?;
                    let position = self.read_option(|l| l.read_position())?;
                    ChangeKind::Created { content, position }
                }
                0x02 => {
                    let old = self.read_subtree(&path, &schema)?;
                    let former_position = self.read_option(|l| l.read_position())?;
                    ChangeKind::Deleted {
                        old,
                        former_position,
                    }
                }
                0x03 | TAG_MODIFIED_VALUE_PINNED => {
                    let (pinned_prior, pinned_after) = if tag_kind == TAG_MODIFIED_VALUE_PINNED {
                        (self.read_pinned_flag()?, self.read_pinned_flag()?)
                    } else {
                        (false, false)
                    };
                    let before_text = self.read_text()?;
                    let after_txt = self.read_text()?;
                    let (_, node) = path.resolve(&schema).map_err(StorageError::Data)?;
                    let read = |text: &str, pinned: bool| {
                        if pinned {
                            Ok(DataValue::Chain(text.to_owned()))
                        } else {
                            DataValue::from_lexical(node, text).map_err(StorageError::Data)
                        }
                    };
                    let prior = read(before_text, pinned_prior)?;
                    let after = read(after_txt, pinned_after)?;
                    ChangeKind::ModifiedValue { prior, after }
                }
                0x04 => {
                    let prior = self.read_position()?;
                    let after = self.read_position()?;
                    ChangeKind::Moved { prior, after }
                }
                _ => {
                    return Err(self.corrupted("unknown data change tag"));
                }
            };
            sub_changes.push(Change { path, kind });
        }

        if self.pos.saturating_sub(pos_start) != len_block {
            return Err(self.corrupted("actual block size differs from announced length"));
        }

        let difference = if sub_changes.is_empty() {
            Difference::empty(Arc::clone(&schema))
        } else {
            Difference::from_changes(Arc::clone(&schema), sub_changes)
                .map_err(StorageError::Data)?
        };

        Ok((base, fingerprint, difference))
    }
}

fn validate_framing<'a>(
    bytes: &'a [u8],
    table: &'static str,
    key: &str,
) -> Result<&'a [u8], StorageError> {
    validate_framing_with(bytes, table, key, true)
}

/// Framing check; `check_crc: false` skips the checksum (O(size) of the whole entry) and only
/// checks version and announced length.
fn validate_framing_with<'a>(
    bytes: &'a [u8],
    table: &'static str,
    key: &str,
    check_crc: bool,
) -> Result<&'a [u8], StorageError> {
    if bytes.len() < 10 {
        return Err(StorageError::Corrupted {
            table: table.to_owned(),
            key: key.to_owned(),
            reason: format!("record too short ({} bytes, minimum 10)", bytes.len()),
        });
    }

    let version = u16::from_le_bytes([bytes[0], bytes[1]]);
    if version != VERSION_FORMAT {
        return Err(StorageError::UnknownFormat {
            found_entry: version,
            expected_value: VERSION_FORMAT,
        });
    }

    let len = u32::from_le_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]) as usize;
    let expected_size = 6usize.checked_add(len).and_then(|t| t.checked_add(4));
    if expected_size != Some(bytes.len()) {
        return Err(StorageError::Corrupted {
            table: table.to_owned(),
            key: key.to_owned(),
            reason: format!(
                "announced length ({} + 10 = {}) differs from actual size ({})",
                len,
                expected_size
                    .map(|t| t.to_string())
                    .unwrap_or_else(|| "overflow".to_owned()),
                bytes.len()
            ),
        });
    }

    let n = bytes.len();
    let crc_read = u32::from_le_bytes([bytes[n - 4], bytes[n - 3], bytes[n - 2], bytes[n - 1]]);
    if !check_crc {
        return Ok(&bytes[6..6 + len]);
    }
    let crc_computed = checksum_control(&bytes[..n - 4]);
    if crc_read != crc_computed {
        return Err(StorageError::Corrupted {
            table: table.to_owned(),
            key: key.to_owned(),
            reason: format!(
                "checksum mismatch ({:#010X} expected, {:#010X} read)",
                crc_computed, crc_read
            ),
        });
    }

    Ok(&bytes[6..6 + len])
}

/// Encodes a log entry, into **deterministic**
/// bytes: framing `version u16 | length u32 | body | CRC-32 u32` (proposal §4.2, §4.3).
///
/// The order of the changes is written as is (determinism for **the
/// same ordered sequence** of changes: equality of `Difference` ignores order,
/// the bytes do not). Decoding then re-encoding gives the same bytes.
///
/// # Errors
///
/// [`StorageError::InsufficientSpace`] if a field `bytes` / `text` exceeds `u32::MAX` bytes, if a
/// list exceeds `u32::MAX` elements, or if the body `L`
/// (without the 10 framing bytes) exceeds `u32::MAX`: `L = u32::MAX` is
/// accepted, `L = u32::MAX + 1` is refused. Never truncation nor
/// `panic!`. [`StorageError::Corrupted`] if a `fingerprint_schema` of a change differs from `difference.fingerprint_schema()`
/// (inconsistent entry) or if `term` is not 0 (J1).
///
/// ```no_run
/// # use nos_store::format::{encode_entry, LogEntry};
/// # fn example(entry: &LogEntry) -> Result<(), nos_store::errors::StorageError> {
/// let bytes = encode_entry(entry)?;
/// assert_eq!(bytes, encode_entry(entry)?);
/// # Ok(()) }
/// ```
pub fn encode_entry(entry: &LogEntry) -> Result<Vec<u8>, StorageError> {
    encode_internal_entry(entry, &[])
}

fn encode_internal_entry(
    entry: &LogEntry,
    annexes: &[RecordedAnnex],
) -> Result<Vec<u8>, StorageError> {
    if entry.term != 0 {
        return Err(StorageError::Corrupted {
            table: LOG_TABLE.to_owned(),
            key: entry.index.to_string(),
            reason: format!("non-zero Raft term ({}) not allowed in J1", entry.term),
        });
    }

    let mut body = Vec::new();
    write_u64(&mut body, entry.index);
    write_u64(&mut body, entry.term);
    write_text(&mut body, &entry.commit.author)?;
    write_text(&mut body, &entry.commit.message)?;
    write_u64(&mut body, entry.commit.timestamp.0);

    // List of devices touched, sorted by bytes, without duplicates
    let mut devices: Vec<String> = entry
        .commit
        .changes
        .iter()
        .map(|c| c.device().as_str().to_owned())
        .collect();
    devices.sort_unstable();
    devices.dedup();

    if devices.len() > u32::MAX as usize {
        return Err(StorageError::InsufficientSpace {
            message: "device list exceeding u32::MAX".to_owned(),
        });
    }
    write_u32(&mut body, devices.len() as u32);
    for eq in &devices {
        write_text(&mut body, eq)?;
    }

    // Changes
    if entry.commit.changes.len() > u32::MAX as usize {
        return Err(StorageError::InsufficientSpace {
            message: "change list exceeding u32::MAX".to_owned(),
        });
    }
    write_u32(&mut body, entry.commit.changes.len() as u32);
    for cur_path in &entry.commit.changes {
        match cur_path {
            RecordedChange::Config {
                device,
                base,
                fingerprint_schema,
                difference,
            } => {
                if *fingerprint_schema != difference.fingerprint_schema() {
                    return Err(StorageError::Corrupted {
                        table: LOG_TABLE.to_owned(),
                        key: entry.index.to_string(),
                        reason: "change schema fingerprint inconsistent with the difference"
                            .to_owned(),
                    });
                }
                write_u8(&mut body, 0x01);
                write_text(&mut body, device.as_str())?;

                let mut block_config = Vec::new();
                match base {
                    Some(b) => {
                        write_u8(&mut block_config, 1);
                        write_u64(&mut block_config, b.0);
                    }
                    None => {
                        write_u8(&mut block_config, 0);
                    }
                }
                write_text(&mut block_config, FINGERPRINT_LABEL)?;
                block_config.extend_from_slice(&fingerprint_schema.bytes());

                // Encoding of the diff
                let sub_changes = difference.changes();
                if sub_changes.len() > u32::MAX as usize {
                    return Err(StorageError::InsufficientSpace {
                        message: "difference containing more than u32::MAX changes".to_owned(),
                    });
                }
                write_u32(&mut block_config, sub_changes.len() as u32);
                for c in sub_changes {
                    write_text(&mut block_config, &c.path.to_string())?;
                    match &c.kind {
                        ChangeKind::Created { content, position } => {
                            write_u8(&mut block_config, 0x01);
                            encode_sub_tree_body(content, &mut block_config)?;
                            match position {
                                Some(pos) => {
                                    write_u8(&mut block_config, 1);
                                    write_position(&mut block_config, pos)?;
                                }
                                None => {
                                    write_u8(&mut block_config, 0);
                                }
                            }
                        }
                        ChangeKind::Deleted {
                            old,
                            former_position,
                        } => {
                            write_u8(&mut block_config, 0x02);
                            encode_sub_tree_body(old, &mut block_config)?;
                            match former_position {
                                Some(pos) => {
                                    write_u8(&mut block_config, 1);
                                    write_position(&mut block_config, pos)?;
                                }
                                None => {
                                    write_u8(&mut block_config, 0);
                                }
                            }
                        }
                        ChangeKind::ModifiedValue { prior, after } => {
                            let pinned = c
                                .path
                                .resolve(difference.schema())
                                .ok()
                                .map(|(_, node)| {
                                    (is_pinned_string(node, prior), is_pinned_string(node, after))
                                })
                                .filter(|(a, b)| *a || *b);
                            match pinned {
                                None => write_u8(&mut block_config, 0x03),
                                Some((pinned_prior, pinned_after)) => {
                                    write_u8(&mut block_config, TAG_MODIFIED_VALUE_PINNED);
                                    write_u8(&mut block_config, u8::from(pinned_prior));
                                    write_u8(&mut block_config, u8::from(pinned_after));
                                }
                            }
                            write_text(&mut block_config, &prior.canonical_form())?;
                            write_text(&mut block_config, &after.canonical_form())?;
                        }
                        ChangeKind::Moved { prior, after } => {
                            write_u8(&mut block_config, 0x04);
                            write_position(&mut block_config, prior)?;
                            write_position(&mut block_config, after)?;
                        }
                    }
                }

                if block_config.len() > u32::MAX as usize {
                    return Err(StorageError::InsufficientSpace {
                        message: "change block exceeding u32::MAX".to_owned(),
                    });
                }
                write_u32(&mut body, block_config.len() as u32);
                body.extend_from_slice(&block_config);
            }
            RecordedChange::Record { device, record } => {
                write_u8(&mut body, 0x02);
                write_text(&mut body, device.as_str())?;
                match record {
                    Some(bytes) => {
                        write_u8(&mut body, 1);
                        write_bytes(&mut body, bytes)?;
                    }
                    None => {
                        write_u8(&mut body, 0);
                    }
                }
            }
        }
    }

    if !annexes.is_empty() {
        write_u8(&mut body, 0xA1);
        if annexes.len() > u32::MAX as usize {
            return Err(StorageError::InsufficientSpace {
                message: "annex list exceeding u32::MAX elements".to_owned(),
            });
        }
        write_u32(&mut body, annexes.len() as u32);
        for annex in annexes {
            crate::engine::validate_annex_key(&annex.key)?;
            write_text(&mut body, &annex.key)?;
            match &annex.bytes {
                Some(bytes) => {
                    write_u8(&mut body, 1);
                    write_bytes(&mut body, bytes)?;
                }
                None => write_u8(&mut body, 0),
            }
        }
    }

    frame_body(&body)
}

/// Decodes a log entry. The provider is used to find the YANG context of
/// each config change (by its fingerprint), needed to re-read the values.
///
/// # Errors
///
/// Order of the framing checks: (1) at least 10 bytes, otherwise `Corrupted`; (2)
/// header **version**, otherwise `UnknownFormat` (an entry from a future version is thus
/// recognized as such even if its checksum differs); (3) length `L`
/// consistent with the byte size (`6 + L + 4`), otherwise `Corrupted`; (4) **CRC-32**,
/// otherwise `Corrupted`; then the body. [`StorageError::Corrupted`] also for: unknown tag, non-UTF-8 text,
/// extra bytes, the header's `devices` list different from the one deduced from
/// the changes (sorted, without duplicates), `term` different from 0 (J1), `fingerprint_schema`
/// of a change different from the fingerprint of the context returned by the
/// provider. Other errors: [`StorageError::SchemaAbsent`], [`StorageError::Data`]. No length read is used to allocate
/// before being compared to the number of remaining bytes.
///
/// ```no_run
/// # use nos_store::format::{decode_entry, SchemasProvider};
/// # fn example(bytes: &[u8], schemas: &dyn SchemasProvider) -> Result<(), nos_store::errors::StorageError> {
/// let entry = decode_entry(bytes, schemas)?;
/// # let _ = entry;
/// # Ok(()) }
/// ```
pub fn decode_entry(bytes: &[u8], schemas: &dyn SchemasProvider) -> Result<LogEntry, StorageError> {
    decode_internal_entry(bytes, schemas, false).map(|(entry, _)| entry)
}

fn decode_internal_entry(
    bytes: &[u8],
    schemas: &dyn SchemasProvider,
    accepted_attachments: bool,
) -> Result<(LogEntry, Vec<RecordedAnnex>), StorageError> {
    let _ = decode_device_changes;
    let body = validate_framing(bytes, LOG_TABLE, "entree")?;
    let mut reader = Reader::new(body, LOG_TABLE, "entree".to_owned());

    let index = reader.read_u64()?;
    reader.key = index.to_string();
    let term = reader.read_u64()?;
    if term != 0 {
        return Err(reader.corrupted(format!("non-zero Raft term ({}) not allowed in J1", term)));
    }

    let author = reader.read_text()?.to_owned();
    let message = reader.read_text()?.to_owned();
    let timestamp = Timestamp(reader.read_u64()?);

    let n_device = reader.read_u32()? as usize;
    if n_device > reader.remaining() {
        return Err(reader.corrupted("number of devices above remaining bytes"));
    }
    let mut header_devices = Vec::with_capacity(n_device);
    for _ in 0..n_device {
        header_devices.push(reader.read_text()?.to_owned());
    }

    let n_child = reader.read_u32()? as usize;
    if n_child > reader.remaining() {
        return Err(reader.corrupted("number of changes above remaining bytes"));
    }
    let mut changes = Vec::with_capacity(n_child);
    for _ in 0..n_child {
        let tag = reader.read_u8()?;
        match tag {
            0x01 => {
                let dev_text = reader.read_text()?;
                let device =
                    DeviceId::new(dev_text).map_err(|e| reader.corrupted(e.to_string()))?;
                let len_block = reader.read_u32()? as usize;
                if len_block > reader.remaining() {
                    return Err(reader.corrupted("announced length above remaining bytes"));
                }
                let (base, fingerprint_schema, difference) =
                    reader.decode_config_block(schemas, len_block)?;
                changes.push(RecordedChange::Config {
                    device,
                    base,
                    fingerprint_schema,
                    difference,
                });
            }
            0x02 => {
                let dev_text = reader.read_text()?;
                let device =
                    DeviceId::new(dev_text).map_err(|e| reader.corrupted(e.to_string()))?;
                let record = reader.read_option(|l| Ok(l.read_borrowed_bytes()?.to_vec()))?;
                changes.push(RecordedChange::Record { device, record });
            }
            _ => return Err(reader.corrupted("unknown change tag")),
        }
    }

    let mut annexes = Vec::new();
    if reader.remaining() != 0 {
        if !accepted_attachments || reader.read_u8()? != 0xA1 {
            return Err(reader.corrupted("residual bytes at end of body"));
        }
        let count = reader.read_u32()? as usize;
        if count > reader.remaining() / 5 {
            return Err(reader.corrupted("number of annexes above remaining bytes"));
        }
        annexes.reserve(count);
        for _ in 0..count {
            let key = reader.read_text()?.to_owned();
            crate::engine::validate_annex_key(&key).map_err(|e| reader.corrupted(e.to_string()))?;
            let bytes = reader.read_option(|l| Ok(l.read_borrowed_bytes()?.to_vec()))?;
            annexes.push(RecordedAnnex { key, bytes });
        }
        if annexes.is_empty() {
            return Err(reader.corrupted("annex tag with an empty list"));
        }
    }
    if reader.remaining() != 0 {
        return Err(reader.corrupted("residual bytes at end of body"));
    }

    // Verification of the device list derived from the changes
    let mut deduced_devices: Vec<String> = changes
        .iter()
        .map(|c| c.device().as_str().to_owned())
        .collect();
    deduced_devices.sort_unstable();
    deduced_devices.dedup();

    if header_devices != deduced_devices {
        return Err(reader.corrupted("header device list inconsistent"));
    }

    Ok((
        LogEntry {
            index,
            term,
            commit: RecordedCommit {
                author,
                message,
                timestamp,
                changes,
            },
        },
        annexes,
    ))
}

/// Decodes only the changes of a given device from a framed log entry,
/// skipping the changes of other devices by their announced length.
///
/// If the device is not present in the entry, returns `Ok(None)`.
///
/// # Errors
///
/// Returns [`StorageError::Corrupted`] if the entry is corrupted or a length exceeds the
/// remaining bytes, [`StorageError::UnknownFormat`] if the version is incompatible, or [`StorageError::SchemaAbsent`] if
/// the schema required for the requested device is not provided.
pub(crate) fn decode_device_changes(
    bytes: &[u8],
    targeted_device: &DeviceId,
    schemas: &dyn SchemasProvider,
) -> Result<Option<Vec<RecordedChange>>, StorageError> {
    let body = validate_framing(bytes, LOG_TABLE, "entree")?;
    let mut reader = Reader::new(body, LOG_TABLE, "entree".to_owned());

    let index = reader.read_u64()?;
    reader.key = index.to_string();
    let term = reader.read_u64()?;
    if term != 0 {
        return Err(reader.corrupted(format!("non-zero Raft term ({}) not allowed in J1", term)));
    }

    let _author = reader.read_text()?;
    let _message = reader.read_text()?;
    let _timestamp = reader.read_u64()?;

    let n_device = reader.read_u32()? as usize;
    if n_device > reader.remaining() {
        return Err(reader.corrupted("number of devices above remaining bytes"));
    }
    for _ in 0..n_device {
        let _ = reader.read_text()?;
    }

    let n_child = reader.read_u32()? as usize;
    if n_child > reader.remaining() {
        return Err(reader.corrupted("number of changes above remaining bytes"));
    }

    let mut results = Vec::new();
    for _ in 0..n_child {
        let tag = reader.read_u8()?;
        match tag {
            0x01 => {
                let dev_text = reader.read_text()?;
                let device =
                    DeviceId::new(dev_text).map_err(|e| reader.corrupted(e.to_string()))?;
                let len_block = reader.read_u32()? as usize;
                if len_block > reader.remaining() {
                    return Err(reader.corrupted("announced length above remaining bytes"));
                }
                if &device == targeted_device {
                    let (base, fingerprint_schema, difference) =
                        reader.decode_config_block(schemas, len_block)?;
                    results.push(RecordedChange::Config {
                        device,
                        base,
                        fingerprint_schema,
                        difference,
                    });
                } else {
                    reader.pos += len_block;
                }
            }
            0x02 => {
                let dev_text = reader.read_text()?;
                let device =
                    DeviceId::new(dev_text).map_err(|e| reader.corrupted(e.to_string()))?;
                if &device == targeted_device {
                    let record = reader.read_option(|l| Ok(l.read_borrowed_bytes()?.to_vec()))?;
                    results.push(RecordedChange::Record { device, record });
                } else {
                    let opt = reader.read_u8()?;
                    match opt {
                        0 => {}
                        1 => {
                            let len = reader.read_u32()? as usize;
                            if len > reader.remaining() {
                                return Err(
                                    reader.corrupted("announced length above remaining bytes")
                                );
                            }
                            reader.pos += len;
                        }
                        _ => return Err(reader.corrupted("invalid option tag")),
                    }
                }
            }
            _ => return Err(reader.corrupted("unknown change tag")),
        }
    }

    if reader.remaining() != 0 {
        if reader.read_u8()? != 0xA1 {
            return Err(reader.corrupted("residual bytes at end of body"));
        }
        let n = reader.read_u32()? as usize;
        if n > reader.remaining() / 5 {
            return Err(reader.corrupted("number of annexes above remaining bytes"));
        }
        for _ in 0..n {
            let key = reader.read_text()?;
            crate::engine::validate_annex_key(key).map_err(|e| reader.corrupted(e.to_string()))?;
            reader.read_option(|l| l.read_borrowed_bytes().map(|_| ()))?;
        }
    }
    if reader.remaining() != 0 {
        return Err(reader.corrupted("residual bytes at end of body"));
    }

    if results.is_empty() {
        Ok(None)
    } else {
        Ok(Some(results))
    }
}

/// Reads the summary of a log entry (number, author, time, message, affected
/// devices) **without schema**: checks the framing and the checksum, reads
/// the entry header and stops before the changes. Used for `Store::log`.
///
/// # Errors
///
/// [`StorageError::Corrupted`], [`StorageError::UnknownFormat`].
///
/// ```no_run
/// # use nos_store::format::decode_summary;
/// # fn example(bytes: &[u8]) -> Result<(), nos_store::errors::StorageError> {
/// let summary = decode_summary(bytes)?;
/// println!("{} by {}", summary.number_value, summary.author);
/// # Ok(()) }
/// ```
pub fn decode_summary(bytes: &[u8]) -> Result<CommitSummary, StorageError> {
    decode_summary_with(bytes, true)
}

/// Like [`decode_summary`] but **without the checksum**: only the framing (version, announced
/// length) and the bounds-checked header are read, in time independent of the size of the changes.
/// For scans that filter many entries and only need the header of the ones they drop; whatever
/// is returned to a caller must still go through [`decode_summary`].
///
/// # Errors
///
/// [`StorageError::Corrupted`], [`StorageError::UnknownFormat`].
///
/// ```no_run
/// # use nos_store::format::decode_summary_unchecked;
/// # fn example(bytes: &[u8]) -> Result<(), nos_store::errors::StorageError> {
/// let summary = decode_summary_unchecked(bytes)?;
/// println!("{}", summary.number_value);
/// # Ok(()) }
/// ```
pub fn decode_summary_unchecked(bytes: &[u8]) -> Result<CommitSummary, StorageError> {
    decode_summary_with(bytes, false)
}

fn decode_summary_with(bytes: &[u8], check_crc: bool) -> Result<CommitSummary, StorageError> {
    let body = validate_framing_with(bytes, LOG_TABLE, "resume", check_crc)?;
    let mut reader = Reader::new(body, LOG_TABLE, "resume".to_owned());

    let index = reader.read_u64()?;
    reader.key = index.to_string();
    let term = reader.read_u64()?;
    if term != 0 {
        return Err(reader.corrupted(format!("non-zero Raft term ({}) not allowed in J1", term)));
    }

    let author = reader.read_text()?.to_owned();
    let message = reader.read_text()?.to_owned();
    let timestamp = Timestamp(reader.read_u64()?);

    let n_device = reader.read_u32()? as usize;
    if n_device > reader.remaining() {
        return Err(reader.corrupted("number of devices above remaining bytes"));
    }
    let mut devices = Vec::with_capacity(n_device);
    for _ in 0..n_device {
        let dev_text = reader.read_text()?;
        devices.push(DeviceId::new(dev_text).map_err(|e| reader.corrupted(e.to_string()))?);
    }

    Ok(CommitSummary {
        number_value: CommitNumber(index),
        author,
        timestamp,
        message,
        devices,
    })
}

/// Sets the `string` variant of the union leaves whose value was written with
/// [`FLAG_PINNED_STRING`] (the lexical reading chose another member of the union).
fn apply_pinned_strings(tree: &mut DataTree, pinned: &[(&str, &str)]) -> Result<(), StorageError> {
    for (route, text) in pinned {
        let path = DataPath::parse(route).map_err(StorageError::Data)?;
        tree.define_leaf(&path, DataValue::Chain((*text).to_owned()))
            .map_err(StorageError::Data)?;
    }
    Ok(())
}

/// Encodes a data tree (body only, without framing): list of nodes in
/// the order of `DataTree::browse`, each with its path and, for a leaf, its canonical
/// value (proposal §4.5). Same trees (in the sense of `==`), same bytes.
///
/// # Errors
///
/// [`StorageError::InsufficientSpace`] if the node count, a path or a value exceeds
/// `u32::MAX` (same size rule as [`encode_entry`]).
///
/// ```no_run
/// # use nos_data::tree::DataTree;
/// # use nos_store::format::encode_tree;
/// # fn example(tree: &DataTree) -> Result<(), nos_store::errors::StorageError> {
/// let bytes = encode_tree(tree)?;
/// # let _ = bytes;
/// # Ok(()) }
/// ```
pub fn encode_tree(tree: &DataTree) -> Result<Vec<u8>, StorageError> {
    let mut buf = Vec::with_capacity(tree.size().saturating_mul(48).saturating_add(4));
    write_u32(&mut buf, 0);
    let mut path = String::with_capacity(128);
    let mut counter = 0u64;
    for root in tree.roots() {
        encode_node_view(root, None, &mut path, &mut buf, &mut counter)?;
    }

    if counter > u32::MAX as u64 {
        return Err(StorageError::InsufficientSpace {
            message: "tree containing more than u32::MAX nodes".to_owned(),
        });
    }

    let bytes_count = (counter as u32).to_le_bytes();
    if let Some(slice) = buf.get_mut(0..4) {
        slice.copy_from_slice(&bytes_count);
    }
    Ok(buf)
}

/// Decodes a tree written by [`encode_tree`] in the context `schema`. Property:
/// `decode_tree(&encode_tree(&a), &schema)? == a` (semantic equality of `nos-data`, I6).
///
/// # Errors
///
/// [`StorageError::Corrupted`] (malformed bytes), [`StorageError::Data`] (path or value that
/// `schema` refuses).
///
/// ```no_run
/// # use std::sync::Arc;
/// # use nos_store::format::decode_tree;
/// # use nos_yang::context::YangContext;
/// # fn example(bytes: &[u8], schema: &Arc<YangContext>) -> Result<(), nos_store::errors::StorageError> {
/// let tree = decode_tree(bytes, schema)?;
/// # let _ = tree;
/// # Ok(()) }
/// ```
pub fn decode_tree(bytes: &[u8], schema: &Arc<YangContext>) -> Result<DataTree, StorageError> {
    let mut reader = Reader::new(bytes, "arbre", String::new());
    let count = reader.read_u32()? as usize;
    if count > reader.remaining() {
        return Err(reader.corrupted("number of nodes above remaining bytes"));
    }

    let mut tree = DataTree::new(Arc::clone(schema));
    tree.reserve(count.min(reader.remaining() / 8));
    let mut pinned = Vec::new();
    {
        let mut builder = tree.builder();
        for _ in 0..count {
            let route_txt = reader.read_text()?;
            let val_opt = reader.read_node_value(route_txt, &mut pinned)?;
            builder
                .insert(route_txt, val_opt)
                .map_err(StorageError::Data)?;
        }
    }
    apply_pinned_strings(&mut tree, &pinned)?;

    if reader.remaining() != 0 {
        return Err(reader.corrupted("residual bytes at end of tree"));
    }

    Ok(tree)
}

/// Encodes a config record (value of the
/// `configs` tables, and snapshots of `versions`):
/// framing `version u16 | length u32 | body | CRC-32 u32` where the body is `config version u64 | fingerprint (label text + 32 bytes) | tree (encode_tree)`.
///
/// # Errors
///
/// [`StorageError::InsufficientSpace`] if the body `L` (excluding the 10 framing bytes) exceeds
/// `u32::MAX` (`L = u32::MAX` accepted, `u32::MAX + 1` refused), like [`encode_entry`]. The same
/// bound applies to the snapshots of the `versions` table.
///
/// ```no_run
/// # use nos_data::tree::DataTree;
/// # use nos_store::format::encoder_config;
/// # use nos_store::engine::CommitNumber;
/// # use nos_yang::context::SchemaFingerprint;
/// # fn example(tree: &DataTree, fingerprint: SchemaFingerprint) -> Result<(), nos_store::errors::StorageError> {
/// let bytes = encoder_config(CommitNumber(3), fingerprint, tree)?;
/// # let _ = bytes;
/// # Ok(()) }
/// ```
pub fn encoder_config(
    version: CommitNumber,
    fingerprint: SchemaFingerprint,
    tree: &DataTree,
) -> Result<Vec<u8>, StorageError> {
    let mut body = Vec::new();
    write_u64(&mut body, version.0);
    write_text(&mut body, FINGERPRINT_LABEL)?;
    body.extend_from_slice(&fingerprint.bytes());

    let tree_bytes = encode_tree(tree)?;
    body.extend_from_slice(&tree_bytes);

    frame_body(&body)
}

/// Decodes a config record written by [`encoder_config`] in the context `schema`.
///
/// # Errors
///
/// [`StorageError::SchemaIncompatible`] if the read fingerprint is not that of `schema`;
/// [`StorageError::Corrupted`]; [`StorageError::UnknownFormat`]; [`StorageError::Data`].
///
/// ```no_run
/// # use std::sync::Arc;
/// # use nos_store::format::decoder_config;
/// # use nos_store::engine::DeviceId;
/// # use nos_yang::context::YangContext;
/// # fn example(bytes: &[u8], schema: &Arc<YangContext>) -> Result<(), nos_store::errors::StorageError> {
/// let config = decoder_config(&DeviceId::new("pe1")?, bytes, schema)?;
/// # let _ = config;
/// # Ok(()) }
/// ```
pub fn decoder_config(
    device: &DeviceId,
    bytes: &[u8],
    schema: &Arc<YangContext>,
) -> Result<ConfigStored, StorageError> {
    let body = validate_framing(bytes, TABLE_CONFIGS, device.as_str())?;
    let mut reader = Reader::new(body, TABLE_CONFIGS, device.as_str().to_owned());

    let version = CommitNumber(reader.read_u64()?);
    let label = reader.read_text()?;
    if label != FINGERPRINT_LABEL {
        return Err(reader.corrupted("unknown fingerprint label"));
    }

    if reader.remaining() < 32 {
        return Err(reader.corrupted("fingerprint truncated"));
    }
    let mut fp_bytes = [0u8; 32];
    fp_bytes.copy_from_slice(&reader.bytes[reader.pos..reader.pos + 32]);
    reader.pos += 32;
    let fingerprint_recorded = SchemaFingerprint::from_bytes(fp_bytes);

    if fingerprint_recorded != schema.fingerprint() {
        return Err(StorageError::SchemaIncompatible {
            device: device.clone(),
            stored: fingerprint_recorded,
            requested: schema.fingerprint(),
        });
    }

    let tree_bytes = &reader.bytes[reader.pos..];
    let tree = decode_tree(tree_bytes, schema)?;

    Ok(ConfigStored {
        tree,
        version,
        fingerprint_schema: fingerprint_recorded,
    })
}

/// Current state computed in memory by applying log entries: the
/// deterministic "state machine" that Raft will replay (invariant S1).
///
/// ```no_run
/// # use nos_store::format::{LogEntry, AppliedState, SchemasProvider};
/// # fn example(entries: &[LogEntry], schemas: &dyn SchemasProvider) -> Result<(), nos_store::errors::StorageError> {
/// let mut state = AppliedState::empty();
/// for entry in entries {
///     state.apply(entry, schemas)?;
/// }
/// println!("{} records", state.records().len());
/// # Ok(()) }
/// ```
#[derive(Debug, Clone, Default)]
pub struct AppliedState {
    configs: BTreeMap<DeviceId, ConfigStored>,
    records: BTreeMap<DeviceId, Vec<u8>>,
    annexes: BTreeMap<String, Vec<u8>>,
    last_index: u64,
}

impl AppliedState {
    /// Empty state (no commit applied).
    ///
    /// ```no_run
    /// # use nos_store::format::AppliedState;
    /// let state = AppliedState::empty();
    /// # let _ = state;
    /// ```
    pub fn empty() -> AppliedState {
        AppliedState::default()
    }

    /// Applies an entry. Rules (identical for writing a commit and for replay): the
    /// index must be the last index + 1; the changes apply in order; `Record` adds or
    /// removes the record (removing the record removes the config); `Config` requires a
    /// record, compares `base` with the current version, requires the same schema
    /// fingerprint as the current config, applies the difference with `nos_data::diff::apply` and gives
    /// the config the version `index`. Atomic: on error, the state is unchanged.
    ///
    /// # Errors
    ///
    /// [`StorageError::Corrupted`] (non-consecutive index, base that does not match: the log
    /// is inconsistent), [`StorageError::UnknownDevice`], [`StorageError::SchemaAbsent`],
    /// [`StorageError::SchemaIncompatible`], [`StorageError::Data`].
    ///
    /// ```no_run
    /// # use nos_store::format::{LogEntry, AppliedState, SchemasProvider};
    /// # fn example(state: &mut AppliedState, entry: &LogEntry, schemas: &dyn SchemasProvider) -> Result<(), nos_store::errors::StorageError> {
    /// state.apply(entry, schemas)?;
    /// # Ok(()) }
    /// ```
    pub fn apply(
        &mut self,
        entry: &LogEntry,
        schemas: &dyn SchemasProvider,
    ) -> Result<(), StorageError> {
        if entry.index != self.last_index + 1 {
            return Err(StorageError::Corrupted {
                table: LOG_TABLE.to_owned(),
                key: entry.index.to_string(),
                reason: format!(
                    "index {} unexpected (expected {})",
                    entry.index,
                    self.last_index + 1
                ),
            });
        }

        let mut configs = self.configs.clone();
        let mut records = self.records.clone();

        for cur_path in &entry.commit.changes {
            match cur_path {
                RecordedChange::Record { device, record } => match record {
                    Some(bytes) => {
                        records.insert(device.clone(), bytes.clone());
                    }
                    None => {
                        records.remove(device);
                        configs.remove(device);
                    }
                },
                RecordedChange::Config {
                    device,
                    base,
                    fingerprint_schema,
                    difference,
                } => {
                    if !records.contains_key(device) {
                        return Err(StorageError::UnknownDevice {
                            device: device.clone(),
                        });
                    }

                    let present = configs.get(device).map(|c| c.version);
                    if *base != present {
                        return Err(StorageError::BaseObsolete {
                            device: device.clone(),
                            expected_value: *base,
                            present,
                        });
                    }

                    let schema =
                        schemas
                            .schema(*fingerprint_schema)
                            .ok_or(StorageError::SchemaAbsent {
                                fingerprint: *fingerprint_schema,
                            })?;

                    if let Some(config) = configs.get_mut(device) {
                        if config.fingerprint_schema != *fingerprint_schema {
                            return Err(StorageError::SchemaIncompatible {
                                device: device.clone(),
                                stored: config.fingerprint_schema,
                                requested: *fingerprint_schema,
                            });
                        }
                        if !difference.is_empty() {
                            nos_data::diff::apply(&mut config.tree, difference)
                                .map_err(StorageError::Data)?;
                        }
                        config.version = CommitNumber(entry.index);
                    } else {
                        let mut tree = DataTree::new(schema);
                        if !difference.is_empty() {
                            nos_data::diff::apply(&mut tree, difference)
                                .map_err(StorageError::Data)?;
                        }
                        configs.insert(
                            device.clone(),
                            ConfigStored {
                                tree,
                                version: CommitNumber(entry.index),
                                fingerprint_schema: *fingerprint_schema,
                            },
                        );
                    }
                }
            }
        }

        self.configs = configs;
        self.records = records;
        self.last_index = entry.index;
        Ok(())
    }

    /// The current configs, per device.
    ///
    /// ```no_run
    /// # use nos_store::format::AppliedState;
    /// # fn example(state: &AppliedState) {
    /// for (id, config) in state.configs() {
    ///     println!("{id}: version {}", config.version);
    /// }
    /// # }
    /// ```
    pub fn configs(&self) -> &BTreeMap<DeviceId, ConfigStored> {
        &self.configs
    }

    /// The current records, per device.
    ///
    /// ```no_run
    /// # use nos_store::format::AppliedState;
    /// # fn example(state: &AppliedState) {
    /// println!("{} records", state.records().len());
    /// # }
    /// ```
    pub fn records(&self) -> &BTreeMap<DeviceId, Vec<u8>> {
        &self.records
    }

    /// Like [`AppliedState::apply`], plus the annexes of the entry: writes and
    /// removals apply in order, together with the device
    /// changes (atomic: on error, the state, annexes
    /// included, is unchanged). [`AppliedState::apply`] alone applies no annex.
    ///
    /// ```no_run
    /// # use nos_store::format::{RecordedAnnex, LogEntry, AppliedState, SchemasProvider};
    /// # fn example(state: &mut AppliedState, e: &LogEntry, a: &[RecordedAnnex], s: &dyn SchemasProvider) -> Result<(), nos_store::errors::StorageError> {
    /// state.apply_with_annexes(e, a, s)?;
    /// # Ok(()) }
    /// ```
    pub fn apply_with_annexes(
        &mut self,
        entry: &LogEntry,
        annexes: &[RecordedAnnex],
        schemas: &dyn SchemasProvider,
    ) -> Result<(), StorageError> {
        let mut next = self.clone();
        next.apply(entry, schemas)?;
        for annex in annexes {
            crate::engine::validate_annex_key(&annex.key).map_err(|e| StorageError::Corrupted {
                table: LOG_TABLE.to_owned(),
                key: entry.index.to_string(),
                reason: e.to_string(),
            })?;
            match &annex.bytes {
                Some(bytes) => {
                    next.annexes.insert(annex.key.clone(), bytes.clone());
                }
                None => {
                    next.annexes.remove(&annex.key);
                }
            }
        }
        *self = next;
        Ok(())
    }

    /// The current annexes, by key (empty until an entry with an annex has been applied).
    ///
    /// ```no_run
    /// # use nos_store::format::AppliedState;
    /// # fn example(state: &AppliedState) {
    /// let _n = state.annexes().len();
    /// # }
    /// ```
    pub fn annexes(&self) -> &BTreeMap<String, Vec<u8>> {
        &self.annexes
    }

    /// Index of the last applied commit (0 if none).
    ///
    /// ```no_run
    /// # use nos_store::format::AppliedState;
    /// # fn example(state: &AppliedState) {
    /// let _n = state.last_index();
    /// # }
    /// ```
    pub fn last_index(&self) -> u64 {
        self.last_index
    }
}

/// Like [`encode_entry`], plus the annexes of the commit.
///
/// Without annex (`annexes` empty), the result is **byte for byte** that of [`encode_entry`] (a J1
/// entry keeps its bytes). With annexes: a new end-of-body tag (the next free
/// one), the number of annexes, then for each one, in order, its key and its
/// bytes (removal encoded separately), before the checksum. A J1 program that
/// reads these bytes rejects them ([`StorageError::Corrupted`], residual bytes at the end of the body).
/// The list `devices` in the header does not count the annexes.
///
/// # Errors
///
/// Those of [`encode_entry`], plus [`StorageError::InvalidIdentifier`] (key refused by
/// `validate_annex_key`) and [`StorageError::InsufficientSpace`] (annex of more than `u32::MAX`
/// bytes).
///
/// ```no_run
/// # use nos_store::format::{encode_entry_with_annexes, RecordedAnnex, LogEntry};
/// # fn example(e: &LogEntry, a: &[RecordedAnnex]) -> Result<(), nos_store::errors::StorageError> {
/// let bytes = encode_entry_with_annexes(e, a)?;
/// # let _ = bytes;
/// # Ok(()) }
/// ```
pub fn encode_entry_with_annexes(
    entry: &LogEntry,
    annexes: &[RecordedAnnex],
) -> Result<Vec<u8>, StorageError> {
    encode_internal_entry(entry, annexes)
}

/// Like [`decode_entry`], plus the annexes. Also reads a J1 entry (empty annex list).
/// [`decode_entry`] **refuses** (`Corrupted`) an entry that carries annexes: every log reader
/// of this crate (`detail_commit`, `log`, `read_version`...) must go through this function,
/// otherwise a commit with an annex would become unreadable.
///
/// # Errors
///
/// Those of [`decode_entry`]; [`StorageError::Corrupted`] for a truncated annex,
/// a refused key or an unknown tag.
///
/// ```no_run
/// # use nos_store::format::{decode_entry_with_annexes, SchemasProvider};
/// # fn example(bytes: &[u8], schemas: &dyn SchemasProvider) -> Result<(), nos_store::errors::StorageError> {
/// let (entry, annexes) = decode_entry_with_annexes(bytes, schemas)?;
/// # let _ = (entry, annexes);
/// # Ok(()) }
/// ```
pub fn decode_entry_with_annexes(
    bytes: &[u8],
    schemas: &dyn SchemasProvider,
) -> Result<(LogEntry, Vec<RecordedAnnex>), StorageError> {
    decode_internal_entry(bytes, schemas, true)
}

impl Store {
    /// Annexes written by commit `number_value`, in commit order (`None` if
    /// that commit does not exist; empty list if the commit
    /// has no annex). Annexes do not appear in `detail_commit` (see [`RecordedAnnex`]).
    ///
    /// # Errors
    ///
    /// Those of [`decode_entry_with_annexes`].
    ///
    /// ```no_run
    /// # use nos_store::format::SchemasProvider;
    /// # use nos_store::engine::{Store, CommitNumber};
    /// # fn example(m: &Store, schemas: &dyn SchemasProvider) -> Result<(), nos_store::errors::StorageError> {
    /// let annexes = m.commit_annexes(CommitNumber(3), schemas)?;
    /// # let _ = annexes;
    /// # Ok(()) }
    /// ```
    pub fn commit_annexes(
        &self,
        number_value: CommitNumber,
        schemas: &dyn SchemasProvider,
    ) -> Result<Option<Vec<RecordedAnnex>>, StorageError> {
        self.reading()?.commit_annexes(number_value, schemas)
    }
}

impl crate::engine::Snapshot<'_> {
    /// Like [`Store::commit_annexes`], on the frozen state.
    ///
    /// ```no_run
    /// # use nos_store::format::SchemasProvider;
    /// # use nos_store::engine::{Snapshot, CommitNumber};
    /// # fn example(view: &Snapshot<'_>, schemas: &dyn SchemasProvider) -> Result<(), nos_store::errors::StorageError> {
    /// let annexes = view.commit_annexes(CommitNumber(3), schemas)?;
    /// # let _ = annexes;
    /// # Ok(()) }
    /// ```
    pub fn commit_annexes(
        &self,
        number_value: CommitNumber,
        schemas: &dyn SchemasProvider,
    ) -> Result<Option<Vec<RecordedAnnex>>, StorageError> {
        if number_value.0 == 0 {
            return Ok(None);
        }
        let view = self;
        let table = view
            .transaction_read()
            .open_table(crate::engine::LOG_TABLE)
            .map_err(|e| StorageError::Corrupted {
                table: LOG_TABLE.to_owned(),
                key: number_value.to_string(),
                reason: e.to_string(),
            })?;
        let Some(value) = table
            .get(number_value.0)
            .map_err(|e| StorageError::Corrupted {
                table: LOG_TABLE.to_owned(),
                key: number_value.to_string(),
                reason: e.to_string(),
            })?
        else {
            return Ok(None);
        };
        let (entry, annexes) = decode_entry_with_annexes(value.value(), schemas)?;
        if entry.index != number_value.0 {
            return Err(StorageError::Corrupted {
                table: LOG_TABLE.to_owned(),
                key: number_value.to_string(),
                reason: format!("entry index {} inconsistent", entry.index),
            });
        }
        Ok(Some(annexes))
    }
}

impl Store {
    /// Checks invariant **S1**: replays the whole log from an empty
    /// state ([`AppliedState`]) and compares the result with the stored state
    /// (tables `configs`, `records`, `versions`, `meta`). Read-only; works on a snapshot;
    /// also serves as the basis for the rebuild by Raft (J8).
    ///
    /// # Errors
    ///
    /// [`StorageError::Corrupted`] at the first discrepancy (the table and the key are in the error),
    /// [`StorageError::SchemaAbsent`] if `schemas` does not know a fingerprint of the log,
    /// as well as the decoding errors of [`decode_entry`].
    ///
    /// ```no_run
    /// # use nos_store::format::SchemasProvider;
    /// # use nos_store::engine::Store;
    /// # fn example(store: &Store, schemas: &dyn SchemasProvider) -> Result<(), nos_store::errors::StorageError> {
    /// store.rebuild_from_log(schemas)?;
    /// # Ok(()) }
    /// ```
    pub fn rebuild_from_log(&self, schemas: &dyn SchemasProvider) -> Result<(), StorageError> {
        self.rebuild_from_internal_log(schemas)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // exigence: BRIEF-TECH-8
    #[test]
    fn test_integers_and_lengths_at_bounds() {
        let mut buf = Vec::new();
        write_u8(&mut buf, 0);
        write_u8(&mut buf, 1);
        write_u8(&mut buf, u8::MAX);

        write_u16(&mut buf, 0);
        write_u16(&mut buf, 1);
        write_u16(&mut buf, u16::MAX);

        write_u32(&mut buf, 0);
        write_u32(&mut buf, 1);
        write_u32(&mut buf, u32::MAX);

        write_u64(&mut buf, 0);
        write_u64(&mut buf, 1);
        write_u64(&mut buf, u64::MAX);

        let mut reader = Reader::new(&buf, "test", "bornes".to_owned());
        assert_eq!(reader.read_u8().unwrap(), 0);
        assert_eq!(reader.read_u8().unwrap(), 1);
        assert_eq!(reader.read_u8().unwrap(), u8::MAX);

        assert_eq!(reader.read_u16().unwrap(), 0);
        assert_eq!(reader.read_u16().unwrap(), 1);
        assert_eq!(reader.read_u16().unwrap(), u16::MAX);

        assert_eq!(reader.read_u32().unwrap(), 0);
        assert_eq!(reader.read_u32().unwrap(), 1);
        assert_eq!(reader.read_u32().unwrap(), u32::MAX);

        assert_eq!(reader.read_u64().unwrap(), 0);
        assert_eq!(reader.read_u64().unwrap(), 1);
        assert_eq!(reader.read_u64().unwrap(), u64::MAX);
        assert_eq!(reader.remaining(), 0);
    }

    // exigence: BRIEF-TECH-8
    #[test]
    fn test_decoding_length_too_big_without_allocation() {
        let mut bytes = Vec::new();
        // Declares u32::MAX bytes but supplies only 4 bytes
        bytes.extend_from_slice(&u32::MAX.to_le_bytes());
        bytes.extend_from_slice(&[1, 2, 3, 4]);

        let mut reader = Reader::new(&bytes, "test", "grand".to_owned());
        let err = reader.read_borrowed_bytes().unwrap_err();
        assert!(matches!(err, StorageError::Corrupted { .. }));
    }

    // exigence: BRIEF-TECH-8
    #[test]
    fn test_key_sort_order_encoding_deterministic() {
        let e1 = LogEntry {
            index: 1,
            term: 0,
            commit: RecordedCommit {
                author: "alice".to_owned(),
                message: "msg".to_owned(),
                timestamp: Timestamp(100),
                changes: vec![
                    RecordedChange::Record {
                        device: DeviceId::new("r2").unwrap(),
                        record: Some(vec![2]),
                    },
                    RecordedChange::Record {
                        device: DeviceId::new("r1").unwrap(),
                        record: Some(vec![1]),
                    },
                ],
            },
        };

        let bytes = encode_entry(&e1).unwrap();
        let summary = decode_summary(&bytes).unwrap();
        // The header must have its devices sorted: r1 then r2
        assert_eq!(
            summary.devices,
            vec![DeviceId::new("r1").unwrap(), DeviceId::new("r2").unwrap()]
        );
    }

    // exigence: BRIEF-TECH-8
    #[test]
    fn test_crc32_values_known() {
        assert_eq!(checksum_control(b"123456789"), 0xCBF4_3926);
        assert_eq!(checksum_control(b"a"), 0xE8B7_BE43);
        assert_eq!(checksum_control(b""), 0);
    }

    // exigence: BRIEF-TECH-8
    #[test]
    fn test_option_and_positions_encoding() {
        let mut buf = Vec::new();
        let pos1 = Position::First;
        let pos2 = Position::Last;
        let pos3 = Position::Before(Predicate::DataValue("v".to_owned()));
        let pos4 = Position::After(Predicate::Keys(vec![("k".to_owned(), "1".to_owned())]));

        write_position(&mut buf, &pos1).unwrap();
        write_position(&mut buf, &pos2).unwrap();
        write_position(&mut buf, &pos3).unwrap();
        write_position(&mut buf, &pos4).unwrap();

        let mut reader = Reader::new(&buf, "test", "pos".to_owned());
        assert_eq!(reader.read_position().unwrap(), pos1);
        assert_eq!(reader.read_position().unwrap(), pos2);
        assert_eq!(reader.read_position().unwrap(), pos3);
        assert_eq!(reader.read_position().unwrap(), pos4);
        assert_eq!(reader.remaining(), 0);
    }

    // exigence: BRIEF-TECH-8
    #[test]
    fn test_tree_and_config_encoding_decoding_and_corruptions() {
        use nos_yang::context::{ContextBuilder, FormatSource};
        let yang = r#"module test-mod {
            yang-version 1.1;
            namespace "urn:test:mod";
            prefix tm;
            container c {
                presence "oui";
                leaf h { type string; }
            }
        }"#;
        let c = ContextBuilder::new()
            .add_module_text(yang, FormatSource::Yang)
            .unwrap()
            .compile()
            .unwrap();
        let ctx = Arc::new(c);

        let mut tree = DataTree::new(ctx.clone());
        let path_c = DataPath::parse("/test-mod:c").unwrap();
        tree.create(&path_c).unwrap();
        let path_h = DataPath::parse("/test-mod:c/h").unwrap();
        tree.define_text(&path_h, "value").unwrap();

        let bytes = encode_tree(&tree).unwrap();
        let dec = decode_tree(&bytes, &ctx).unwrap();
        assert_eq!(tree, dec);

        let eq = DeviceId::new("r1").unwrap();
        let bytes_cfg = encoder_config(CommitNumber(42), ctx.fingerprint(), &tree).unwrap();
        let cfg = decoder_config(&eq, &bytes_cfg, &ctx).unwrap();
        assert_eq!(cfg.version, CommitNumber(42));
        assert_eq!(cfg.tree, tree);
        assert_eq!(cfg.fingerprint_schema, ctx.fingerprint());

        // Error if truncated
        assert!(decoder_config(&eq, &bytes_cfg[..5], &ctx).is_err());

        // Error if CRC corrupted
        let mut bad = bytes_cfg.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0xFF;
        assert!(decoder_config(&eq, &bad, &ctx).is_err());

        // Error if unknown version
        let mut bad_version = bytes_cfg.clone();
        bad_version[0] = 99;
        bad_version[1] = 0;
        let err = decoder_config(&eq, &bad_version, &ctx).unwrap_err();
        assert!(matches!(
            err,
            StorageError::UnknownFormat {
                found_entry: 99,
                expected_value: VERSION_FORMAT
            }
        ));
    }

    // exigence: BRIEF-TECH-8
    #[test]
    fn test_entry_record_and_applied_state() {
        let eq = DeviceId::new("r1").unwrap();
        let e = LogEntry {
            index: 1,
            term: 0,
            commit: RecordedCommit {
                author: "alice".to_owned(),
                message: "record r1".to_owned(),
                timestamp: Timestamp(100),
                changes: vec![RecordedChange::Record {
                    device: eq.clone(),
                    record: Some(b"record".to_vec()),
                }],
            },
        };
        let bytes = encode_entry(&e).unwrap();
        let summary = decode_summary(&bytes).unwrap();
        assert_eq!(summary.number_value, CommitNumber(1));
        assert_eq!(summary.devices, vec![eq.clone()]);

        struct EmptyProvider;
        impl SchemasProvider for EmptyProvider {
            fn schema(&self, _fingerprint: SchemaFingerprint) -> Option<Arc<YangContext>> {
                None
            }
        }

        let e_read = decode_entry(&bytes, &EmptyProvider).unwrap();
        assert_eq!(e_read.index, 1);

        let mut state = AppliedState::empty();
        state.apply(&e_read, &EmptyProvider).unwrap();
        assert_eq!(state.last_index(), 1);
        assert_eq!(state.records().get(&eq).unwrap(), b"record");

        // Record removal
        let e2 = LogEntry {
            index: 2,
            term: 0,
            commit: RecordedCommit {
                author: "bob".to_owned(),
                message: "remove r1".to_owned(),
                timestamp: Timestamp(200),
                changes: vec![RecordedChange::Record {
                    device: eq.clone(),
                    record: None,
                }],
            },
        };
        state.apply(&e2, &EmptyProvider).unwrap();
        assert_eq!(state.last_index(), 2);
        assert!(state.records().is_empty());
    }

    // exigence: BRIEF-TECH-8
    #[test]
    fn test_field_bytes_lengths_0_and_1() {
        let mut buf = Vec::new();
        write_bytes(&mut buf, b"").unwrap();
        write_bytes(&mut buf, b"a").unwrap();

        let mut reader = Reader::new(&buf, "test", "octets".to_owned());
        let o0 = reader.read_borrowed_bytes().unwrap();
        assert_eq!(o0, b"");
        let o1 = reader.read_borrowed_bytes().unwrap();
        assert_eq!(o1, b"a");
        assert_eq!(reader.remaining(), 0);
    }

    // exigence: BRIEF-TECH-8
    #[test]
    fn test_two_orders_insertion_same_bytes() {
        use nos_yang::context::{ContextBuilder, FormatSource};
        let yang = r#"module test-ordre {
            yang-version 1.1;
            namespace "urn:test:ordre";
            prefix to;
            container root {
                presence "root";
                leaf a { type string; }
                leaf b { type string; }
            }
        }"#;
        let ctx = Arc::new(
            ContextBuilder::new()
                .add_module_text(yang, FormatSource::Yang)
                .unwrap()
                .compile()
                .unwrap(),
        );

        let mut a1 = DataTree::new(ctx.clone());
        let p_root = DataPath::parse("/test-ordre:root").unwrap();
        let p_a = DataPath::parse("/test-ordre:root/a").unwrap();
        let p_b = DataPath::parse("/test-ordre:root/b").unwrap();

        a1.create(&p_root).unwrap();
        a1.define_text(&p_b, "val_b").unwrap();
        a1.define_text(&p_a, "val_a").unwrap();

        let mut a2 = DataTree::new(ctx.clone());
        a2.create(&p_root).unwrap();
        a2.define_text(&p_a, "val_a").unwrap();
        a2.define_text(&p_b, "val_b").unwrap();

        let octets1 = encode_tree(&a1).unwrap();
        let octets2 = encode_tree(&a2).unwrap();
        assert_eq!(octets1, octets2);
    }

    #[test]
    fn test_summary_unchecked_skips_only_the_checksum() {
        let entry = LogEntry {
            index: 7,
            term: 0,
            commit: RecordedCommit {
                author: "alice".to_owned(),
                message: "msg".to_owned(),
                timestamp: Timestamp(100),
                changes: vec![RecordedChange::Record {
                    device: DeviceId::new("r1").unwrap(),
                    record: Some(vec![1]),
                }],
            },
        };
        let mut bytes = encode_entry(&entry).unwrap();
        assert_eq!(
            decode_summary_unchecked(&bytes).unwrap(),
            decode_summary(&bytes).unwrap()
        );
        // A flipped checksum is refused by the full decoding only.
        let last = bytes.len() - 1;
        bytes[last] ^= 0xFF;
        assert!(decode_summary(&bytes).is_err());
        assert_eq!(decode_summary_unchecked(&bytes).unwrap().number_value.0, 7);
        // The framing is still checked.
        bytes.truncate(bytes.len() - 1);
        assert!(decode_summary_unchecked(&bytes).is_err());
    }

    // exigence: BRIEF-TECH-8
    #[test]
    fn test_decoding_device_id_invalid_gives_corrupted() {
        let mut body = Vec::new();
        write_u64(&mut body, 1);
        write_u64(&mut body, 0);
        write_text(&mut body, "alice").unwrap();
        write_text(&mut body, "msg").unwrap();
        write_u64(&mut body, 100);
        write_u32(&mut body, 1);
        write_text(&mut body, "bad/id").unwrap();

        let mut frames = Vec::new();
        write_u16(&mut frames, VERSION_FORMAT);
        write_u32(&mut frames, body.len() as u32);
        frames.extend_from_slice(&body);
        let crc = checksum_control(&frames);
        write_u32(&mut frames, crc);

        let err = decode_summary(&frames).unwrap_err();
        assert!(matches!(err, StorageError::Corrupted { .. }));
    }

    // exigence: BRIEF-TECH-8
    #[test]
    fn test_decode_device_changes_two_different_schemas() {
        use nos_yang::context::{ContextBuilder, FormatSource};

        // Schema 1 for device eq1
        let yang1 = r#"module test-mod1 {
            yang-version 1.1;
            namespace "urn:test:mod1";
            prefix m1;
            container cont1 {
                presence "c1";
                leaf desc { type string; }
            }
        }"#;
        let ctx1 = Arc::new(
            ContextBuilder::new()
                .add_module_text(yang1, FormatSource::Yang)
                .unwrap()
                .compile()
                .unwrap(),
        );

        // Schema 2 for device eq2 (incompatible and different from schema 1)
        let yang2 = r#"module test-mod2 {
            yang-version 1.1;
            namespace "urn:test:mod2";
            prefix m2;
            container cont2 {
                presence "c2";
                leaf info { type string; }
            }
        }"#;
        let ctx2 = Arc::new(
            ContextBuilder::new()
                .add_module_text(yang2, FormatSource::Yang)
                .unwrap()
                .compile()
                .unwrap(),
        );

        assert_ne!(ctx1.fingerprint(), ctx2.fingerprint());

        // Provider that knows only one given schema
        struct OnlyProvider(Arc<YangContext>);
        impl SchemasProvider for OnlyProvider {
            fn schema(&self, fingerprint: SchemaFingerprint) -> Option<Arc<YangContext>> {
                if self.0.fingerprint() == fingerprint {
                    Some(Arc::clone(&self.0))
                } else {
                    None
                }
            }
        }

        let f1 = OnlyProvider(Arc::clone(&ctx1));
        let f2 = OnlyProvider(Arc::clone(&ctx2));

        let eq1 = DeviceId::new("eq1").unwrap();
        let eq2 = DeviceId::new("eq2").unwrap();
        let eq3 = DeviceId::new("eq3").unwrap();

        let mut a1_before = DataTree::new(Arc::clone(&ctx1));
        let mut a1_after = DataTree::new(Arc::clone(&ctx1));
        let p1_cont = DataPath::parse("/test-mod1:cont1").unwrap();
        let p1_desc = DataPath::parse("/test-mod1:cont1/desc").unwrap();
        a1_before.create(&p1_cont).unwrap();
        a1_after.create(&p1_cont).unwrap();
        a1_after.define_text(&p1_desc, "valeur1").unwrap();
        let diff1 = nos_data::diff::diff(&a1_before, &a1_after).unwrap();

        let mut a2_before = DataTree::new(Arc::clone(&ctx2));
        let mut a2_after = DataTree::new(Arc::clone(&ctx2));
        let p2_cont = DataPath::parse("/test-mod2:cont2").unwrap();
        let p2_info = DataPath::parse("/test-mod2:cont2/info").unwrap();
        a2_before.create(&p2_cont).unwrap();
        a2_after.create(&p2_cont).unwrap();
        a2_after.define_text(&p2_info, "valeur2").unwrap();
        let diff2 = nos_data::diff::diff(&a2_before, &a2_after).unwrap();

        let entry = LogEntry {
            index: 1,
            term: 0,
            commit: RecordedCommit {
                author: "bob".to_owned(),
                message: "multi-schemas".to_owned(),
                timestamp: Timestamp(42),
                changes: vec![
                    RecordedChange::Config {
                        device: eq1.clone(),
                        base: None,
                        fingerprint_schema: ctx1.fingerprint(),
                        difference: diff1.clone(),
                    },
                    RecordedChange::Config {
                        device: eq2.clone(),
                        base: None,
                        fingerprint_schema: ctx2.fingerprint(),
                        difference: diff2.clone(),
                    },
                ],
            },
        };

        let bytes = encode_entry(&entry).unwrap();

        // Decoding of eq1 with only provider f1 (which ignores ctx2)
        let child_device1 = decode_device_changes(&bytes, &eq1, &f1)
            .unwrap()
            .expect("changes of eq1");
        assert_eq!(child_device1.len(), 1);
        match &child_device1[0] {
            RecordedChange::Config {
                device, difference, ..
            } => {
                assert_eq!(device, &eq1);
                assert_eq!(difference, &diff1);
            }
            _ => panic!("expected Config"),
        }

        // Decoding of eq2 with only provider f2 (which ignores ctx1)
        let child_device2 = decode_device_changes(&bytes, &eq2, &f2)
            .unwrap()
            .expect("changes of eq2");
        assert_eq!(child_device2.len(), 1);
        match &child_device2[0] {
            RecordedChange::Config {
                device, difference, ..
            } => {
                assert_eq!(device, &eq2);
                assert_eq!(difference, &diff2);
            }
            _ => panic!("expected Config"),
        }

        // Decoding of eq3 (not present in the entry)
        let child_device3 = decode_device_changes(&bytes, &eq3, &f1).unwrap();
        assert!(child_device3.is_none());
    }

    // exigence: BRIEF-TECH-8
    #[test]
    fn test_decode_device_changes_length_corrupted() {
        use nos_yang::context::{ContextBuilder, FormatSource};
        let yang = r#"module test-len {
            yang-version 1.1;
            namespace "urn:test:len";
            prefix tl;
            container c { leaf v { type string; } }
        }"#;
        let ctx = Arc::new(
            ContextBuilder::new()
                .add_module_text(yang, FormatSource::Yang)
                .unwrap()
                .compile()
                .unwrap(),
        );
        let eq = DeviceId::new("eq1").unwrap();
        let diff = Difference::empty(Arc::clone(&ctx));
        let entry = LogEntry {
            index: 1,
            term: 0,
            commit: RecordedCommit {
                author: "bob".to_owned(),
                message: "msg".to_owned(),
                timestamp: Timestamp(1),
                changes: vec![RecordedChange::Config {
                    device: eq.clone(),
                    base: None,
                    fingerprint_schema: ctx.fingerprint(),
                    difference: diff,
                }],
            },
        };
        let mut bytes = encode_entry(&entry).unwrap();
        // The first change is at the offset where tag 0x01 is located, eq "eq1", then len_bloc (u32)
        let tag_pos = bytes
            .windows(4)
            .position(|w| w == b"\x01\x03\x00\x00")
            .unwrap();
        let len_pos = tag_pos + 1 + 4 + 3; // tag (1) + u32 len (4) + "eq1" (3)
        bytes[len_pos..len_pos + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        let n = bytes.len();
        let crc = checksum_control(&bytes[..n - 4]);
        bytes[n - 4..].copy_from_slice(&crc.to_le_bytes());

        let err = decode_device_changes(&bytes, &eq, &ctx).unwrap_err();
        assert!(matches!(err, StorageError::Corrupted { .. }));
    }

    fn decode_reference_tree(
        bytes: &[u8],
        schema: &Arc<YangContext>,
    ) -> Result<DataTree, StorageError> {
        let mut reader = Reader::new(bytes, "arbre", String::new());
        let count = reader.read_u32()? as usize;
        if count > reader.remaining() {
            return Err(reader.corrupted("number of nodes above remaining bytes"));
        }
        let mut tree = DataTree::new(Arc::clone(schema));
        for _ in 0..count {
            let route_txt = reader.read_text()?;
            let path = DataPath::parse(route_txt).map_err(StorageError::Data)?;
            let val_opt = reader.read_option(|l| l.read_text())?;
            if let Some(val_txt) = val_opt {
                tree.define_text(&path, val_txt)
                    .map_err(StorageError::Data)?;
            } else {
                tree.create(&path).map_err(StorageError::Data)?;
            }
        }
        if reader.remaining() != 0 {
            return Err(reader.corrupted("residual bytes at end of tree"));
        }
        Ok(tree)
    }

    fn same_storage_errors(a: &StorageError, b: &StorageError) -> bool {
        match (a, b) {
            (
                StorageError::Corrupted {
                    table: ta,
                    key: ca,
                    reason: ra,
                },
                StorageError::Corrupted {
                    table: tb,
                    key: cb,
                    reason: rb,
                },
            ) => ta == tb && ca == cb && ra == rb,
            (StorageError::Data(dx), StorageError::Data(db)) => dx == db,
            _ => false,
        }
    }

    // exigence: BRIEF-TECH-8
    #[test]
    fn test_decode_tree_bytes_corrupted_error_equivalence() {
        use nos_data::errors::DataError;
        use nos_yang::context::{ContextBuilder, FormatSource};

        let yang = r#"module test-corrupt {
            yang-version 1.1;
            namespace "urn:test:corrupt";
            prefix tc;
            container racine {
                presence "racine";
                leaf mtu {
                    type uint16 { range "68..9216"; }
                }
                leaf nom { type string; }
            }
        }"#;
        let ctx = Arc::new(
            ContextBuilder::new()
                .add_module_text(yang, FormatSource::Yang)
                .unwrap()
                .compile()
                .unwrap(),
        );

        let build_node = |path: &str, opt_tag: u8, value: Option<&str>| -> Vec<u8> {
            let mut buf = Vec::new();
            write_u32(&mut buf, 1);
            write_text(&mut buf, path).unwrap();
            write_u8(&mut buf, opt_tag);
            if let Some(v) = value {
                write_text(&mut buf, v).unwrap();
            }
            buf
        };

        // 1. Wrong type (non-numeric string on uint16, and absent value on a non-empty leaf)
        let false_type_bytes = build_node("/test-corrupt:racine/mtu", 1, Some("not-an-int"));
        let err_current = decode_tree(&false_type_bytes, &ctx).unwrap_err();
        let err_ref = decode_reference_tree(&false_type_bytes, &ctx).unwrap_err();
        assert!(same_storage_errors(&err_current, &err_ref));
        assert!(matches!(
            err_current,
            StorageError::Data(DataError::InvalidValue { .. })
        ));

        let false_kind_bytes = build_node("/test-corrupt:racine/nom", 0, None);
        let err_current = decode_tree(&false_kind_bytes, &ctx).unwrap_err();
        let err_ref = decode_reference_tree(&false_kind_bytes, &ctx).unwrap_err();
        assert!(same_storage_errors(&err_current, &err_ref));
        assert!(matches!(
            err_current,
            StorageError::Data(DataError::IncompatibleKind { .. })
        ));

        // 2. Value out of range (50 < 68 and 9999 > 9216)
        for hors_plage in ["50", "9999", "99999"] {
            let bytes = build_node("/test-corrupt:racine/mtu", 1, Some(hors_plage));
            let err_current = decode_tree(&bytes, &ctx).unwrap_err();
            let err_ref = decode_reference_tree(&bytes, &ctx).unwrap_err();
            assert!(same_storage_errors(&err_current, &err_ref));
            assert!(matches!(
                err_current,
                StorageError::Data(DataError::InvalidValue { .. })
            ));
        }

        // 3. Unknown path
        for unknown in ["/test-corrupt:racine/inconnu", "/inconnu:racine"] {
            let bytes = build_node(unknown, 1, Some("x"));
            let err_current = decode_tree(&bytes, &ctx).unwrap_err();
            let err_ref = decode_reference_tree(&bytes, &ctx).unwrap_err();
            assert!(same_storage_errors(&err_current, &err_ref));
            assert!(matches!(
                err_current,
                StorageError::Data(DataError::UnknownPath { .. })
            ));
        }

        // 4. Invalid option flag (tag != 0 and != 1)
        for tag_invalide in [2u8, 0xFFu8] {
            let bytes = build_node("/test-corrupt:racine/nom", tag_invalide, None);
            let err_current = decode_tree(&bytes, &ctx).unwrap_err();
            let err_ref = decode_reference_tree(&bytes, &ctx).unwrap_err();
            assert!(same_storage_errors(&err_current, &err_ref));
            assert!(matches!(err_current, StorageError::Corrupted { .. }));
        }

        // 5. Node count too large (announces u32::MAX or 100 with only a few bytes)
        for nb_trop_grand in [100u32, u32::MAX] {
            let mut bytes = Vec::new();
            write_u32(&mut bytes, nb_trop_grand);
            bytes.extend_from_slice(&[0x01, 0x02, 0x03, 0x04]);
            let err_current = decode_tree(&bytes, &ctx).unwrap_err();
            let err_ref = decode_reference_tree(&bytes, &ctx).unwrap_err();
            assert!(same_storage_errors(&err_current, &err_ref));
            assert!(matches!(err_current, StorageError::Corrupted { .. }));
        }
    }

    // exigence: BRIEF-TECH-8
    #[test]
    fn test_checksum_lengths_0_to_33_against_byte_by_byte() {
        fn checksum_control_byte_by_byte(bytes: &[u8]) -> u32 {
            let mut crc = 0xFFFF_FFFFu32;
            for &b in bytes {
                crc ^= u32::from(b);
                for _ in 0..8 {
                    if crc & 1 != 0 {
                        crc = 0xEDB8_8320 ^ (crc >> 1);
                    } else {
                        crc >>= 1;
                    }
                }
            }
            crc ^ 0xFFFF_FFFF
        }

        let mut data = [0u8; 33];
        for (i, b) in data.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(73).wrapping_add(19);
        }

        for len in 0..=33 {
            let slice = &data[..len];
            assert_eq!(
                checksum_control(slice),
                checksum_control_byte_by_byte(slice),
                "CRC-32 mismatch for length {len}"
            );
        }
    }

    // exigence: BRIEF-TECH-8
    #[test]
    fn test_encode_tree_and_sub_tree_multiple_modules_augment_fixed_bytes() {
        use nos_yang::context::{ContextBuilder, FormatSource};

        let yang_base = r#"module mod-base {
            yang-version 1.1;
            namespace "urn:test:base";
            prefix mb;
            container reseau {
                list interface {
                    key "nom";
                    leaf nom { type string; }
                    leaf mtu { type uint16; }
                }
            }
        }"#;

        let yang_aug = r#"module mod-aug {
            yang-version 1.1;
            namespace "urn:test:aug";
            prefix ma;
            import mod-base { prefix mb; }
            augment "/mb:reseau/mb:interface" {
                container qos {
                    presence "qos";
                    leaf profil { type string; }
                    leaf debit { type uint32; }
                }
                leaf etiquette { type string; }
            }
        }"#;

        let ctx = Arc::new(
            ContextBuilder::new()
                .add_module_text(yang_base, FormatSource::Yang)
                .unwrap()
                .add_module_text(yang_aug, FormatSource::Yang)
                .unwrap()
                .compile()
                .unwrap(),
        );

        let mut tree = DataTree::new(Arc::clone(&ctx));
        tree.define_text(
            &DataPath::parse("/mod-base:reseau/interface[nom='eth0']/mtu").unwrap(),
            "1500",
        )
        .unwrap();
        tree.define_text(
            &DataPath::parse("/mod-base:reseau/interface[nom='eth0']/mod-aug:qos/profil").unwrap(),
            "or",
        )
        .unwrap();
        tree.define_text(
            &DataPath::parse("/mod-base:reseau/interface[nom='eth0']/mod-aug:qos/debit").unwrap(),
            "1000",
        )
        .unwrap();
        tree.define_text(
            &DataPath::parse("/mod-base:reseau/interface[nom='eth0']/mod-aug:etiquette").unwrap(),
            "wan",
        )
        .unwrap();

        let encode_expected = |lines: &[(&str, Option<&str>)]| -> Vec<u8> {
            let mut expected = Vec::new();
            write_u32(&mut expected, lines.len() as u32);
            for &(cur_path, val) in lines {
                write_text(&mut expected, cur_path).unwrap();
                match val {
                    Some(v) => {
                        write_u8(&mut expected, 1);
                        write_text(&mut expected, v).unwrap();
                    }
                    None => write_u8(&mut expected, 0),
                }
            }
            expected
        };

        let expected_lines: [(&str, Option<&str>); 6] = [
            ("/mod-base:reseau/interface[nom='eth0']", None),
            ("/mod-base:reseau/interface[nom='eth0']/mtu", Some("1500")),
            ("/mod-base:reseau/interface[nom='eth0']/mod-aug:qos", None),
            (
                "/mod-base:reseau/interface[nom='eth0']/mod-aug:qos/profil",
                Some("or"),
            ),
            (
                "/mod-base:reseau/interface[nom='eth0']/mod-aug:qos/debit",
                Some("1000"),
            ),
            (
                "/mod-base:reseau/interface[nom='eth0']/mod-aug:etiquette",
                Some("wan"),
            ),
        ];
        let expected_bytes = encode_expected(&expected_lines);

        // 1. encoder_arbre + decoder_arbre on the multi-module tree
        let tree_bytes = encode_tree(&tree).unwrap();
        assert_eq!(tree_bytes, expected_bytes);
        let tree_reread = decode_tree(&tree_bytes, &ctx).unwrap();
        assert_eq!(tree_reread, tree);

        // Truncation loop 0..n: every truncation must give a typed
        // error (never a panic, never a partial success).
        for len in 0..tree_bytes.len() {
            let truncated = &tree_bytes[..len];
            let err = decode_tree(truncated, &ctx)
                .expect_err(&format!("truncation at {len} bytes should fail"));
            assert!(
                matches!(err, StorageError::Corrupted { .. } | StorageError::Data(_)),
                "unexpected error at length {len}: {err:?}"
            );
        }

        // 2. Multi-module subtree (/mod-base:reseau/interface[name='eth0']) and augmented subtree
        //    (/mod-base:reseau/interface[name='eth0']/mod-aug:qos)
        let child_if = DataPath::parse("/mod-base:reseau/interface[nom='eth0']").unwrap();
        let sa_if = tree.sub_tree(&child_if).unwrap();
        let mut bytes_if = Vec::new();
        encode_sub_tree_body(&sa_if, &mut bytes_if).unwrap();
        assert_eq!(bytes_if, expected_bytes);
        let mut reader_if = Reader::new(&bytes_if, "test", "if".to_owned());
        let sa_if_reread = reader_if.read_subtree(&child_if, &ctx).unwrap();
        assert_eq!(sa_if_reread, sa_if);
        for len in 0..bytes_if.len() {
            let mut reader_truncated = Reader::new(&bytes_if[..len], "test", "if".to_owned());
            let err = reader_truncated
                .read_subtree(&child_if, &ctx)
                .expect_err(&format!("truncation of subtree at {len} bytes should fail"));
            assert!(
                matches!(err, StorageError::Corrupted { .. } | StorageError::Data(_)),
                "unexpected error on subtree at length {len}: {err:?}"
            );
        }

        let child_qos =
            DataPath::parse("/mod-base:reseau/interface[nom='eth0']/mod-aug:qos").unwrap();
        let sa_qos = tree.sub_tree(&child_qos).unwrap();
        let mut bytes_qos = Vec::new();
        encode_sub_tree_body(&sa_qos, &mut bytes_qos).unwrap();
        let expected_qos_bytes = encode_expected(&expected_lines[2..5]);
        assert_eq!(bytes_qos, expected_qos_bytes);
        let mut reader_qos = Reader::new(&bytes_qos, "test", "qos".to_owned());
        let sa_qos_reread = reader_qos.read_subtree(&child_qos, &ctx).unwrap();
        assert_eq!(sa_qos_reread, sa_qos);
    }

    #[test]
    fn annex_format_empty_and_one_mebibyte() {
        struct EmptyProvider;
        impl SchemasProvider for EmptyProvider {
            fn schema(&self, _: SchemaFingerprint) -> Option<Arc<YangContext>> {
                None
            }
        }
        let entry = LogEntry {
            index: 1,
            term: 0,
            commit: RecordedCommit {
                author: "alice".to_owned(),
                message: "annex".to_owned(),
                timestamp: Timestamp(1),
                changes: Vec::new(),
            },
        };
        let without = encode_entry(&entry).expect("history encoding");
        assert_eq!(
            encode_entry_with_annexes(&entry, &[]).expect("encoding without annex"),
            without
        );

        let annexes = vec![RecordedAnnex {
            key: "service_memoire/a".to_owned(),
            bytes: Some(vec![19; 1_048_576]),
        }];
        let bytes = encode_entry_with_annexes(&entry, &annexes).expect("annex encoding");
        let (reread_entry, annexes_relues) =
            decode_entry_with_annexes(&bytes, &EmptyProvider).expect("annex decoding");
        assert_eq!(reread_entry, entry);
        assert_eq!(annexes_relues, annexes);
        assert!(decode_entry(&bytes, &EmptyProvider).is_err());
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn annex_format_refuses_empty_list_or_impossible_counter() {
        struct EmptyProvider;
        impl SchemasProvider for EmptyProvider {
            fn schema(&self, _: SchemaFingerprint) -> Option<Arc<YangContext>> {
                None
            }
        }

        let entry = LogEntry {
            index: 1,
            term: 0,
            commit: RecordedCommit {
                author: "alice".to_owned(),
                message: "malformed annex".to_owned(),
                timestamp: Timestamp(1),
                changes: Vec::new(),
            },
        };
        let coded = encode_entry(&entry).expect("starting entry");
        let initial_body = &coded[6..coded.len() - 4];

        let mut zero_counter_body = initial_body.to_vec();
        write_u8(&mut zero_counter_body, 0xA1);
        write_u32(&mut zero_counter_body, 0);
        let counter_zero = frame_body(&zero_counter_body).expect("frame zero counter");
        assert!(matches!(
            decode_entry_with_annexes(&counter_zero, &EmptyProvider),
            Err(StorageError::Corrupted { reason, .. })
                if reason.contains("empty list")
        ));

        let mut impossible_counter_body = initial_body.to_vec();
        write_u8(&mut impossible_counter_body, 0xA1);
        write_u32(&mut impossible_counter_body, 1);
        let counter_impossible =
            frame_body(&impossible_counter_body).expect("frame impossible counter");
        assert!(matches!(
            decode_entry_with_annexes(&counter_impossible, &EmptyProvider),
            Err(StorageError::Corrupted { reason, .. })
                if reason.contains("number of annexes above")
        ));

        let valid = encode_entry_with_annexes(
            &entry,
            &[RecordedAnnex {
                key: "service/a".to_owned(),
                bytes: Some(vec![1, 2, 3]),
            }],
        )
        .expect("entry with valid annex");
        let mut residual_body = valid[6..valid.len() - 4].to_vec();
        write_u8(&mut residual_body, 0xFF);
        let residual = frame_body(&residual_body).expect("frame residual byte");
        assert!(matches!(
            decode_entry_with_annexes(&residual, &EmptyProvider),
            Err(StorageError::Corrupted { reason, .. })
                if reason.contains("residual bytes at end of body")
        ));
    }
}
