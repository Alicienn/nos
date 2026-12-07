//! Durable journal of Raft entries and state machine of the store.

use std::{
    collections::BTreeMap,
    path::Path,
    sync::{Arc, Mutex},
};

use nos_yang::context::SchemaFingerprint;
use redb::{ReadableDatabase, ReadableTable};

const MEMORY_CAP_J8: usize = 570_425_344;
const EXTENSION_CAP: usize = 4_194_304;

use crate::{
    engine::{
        ApplicationResult, CommitNumber, DeviceChange, NewCommit, Operation, ReplicatedWrite, Store,
    },
    errors::StorageError,
    format::SchemasProvider,
    replication::PairConfigure,
};

openraft::declare_raft_types!(
    /// Type configuration used by the journal `openraft`.
    pub TypeConfigNos:
        D = Vec<u8>,
        R = Vec<u8>,
        NodeId = u64,
        Node = openraft::BasicNode,
        SnapshotData = std::io::Cursor<Vec<u8>>,
);

/// Deterministic entry applied by all members in the same order.
#[derive(Debug, Clone)]
pub enum ReplicatedEntry {
    /// Entry with no business change, but which advances the applied journal.
    Empty,
    /// Configuration of the cluster member list.
    Join {
        /// Ordered set of configured members.
        members: Vec<PairConfigure>,
    },
    /// Store commit and atomic auxiliary operations.
    Write(ReplicatedWrite),
    /// Activation of a protocol version.
    ProtocolActivation(u16),
    /// Activation or deactivation of read-only mode.
    ReadOnly(bool),
    /// Extension reserved for later versions.
    Scope {
        /// Minimum version needed to decode the payload.
        version_min: u16,
        /// Bounded opaque data of the extension.
        data: Vec<u8>,
    },
}

fn convert_changes(changes: Vec<crate::format::RecordedChange>) -> Vec<DeviceChange> {
    changes
        .into_iter()
        .map(|c| match c {
            crate::format::RecordedChange::Record { device, record } => {
                DeviceChange::Record { device, record }
            }
            crate::format::RecordedChange::Config {
                device,
                base,
                difference,
                ..
            } => DeviceChange::Config {
                device,
                base,
                difference,
            },
        })
        .collect()
}

/// Encodes an entry with version, length and CRC-32 that are deterministic.
pub fn encode_replicated_entry(entry: &ReplicatedEntry) -> Result<Vec<u8>, StorageError> {
    let mut body = Vec::new();
    match entry {
        ReplicatedEntry::Empty => body.push(0),
        ReplicatedEntry::Join { members } => {
            if members.len() > 5 {
                return Err(StorageError::InsufficientSpace {
                    message: "a Raft join exceeds five members".to_owned(),
                });
            }
            body.push(1);
            write_u32(&mut body, members.len())?;
            for p in members {
                write_u64(&mut body, p.id);
                write_text(&mut body, &p.address)?;
                write_text(&mut body, &p.name)?;
            }
        }
        ReplicatedEntry::Write(e) => {
            if e.audit.len() > crate::audit::BATCH_MAX {
                return Err(StorageError::InsufficientSpace {
                    message: "replicated audit batch exceeds LOT_MAX".to_owned(),
                });
            }
            body.push(2);
            let entry = crate::format::LogEntry {
                index: 1,
                term: 0,
                commit: crate::format::RecordedCommit::from_commit(&e.commit),
            };
            let mut commit_annex_positions = Vec::new();
            let mut annexes = Vec::new();
            for (pos, change) in e.commit.changes.iter().enumerate() {
                if let DeviceChange::Annex { key, bytes } = change {
                    crate::engine::validate_annex_key(key)?;
                    commit_annex_positions.push(pos);
                    annexes.push(crate::format::RecordedAnnex {
                        key: key.clone(),
                        bytes: bytes.clone(),
                    });
                }
            }
            for op in &e.auxiliaries {
                annexes.push(crate::format::RecordedAnnex {
                    key: format!("{}/{}", op.space, op.key),
                    bytes: op.value.clone(),
                });
            }
            let log = crate::format::encode_entry_with_annexes(&entry, &annexes)?;
            write_bytes(&mut body, &log)?;
            write_u32(&mut body, e.auxiliaries.len())?;
            for op in &e.auxiliaries {
                write_text(&mut body, &op.space)?;
                write_text(&mut body, &op.key)?;
                write_option_u64(&mut body, op.expected_version);
            }
            write_u32(&mut body, e.audit.len())?;
            let mut total_audit = 0usize;
            for audit_entry in &e.audit {
                let raw = crate::engine::encode_audit_entry(audit_entry)?;
                total_audit = total_audit.checked_add(raw.len()).ok_or_else(|| {
                    StorageError::InsufficientSpace {
                        message: "total size of the replicated audit overflowed".to_owned(),
                    }
                })?;
                if total_audit > crate::audit::AUDIT_BATCH_MAX_BYTES {
                    return Err(StorageError::InsufficientSpace {
                        message: "replicated audit exceeds LOT_AUDIT_MAX_OCTETS".to_owned(),
                    });
                }
                write_bytes(&mut body, &raw)?;
            }
            if !commit_annex_positions.is_empty() {
                body.push(0xA2);
                write_u32(&mut body, commit_annex_positions.len())?;
                for pos in commit_annex_positions {
                    write_u32(&mut body, pos)?;
                }
            }
        }
        ReplicatedEntry::ProtocolActivation(v) => {
            body.push(3);
            body.extend_from_slice(&v.to_le_bytes());
        }
        ReplicatedEntry::ReadOnly(b) => {
            body.push(4);
            body.push(u8::from(*b));
        }
        ReplicatedEntry::Scope { version_min, data } => {
            if data.len() > EXTENSION_CAP {
                return Err(StorageError::InsufficientSpace {
                    message: "Raft extension exceeds 4 MiB".to_owned(),
                });
            }
            body.push(5);
            body.extend_from_slice(&version_min.to_le_bytes());
            write_bytes(&mut body, data)?;
        }
    }
    let size = u32::try_from(body.len()).map_err(|_| StorageError::InsufficientSpace {
        message: "Raft payload too large".to_owned(),
    })?;
    if body.len() > MEMORY_CAP_J8 {
        return Err(StorageError::InsufficientSpace {
            message: "Raft entry exceeds the J8 memory limit".to_owned(),
        });
    }
    let mut outcome = Vec::with_capacity(body.len().saturating_add(10));
    outcome.extend_from_slice(&crate::format::VERSION_FORMAT.to_le_bytes());
    outcome.extend_from_slice(&size.to_le_bytes());
    outcome.extend_from_slice(&body);
    let crc = crate::format::checksum_control(&outcome);
    outcome.extend_from_slice(&crc.to_le_bytes());
    Ok(outcome)
}

/// Decodes an entry after checking the lengths, the format and the required schema.
pub fn decode_replicated_entry(
    bytes: &[u8],
    schemas: &dyn SchemasProvider,
) -> Result<ReplicatedEntry, StorageError> {
    if bytes.len() > MEMORY_CAP_J8 {
        return Err(StorageError::InsufficientSpace {
            message: "Raft entry exceeds the J8 memory limit".to_owned(),
        });
    }
    if bytes.len() < 10 {
        return Err(corrupted("record too short"));
    }
    let version = u16::from_le_bytes([bytes[0], bytes[1]]);
    if version != crate::format::VERSION_FORMAT {
        return Err(StorageError::UnknownFormat {
            found_entry: version,
            expected_value: crate::format::VERSION_FORMAT,
        });
    }
    let length = u32::from_le_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]) as usize;
    if length != bytes.len().saturating_sub(10) {
        return Err(corrupted("announced length inconsistent"));
    }
    let crc_pos = bytes.len() - 4;
    let crc = u32::from_le_bytes(
        bytes[crc_pos..]
            .try_into()
            .map_err(|_| corrupted("CRC truncated"))?,
    );
    if crc != crate::format::checksum_control(&bytes[..crc_pos]) {
        return Err(corrupted("invalid checksum"));
    }
    let mut l = Reader {
        data: &bytes[6..crc_pos],
        pos: 0,
    };
    let tag = l.u8()?;
    let value = match tag {
        0 => ReplicatedEntry::Empty,
        1 => {
            let n = l.u32()? as usize;
            if n > 5 || n > l.remaining() / 12 {
                return Err(corrupted("number of members exceeds remaining bytes"));
            }
            let mut members = Vec::with_capacity(n);
            for _ in 0..n {
                members.push(PairConfigure {
                    id: l.u64()?,
                    address: l.text()?,
                    name: l.text()?,
                });
            }
            ReplicatedEntry::Join { members }
        }
        2 => {
            let encoded = l.bytes()?;
            let (j, annexes) = crate::format::decode_entry_with_annexes(encoded, schemas)?;
            let n = l.u32()? as usize;
            if n > l.remaining() / 8 {
                return Err(corrupted(
                    "number of auxiliary operations exceeds remaining bytes",
                ));
            }
            let mut auxiliaries = Vec::with_capacity(n);
            for _ in 0..n {
                auxiliaries.push(Operation {
                    space: l.text()?,
                    key: l.text()?,
                    value: None,
                    expected_version: l.option_u64()?,
                });
            }
            if annexes.len() < auxiliaries.len() {
                return Err(corrupted("number of auxiliary annexes inconsistent"));
            }
            let audit_count = l.u32()? as usize;
            if audit_count > crate::audit::BATCH_MAX || audit_count > l.remaining() / 4 {
                return Err(corrupted("number of audit entries exceeds remaining bytes"));
            }
            let mut audit = Vec::with_capacity(audit_count);
            let mut total_audit = 0usize;
            for _ in 0..audit_count {
                let raw = l.bytes()?;
                let audit_entry = crate::engine::decode_audit_entry(raw)?;
                if crate::engine::encode_audit_entry(&audit_entry)? != raw {
                    return Err(corrupted("non-canonical audit encoding"));
                }
                total_audit = total_audit
                    .checked_add(raw.len())
                    .ok_or_else(|| corrupted("total size of the audit overflowed"))?;
                if total_audit > crate::audit::AUDIT_BATCH_MAX_BYTES {
                    return Err(corrupted("audit exceeds LOT_AUDIT_MAX_OCTETS"));
                }
                audit.push(audit_entry);
            }
            let commit_annex_positions = if l.remaining() > 0 {
                let marker = l.u8()?;
                if marker != 0xA2 {
                    return Err(corrupted("extra bytes after the entry"));
                }
                let m = l.u32()? as usize;
                if m == 0 || m > l.remaining() / 4 {
                    return Err(corrupted(
                        "number of commit annexes exceeds remaining bytes",
                    ));
                }
                if annexes.len()
                    != m.checked_add(auxiliaries.len())
                        .ok_or_else(|| corrupted("annex count overflow"))?
                {
                    return Err(corrupted("number of auxiliary annexes inconsistent"));
                }
                let total_changes = j
                    .commit
                    .changes
                    .len()
                    .checked_add(m)
                    .ok_or_else(|| corrupted("change count overflow"))?;
                let mut positions = Vec::with_capacity(m);
                let mut prev: Option<usize> = None;
                for _ in 0..m {
                    let pos = l.u32()? as usize;
                    if pos >= total_changes || prev.is_some_and(|p| pos <= p) {
                        return Err(corrupted("invalid commit annex position"));
                    }
                    prev = Some(pos);
                    positions.push(pos);
                }
                positions
            } else {
                if annexes.len() != auxiliaries.len() {
                    return Err(corrupted("number of auxiliary annexes inconsistent"));
                }
                Vec::new()
            };
            let m = commit_annex_positions.len();
            for (op, annex) in auxiliaries.iter_mut().zip(&annexes[m..]) {
                let Some((space, key)) = annex.key.split_once('/') else {
                    return Err(corrupted("invalid auxiliary key"));
                };
                if op.space != space || op.key != key {
                    return Err(corrupted("auxiliary key inconsistent with the annex"));
                }
                op.value = annex.bytes.clone();
            }
            let changes = if m == 0 {
                convert_changes(j.commit.changes)
            } else {
                let mut dev_iter = convert_changes(j.commit.changes).into_iter();
                let mut annex_iter = annexes.into_iter().take(m);
                let total_changes = dev_iter.len() + m;
                let mut out = Vec::with_capacity(total_changes);
                let mut annex_cursor = 0usize;
                for idx in 0..total_changes {
                    if annex_cursor < m && commit_annex_positions[annex_cursor] == idx {
                        let annex = annex_iter
                            .next()
                            .ok_or_else(|| corrupted("missing commit annex"))?;
                        crate::engine::validate_annex_key(&annex.key)
                            .map_err(|_| corrupted("invalid annex key"))?;
                        out.push(DeviceChange::Annex {
                            key: annex.key,
                            bytes: annex.bytes,
                        });
                        annex_cursor += 1;
                    } else {
                        let dev = dev_iter
                            .next()
                            .ok_or_else(|| corrupted("missing device change"))?;
                        out.push(dev);
                    }
                }
                out
            };
            ReplicatedEntry::Write(ReplicatedWrite {
                commit: NewCommit {
                    author: j.commit.author,
                    message: j.commit.message,
                    timestamp: j.commit.timestamp,
                    changes,
                },
                auxiliaries,
                audit,
            })
        }
        3 => ReplicatedEntry::ProtocolActivation(l.u16()?),
        4 => ReplicatedEntry::ReadOnly(match l.u8()? {
            0 => false,
            1 => true,
            _ => return Err(corrupted("invalid boolean value")),
        }),
        5 => ReplicatedEntry::Scope {
            version_min: l.u16()?,
            data: l.bytes()?.to_vec(),
        },
        _ => return Err(corrupted("unknown Raft entry type")),
    };
    if l.remaining() != 0 {
        return Err(corrupted("extra bytes after the entry"));
    }
    Ok(value)
}

/// Raft journal settings, separate from the store's historical journal.
#[derive(Debug, Clone, Default)]
pub struct LogOptions {
    /// Total byte limit; overflow refused before writing.
    pub bytes_cap: Option<u64>,
}

/// Persistent Raft journal, distinct from the store's historical database.
#[derive(Debug)]
pub struct RaftLog {
    data: Mutex<LogState>,
    disk: Option<Arc<redb::Database>>,
    cap: Option<u64>,
}

#[derive(Debug, Default)]
struct LogState {
    entries: BTreeMap<u64, RaftLogEntry>,
    purge: Option<u64>,
    vote: Option<PersistentVote>,
    entries_v2: BTreeMap<u64, openraft::Entry<TypeConfigNos>>,
    purged_v2: Option<openraft::LogId<u64>>,
    committed_v2: Option<openraft::LogId<u64>>,
    vote_v2: Option<openraft::Vote<u64>>,
    sm_meta_v2: Option<Vec<u8>>,
}

const RAFT_LOG_TABLE: redb::TableDefinition<u64, &[u8]> =
    redb::TableDefinition::new("raft_journal");
const RAFT_LOG_V2_TABLE: redb::TableDefinition<u64, &[u8]> =
    redb::TableDefinition::new("raft_journal_v2");
const TABLE_RAFT_VOTE: redb::TableDefinition<&str, &[u8]> = redb::TableDefinition::new("raft_vote");
const TABLE_RAFT_META: redb::TableDefinition<&str, &[u8]> = redb::TableDefinition::new("raft_meta");

/// Metadata key storing the durable `openraft` v2 vote in `raft_meta`.
pub const META_KEY_VOTE_V2: &str = "vote_v2";
/// Metadata key storing the durable `openraft` v2 purged log id in `raft_meta`.
pub const META_KEY_PURGED_LOG_ID: &str = "purged_log_id";
/// Metadata key storing the durable `openraft` v2 committed log id in `raft_meta`.
pub const META_KEY_COMMITTED_LOG_ID: &str = "committed_log_id";
/// Metadata key storing the durable `openraft` v2 state machine metadata in `raft_meta`.
pub const META_KEY_SM_STATE_V2: &str = "sm_state_v2";

/// Entry stored with its Raft index and term.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RaftLogEntry {
    /// Raft index, starting at 1 in the persistent journal.
    pub index: u64,
    /// Term of the entry.
    pub term: u64,
    /// Payload encoded and verified before decoding.
    pub load: Vec<u8>,
}

/// Vote and term durably recorded for a member.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PersistentVote {
    /// Term of the vote.
    pub term: u64,
    /// Candidate identifier, if any.
    pub candidate: Option<u64>,
}

impl RaftLog {
    /// Opens or initializes the Raft log file.
    pub fn open(path: &Path, options: LogOptions) -> Result<Self, StorageError> {
        let db = redb::Database::create(path).map_err(|e| StorageError::Io {
            path: path.to_path_buf(),
            message: e.to_string(),
        })?;
        {
            let tx = db.begin_write().map_err(|e| err_engine(e.to_string()))?;
            let _ = tx
                .open_table(RAFT_LOG_TABLE)
                .map_err(|e| err_engine(e.to_string()))?;
            let _ = tx
                .open_table(RAFT_LOG_V2_TABLE)
                .map_err(|e| err_engine(e.to_string()))?;
            let _ = tx
                .open_table(TABLE_RAFT_VOTE)
                .map_err(|e| err_engine(e.to_string()))?;
            let _ = tx
                .open_table(TABLE_RAFT_META)
                .map_err(|e| err_engine(e.to_string()))?;
            tx.commit().map_err(|e| err_engine(e.to_string()))?;
        }
        let mut state = LogState::default();
        let mut load_bytes = 0u64;
        {
            let tx = db.begin_read().map_err(|e| err_engine(e.to_string()))?;
            let table = tx
                .open_table(RAFT_LOG_TABLE)
                .map_err(|e| err_engine(e.to_string()))?;
            for row in table.iter().map_err(|e| err_engine(e.to_string()))? {
                let (k, v) = row.map_err(|e| err_engine(e.to_string()))?;
                let bytes = v.value();
                load_bytes = load_bytes
                    .checked_add(bytes.len() as u64)
                    .ok_or_else(|| corrupted("total size of the journal overflowed"))?;
                if load_bytes > MEMORY_CAP_J8 as u64
                    || options.bytes_cap.is_some_and(|cap| load_bytes > cap)
                {
                    return Err(StorageError::InsufficientSpace {
                        message: "existing Raft journal exceeds the configured limit".to_owned(),
                    });
                }
                if bytes.len() < 8 {
                    return Err(corrupted("persisted entry too short"));
                }
                let term = u64::from_le_bytes(
                    bytes[..8]
                        .try_into()
                        .map_err(|_| corrupted("term truncated"))?,
                );
                state.entries.insert(
                    k.value(),
                    RaftLogEntry {
                        index: k.value(),
                        term,
                        load: bytes[8..].to_vec(),
                    },
                );
            }
            let mt = tx
                .open_table(TABLE_RAFT_META)
                .map_err(|e| err_engine(e.to_string()))?;
            if let Some(v) = mt.get("purge").map_err(|e| err_engine(e.to_string()))? {
                let b = v.value();
                if b.len() != 8 {
                    return Err(StorageError::Corrupted {
                        table: "raft_meta".to_owned(),
                        key: "purge".to_owned(),
                        reason: "invalid purge metadata".to_owned(),
                    });
                }
                let raw_purge = u64::from_le_bytes(
                    b.try_into()
                        .map_err(|_| corrupted("invalid purge metadata"))?,
                );
                if let Some((&first_idx, _)) = state.entries.first_key_value()
                    && first_idx <= raw_purge
                {
                    return Err(StorageError::Corrupted {
                        table: "raft_meta".to_owned(),
                        key: "purge".to_owned(),
                        reason: "entries present at or below purged index".to_owned(),
                    });
                }
                state.purge = Some(raw_purge);
            }
            if let Some(v) = mt
                .get(META_KEY_VOTE_V2)
                .map_err(|e| err_engine(e.to_string()))?
            {
                state.vote_v2 = Some(decode_vote_v2(v.value())?);
            }
            if let Some(v) = mt
                .get(META_KEY_PURGED_LOG_ID)
                .map_err(|e| err_engine(e.to_string()))?
            {
                state.purged_v2 = Some(decode_log_id_v2(META_KEY_PURGED_LOG_ID, v.value())?);
            }
            if let Some(v) = mt
                .get(META_KEY_COMMITTED_LOG_ID)
                .map_err(|e| err_engine(e.to_string()))?
            {
                state.committed_v2 = Some(decode_log_id_v2(META_KEY_COMMITTED_LOG_ID, v.value())?);
            }
            if let Some(v) = mt
                .get(META_KEY_SM_STATE_V2)
                .map_err(|e| err_engine(e.to_string()))?
            {
                state.sm_meta_v2 = Some(v.value().to_vec());
            }
            let table_v2 = tx
                .open_table(RAFT_LOG_V2_TABLE)
                .map_err(|e| err_engine(e.to_string()))?;
            for row in table_v2.iter().map_err(|e| err_engine(e.to_string()))? {
                let (k, v) = row.map_err(|e| err_engine(e.to_string()))?;
                let bytes = v.value();
                load_bytes = load_bytes
                    .checked_add(bytes.len() as u64)
                    .ok_or_else(|| corrupted("total size of the v2 journal overflowed"))?;
                if load_bytes > MEMORY_CAP_J8 as u64
                    || options.bytes_cap.is_some_and(|cap| load_bytes > cap)
                {
                    return Err(StorageError::InsufficientSpace {
                        message: "existing Raft v2 journal exceeds the configured limit".to_owned(),
                    });
                }
                let entry = decode_openraft_entry(bytes)?;
                if entry.log_id.index != k.value() {
                    return Err(StorageError::Corrupted {
                        table: "raft_journal_v2".to_owned(),
                        key: k.value().to_string(),
                        reason: "entry index does not match table key".to_owned(),
                    });
                }
                state.entries_v2.insert(k.value(), entry);
            }
            if let (Some(purged), Some((&first_v2, _))) =
                (state.purged_v2, state.entries_v2.first_key_value())
                && first_v2 <= purged.index
            {
                return Err(StorageError::Corrupted {
                    table: "raft_meta".to_owned(),
                    key: META_KEY_PURGED_LOG_ID.to_owned(),
                    reason: "v2 entries present at or below purged_log_id".to_owned(),
                });
            }
            let vt = tx
                .open_table(TABLE_RAFT_VOTE)
                .map_err(|e| err_engine(e.to_string()))?;
            if let Some(v) = vt.get("vote").map_err(|e| err_engine(e.to_string()))? {
                let b = v.value();
                if b.len() != 17 || (b[8] != 0 && b[8] != 1) {
                    return Err(StorageError::Corrupted {
                        table: "raft_vote".to_owned(),
                        key: "vote".to_owned(),
                        reason: "invalid persistent vote".to_owned(),
                    });
                }
                let term =
                    u64::from_le_bytes(b[..8].try_into().map_err(|_| corrupted("invalid vote"))?);
                let candidate_short =
                    u64::from_le_bytes(b[9..17].try_into().map_err(|_| corrupted("invalid vote"))?);
                if b[8] == 0 && candidate_short != 0 {
                    return Err(StorageError::Corrupted {
                        table: "raft_vote".to_owned(),
                        key: "vote".to_owned(),
                        reason: "invalid persistent vote".to_owned(),
                    });
                }
                state.vote = Some(PersistentVote {
                    term,
                    candidate: if b[8] == 1 {
                        Some(candidate_short)
                    } else {
                        None
                    },
                });
            }
        }
        Ok(Self {
            data: Mutex::new(state),
            disk: Some(Arc::new(db)),
            cap: options.bytes_cap,
        })
    }
    /// Creates a Raft log without durability, mainly for tests.
    pub fn in_memory(_options: LogOptions) -> Self {
        Self {
            data: Mutex::new(LogState::default()),
            disk: None,
            cap: _options.bytes_cap,
        }
    }

    /// Atomically appends a contiguous entry; the expected index is last + 1 (first = 1).
    pub fn add(&self, entries: &[RaftLogEntry]) -> Result<(), StorageError> {
        if entries.len() > 10_000 {
            return Err(StorageError::InsufficientSpace {
                message: "Raft append exceeds 10,000 entries".to_owned(),
            });
        }
        let mut state = self.data.lock().unwrap_or_else(|p| p.into_inner());
        let mut expected = state
            .entries
            .last_key_value()
            .map_or(state.purge.unwrap_or(0).saturating_add(1), |(i, _)| {
                i.saturating_add(1)
            });
        for e in entries {
            if e.load.len() > u32::MAX as usize || e.load.len() > MEMORY_CAP_J8 {
                return Err(StorageError::InsufficientSpace {
                    message: "Raft entry payload exceeds the limit".to_owned(),
                });
            }
            if e.index != expected {
                return Err(corrupted("non-contiguous Raft index"));
            }
            expected = expected.saturating_add(1);
        }
        let total = state
            .entries
            .values()
            .fold(0u64, |a, e| a.saturating_add(e.load.len() as u64 + 16))
            .saturating_add(
                entries
                    .iter()
                    .fold(0u64, |a, e| a.saturating_add(e.load.len() as u64 + 16)),
            );
        if self.cap.is_some_and(|p| total > p) {
            return Err(StorageError::InsufficientSpace {
                message: "Raft journal limit reached".to_owned(),
            });
        }
        if let Some(db) = &self.disk {
            let tx = db.begin_write().map_err(|e| err_engine(e.to_string()))?;
            {
                let mut table = tx
                    .open_table(RAFT_LOG_TABLE)
                    .map_err(|e| err_engine(e.to_string()))?;
                for e in entries {
                    let mut b = e.term.to_le_bytes().to_vec();
                    b.extend_from_slice(&e.load);
                    table
                        .insert(e.index, b.as_slice())
                        .map_err(|e| err_engine(e.to_string()))?;
                }
            }
            tx.commit().map_err(|e| err_engine(e.to_string()))?;
        }
        for e in entries {
            state.entries.insert(e.index, e.clone());
        }
        Ok(())
    }
    /// Reads the half-open range `[start, end)` in ascending order.
    pub fn read(&self, start: u64, end: u64) -> Result<Vec<RaftLogEntry>, StorageError> {
        if start >= end {
            return Ok(Vec::new());
        }
        let s = self.data.lock().unwrap_or_else(|p| p.into_inner());
        Ok(s.entries
            .range(start..end)
            .map(|(_, e)| e.clone())
            .collect())
    }
    /// Atomically removes the entries strictly after `index`.
    pub fn truncate_after(&self, index: u64) -> Result<(), StorageError> {
        let mut s = self.data.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(db) = &self.disk {
            let tx = db.begin_write().map_err(|e| err_engine(e.to_string()))?;
            {
                let mut t = tx
                    .open_table(RAFT_LOG_TABLE)
                    .map_err(|e| err_engine(e.to_string()))?;
                let keys = t
                    .iter()
                    .map_err(|e| err_engine(e.to_string()))?
                    .map(|r| {
                        r.map(|(k, _)| k.value())
                            .map_err(|e| err_engine(e.to_string()))
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                for k in keys.into_iter().filter(|k| *k > index) {
                    t.remove(k).map_err(|e| err_engine(e.to_string()))?;
                }
            }
            tx.commit().map_err(|e| err_engine(e.to_string()))?;
        }
        s.entries.retain(|i, _| *i <= index);
        Ok(())
    }
    /// Purges the entries up to and including `index`, and durably keeps the last purged index.
    pub fn purge_until(&self, index: u64) -> Result<(), StorageError> {
        let mut s = self.data.lock().unwrap_or_else(|p| p.into_inner());
        let purge = s.purge.unwrap_or(0).max(index);
        if let Some(db) = &self.disk {
            let tx = db.begin_write().map_err(|e| err_engine(e.to_string()))?;
            {
                let mut t = tx
                    .open_table(RAFT_LOG_TABLE)
                    .map_err(|e| err_engine(e.to_string()))?;
                let keys = t
                    .iter()
                    .map_err(|e| err_engine(e.to_string()))?
                    .map(|r| {
                        r.map(|(k, _)| k.value())
                            .map_err(|e| err_engine(e.to_string()))
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                for k in keys.into_iter().filter(|k| *k <= purge) {
                    t.remove(k).map_err(|e| err_engine(e.to_string()))?;
                }
            }
            {
                let mut t = tx
                    .open_table(TABLE_RAFT_META)
                    .map_err(|e| err_engine(e.to_string()))?;
                t.insert("purge", purge.to_le_bytes().as_slice())
                    .map_err(|e| err_engine(e.to_string()))?;
            }
            tx.commit().map_err(|e| err_engine(e.to_string()))?;
        }
        s.entries.retain(|i, _| *i > purge);
        s.purge = Some(purge);
        Ok(())
    }
    /// Atomically records the vote and its term before replying to the candidate.
    pub fn record_vote(&self, vote: PersistentVote) -> Result<(), StorageError> {
        let mut s = self.data.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(old) = s.vote
            && (vote.term < old.term
                || (vote.term == old.term
                    && old.candidate.is_some()
                    && old.candidate != vote.candidate))
        {
            return Err(corrupted(
                "vote going backwards or different candidate in the same term",
            ));
        }
        if let Some(db) = &self.disk {
            let tx = db.begin_write().map_err(|e| err_engine(e.to_string()))?;
            {
                let mut t = tx
                    .open_table(TABLE_RAFT_VOTE)
                    .map_err(|e| err_engine(e.to_string()))?;
                let mut b = vote.term.to_le_bytes().to_vec();
                b.push(u8::from(vote.candidate.is_some()));
                b.extend_from_slice(&vote.candidate.unwrap_or(0).to_le_bytes());
                t.insert("vote", b.as_slice())
                    .map_err(|e| err_engine(e.to_string()))?;
            }
            tx.commit().map_err(|e| err_engine(e.to_string()))?;
        }
        s.vote = Some(vote);
        Ok(())
    }
    /// Reads back the persistent vote and term, or `None` if no vote has been cast.
    pub fn read_vote(&self) -> Result<Option<PersistentVote>, StorageError> {
        Ok(self.data.lock().unwrap_or_else(|p| p.into_inner()).vote)
    }
    /// Returns the last present index, including the purged index if it is greater.
    pub fn last_index(&self) -> Result<Option<u64>, StorageError> {
        let s = self.data.lock().unwrap_or_else(|p| p.into_inner());
        Ok(s.entries.last_key_value().map(|(i, _)| *i).or(s.purge))
    }
    /// Returns the most recent purged inclusive index.
    pub fn last_index_purge(&self) -> Result<Option<u64>, StorageError> {
        Ok(self.data.lock().unwrap_or_else(|p| p.into_inner()).purge)
    }

    /// Saves an `openraft` v2 vote durably under `vote_v2` in `raft_meta`.
    pub fn save_vote_v2(&self, vote: &openraft::Vote<u64>) -> Result<(), StorageError> {
        let mut s = self.data.lock().unwrap_or_else(|p| p.into_inner());
        let encoded = encode_vote_v2(vote);
        if let Some(db) = &self.disk {
            let tx = db.begin_write().map_err(|e| err_engine(e.to_string()))?;
            {
                let mut t = tx
                    .open_table(TABLE_RAFT_META)
                    .map_err(|e| err_engine(e.to_string()))?;
                t.insert(META_KEY_VOTE_V2, encoded.as_slice())
                    .map_err(|e| err_engine(e.to_string()))?;
            }
            tx.commit().map_err(|e| err_engine(e.to_string()))?;
        }
        s.vote_v2 = Some(*vote);
        Ok(())
    }

    /// Reads the durable `openraft` v2 vote from `vote_v2`.
    pub fn read_vote_v2(&self) -> Result<Option<openraft::Vote<u64>>, StorageError> {
        Ok(self.data.lock().unwrap_or_else(|p| p.into_inner()).vote_v2)
    }

    /// Saves or clears the durable `openraft` v2 committed log identifier under `committed_log_id`.
    pub fn save_committed_v2(
        &self,
        committed: Option<openraft::LogId<u64>>,
    ) -> Result<(), StorageError> {
        let mut s = self.data.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(db) = &self.disk {
            let tx = db.begin_write().map_err(|e| err_engine(e.to_string()))?;
            {
                let mut t = tx
                    .open_table(TABLE_RAFT_META)
                    .map_err(|e| err_engine(e.to_string()))?;
                match committed {
                    Some(id) => {
                        let encoded = encode_log_id_v2(&id);
                        t.insert(META_KEY_COMMITTED_LOG_ID, encoded.as_slice())
                            .map_err(|e| err_engine(e.to_string()))?;
                    }
                    None => {
                        let _ = t
                            .remove(META_KEY_COMMITTED_LOG_ID)
                            .map_err(|e| err_engine(e.to_string()))?;
                    }
                }
            }
            tx.commit().map_err(|e| err_engine(e.to_string()))?;
        }
        s.committed_v2 = committed;
        Ok(())
    }

    /// Reads the durable `openraft` v2 committed log identifier.
    pub fn read_committed_v2(&self) -> Result<Option<openraft::LogId<u64>>, StorageError> {
        Ok(self
            .data
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .committed_v2)
    }

    /// Saves opaque state-machine metadata bytes under `sm_state_v2`.
    pub fn save_sm_meta_v2(&self, bytes: &[u8]) -> Result<(), StorageError> {
        if bytes.len() > EXTENSION_CAP {
            return Err(StorageError::InsufficientSpace {
                message: "state machine metadata exceeds 4 MiB".to_owned(),
            });
        }
        let mut s = self.data.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(db) = &self.disk {
            let tx = db.begin_write().map_err(|e| err_engine(e.to_string()))?;
            {
                let mut t = tx
                    .open_table(TABLE_RAFT_META)
                    .map_err(|e| err_engine(e.to_string()))?;
                t.insert(META_KEY_SM_STATE_V2, bytes)
                    .map_err(|e| err_engine(e.to_string()))?;
            }
            tx.commit().map_err(|e| err_engine(e.to_string()))?;
        }
        s.sm_meta_v2 = Some(bytes.to_vec());
        Ok(())
    }

    /// Reads opaque state-machine metadata bytes stored under `sm_state_v2`.
    pub fn read_sm_meta_v2(&self) -> Result<Option<Vec<u8>>, StorageError> {
        Ok(self
            .data
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .sm_meta_v2
            .clone())
    }

    /// Atomically appends contiguous `openraft` v2 entries (starting at 0 when unpurged).
    pub fn append_v2(
        &self,
        entries: &[openraft::Entry<TypeConfigNos>],
    ) -> Result<(), StorageError> {
        if entries.is_empty() {
            return Ok(());
        }
        if entries.len() > 10_000 {
            return Err(StorageError::InsufficientSpace {
                message: "Raft v2 append exceeds 10,000 entries".to_owned(),
            });
        }
        let mut s = self.data.lock().unwrap_or_else(|p| p.into_inner());
        let mut expected = match s.entries_v2.last_key_value() {
            Some((&last_idx, _)) => last_idx.saturating_add(1),
            None => match s.purged_v2 {
                Some(purged) => purged.index.saturating_add(1),
                None => 0,
            },
        };
        let mut encoded_batch = Vec::with_capacity(entries.len());
        let mut added_bytes = 0u64;
        for entry in entries {
            if entry.log_id.index != expected {
                return Err(corrupted("non-contiguous Raft v2 index"));
            }
            expected = expected.saturating_add(1);
            let raw = encode_openraft_entry(entry)?;
            added_bytes = added_bytes.saturating_add(raw.len() as u64 + 16);
            encoded_batch.push((entry.log_id.index, raw));
        }
        let existing_bytes = s.entries_v2.values().fold(0u64, |acc, e| {
            let approx = match &e.payload {
                openraft::EntryPayload::Blank => 32u64,
                openraft::EntryPayload::Normal(d) => d.len() as u64 + 48,
                openraft::EntryPayload::Membership(_) => 256u64,
            };
            acc.saturating_add(approx)
        });
        let total = existing_bytes.saturating_add(added_bytes);
        if self.cap.is_some_and(|cap| total > cap) {
            return Err(StorageError::InsufficientSpace {
                message: "Raft v2 journal limit reached".to_owned(),
            });
        }
        if let Some(db) = &self.disk {
            let tx = db.begin_write().map_err(|e| err_engine(e.to_string()))?;
            {
                let mut t = tx
                    .open_table(RAFT_LOG_V2_TABLE)
                    .map_err(|e| err_engine(e.to_string()))?;
                for (idx, raw) in &encoded_batch {
                    t.insert(*idx, raw.as_slice())
                        .map_err(|e| err_engine(e.to_string()))?;
                }
            }
            tx.commit().map_err(|e| err_engine(e.to_string()))?;
        }
        for entry in entries {
            s.entries_v2.insert(entry.log_id.index, entry.clone());
        }
        Ok(())
    }

    /// Reads the half-open range `[start, end)` of `openraft` v2 entries in ascending order.
    pub fn read_v2(
        &self,
        start: u64,
        end: u64,
    ) -> Result<Vec<openraft::Entry<TypeConfigNos>>, StorageError> {
        if start >= end {
            return Ok(Vec::new());
        }
        let s = self.data.lock().unwrap_or_else(|p| p.into_inner());
        Ok(s.entries_v2
            .range(start..end)
            .map(|(_, e)| e.clone())
            .collect())
    }

    /// Truncates `openraft` v2 entries from `log_id.index` inclusive (`>= log_id.index`).
    pub fn truncate_since_v2(&self, log_id: openraft::LogId<u64>) -> Result<(), StorageError> {
        let mut s = self.data.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(purged) = s.purged_v2
            && log_id.index <= purged.index
        {
            return Err(corrupted("cannot truncate at or below purged_log_id"));
        }
        if let Some(db) = &self.disk {
            let tx = db.begin_write().map_err(|e| err_engine(e.to_string()))?;
            {
                let mut t = tx
                    .open_table(RAFT_LOG_V2_TABLE)
                    .map_err(|e| err_engine(e.to_string()))?;
                let keys = t
                    .iter()
                    .map_err(|e| err_engine(e.to_string()))?
                    .map(|r| {
                        r.map(|(k, _)| k.value())
                            .map_err(|e| err_engine(e.to_string()))
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                for k in keys.into_iter().filter(|k| *k >= log_id.index) {
                    t.remove(k).map_err(|e| err_engine(e.to_string()))?;
                }
            }
            tx.commit().map_err(|e| err_engine(e.to_string()))?;
        }
        s.entries_v2.retain(|i, _| *i < log_id.index);
        Ok(())
    }

    /// Purges `openraft` v2 entries up to `log_id` inclusive and persists `purged_log_id`.
    pub fn purge_upto_v2(&self, log_id: openraft::LogId<u64>) -> Result<(), StorageError> {
        let mut s = self.data.lock().unwrap_or_else(|p| p.into_inner());
        let effective = match s.purged_v2 {
            Some(prev) if prev >= log_id => prev,
            _ => log_id,
        };
        let encoded = encode_log_id_v2(&effective);
        if let Some(db) = &self.disk {
            let tx = db.begin_write().map_err(|e| err_engine(e.to_string()))?;
            {
                let mut t = tx
                    .open_table(RAFT_LOG_V2_TABLE)
                    .map_err(|e| err_engine(e.to_string()))?;
                let keys = t
                    .iter()
                    .map_err(|e| err_engine(e.to_string()))?
                    .map(|r| {
                        r.map(|(k, _)| k.value())
                            .map_err(|e| err_engine(e.to_string()))
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                for k in keys.into_iter().filter(|k| *k <= effective.index) {
                    t.remove(k).map_err(|e| err_engine(e.to_string()))?;
                }
            }
            {
                let mut t = tx
                    .open_table(TABLE_RAFT_META)
                    .map_err(|e| err_engine(e.to_string()))?;
                t.insert(META_KEY_PURGED_LOG_ID, encoded.as_slice())
                    .map_err(|e| err_engine(e.to_string()))?;
            }
            tx.commit().map_err(|e| err_engine(e.to_string()))?;
        }
        s.entries_v2.retain(|i, _| *i > effective.index);
        s.purged_v2 = Some(effective);
        Ok(())
    }

    /// Returns the current `openraft::LogState` (`last_purged_log_id` and `last_log_id`).
    pub fn log_state_v2(&self) -> Result<openraft::LogState<TypeConfigNos>, StorageError> {
        let s = self.data.lock().unwrap_or_else(|p| p.into_inner());
        let last_log_id = s
            .entries_v2
            .last_key_value()
            .map(|(_, e)| e.log_id)
            .or(s.purged_v2);
        Ok(openraft::LogState {
            last_purged_log_id: s.purged_v2,
            last_log_id,
        })
    }

    /// Clears all `openraft` v2 entries and v2 metadata keys during a forced node reset.
    pub fn clear_v2(&self) -> Result<(), StorageError> {
        let mut s = self.data.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(db) = &self.disk {
            let tx = db.begin_write().map_err(|e| err_engine(e.to_string()))?;
            {
                let mut t = tx
                    .open_table(RAFT_LOG_V2_TABLE)
                    .map_err(|e| err_engine(e.to_string()))?;
                let keys = t
                    .iter()
                    .map_err(|e| err_engine(e.to_string()))?
                    .map(|r| {
                        r.map(|(k, _)| k.value())
                            .map_err(|e| err_engine(e.to_string()))
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                for k in keys {
                    t.remove(k).map_err(|e| err_engine(e.to_string()))?;
                }
            }
            {
                let mut m = tx
                    .open_table(TABLE_RAFT_META)
                    .map_err(|e| err_engine(e.to_string()))?;
                for key in [
                    META_KEY_VOTE_V2,
                    META_KEY_PURGED_LOG_ID,
                    META_KEY_COMMITTED_LOG_ID,
                    META_KEY_SM_STATE_V2,
                ] {
                    let _ = m.remove(key).map_err(|e| err_engine(e.to_string()))?;
                }
            }
            tx.commit().map_err(|e| err_engine(e.to_string()))?;
        }
        s.entries_v2.clear();
        s.purged_v2 = None;
        s.committed_v2 = None;
        s.vote_v2 = None;
        s.sm_meta_v2 = None;
        Ok(())
    }
}

fn corrupted(reason: &str) -> StorageError {
    StorageError::Corrupted {
        table: "raft_journal".to_owned(),
        key: "entry".to_owned(),
        reason: reason.to_owned(),
    }
}
pub(crate) fn entry_kind(entry: &ReplicatedEntry) -> &'static str {
    match entry {
        ReplicatedEntry::Empty => "empty",
        ReplicatedEntry::Join { .. } => "join",
        ReplicatedEntry::Write(_) => "write",
        ReplicatedEntry::ProtocolActivation(_) => "protocol-activation",
        ReplicatedEntry::ReadOnly(_) => "read-only",
        ReplicatedEntry::Scope { .. } => "scope",
    }
}
fn err_engine(message: String) -> StorageError {
    StorageError::Engine { message }
}
fn write_u32(b: &mut Vec<u8>, n: usize) -> Result<(), StorageError> {
    let n = u32::try_from(n).map_err(|_| StorageError::InsufficientSpace {
        message: "Raft list too long".to_owned(),
    })?;
    b.extend_from_slice(&n.to_le_bytes());
    Ok(())
}
fn write_u64(b: &mut Vec<u8>, n: u64) {
    b.extend_from_slice(&n.to_le_bytes());
}
fn write_text(b: &mut Vec<u8>, s: &str) -> Result<(), StorageError> {
    write_bytes(b, s.as_bytes())
}
fn write_bytes(b: &mut Vec<u8>, s: &[u8]) -> Result<(), StorageError> {
    write_u32(b, s.len())?;
    b.extend_from_slice(s);
    Ok(())
}
fn write_option_u64(b: &mut Vec<u8>, n: Option<u64>) {
    b.push(u8::from(n.is_some()));
    write_u64(b, n.unwrap_or(0));
}
struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}
impl Reader<'_> {
    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }
    fn reads(&mut self, n: usize) -> Result<&[u8], StorageError> {
        if n > self.remaining() {
            return Err(corrupted("field truncated"));
        }
        let start = self.pos;
        self.pos += n;
        Ok(&self.data[start..self.pos])
    }
    fn u8(&mut self) -> Result<u8, StorageError> {
        Ok(self.reads(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, StorageError> {
        Ok(u16::from_le_bytes(
            self.reads(2)?
                .try_into()
                .map_err(|_| corrupted("u16 truncated"))?,
        ))
    }
    fn u32(&mut self) -> Result<u32, StorageError> {
        Ok(u32::from_le_bytes(
            self.reads(4)?
                .try_into()
                .map_err(|_| corrupted("u32 truncated"))?,
        ))
    }
    fn u64(&mut self) -> Result<u64, StorageError> {
        Ok(u64::from_le_bytes(
            self.reads(8)?
                .try_into()
                .map_err(|_| corrupted("u64 truncated"))?,
        ))
    }
    fn bytes(&mut self) -> Result<&[u8], StorageError> {
        let n = self.u32()? as usize;
        self.reads(n)
    }
    fn text(&mut self) -> Result<String, StorageError> {
        String::from_utf8(self.bytes()?.to_vec()).map_err(|_| corrupted("non-UTF-8 text"))
    }
    fn option_u64(&mut self) -> Result<Option<u64>, StorageError> {
        let present = self.u8()?;
        let value = self.u64()?;
        match present {
            0 => Ok(None),
            1 => Ok(Some(value)),
            _ => Err(corrupted("invalid u64 option")),
        }
    }
}

/// State machine that maps each Raft index to exactly one store commit.
pub struct StateMachine {
    store: Arc<Store>,
    schemas: Arc<dyn SchemasProvider>,
    offset: u64,
    protocol: Mutex<u16>,
}

impl StateMachine {
    /// Builds a state machine for the store and its schema provider.
    pub fn new_value(store: Arc<Store>, schemas: Arc<dyn SchemasProvider>) -> Self {
        Self {
            store,
            schemas,
            offset: 0,
            protocol: Mutex::new(1),
        }
    }
    /// Resumes with the offset reread from the persistent Raft log metadata.
    pub fn new_with_offset(
        store: Arc<Store>,
        schemas: Arc<dyn SchemasProvider>,
        offset: u64,
    ) -> Self {
        Self {
            store,
            schemas,
            offset,
            protocol: Mutex::new(1),
        }
    }
    /// Applies the entry once; an already applied index is idempotent.
    pub fn apply(
        &self,
        index_raft: u64,
        entry: &ReplicatedEntry,
    ) -> Result<ApplicationResult, StorageError> {
        let number_value = index_raft
            .checked_add(self.offset)
            .and_then(|n| n.checked_add(1))
            .ok_or_else(|| corrupted("applied index overflow"))?;
        let last = self.store.last_commit()?.map_or(0, |n| n.0);
        if last >= number_value {
            return Ok(ApplicationResult::AlreadyApplicable);
        }
        let expected = if last == 0 {
            self.offset.saturating_add(1)
        } else {
            last.saturating_add(1)
        };
        if number_value != expected {
            return Err(StorageError::Engine {
                message: format!(
                    "gap in applied indexes: expected {expected}, received {number_value}"
                ),
            });
        }
        if let ReplicatedEntry::Scope { version_min, .. } = entry {
            let active = *self.protocol.lock().unwrap_or_else(|p| p.into_inner());
            if *version_min > active {
                return Err(StorageError::ProtocolVersion {
                    local: active,
                    remote: *version_min,
                });
            }
        }
        if let ReplicatedEntry::ProtocolActivation(v) = entry {
            let active = *self.protocol.lock().unwrap_or_else(|p| p.into_inner());
            if *v < active {
                return Err(StorageError::ProtocolVersion {
                    local: active,
                    remote: *v,
                });
            }
        }
        let writing = match entry {
            ReplicatedEntry::Write(e) => e.clone(),
            other => ReplicatedWrite {
                commit: NewCommit {
                    author: "raft".to_owned(),
                    message: format!("raft : {}", entry_kind(other)),
                    timestamp: crate::engine::Timestamp(0),
                    changes: Vec::new(),
                },
                auxiliaries: Vec::new(),
                audit: Vec::new(),
            },
        };
        self.store
            .apply_replicated_entry(CommitNumber(number_value), &writing)?;
        if let ReplicatedEntry::ProtocolActivation(v) = entry {
            let mut active = self.protocol.lock().unwrap_or_else(|p| p.into_inner());
            *active = *v;
        }
        if let ReplicatedEntry::ReadOnly(v) = entry {
            self.store.define_read_only(*v);
        }
        Ok(ApplicationResult::WasApplied)
    }
    /// Installs a full stream only if it extends the local prefix, in one atomic transaction.
    pub fn install_snapshot(&self, flow: SnapshotFlow) -> Result<(), StorageError> {
        if flow.version_format != crate::format::VERSION_FORMAT {
            return Err(StorageError::SnapshotInvalid {
                reason: "unknown format version".to_owned(),
            });
        }
        if flow.last_applied.0 < flow.offset {
            return Err(StorageError::SnapshotInvalid {
                reason: "offset inconsistent with dernier_applique".to_owned(),
            });
        }
        let mut records = Vec::new();
        let mut flow_bytes = 0usize;
        for chunk in &flow.chunks {
            if chunk.len() > 8 * 1024 * 1024 {
                return Err(StorageError::SnapshotInvalid {
                    reason: "chunk exceeds 8 MiB".to_owned(),
                });
            }
            let mut pos = 0usize;
            while pos < chunk.len() {
                if chunk.len() - pos < 4 {
                    return Err(StorageError::SnapshotInvalid {
                        reason: "length truncated".to_owned(),
                    });
                }
                let n = u32::from_le_bytes(
                    chunk[pos..pos + 4]
                        .try_into()
                        .map_err(|_| corrupted("length truncated"))?,
                ) as usize;
                pos += 4;
                if n > chunk.len() - pos {
                    return Err(StorageError::SnapshotInvalid {
                        reason: "entry truncated".to_owned(),
                    });
                }
                flow_bytes =
                    flow_bytes
                        .checked_add(n)
                        .ok_or_else(|| StorageError::SnapshotInvalid {
                            reason: "total size of the stream overflowed".to_owned(),
                        })?;
                if flow_bytes > MEMORY_CAP_J8 {
                    return Err(StorageError::SnapshotInvalid {
                        reason: "stream exceeds the J8 memory limit".to_owned(),
                    });
                }
                records.push(chunk[pos..pos + n].to_vec());
                pos += n;
                if records.len() > 1_000_000 {
                    return Err(StorageError::SnapshotInvalid {
                        reason: "snapshot too large".to_owned(),
                    });
                }
            }
        }
        if flow.last_applied.0 != records.len() as u64 {
            return Err(StorageError::SnapshotInvalid {
                reason: "final index inconsistent".to_owned(),
            });
        }
        let mut decoded_items = Vec::with_capacity(records.len());
        for (i, bytes) in records.iter().enumerate() {
            let (entry, annexes) =
                crate::format::decode_entry_with_annexes(bytes, self.schemas.as_ref()).map_err(
                    |e| StorageError::SnapshotInvalid {
                        reason: e.to_string(),
                    },
                )?;
            if entry.index != i as u64 + 1 {
                return Err(StorageError::SnapshotInvalid {
                    reason: "gap in the stream indexes".to_owned(),
                });
            }
            let mut changes = convert_changes(entry.commit.changes);
            for a in annexes {
                crate::engine::validate_annex_key(&a.key).map_err(|e| {
                    StorageError::SnapshotInvalid {
                        reason: e.to_string(),
                    }
                })?;
                changes.push(DeviceChange::Annex {
                    key: a.key,
                    bytes: a.bytes,
                });
            }
            decoded_items.push(ReplicatedWrite {
                commit: NewCommit {
                    author: entry.commit.author,
                    message: entry.commit.message,
                    timestamp: entry.commit.timestamp,
                    changes,
                },
                auxiliaries: Vec::new(),
                audit: Vec::new(),
            });
        }
        let (local, local_last) = self.store.read_raw_log_snapshot()?;
        if local_last.map_or(0, |n| n.0) != local.len() as u64 {
            return Err(StorageError::Corrupted {
                table: "journal".to_owned(),
                key: "dernier_index".to_owned(),
                reason: "inconsistent local log length".to_owned(),
            });
        }
        if local.len() > records.len()
            || local
                .iter()
                .enumerate()
                .any(|(i, (_, bytes))| records.get(i) != Some(bytes))
        {
            return Err(StorageError::SnapshotInvalid {
                reason: "the local store diverges from the prefix".to_owned(),
            });
        }
        if local.len() < decoded_items.len() {
            self.store.apply_replicated_batch(
                CommitNumber(local.len() as u64 + 1),
                &decoded_items[local.len()..],
            )?;
        }
        Ok(())
    }
}

/// Bounded stream of historical entries used as a Raft snapshot.
#[derive(Debug, Clone)]
pub struct SnapshotFlow {
    /// Stream encoding version.
    pub version_format: u16,
    /// Offset between Raft index and commit number.
    pub offset: u64,
    /// Last commit number present in the stream.
    pub last_applied: CommitNumber,
    /// Deterministic chunks, each limited to 8 MiB.
    pub chunks: Vec<Vec<u8>>,
}

/// Builds a snapshot from the applied log of the store.
#[derive(Debug)]
pub struct SnapshotBuilder {
    store: Arc<Store>,
    offset: u64,
}

impl SnapshotBuilder {
    /// Pairs the business log and the persistent offset to serialize into the stream.
    pub fn new(store: Arc<Store>, offset: u64) -> Self {
        Self { store, offset }
    }
    /// Builds the stream up to the last applied commit, without gaps.
    pub fn build(&self) -> Result<SnapshotFlow, StorageError> {
        let (raw_log, last_opt) = self.store.read_raw_log_snapshot()?;
        let last = last_opt.map_or(0, |n| n.0);
        if raw_log.len() as u64 != last {
            return Err(StorageError::Corrupted {
                table: "journal".to_owned(),
                key: "dernier_index".to_owned(),
                reason: format!(
                    "raw log count {} differs from dernier_index {}",
                    raw_log.len(),
                    last
                ),
            });
        }
        let mut chunks = Vec::new();
        let mut current = Vec::new();
        let mut counter = 0usize;
        for (_, bytes) in raw_log {
            let size = bytes.len().saturating_add(4);
            if !current.is_empty()
                && (counter >= 1000 || current.len().saturating_add(size) > 8 * 1024 * 1024)
            {
                chunks.push(std::mem::take(&mut current));
                counter = 0;
            }
            let n = u32::try_from(bytes.len()).map_err(|_| StorageError::InsufficientSpace {
                message: "entry too large for a snapshot".to_owned(),
            })?;
            current.extend_from_slice(&n.to_le_bytes());
            current.extend_from_slice(&bytes);
            counter += 1;
        }
        if !current.is_empty() {
            chunks.push(current);
        }
        Ok(SnapshotFlow {
            version_format: crate::format::VERSION_FORMAT,
            offset: self.offset,
            last_applied: CommitNumber(last),
            chunks,
        })
    }
}

/// Fingerprints present in an entry, for decode validation.
#[derive(Debug, Clone)]
pub struct EntryFingerprints {
    /// Schema used by the written configuration.
    pub schema: SchemaFingerprint,
}

fn meta_corrupted(key: &str, reason: &str) -> StorageError {
    StorageError::Corrupted {
        table: "raft_meta".to_owned(),
        key: key.to_owned(),
        reason: reason.to_owned(),
    }
}

/// Encodes an `openraft::Vote<u64>` into a fixed 23-byte CRC-32 framed binary record.
pub fn encode_vote_v2(vote: &openraft::Vote<u64>) -> Vec<u8> {
    let mut out = Vec::with_capacity(23);
    out.extend_from_slice(&crate::format::VERSION_FORMAT.to_le_bytes());
    out.extend_from_slice(&vote.leader_id().term.to_le_bytes());
    out.extend_from_slice(&vote.leader_id().node_id.to_le_bytes());
    out.push(u8::from(vote.is_committed()));
    let crc = crate::format::checksum_control(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    out
}

/// Decodes a CRC-32 framed `openraft::Vote<u64>` record from `raft_meta`.
pub fn decode_vote_v2(bytes: &[u8]) -> Result<openraft::Vote<u64>, StorageError> {
    if bytes.len() != 23 {
        return Err(meta_corrupted(META_KEY_VOTE_V2, "invalid vote_v2 length"));
    }
    let version = u16::from_le_bytes([bytes[0], bytes[1]]);
    if version != crate::format::VERSION_FORMAT {
        return Err(StorageError::UnknownFormat {
            found_entry: version,
            expected_value: crate::format::VERSION_FORMAT,
        });
    }
    let crc = u32::from_le_bytes([bytes[19], bytes[20], bytes[21], bytes[22]]);
    if crc != crate::format::checksum_control(&bytes[..19]) {
        return Err(meta_corrupted(META_KEY_VOTE_V2, "invalid vote_v2 checksum"));
    }
    let term = u64::from_le_bytes([
        bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7], bytes[8], bytes[9],
    ]);
    let node_id = u64::from_le_bytes([
        bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15], bytes[16], bytes[17],
    ]);
    match bytes[18] {
        0 => Ok(openraft::Vote::new(term, node_id)),
        1 => Ok(openraft::Vote::new_committed(term, node_id)),
        _ => Err(meta_corrupted(
            META_KEY_VOTE_V2,
            "invalid vote_v2 committed flag",
        )),
    }
}

/// Encodes an `openraft::LogId<u64>` into a fixed 30-byte CRC-32 framed binary record.
pub fn encode_log_id_v2(log_id: &openraft::LogId<u64>) -> Vec<u8> {
    let mut out = Vec::with_capacity(30);
    out.extend_from_slice(&crate::format::VERSION_FORMAT.to_le_bytes());
    out.extend_from_slice(&log_id.leader_id.term.to_le_bytes());
    out.extend_from_slice(&log_id.leader_id.node_id.to_le_bytes());
    out.extend_from_slice(&log_id.index.to_le_bytes());
    let crc = crate::format::checksum_control(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    out
}

/// Decodes a CRC-32 framed `openraft::LogId<u64>` record from `raft_meta`.
pub fn decode_log_id_v2(key: &str, bytes: &[u8]) -> Result<openraft::LogId<u64>, StorageError> {
    if bytes.len() != 30 {
        return Err(meta_corrupted(key, "invalid log_id_v2 length"));
    }
    let version = u16::from_le_bytes([bytes[0], bytes[1]]);
    if version != crate::format::VERSION_FORMAT {
        return Err(StorageError::UnknownFormat {
            found_entry: version,
            expected_value: crate::format::VERSION_FORMAT,
        });
    }
    let crc = u32::from_le_bytes([bytes[26], bytes[27], bytes[28], bytes[29]]);
    if crc != crate::format::checksum_control(&bytes[..26]) {
        return Err(meta_corrupted(key, "invalid log_id_v2 checksum"));
    }
    let term = u64::from_le_bytes([
        bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7], bytes[8], bytes[9],
    ]);
    let node_id = u64::from_le_bytes([
        bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15], bytes[16], bytes[17],
    ]);
    let index = u64::from_le_bytes([
        bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23], bytes[24], bytes[25],
    ]);
    Ok(openraft::LogId::new(
        openraft::CommittedLeaderId::new(term, node_id),
        index,
    ))
}

/// Encodes an `openraft::Entry<TypeConfigNos>` with CRC-32 framing without bloating binary payloads.
pub fn encode_openraft_entry(
    entry: &openraft::Entry<TypeConfigNos>,
) -> Result<Vec<u8>, StorageError> {
    let mut body = Vec::new();
    write_u64(&mut body, entry.log_id.leader_id.term);
    write_u64(&mut body, entry.log_id.leader_id.node_id);
    write_u64(&mut body, entry.log_id.index);
    match &entry.payload {
        openraft::EntryPayload::Blank => body.push(0),
        openraft::EntryPayload::Normal(data) => {
            if data.len() > MEMORY_CAP_J8 {
                return Err(StorageError::InsufficientSpace {
                    message: "Raft v2 entry payload exceeds J8 memory limit".to_owned(),
                });
            }
            body.push(1);
            write_bytes(&mut body, data)?;
        }
        openraft::EntryPayload::Membership(m) => {
            let json = serde_json::to_vec(m).map_err(|e| err_engine(e.to_string()))?;
            if json.len() > EXTENSION_CAP {
                return Err(StorageError::InsufficientSpace {
                    message: "Raft v2 membership exceeds 4 MiB".to_owned(),
                });
            }
            body.push(2);
            write_bytes(&mut body, &json)?;
        }
    }
    if body.len() > MEMORY_CAP_J8 {
        return Err(StorageError::InsufficientSpace {
            message: "Raft v2 entry exceeds J8 memory limit".to_owned(),
        });
    }
    let size = u32::try_from(body.len()).map_err(|_| StorageError::InsufficientSpace {
        message: "Raft v2 entry payload too large".to_owned(),
    })?;
    let mut out = Vec::with_capacity(body.len().saturating_add(10));
    out.extend_from_slice(&crate::format::VERSION_FORMAT.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&body);
    let crc = crate::format::checksum_control(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    Ok(out)
}

/// Decodes a CRC-32 framed `openraft::Entry<TypeConfigNos>`.
pub fn decode_openraft_entry(bytes: &[u8]) -> Result<openraft::Entry<TypeConfigNos>, StorageError> {
    if bytes.len() > MEMORY_CAP_J8 {
        return Err(StorageError::InsufficientSpace {
            message: "Raft v2 entry exceeds J8 memory limit".to_owned(),
        });
    }
    if bytes.len() < 35 {
        return Err(corrupted("Raft v2 entry too short"));
    }
    let version = u16::from_le_bytes([bytes[0], bytes[1]]);
    if version != crate::format::VERSION_FORMAT {
        return Err(StorageError::UnknownFormat {
            found_entry: version,
            expected_value: crate::format::VERSION_FORMAT,
        });
    }
    let length = u32::from_le_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]) as usize;
    if length != bytes.len().saturating_sub(10) {
        return Err(corrupted("Raft v2 entry length inconsistent"));
    }
    let crc_pos = bytes.len() - 4;
    let crc = u32::from_le_bytes(
        bytes[crc_pos..]
            .try_into()
            .map_err(|_| corrupted("Raft v2 CRC truncated"))?,
    );
    if crc != crate::format::checksum_control(&bytes[..crc_pos]) {
        return Err(corrupted("Raft v2 invalid checksum"));
    }
    let mut r = Reader {
        data: &bytes[6..crc_pos],
        pos: 0,
    };
    let term = r.u64()?;
    let node_id = r.u64()?;
    let index = r.u64()?;
    let payload = match r.u8()? {
        0 => openraft::EntryPayload::Blank,
        1 => openraft::EntryPayload::Normal(r.bytes()?.to_vec()),
        2 => {
            let raw = r.bytes()?;
            if raw.len() > EXTENSION_CAP {
                return Err(corrupted("Raft v2 membership exceeds 4 MiB"));
            }
            let m: openraft::Membership<u64, openraft::BasicNode> =
                serde_json::from_slice(raw).map_err(|_| corrupted("invalid membership JSON"))?;
            openraft::EntryPayload::Membership(m)
        }
        _ => return Err(corrupted("unknown Raft v2 entry payload tag")),
    };
    if r.remaining() != 0 {
        return Err(corrupted("extra bytes after Raft v2 entry"));
    }
    Ok(openraft::Entry {
        log_id: openraft::LogId::new(openraft::CommittedLeaderId::new(term, node_id), index),
        payload,
    })
}

/// Encodes a [`SnapshotFlow`] and state-machine flags (`protocol`, `read_only`) into a single CRC-32 framed buffer.
pub fn encode_snapshot_envelope(
    flow: &SnapshotFlow,
    active_protocol: u16,
    read_only: bool,
) -> Result<Vec<u8>, StorageError> {
    let mut body = Vec::new();
    body.extend_from_slice(&flow.version_format.to_le_bytes());
    write_u64(&mut body, flow.offset);
    write_u64(&mut body, flow.last_applied.0);
    body.extend_from_slice(&active_protocol.to_le_bytes());
    body.push(u8::from(read_only));
    write_u32(&mut body, flow.chunks.len())?;
    for chunk in &flow.chunks {
        if chunk.len() > 8 * 1024 * 1024 {
            return Err(StorageError::SnapshotInvalid {
                reason: "chunk exceeds 8 MiB".to_owned(),
            });
        }
        write_bytes(&mut body, chunk)?;
    }
    if body.len() > MEMORY_CAP_J8 {
        return Err(StorageError::InsufficientSpace {
            message: "snapshot envelope exceeds J8 memory limit".to_owned(),
        });
    }
    let size = u32::try_from(body.len()).map_err(|_| StorageError::InsufficientSpace {
        message: "snapshot envelope too large".to_owned(),
    })?;
    let mut out = Vec::with_capacity(body.len().saturating_add(10));
    out.extend_from_slice(&crate::format::VERSION_FORMAT.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&body);
    let crc = crate::format::checksum_control(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    Ok(out)
}

/// Decodes a CRC-32 framed snapshot buffer back into `(SnapshotFlow, active_protocol, read_only)`.
pub fn decode_snapshot_envelope(bytes: &[u8]) -> Result<(SnapshotFlow, u16, bool), StorageError> {
    if bytes.len() > MEMORY_CAP_J8 {
        return Err(StorageError::SnapshotInvalid {
            reason: "snapshot envelope exceeds J8 memory limit".to_owned(),
        });
    }
    if bytes.len() < 35 {
        return Err(StorageError::SnapshotInvalid {
            reason: "snapshot envelope too short".to_owned(),
        });
    }
    let version = u16::from_le_bytes([bytes[0], bytes[1]]);
    if version != crate::format::VERSION_FORMAT {
        return Err(StorageError::SnapshotInvalid {
            reason: "unknown snapshot envelope format version".to_owned(),
        });
    }
    let length = u32::from_le_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]) as usize;
    if length != bytes.len().saturating_sub(10) {
        return Err(StorageError::SnapshotInvalid {
            reason: "snapshot envelope length inconsistent".to_owned(),
        });
    }
    let crc_pos = bytes.len() - 4;
    let crc = u32::from_le_bytes(bytes[crc_pos..].try_into().map_err(|_| {
        StorageError::SnapshotInvalid {
            reason: "snapshot CRC truncated".to_owned(),
        }
    })?);
    if crc != crate::format::checksum_control(&bytes[..crc_pos]) {
        return Err(StorageError::SnapshotInvalid {
            reason: "snapshot envelope invalid checksum".to_owned(),
        });
    }
    let mut r = Reader {
        data: &bytes[6..crc_pos],
        pos: 0,
    };
    let version_format = r.u16().map_err(|_| StorageError::SnapshotInvalid {
        reason: "truncated version_format".to_owned(),
    })?;
    let offset = r.u64().map_err(|_| StorageError::SnapshotInvalid {
        reason: "truncated offset".to_owned(),
    })?;
    let last_applied = r.u64().map_err(|_| StorageError::SnapshotInvalid {
        reason: "truncated last_applied".to_owned(),
    })?;
    let active_protocol = r.u16().map_err(|_| StorageError::SnapshotInvalid {
        reason: "truncated active_protocol".to_owned(),
    })?;
    let read_only = match r.u8().map_err(|_| StorageError::SnapshotInvalid {
        reason: "truncated read_only".to_owned(),
    })? {
        0 => false,
        1 => true,
        _ => {
            return Err(StorageError::SnapshotInvalid {
                reason: "invalid read_only boolean".to_owned(),
            });
        }
    };
    let chunk_count = r.u32().map_err(|_| StorageError::SnapshotInvalid {
        reason: "truncated chunk count".to_owned(),
    })? as usize;
    if chunk_count > r.remaining() / 4 {
        return Err(StorageError::SnapshotInvalid {
            reason: "chunk count exceeds remaining bytes".to_owned(),
        });
    }
    let mut chunks = Vec::with_capacity(chunk_count);
    for _ in 0..chunk_count {
        let chunk = r
            .bytes()
            .map_err(|_| StorageError::SnapshotInvalid {
                reason: "truncated chunk".to_owned(),
            })?
            .to_vec();
        if chunk.len() > 8 * 1024 * 1024 {
            return Err(StorageError::SnapshotInvalid {
                reason: "chunk exceeds 8 MiB".to_owned(),
            });
        }
        chunks.push(chunk);
    }
    if r.remaining() != 0 {
        return Err(StorageError::SnapshotInvalid {
            reason: "extra bytes after snapshot envelope".to_owned(),
        });
    }
    Ok((
        SnapshotFlow {
            version_format,
            offset,
            last_applied: CommitNumber(last_applied),
            chunks,
        },
        active_protocol,
        read_only,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn context() -> Arc<nos_yang::context::YangContext> {
        Arc::new(
            nos_yang::context::ContextBuilder::new()
                .compile()
                .expect("test context"),
        )
    }

    // exigence: BRIEF-TECH-8
    #[test]
    fn codec_encodes_join_auxiliary_and_config() {
        let member = PairConfigure {
            id: 9,
            address: "node:7000".to_owned(),
            name: "node".to_owned(),
        };
        let join = ReplicatedEntry::Join {
            members: vec![member.clone()],
        };
        let bytes = encode_replicated_entry(&join).expect("encode join");
        let decoded = decode_replicated_entry(&bytes, &context()).expect("decode join");
        assert!(matches!(decoded, ReplicatedEntry::Join { members } if members == vec![member]));

        let schema = context();
        let writing = ReplicatedEntry::Write(ReplicatedWrite {
            commit: NewCommit {
                author: "test".to_owned(),
                message: "codec".to_owned(),
                timestamp: crate::engine::Timestamp(2),
                changes: vec![DeviceChange::Config {
                    device: crate::engine::DeviceId::new("codec").expect("identifier"),
                    base: None,
                    difference: nos_data::diff::Difference::empty(Arc::clone(&schema)),
                }],
            },
            auxiliaries: vec![Operation {
                space: "file".to_owned(),
                key: "42".to_owned(),
                value: Some(vec![4, 2]),
                expected_version: Some(3),
            }],
            audit: Vec::new(),
        });
        let bytes = encode_replicated_entry(&writing).expect("encode write");
        let decoded = decode_replicated_entry(&bytes, &schema).expect("decode write");
        assert_eq!(
            std::mem::discriminant(&decoded),
            std::mem::discriminant(&writing)
        );
        let ReplicatedEntry::Write(e) = decoded else {
            return;
        };
        assert_eq!(e.auxiliaries[0].space, "file");
        assert_eq!(e.auxiliaries[0].key, "42");
        assert_eq!(e.auxiliaries[0].expected_version, Some(3));
        assert_eq!(
            encode_replicated_entry(&ReplicatedEntry::Write(e)).expect("re-encode"),
            bytes
        );
    }

    // exigence: NSO-HA-REPLICATION-01
    #[test]
    fn log_in_memory_truncated_and_refuses_inconsistent_vote() {
        let log = RaftLog::in_memory(LogOptions::default());
        let load = encode_replicated_entry(&ReplicatedEntry::Empty).expect("empty payload");
        let entries = (1..=4)
            .map(|index| RaftLogEntry {
                index,
                term: 1,
                load: load.clone(),
            })
            .collect::<Vec<_>>();
        assert!(log.add(&entries).is_ok());
        assert!(log.truncate_after(2).is_ok());
        assert_eq!(log.last_index().expect("last index"), Some(2));
        assert!(
            log.add(&[RaftLogEntry {
                index: 4,
                term: 2,
                load
            }])
            .is_err()
        );
        assert!(
            log.record_vote(PersistentVote {
                term: 3,
                candidate: Some(1)
            })
            .is_ok()
        );
        assert!(
            log.record_vote(PersistentVote {
                term: 3,
                candidate: Some(2)
            })
            .is_err()
        );
        assert_eq!(log.last_index_purge().expect("purged index"), None);
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn decode_refuses_crc_and_boolean_out_of_domain() {
        let mut bytes = encode_replicated_entry(&ReplicatedEntry::Empty).expect("empty entry");
        bytes[6] = 77;
        let end = bytes.len() - 4;
        let crc = crate::format::checksum_control(&bytes[..end]);
        bytes[end..].copy_from_slice(&crc.to_le_bytes());
        assert!(matches!(
            decode_replicated_entry(&bytes, &context()),
            Err(StorageError::Corrupted { .. })
        ));

        let mut bool_invalid =
            encode_replicated_entry(&ReplicatedEntry::ReadOnly(true)).expect("read-only entry");
        bool_invalid[7] = 2;
        let end = bool_invalid.len() - 4;
        let crc = crate::format::checksum_control(&bool_invalid[..end]);
        bool_invalid[end..].copy_from_slice(&crc.to_le_bytes());
        assert!(matches!(
            decode_replicated_entry(&bool_invalid, &context()),
            Err(StorageError::Corrupted { .. })
        ));
    }

    fn create_audit_entry(
        index: u64,
        previous_entry: crate::audit::Fingerprint,
        user: &str,
        commit: Option<CommitNumber>,
    ) -> crate::audit::AuditEntry {
        let actor =
            crate::audit::ActorIdentity::new_value(user, crate::audit::EntryListener::Restconf)
                .expect("actor")
                .with_address("192.0.2.10".parse().ok())
                .with_session("sess-9")
                .expect("session");
        let mut evnt = crate::audit::AuditEvent::new(
            crate::engine::Timestamp(42),
            actor,
            crate::audit::EventKind::Commit,
        );
        evnt.transaction = Some("tx-7".to_owned());
        evnt.trace = Some("0123456789abcdef0123456789abcdef".to_owned());
        evnt.commit = commit;
        evnt.paths.push(crate::audit::TouchPath {
            device: Some(crate::engine::DeviceId::new("pe1").expect("id")),
            path: "/interfaces/interface[name='eth0']".to_owned(),
            operation: crate::audit::OperationPath::Modify,
            value: Some("up".to_owned()),
        });
        evnt.outcome = crate::audit::Outcome::Success;
        evnt.details.push("detail".to_owned());
        let mut entry = crate::audit::AuditEntry {
            index,
            event: evnt,
            fingerprint_previous: previous_entry,
            fingerprint: crate::audit::Fingerprint::ZERO,
        };
        entry.fingerprint = entry
            .fingerprint_expected(&previous_entry)
            .expect("audit fingerprint");
        entry
    }

    // exigence: BRIEF-SIG-1
    #[test]
    fn codec_entry_write_with_audit_and_limits() {
        let schema = context();
        let a1 = create_audit_entry(
            1,
            crate::audit::Fingerprint::ZERO,
            "alice",
            Some(CommitNumber(1)),
        );
        let writing = ReplicatedEntry::Write(ReplicatedWrite {
            commit: NewCommit {
                author: "alice".to_owned(),
                message: "audit+auxiliary".to_owned(),
                timestamp: crate::engine::Timestamp(42),
                changes: vec![DeviceChange::Record {
                    device: crate::engine::DeviceId::new("pe1").expect("id"),
                    record: Some(b"ok".to_vec()),
                }],
            },
            auxiliaries: vec![Operation {
                space: "file".to_owned(),
                key: "1".to_owned(),
                value: Some(b"abc".to_vec()),
                expected_version: None,
            }],
            audit: vec![a1.clone()],
        });
        let bytes = encode_replicated_entry(&writing).expect("encoder");
        let decoded = decode_replicated_entry(&bytes, &schema).expect("decode");
        assert!(matches!(&decoded, ReplicatedEntry::Write(_)));
        let ReplicatedEntry::Write(e) = decoded else {
            return;
        };
        assert_eq!(e.audit, vec![a1]);
        assert_eq!(
            encode_replicated_entry(&ReplicatedEntry::Write(e)).expect("re-encode"),
            bytes
        );

        let corrupted_bytes = &bytes;
        let crc_pos = corrupted_bytes.len() - 4;
        // Corrupts byte `listener` or a length in the audit section (just before the final byte of the fingerprints),
        // and appends extra bytes after recomputing the CRC to verify structural rejection.
        let pos_body_end = crc_pos;
        let mut invalid_body = Vec::with_capacity(corrupted_bytes.len() + 2);
        invalid_body.extend_from_slice(&corrupted_bytes[..pos_body_end]);
        invalid_body.push(0xAA);
        let new_size = (invalid_body.len() - 6) as u32;
        invalid_body[2..6].copy_from_slice(&new_size.to_le_bytes());
        let crc = crate::format::checksum_control(&invalid_body);
        invalid_body.extend_from_slice(&crc.to_le_bytes());
        assert!(matches!(
            decode_replicated_entry(&invalid_body, &schema),
            Err(StorageError::Corrupted { .. })
        ));
        // Replaces the audit count on a minimal write, without allocation.
        let empty = encode_replicated_entry(&ReplicatedEntry::Write(ReplicatedWrite {
            commit: NewCommit {
                author: "a".to_owned(),
                message: "m".to_owned(),
                timestamp: crate::engine::Timestamp(1),
                changes: Vec::new(),
            },
            auxiliaries: Vec::new(),
            audit: Vec::new(),
        }))
        .expect("encoder minimal");
        let mut audit_huge = empty;
        let crc_pos = audit_huge.len() - 4;
        audit_huge[crc_pos - 4..crc_pos].copy_from_slice(&u32::MAX.to_le_bytes());
        let crc = crate::format::checksum_control(&audit_huge[..crc_pos]);
        audit_huge[crc_pos..].copy_from_slice(&crc.to_le_bytes());
        assert!(matches!(
            decode_replicated_entry(&audit_huge, &schema),
            Err(StorageError::Corrupted { .. })
        ));
    }

    // exigence: NSO-HA-REPLICATION-01
    #[test]
    fn machine_applies_audit_atomically_and_refuses_broken_chain() {
        let store = Arc::new(Store::in_memory().expect("store"));
        store.define_read_only(true);
        let machine = StateMachine::new_value(
            Arc::clone(&store),
            Arc::new(context()) as Arc<dyn SchemasProvider>,
        );

        let a1 = create_audit_entry(
            1,
            crate::audit::Fingerprint::ZERO,
            "alice",
            Some(CommitNumber(1)),
        );
        let a2 = create_audit_entry(2, a1.fingerprint, "bob", Some(CommitNumber(1)));
        let valid = ReplicatedEntry::Write(ReplicatedWrite {
            commit: NewCommit {
                author: "alice".to_owned(),
                message: "c1".to_owned(),
                timestamp: crate::engine::Timestamp(42),
                changes: vec![DeviceChange::Record {
                    device: crate::engine::DeviceId::new("a1").expect("id"),
                    record: Some(b"ok".to_vec()),
                }],
            },
            auxiliaries: vec![Operation {
                space: "file".to_owned(),
                key: "k".to_owned(),
                value: Some(vec![1]),
                expected_version: None,
            }],
            audit: vec![a1.clone(), a2.clone()],
        });

        assert_eq!(
            machine.apply(0, &valid).expect("application 0"),
            ApplicationResult::WasApplied
        );
        assert!(store.is_read_only());
        let audit_log =
            crate::audit::AuditLog::open(Arc::clone(&store), crate::audit::ConfigAudit::default())
                .expect("open audit");
        let proof = audit_log.verify_chain(None).expect("verify");
        assert_eq!(proof.last_index, 2);
        assert_eq!(proof.fingerprint_head, a2.fingerprint);

        let bad_chaining = create_audit_entry(
            3,
            crate::audit::Fingerprint::ZERO,
            "bob",
            Some(CommitNumber(2)),
        );
        let invalid = ReplicatedEntry::Write(ReplicatedWrite {
            commit: NewCommit {
                author: "bob".to_owned(),
                message: "c2".to_owned(),
                timestamp: crate::engine::Timestamp(43),
                changes: vec![DeviceChange::Record {
                    device: crate::engine::DeviceId::new("rollback-audit").expect("id"),
                    record: Some(b"ko".to_vec()),
                }],
            },
            auxiliaries: vec![Operation {
                space: "file".to_owned(),
                key: "k".to_owned(),
                value: Some(vec![2]),
                expected_version: Some(1),
            }],
            audit: vec![bad_chaining],
        });
        assert!(matches!(
            machine.apply(1, &invalid),
            Err(StorageError::Corrupted { .. })
        ));
        assert_eq!(store.last_commit().expect("last"), Some(CommitNumber(1)));
        assert_eq!(
            store
                .read_auxiliary("file", "k")
                .expect("auxiliary")
                .map(|v| v.bytes),
            Some(vec![1])
        );
        assert!(
            store
                .read_record(&crate::engine::DeviceId::new("rollback-audit").expect("id"))
                .expect("record")
                .is_none()
        );
    }

    // exigence: NSO-HA-RAFT-17
    #[test]
    fn snapshot_atomic_failure_in_middle_leaves_no_prefix() {
        let target = Arc::new(Store::in_memory().expect("target"));
        let schema = context();

        let r1 = crate::format::encode_entry_with_annexes(
            &crate::format::LogEntry {
                index: 1,
                term: 0,
                commit: crate::format::RecordedCommit::from_commit(&NewCommit {
                    author: "alice".to_owned(),
                    message: "c1".to_owned(),
                    timestamp: crate::engine::Timestamp(1),
                    changes: vec![DeviceChange::Record {
                        device: crate::engine::DeviceId::new("snap-ok").expect("id"),
                        record: Some(b"v1".to_vec()),
                    }],
                }),
            },
            &[],
        )
        .expect("r1");
        let r2 = crate::format::encode_entry_with_annexes(
            &crate::format::LogEntry {
                index: 2,
                term: 0,
                commit: crate::format::RecordedCommit::from_commit(&NewCommit {
                    author: "alice".to_owned(),
                    message: "c2".to_owned(),
                    timestamp: crate::engine::Timestamp(2),
                    changes: vec![DeviceChange::Config {
                        device: crate::engine::DeviceId::new("unknown").expect("id"),
                        base: None,
                        difference: nos_data::diff::Difference::empty(Arc::clone(&schema)),
                    }],
                }),
            },
            &[],
        )
        .expect("r2");

        let mut chunk = Vec::new();
        for rec in [&r1, &r2] {
            chunk.extend_from_slice(&(rec.len() as u32).to_le_bytes());
            chunk.extend_from_slice(rec);
        }
        let flow = SnapshotFlow {
            version_format: crate::format::VERSION_FORMAT,
            offset: 0,
            last_applied: CommitNumber(2),
            chunks: vec![chunk],
        };

        let outcome = StateMachine::new_value(
            Arc::clone(&target),
            Arc::new(schema) as Arc<dyn SchemasProvider>,
        )
        .install_snapshot(flow);
        assert!(matches!(outcome, Err(StorageError::UnknownDevice { .. })));
        assert_eq!(target.last_commit().expect("last"), None);
        assert!(target.records().expect("records").is_empty());
    }

    // exigence: BRIEF-TECH-8
    #[test]
    fn snapshot_offset_inconsistent_and_overflow_apply() {
        let store = Arc::new(Store::in_memory().expect("store"));
        let machine = StateMachine::new_with_offset(
            Arc::clone(&store),
            Arc::new(context()) as Arc<dyn SchemasProvider>,
            5,
        );
        assert!(matches!(
            machine.apply(u64::MAX, &ReplicatedEntry::Empty),
            Err(StorageError::Corrupted { .. })
        ));
        let flow_invalid = SnapshotFlow {
            version_format: crate::format::VERSION_FORMAT,
            offset: 5,
            last_applied: CommitNumber(2),
            chunks: Vec::new(),
        };
        assert!(matches!(
            machine.install_snapshot(flow_invalid),
            Err(StorageError::SnapshotInvalid { .. })
        ));
    }

    #[test]
    fn core02_encode_decode_replicated_write_preserves_commit_annexes_and_order()
    -> Result<(), Box<dyn std::error::Error>> {
        let r1 = crate::engine::DeviceId::new("r1")?;
        let actor =
            crate::audit::ActorIdentity::new_value("alice", crate::audit::EntryListener::Cli)?;
        let ev = crate::audit::AuditEvent::new(
            crate::engine::Timestamp(10),
            actor,
            crate::audit::EventKind::Action,
        );
        let mut ae = crate::audit::AuditEntry {
            index: 1,
            event: ev,
            fingerprint_previous: crate::audit::Fingerprint::ZERO,
            fingerprint: crate::audit::Fingerprint::ZERO,
        };
        ae.fingerprint = ae.fingerprint_expected(&crate::audit::Fingerprint::ZERO)?;

        let write = ReplicatedEntry::Write(ReplicatedWrite {
            commit: NewCommit {
                author: "alice".to_owned(),
                message: "mixed annex + record".to_owned(),
                timestamp: crate::engine::Timestamp(42),
                changes: vec![
                    DeviceChange::Annex {
                        key: "racine_sans_slash".to_owned(),
                        bytes: Some(b"a0".to_vec()),
                    },
                    DeviceChange::Record {
                        device: r1,
                        record: Some(b"rec1".to_vec()),
                    },
                    DeviceChange::Annex {
                        key: "service_memoire//l3vpn:vpn[name='v1']".to_owned(),
                        bytes: None,
                    },
                ],
            },
            auxiliaries: vec![Operation {
                space: "file".to_owned(),
                key: "cursor".to_owned(),
                value: Some(b"9".to_vec()),
                expected_version: Some(1),
            }],
            audit: vec![ae],
        });

        let raw = encode_replicated_entry(&write)?;
        let schema = context();
        let decoded = decode_replicated_entry(&raw, &schema)?;
        let ReplicatedEntry::Write(w) = decoded else {
            return Err("expected Write variant".into());
        };
        assert_eq!(w.commit.changes.len(), 3);
        assert!(matches!(
            &w.commit.changes[0],
            DeviceChange::Annex { key, bytes: Some(b) }
                if key == "racine_sans_slash" && b == b"a0"
        ));
        assert!(matches!(&w.commit.changes[1], DeviceChange::Record { .. }));
        assert!(matches!(
            &w.commit.changes[2],
            DeviceChange::Annex { key, bytes: None }
                if key == "service_memoire//l3vpn:vpn[name='v1']"
        ));
        assert_eq!(w.auxiliaries.len(), 1);
        assert_eq!(w.auxiliaries[0].space, "file");
        assert_eq!(w.auxiliaries[0].key, "cursor");
        assert_eq!(w.auxiliaries[0].value, Some(b"9".to_vec()));
        assert_eq!(w.audit.len(), 1);
        Ok(())
    }

    #[test]
    fn core15_snapshot_build_and_install_supports_root_annex_keys()
    -> Result<(), Box<dyn std::error::Error>> {
        let source = Arc::new(Store::in_memory()?);
        source.validate_commit(NewCommit {
            author: "alice".to_owned(),
            message: "root annex".to_owned(),
            timestamp: crate::engine::Timestamp(1),
            changes: vec![
                DeviceChange::Annex {
                    key: "annexe_sans_slash".to_owned(),
                    bytes: Some(b"payload".to_vec()),
                },
                DeviceChange::Annex {
                    key: "espace.complexe:1/cle".to_owned(),
                    bytes: Some(b"v2".to_vec()),
                },
            ],
        })?;
        let flow = SnapshotBuilder::new(Arc::clone(&source), 0).build()?;
        assert_eq!(flow.last_applied, CommitNumber(1));

        let target = Arc::new(Store::in_memory()?);
        let schema = context();
        StateMachine::new_value(
            Arc::clone(&target),
            Arc::new(schema) as Arc<dyn SchemasProvider>,
        )
        .install_snapshot(flow)?;
        assert_eq!(
            target.read_annex("annexe_sans_slash")?,
            Some(b"payload".to_vec())
        );
        assert_eq!(
            target.read_annex("espace.complexe:1/cle")?,
            Some(b"v2".to_vec())
        );
        Ok(())
    }

    #[test]
    fn core30_raft_log_rejects_corrupted_vote_and_purge_and_inverted_read()
    -> Result<(), Box<dyn std::error::Error>> {
        let mem = RaftLog::in_memory(LogOptions::default());
        let load = encode_replicated_entry(&ReplicatedEntry::Empty)?;
        mem.add(&[RaftLogEntry {
            index: 1,
            term: 1,
            load,
        }])?;
        assert!(mem.read(10, 2)?.is_empty());
        assert!(mem.read(5, 5)?.is_empty());

        let vote_path = std::env::temp_dir().join(format!(
            "nos-core30-vote-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos()
        ));
        {
            let log = RaftLog::open(&vote_path, LogOptions::default())?;
            log.record_vote(PersistentVote {
                term: 4,
                candidate: Some(2),
            })?;
        }
        {
            let db = redb::Database::open(&vote_path)?;
            let tx = db.begin_write()?;
            {
                let mut vt = tx.open_table(TABLE_RAFT_VOTE)?;
                vt.insert("vote", &[1u8, 2, 3, 4, 5][..])?;
            }
            tx.commit()?;
        }
        let vote_reopen = RaftLog::open(&vote_path, LogOptions::default());
        let _ = std::fs::remove_file(&vote_path);
        assert!(matches!(
            vote_reopen,
            Err(StorageError::Corrupted { ref table, ref key, .. })
                if table == "raft_vote" && key == "vote"
        ));

        let purge_path = std::env::temp_dir().join(format!(
            "nos-core30-purge-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos()
        ));
        {
            let _ = RaftLog::open(&purge_path, LogOptions::default())?;
        }
        {
            let db = redb::Database::open(&purge_path)?;
            let tx = db.begin_write()?;
            {
                let mut mt = tx.open_table(TABLE_RAFT_META)?;
                mt.insert("purge", &[9u8, 9, 9][..])?;
            }
            tx.commit()?;
        }
        let purge_reopen = RaftLog::open(&purge_path, LogOptions::default());
        let _ = std::fs::remove_file(&purge_path);
        assert!(matches!(
            purge_reopen,
            Err(StorageError::Corrupted { ref table, ref key, .. })
                if table == "raft_meta" && key == "purge"
        ));
        Ok(())
    }

    #[test]
    fn f5_vote_v2_and_log_id_v2_codecs_cover_all_boundaries()
    -> Result<(), Box<dyn std::error::Error>> {
        let v_uncommitted = openraft::Vote::new(7, 3);
        let enc_u = encode_vote_v2(&v_uncommitted);
        assert_eq!(enc_u.len(), 23);
        assert_eq!(decode_vote_v2(&enc_u)?, v_uncommitted);

        let v_committed = openraft::Vote::new_committed(9, 2);
        let enc_c = encode_vote_v2(&v_committed);
        assert_eq!(decode_vote_v2(&enc_c)?, v_committed);

        assert!(decode_vote_v2(&enc_c[..22]).is_err());
        let mut bad_ver = enc_c.clone();
        bad_ver[0] ^= 0xFF;
        assert!(matches!(
            decode_vote_v2(&bad_ver),
            Err(StorageError::UnknownFormat { .. })
        ));
        let mut bad_crc = enc_c.clone();
        bad_crc[10] ^= 1;
        assert!(decode_vote_v2(&bad_crc).is_err());
        let mut bad_flag = enc_c;
        bad_flag[18] = 2;
        let crc = crate::format::checksum_control(&bad_flag[..19]);
        bad_flag[19..23].copy_from_slice(&crc.to_le_bytes());
        assert!(decode_vote_v2(&bad_flag).is_err());

        let lid = openraft::LogId::new(openraft::CommittedLeaderId::new(4, 1), 99);
        let enc_l = encode_log_id_v2(&lid);
        assert_eq!(enc_l.len(), 30);
        assert_eq!(decode_log_id_v2(META_KEY_PURGED_LOG_ID, &enc_l)?, lid);
        assert!(decode_log_id_v2(META_KEY_PURGED_LOG_ID, &enc_l[..29]).is_err());
        let mut bad_lid_ver = enc_l.clone();
        bad_lid_ver[0] ^= 1;
        assert!(matches!(
            decode_log_id_v2(META_KEY_PURGED_LOG_ID, &bad_lid_ver),
            Err(StorageError::UnknownFormat { .. })
        ));
        let mut bad_lid_crc = enc_l;
        bad_lid_crc[18] ^= 1;
        assert!(decode_log_id_v2(META_KEY_PURGED_LOG_ID, &bad_lid_crc).is_err());
        Ok(())
    }

    #[test]
    fn f5_openraft_entry_and_snapshot_envelope_codecs_validate_bounds()
    -> Result<(), Box<dyn std::error::Error>> {
        let lid0 = openraft::LogId::new(openraft::CommittedLeaderId::new(0, 0), 0);
        let mut nodes = BTreeMap::new();
        nodes.insert(1u64, openraft::BasicNode::new("127.0.0.1:4571"));
        nodes.insert(2u64, openraft::BasicNode::new("127.0.0.1:4572"));
        nodes.insert(3u64, openraft::BasicNode::new("127.0.0.1:4573"));
        let mem = openraft::Membership::new(vec![nodes.keys().copied().collect()], nodes);
        let e_mem = openraft::Entry::<TypeConfigNos> {
            log_id: lid0,
            payload: openraft::EntryPayload::Membership(mem),
        };
        let raw_mem = encode_openraft_entry(&e_mem)?;
        assert_eq!(decode_openraft_entry(&raw_mem)?, e_mem);

        let e_blank = openraft::Entry::<TypeConfigNos> {
            log_id: openraft::LogId::new(openraft::CommittedLeaderId::new(1, 1), 1),
            payload: openraft::EntryPayload::Blank,
        };
        let raw_blank = encode_openraft_entry(&e_blank)?;
        assert_eq!(decode_openraft_entry(&raw_blank)?, e_blank);

        let e_norm = openraft::Entry::<TypeConfigNos> {
            log_id: openraft::LogId::new(openraft::CommittedLeaderId::new(2, 1), 2),
            payload: openraft::EntryPayload::Normal(vec![10, 20, 30, 40]),
        };
        let raw_norm = encode_openraft_entry(&e_norm)?;
        assert_eq!(decode_openraft_entry(&raw_norm)?, e_norm);

        assert!(decode_openraft_entry(&raw_blank[..10]).is_err());
        let mut bad_tag = raw_blank.clone();
        bad_tag[30] = 9;
        let end = bad_tag.len() - 4;
        let crc = crate::format::checksum_control(&bad_tag[..end]);
        bad_tag[end..].copy_from_slice(&crc.to_le_bytes());
        assert!(decode_openraft_entry(&bad_tag).is_err());

        let mut bad_len = raw_blank;
        bad_len[2] ^= 1;
        assert!(decode_openraft_entry(&bad_len).is_err());

        let flow = SnapshotFlow {
            version_format: crate::format::VERSION_FORMAT,
            offset: 3,
            last_applied: CommitNumber(7),
            chunks: vec![vec![1, 2, 3], vec![4, 5]],
        };
        let env = encode_snapshot_envelope(&flow, 1, true)?;
        let (dec_flow, proto, ro) = decode_snapshot_envelope(&env)?;
        assert_eq!(dec_flow.version_format, flow.version_format);
        assert_eq!(dec_flow.offset, 3);
        assert_eq!(dec_flow.last_applied, CommitNumber(7));
        assert_eq!(dec_flow.chunks, flow.chunks);
        assert_eq!(proto, 1);
        assert!(ro);

        let mut bad_env = env;
        let last = bad_env.len() - 1;
        bad_env[last] ^= 1;
        assert!(decode_snapshot_envelope(&bad_env).is_err());
        Ok(())
    }

    #[test]
    fn f5_raft_log_v2_persistence_reopen_truncate_purge_and_coexistence()
    -> Result<(), Box<dyn std::error::Error>> {
        let path = std::env::temp_dir().join(format!(
            "nos-f5-v2-log-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos()
        ));
        let mk_entry = |term: u64, index: u64| openraft::Entry::<TypeConfigNos> {
            log_id: openraft::LogId::new(openraft::CommittedLeaderId::new(term, 1), index),
            payload: openraft::EntryPayload::Normal(vec![index as u8]),
        };
        {
            let log = RaftLog::open(&path, LogOptions::default())?;
            // Coexistence with v1 vote & purge keys.
            log.record_vote(PersistentVote {
                term: 2,
                candidate: Some(1),
            })?;
            log.save_vote_v2(&openraft::Vote::new_committed(5, 2))?;
            let entries = (0..=4).map(|idx| mk_entry(1, idx)).collect::<Vec<_>>();
            log.append_v2(&entries)?;
            // Non-contiguous index rejected.
            assert!(log.append_v2(&[mk_entry(1, 7)]).is_err());
            log.save_committed_v2(Some(entries[3].log_id))?;
            log.save_sm_meta_v2(b"sm-ok")?;
            log.truncate_since_v2(entries[4].log_id)?;
            log.purge_upto_v2(entries[1].log_id)?;
            assert!(log.truncate_since_v2(entries[1].log_id).is_err());
        }
        {
            let log = RaftLog::open(&path, LogOptions::default())?;
            assert_eq!(
                log.read_vote()?,
                Some(PersistentVote {
                    term: 2,
                    candidate: Some(1),
                })
            );
            assert_eq!(
                log.read_vote_v2()?,
                Some(openraft::Vote::new_committed(5, 2))
            );
            assert_eq!(
                log.read_committed_v2()?,
                Some(openraft::LogId::new(
                    openraft::CommittedLeaderId::new(1, 1),
                    3
                ))
            );
            assert_eq!(log.read_sm_meta_v2()?, Some(b"sm-ok".to_vec()));
            let st = log.log_state_v2()?;
            assert_eq!(st.last_purged_log_id.map(|l| l.index), Some(1));
            assert_eq!(st.last_log_id.map(|l| l.index), Some(3));
            let remaining = log.read_v2(0, 10)?;
            assert_eq!(remaining.len(), 2);
            assert_eq!(remaining[0].log_id.index, 2);
            assert_eq!(remaining[1].log_id.index, 3);
            assert!(log.read_v2(5, 2)?.is_empty());
            log.save_committed_v2(None)?;
            assert_eq!(log.read_committed_v2()?, None);
            log.clear_v2()?;
            assert_eq!(log.read_vote_v2()?, None);
            assert_eq!(log.log_state_v2()?.last_log_id, None);
        }
        let _ = std::fs::remove_file(&path);
        Ok(())
    }
}
