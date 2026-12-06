//! Audit log of changes (J7; WP701 contract §2, WP711 body).
//!
//! The log keeps, for each operation, **who** (user, entry gate, source address,
//! session), **when** (UTC timestamp in milliseconds, supplied by the caller), **what** (kind,
//! paths touched, result), and the transaction and trace identifiers (`BRIEF-SIG-3`,
//! `BRIEF-SIG-4`, `NSO-OPS-AUDIT-02`, `NSO-OPS-AUDIT-07`).
//!
//! # Layout
//!
//! The entries are **annexes** of the [`Store`] (prefix `audit/`): this is what makes it possible to
//! write a config commit and its audit entries in **a single** transaction `redb`
//! ([`AuditLog::validate_commit_audited`]). Public keys: [`annex_entry_key`],
//! [`ANNEX_HEADER_KEY`], [`ANNEX_ANCHOR_KEY`]. The secondary indexes (under `audit/index/`) are
//! free for WP711 and always derived from the entries.
//!
//! # Chaining
//!
//! `fingerprint(N) = SHA-256("nos-audit-v1" | fingerprint(N-1) | bytes of entry N without its two
//! fingerprint fields)`, with `fingerprint(0) =` [`Fingerprint::ZERO`]. The encoding of an entry is
//! deterministic ([`AuditEntry::fingerprint_expected`]).
//!
//! # Masking
//!
//! Done **before** encoding and chaining: no secret is ever written
//! ([`MaskingRules`], [`mask_text`]; `NSO-OPS-AUDIT-06` for raw NED traces).
//! The `Debug` renderings redact identities, paths, values, causes and free texts; audit errors
//! do not include the raw strings received.
//!
//! # Fail closed
//!
//! If the audit cannot be written, the audited operation is refused.
//!
//! ```
//! use nos_store::audit::{annex_entry_key, ANNEX_HEADER_KEY};
//!
//! assert_eq!(annex_entry_key(42), "audit/entree/00000000000000000042");
//! assert_eq!(ANNEX_HEADER_KEY, "audit/tete");
//! ```

use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use sha2::{Digest, Sha256};

use crate::engine::{CommitNumber, DeviceId, NewCommit, Store, Timestamp};
use crate::errors::AuditError;

/// Annex key of the chain head (last index, head fingerprint, bytes used).
pub const ANNEX_HEADER_KEY: &str = "audit/tete";

/// Annex key of the anchor left by the last purge.
pub const ANNEX_ANCHOR_KEY: &str = "audit/ancre";

/// Prefix of all audit annexes.
pub const AUDIT_ANNEX_PREFIX: &str = "audit/";

/// Domain label of an entry's hash.
pub const CHAIN_LABEL: &str = "nos-audit-v1";

/// Default maximum size of an encoded event (1 MiB).
pub const EVENT_SIZE_MAX: usize = 1024 * 1024;

/// Default maximum number of entries per page of [`AuditLog::list_entries`] (default of [`ConfigAudit`]).
pub const PAGE_MAX: usize = 1000;

/// Absolute ceiling for audit and user pages.
pub const ABSOLUTE_PAGE_MAX: usize = 1000;

/// Maximum number of events in a batch.
pub const BATCH_MAX: usize = 10_000;
/// Maximum total size, in encoded bytes, of an audit batch.
pub const AUDIT_BATCH_MAX_BYTES: usize = 16 * 1024 * 1024;

fn format_error(reason: &str) -> AuditError {
    AuditError::InvalidFormat {
        reason: reason.to_owned(),
    }
}

fn write_chain(output: &mut Vec<u8>, value: &str) -> Result<(), AuditError> {
    let n = u32::try_from(value.len()).map_err(|_| AuditError::Encoding {
        reason: "field too long".to_owned(),
    })?;
    output.extend_from_slice(&n.to_le_bytes());
    output.extend_from_slice(value.as_bytes());
    Ok(())
}

fn read_u32(entry: &[u8], position: &mut usize) -> Result<u32, AuditError> {
    let end = position
        .checked_add(4)
        .ok_or_else(|| format_error("invalid offset"))?;
    let bytes = entry
        .get(*position..end)
        .ok_or_else(|| format_error("field truncated"))?;
    *position = end;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn read_u64(entry: &[u8], position: &mut usize) -> Result<u64, AuditError> {
    let end = position
        .checked_add(8)
        .ok_or_else(|| format_error("invalid offset"))?;
    let bytes = entry
        .get(*position..end)
        .ok_or_else(|| format_error("field truncated"))?;
    *position = end;
    let mut raw = [0; 8];
    raw.copy_from_slice(bytes);
    Ok(u64::from_le_bytes(raw))
}

fn read_string(entry: &[u8], position: &mut usize, maximum: usize) -> Result<String, AuditError> {
    let n = read_u32(entry, position)? as usize;
    if n > maximum {
        return Err(format_error("text length above the limit"));
    }
    let end = position
        .checked_add(n)
        .ok_or_else(|| format_error("invalid offset"))?;
    let bytes = entry
        .get(*position..end)
        .ok_or_else(|| format_error("text truncated"))?;
    let text = std::str::from_utf8(bytes)
        .map_err(|_| format_error("invalid UTF-8 text"))?
        .to_owned();
    *position = end;
    Ok(text)
}

fn encode_entry(e: &AuditEntry) -> Result<Vec<u8>, AuditError> {
    let mut b = Vec::new();
    b.extend_from_slice(&e.index.to_le_bytes());
    b.extend_from_slice(&e.event.timestamp.0.to_le_bytes());
    write_chain(&mut b, &e.event.actor.user)?;
    b.push(e.event.actor.listener as u8);
    match e.event.actor.source_address {
        Some(a) => {
            b.push(1);
            write_chain(&mut b, &a.to_string())?;
        }
        None => b.push(0),
    }
    match &e.event.actor.session {
        Some(s) => {
            b.push(1);
            write_chain(&mut b, s)?;
        }
        None => b.push(0),
    }
    b.push(e.event.kind as u8);
    for option in [&e.event.transaction, &e.event.trace] {
        match option {
            Some(s) => {
                b.push(1);
                write_chain(&mut b, s)?;
            }
            None => b.push(0),
        }
    }
    match e.event.commit {
        Some(c) => {
            b.push(1);
            b.extend_from_slice(&c.0.to_le_bytes());
        }
        None => b.push(0),
    }
    let n = u32::try_from(e.event.paths.len()).map_err(|_| format_error("too many paths"))?;
    b.extend_from_slice(&n.to_le_bytes());
    for c in &e.event.paths {
        match &c.device {
            Some(id) => {
                b.push(1);
                write_chain(&mut b, id.as_str())?;
            }
            None => b.push(0),
        };
        write_chain(&mut b, &c.path)?;
        b.push(c.operation as u8);
        match &c.value {
            Some(v) => {
                b.push(1);
                write_chain(&mut b, v)?;
            }
            None => b.push(0),
        }
    }
    match &e.event.outcome {
        Outcome::Success => b.push(0),
        Outcome::Failure { cause } => {
            b.push(1);
            write_chain(&mut b, cause)?;
        }
    }
    let n = u32::try_from(e.event.details.len()).map_err(|_| format_error("too many details"))?;
    b.extend_from_slice(&n.to_le_bytes());
    for d in &e.event.details {
        write_chain(&mut b, d)?;
    }
    b.extend_from_slice(e.fingerprint_previous.bytes());
    b.extend_from_slice(e.fingerprint.bytes());
    Ok(b)
}

fn compute_hash(
    index: u64,
    event: &AuditEvent,
    previous_entry: Fingerprint,
) -> Result<Fingerprint, AuditError> {
    let entry = AuditEntry {
        index,
        event: event.clone(),
        fingerprint_previous: previous_entry,
        fingerprint: Fingerprint::ZERO,
    };
    let mut b = encode_entry(&entry)?;
    b.truncate(b.len().saturating_sub(64));
    let mut h = Sha256::new();
    h.update(CHAIN_LABEL.as_bytes());
    h.update(previous_entry.bytes());
    h.update(&b);
    let raw: [u8; 32] = h.finalize().into();
    Ok(Fingerprint(raw))
}

fn read_byte(b: &[u8], p: &mut usize) -> Result<u8, AuditError> {
    let x = *b.get(*p).ok_or_else(|| format_error("field truncated"))?;
    *p += 1;
    Ok(x)
}
fn read_option_string(b: &[u8], p: &mut usize, max: usize) -> Result<Option<String>, AuditError> {
    if read_byte(b, p)? == 0 {
        Ok(None)
    } else {
        Ok(Some(read_string(b, p, max)?))
    }
}
fn enum_listener(n: u8) -> Result<EntryListener, AuditError> {
    match n {
        0 => Ok(EntryListener::Netconf),
        1 => Ok(EntryListener::Restconf),
        2 => Ok(EntryListener::Cli),
        3 => Ok(EntryListener::JsonRpc),
        4 => Ok(EntryListener::Python),
        5 => Ok(EntryListener::Internal),
        _ => Err(format_error("unknown gate")),
    }
}
fn enum_kind(n: u8) -> Result<EventKind, AuditError> {
    match n {
        0 => Ok(EventKind::Commit),
        1 => Ok(EventKind::Connection),
        2 => Ok(EventKind::Disconnection),
        3 => Ok(EventKind::AuthenticationFailure),
        4 => Ok(EventKind::Action),
        5 => Ok(EventKind::Waiver),
        6 => Ok(EventKind::Proposal),
        7 => Ok(EventKind::Wave),
        8 => Ok(EventKind::Rollback),
        9 => Ok(EventKind::Purge),
        _ => Err(format_error("unknown kind")),
    }
}
fn decode_entry(b: &[u8]) -> Result<AuditEntry, AuditError> {
    let mut p = 0;
    let index = read_u64(b, &mut p)?;
    let timestamp = Timestamp(read_u64(b, &mut p)?);
    let user = read_string(b, &mut p, 256)?;
    let listener = enum_listener(read_byte(b, &mut p)?)?;
    let address = if read_byte(b, &mut p)? == 0 {
        None
    } else {
        let s = read_string(b, &mut p, 64)?;
        Some(s.parse().map_err(|_| format_error("invalid address"))?)
    };
    let session = read_option_string(b, &mut p, 128)?;
    let kind = enum_kind(read_byte(b, &mut p)?)?;
    let transaction = read_option_string(b, &mut p, 128)?;
    let trace = read_option_string(b, &mut p, 32)?;
    let commit = if read_byte(b, &mut p)? == 0 {
        None
    } else {
        Some(CommitNumber(read_u64(b, &mut p)?))
    };
    let n = read_u32(b, &mut p)? as usize;
    if n > EVENT_PATHS_MAX {
        return Err(format_error("too many paths"));
    }
    let mut paths = Vec::with_capacity(n);
    for _ in 0..n {
        let device = if read_byte(b, &mut p)? == 0 {
            None
        } else {
            Some(
                DeviceId::new(&read_string(b, &mut p, 64)?)
                    .map_err(|_| format_error("invalid identifier"))?,
            )
        };
        let path = read_string(b, &mut p, 4096)?;
        let operation = match read_byte(b, &mut p)? {
            0 => OperationPath::Create,
            1 => OperationPath::Modify,
            2 => OperationPath::Delete,
            3 => OperationPath::Action,
            _ => return Err(format_error("unknown operation")),
        };
        let value = read_option_string(b, &mut p, 16 * 1024)?;
        paths.push(TouchPath {
            device,
            path,
            operation,
            value,
        });
    }
    let outcome = match read_byte(b, &mut p)? {
        0 => Outcome::Success,
        1 => Outcome::Failure {
            cause: read_string(b, &mut p, 1024)?,
        },
        _ => return Err(format_error("unknown result")),
    };
    let n = read_u32(b, &mut p)? as usize;
    if n > EVENT_DETAILS_MAX {
        return Err(format_error("too many details"));
    }
    let mut details = Vec::with_capacity(n);
    for _ in 0..n {
        details.push(read_string(b, &mut p, 1024)?);
    }
    let end = p
        .checked_add(64)
        .ok_or_else(|| format_error("invalid offset"))?;
    let hashes = b
        .get(p..end)
        .ok_or_else(|| format_error("fingerprints truncated"))?;
    if end != b.len() {
        return Err(format_error("extra bytes"));
    }
    let mut previous = [0; 32];
    previous.copy_from_slice(&hashes[..32]);
    let mut fingerprint = [0; 32];
    fingerprint.copy_from_slice(&hashes[32..]);
    Ok(AuditEntry {
        index,
        event: AuditEvent {
            timestamp,
            actor: ActorIdentity {
                user,
                listener,
                source_address: address,
                session,
            },
            kind,
            transaction,
            trace,
            commit,
            paths,
            outcome,
            details,
        },
        fingerprint_previous: Fingerprint(previous),
        fingerprint: Fingerprint(fingerprint),
    })
}

fn encode_header(index: u64, fingerprint: Fingerprint, bytes: u64) -> Vec<u8> {
    let mut b = Vec::with_capacity(48);
    b.extend_from_slice(&index.to_le_bytes());
    b.extend_from_slice(fingerprint.bytes());
    b.extend_from_slice(&bytes.to_le_bytes());
    b
}
fn decode_header(b: &[u8]) -> Result<(u64, Fingerprint, u64), AuditError> {
    if b.len() != 48 {
        return Err(format_error("unreadable head"));
    }
    let mut p = 0;
    let i = read_u64(b, &mut p)?;
    let mut h = [0; 32];
    h.copy_from_slice(&b[8..40]);
    p = 40;
    let n = read_u64(b, &mut p)?;
    Ok((i, Fingerprint(h), n))
}
fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        use std::fmt::Write;
        let _ = write!(&mut s, "{x:02x}");
    }
    s
}
fn user_label(user: &str) -> String {
    let hash = Sha256::digest(user.as_bytes());
    hex(&hash)
}
fn user_index_key(user: &str, index: u64) -> String {
    user_index_block_key(user, index.saturating_sub(1) / 16)
}
fn user_index_block_key(user: &str, block: u64) -> String {
    format!("audit/index/utilisateur/{}/{:020}", user_label(user), block)
}
fn read_user_index(m: &Store, key: &str) -> Result<Vec<(u64, Vec<u8>)>, AuditError> {
    decoder_index(m.read_annex(key).map_err(read_error)?)
}
fn decoder_index(raw: Option<Vec<u8>>) -> Result<Vec<(u64, Vec<u8>)>, AuditError> {
    let Some(raw) = raw else {
        return Ok(Vec::new());
    };
    if raw.len() > AUDIT_BATCH_MAX_BYTES {
        return Err(format_error("user index too large"));
    }
    let mut p = 0;
    let n = read_u32(&raw, &mut p)? as usize;
    if n > 16 {
        return Err(format_error("too many entries in an index block"));
    }
    let mut values = Vec::with_capacity(n);
    for _ in 0..n {
        let index = read_u64(&raw, &mut p)?;
        let len = read_u32(&raw, &mut p)? as usize;
        if len > EVENT_SIZE_MAX.saturating_add(1024) {
            return Err(format_error("index entry too long"));
        }
        let end = p
            .checked_add(len)
            .ok_or_else(|| format_error("index truncated"))?;
        let bytes = raw
            .get(p..end)
            .ok_or_else(|| format_error("index truncated"))?
            .to_vec();
        p = end;
        values.push((index, bytes));
    }
    if p != raw.len() {
        return Err(format_error("extra bytes in the index"));
    }
    Ok(values)
}
fn encoder_index(values: &[(u64, Vec<u8>)]) -> Result<Vec<u8>, AuditError> {
    let mut raw = Vec::new();
    raw.extend_from_slice(
        &u32::try_from(values.len())
            .map_err(|_| format_error("index too long"))?
            .to_le_bytes(),
    );
    for (index, bytes) in values {
        raw.extend_from_slice(&index.to_le_bytes());
        raw.extend_from_slice(
            &u32::try_from(bytes.len())
                .map_err(|_| format_error("index entry too long"))?
                .to_le_bytes(),
        );
        raw.extend_from_slice(bytes);
    }
    if raw.len() > AUDIT_BATCH_MAX_BYTES {
        return Err(AuditError::LimitExceeded {
            field: "index".to_owned(),
            maximum: AUDIT_BATCH_MAX_BYTES,
        });
    }
    Ok(raw)
}
fn read_error(e: crate::errors::StorageError) -> AuditError {
    AuditError::Read {
        message: e.to_string(),
    }
}
fn write_failure(e: crate::errors::StorageError) -> AuditError {
    match e {
        crate::errors::StorageError::InsufficientSpace { .. } => AuditError::FullDisk {
            message: "storage out of space".to_owned(),
        },
        crate::errors::StorageError::Engine { ref message } if message.contains("already open") => {
            AuditError::Locked
        }
        _ => AuditError::Write {
            message: e.to_string(),
        },
    }
}
fn prepares_author(events: &[AuditEvent]) -> String {
    events
        .first()
        .map(|e| e.actor.user.clone())
        .unwrap_or_else(|| "audit".to_owned())
}
fn prepare_events(
    events: &[AuditEvent],
    config: &ConfigAudit,
) -> Result<Vec<AuditEntry>, AuditError> {
    let mut out = Vec::with_capacity(events.len());
    let mut total = 0usize;
    for e in events {
        if e.actor.user.is_empty()
            || e.actor.user.len() > 256
            || e.actor.user.chars().any(char::is_control)
        {
            return Err(format_error("invalid user"));
        }
        if e.actor
            .session
            .as_ref()
            .is_some_and(|s| s.len() > 128 || s.chars().any(char::is_control))
        {
            return Err(format_error("invalid session"));
        }
        if e.transaction.as_ref().is_some_and(|x| x.len() > 128)
            || e.details.len() > EVENT_DETAILS_MAX
            || e.paths.len() > EVENT_PATHS_MAX
        {
            return Err(format_error("field limit exceeded"));
        }
        if matches!(&e.outcome, Outcome::Failure { cause } if cause.len() > 1024) {
            return Err(format_error("cause too long"));
        }
        if e.trace
            .as_ref()
            .is_some_and(|t| t.len() != 32 || !t.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err(format_error("invalid trace"));
        }
        let mut evnt = e.clone();
        if let Outcome::Failure { cause } = &e.outcome {
            evnt.outcome = Outcome::Failure {
                cause: mask_text(cause, &config.masking),
            };
        }
        for c in &mut evnt.paths {
            if c.path.len() > 4096 || c.value.as_ref().is_some_and(|v| v.len() > 16 * 1024) {
                return Err(format_error("path or value too long"));
            }
            if !config.record_values {
                c.value = None;
            } else if c.value.is_some() && config.masking.is_sensitive(&c.path) {
                c.value = Some("***".to_owned());
            }
        }
        for d in &mut evnt.details {
            if d.len() > 1024 {
                return Err(format_error("detail too long"));
            }
            *d = mask_text(d, &config.masking);
        }
        let ent = AuditEntry {
            index: 0,
            event: evnt,
            fingerprint_previous: Fingerprint::ZERO,
            fingerprint: Fingerprint::ZERO,
        };
        let n = encode_entry(&ent)?.len();
        if n > config.max_event_size {
            return Err(format_error("event beyond the configured size"));
        }
        total = total
            .checked_add(n)
            .ok_or_else(|| AuditError::LimitExceeded {
                field: "lot".to_owned(),
                maximum: AUDIT_BATCH_MAX_BYTES,
            })?;
        if total > AUDIT_BATCH_MAX_BYTES {
            return Err(AuditError::LimitExceeded {
                field: "lot".to_owned(),
                maximum: AUDIT_BATCH_MAX_BYTES,
            });
        }
        out.push(ent);
    }
    Ok(out)
}
fn corresponds(e: &AuditEntry, f: &AuditFilter) -> bool {
    let evnt = &e.event;
    f.since.is_none_or(|x| evnt.timestamp >= x)
        && f.until.is_none_or(|x| evnt.timestamp <= x)
        && f.user.as_ref().is_none_or(|x| evnt.actor.user == *x)
        && f.listener.is_none_or(|x| evnt.actor.listener == x)
        && f.kind.is_none_or(|x| evnt.kind == x)
        && f.transaction
            .as_ref()
            .is_none_or(|x| evnt.transaction.as_ref() == Some(x))
        && f.success_result
            .is_none_or(|x| matches!(evnt.outcome, Outcome::Success) == x)
        && f.device
            .as_ref()
            .is_none_or(|x| evnt.paths.iter().any(|c| c.device.as_ref() == Some(x)))
        && f.path_prefix
            .as_ref()
            .is_none_or(|x| evnt.paths.iter().any(|c| c.path.starts_with(x)))
}
fn load_anchor_view(
    view: &crate::engine::Snapshot<'_>,
) -> Result<Option<IntegrityAnchor>, AuditError> {
    let Some(b) = view.read_annex(ANNEX_ANCHOR_KEY).map_err(read_error)? else {
        return Ok(None);
    };
    if b.len() != 48 {
        return Err(format_error("audit anchor unreadable"));
    }
    let i = u64::from_le_bytes(
        b[..8]
            .try_into()
            .map_err(|_| format_error("anchor truncated"))?,
    );
    let t = u64::from_le_bytes(
        b[8..16]
            .try_into()
            .map_err(|_| format_error("anchor truncated"))?,
    );
    let mut h = [0; 32];
    h.copy_from_slice(&b[16..]);
    Ok(Some(IntegrityAnchor {
        index_purge: i,
        timestamp: Timestamp(t),
        fingerprint_last_purged: Fingerprint(h),
    }))
}

/// Maximum number of paths touched per event, checked before copy or encoding.
pub const EVENT_PATHS_MAX: usize = 10_000;

/// Maximum number of details per event, checked before copy or encoding.
pub const EVENT_DETAILS_MAX: usize = 256;

/// Maximum size of an event text field, in UTF-8 bytes.
pub const EVENT_TEXT_MAX: usize = 16 * 1024;

/// Annex key of entry `index`: `audit/entry/` followed by the index
/// on 20 digits (key order is therefore index order).
///
/// ```
/// assert_eq!(nos_store::audit::annex_entry_key(1), "audit/entree/00000000000000000001");
/// ```
pub fn annex_entry_key(index: u64) -> String {
    format!("audit/entree/{index:020}")
}

/// Entry gate through which the actor arrived.
///
/// ```
/// use nos_store::audit::EntryListener;
/// assert_eq!(EntryListener::Restconf.to_string(), "restconf");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum EntryListener {
    /// NETCONF server.
    Netconf,
    /// RESTCONF.
    Restconf,
    /// Interactive CLI or command.
    Cli,
    /// JSON-RPC.
    JsonRpc,
    /// Python API (separate process).
    Python,
    /// The server itself (resume, automatic rollback, scheduled purge).
    Internal,
}

impl fmt::Display for EntryListener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            EntryListener::Netconf => "netconf",
            EntryListener::Restconf => "restconf",
            EntryListener::Cli => "cli",
            EntryListener::JsonRpc => "json-rpc",
            EntryListener::Python => "python",
            EntryListener::Internal => "internal",
        })
    }
}

/// Who acts. **No secret**: neither token nor password.
///
/// `user`: 1 to 256 UTF-8 bytes with no control character; `session`: at most 128 bytes
/// with no control character (checked by [`ActorIdentity::new_value`] and
/// [`ActorIdentity::with_session`]).
///
/// ```no_run
/// use nos_store::audit::{ActorIdentity, EntryListener};
/// # fn example() -> Result<(), nos_store::errors::AuditError> {
/// let alice = ActorIdentity::new_value("alice", EntryListener::Cli)?;
/// assert_eq!(alice.user, "alice");
/// # Ok(()) }
/// ```
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct ActorIdentity {
    /// Name of the authenticated user.
    pub user: String,
    /// Entry gate.
    pub listener: EntryListener,
    /// Source IP address, if known (`NSO-OPS-AUDIT-07`).
    pub source_address: Option<IpAddr>,
    /// Session identifier, if known.
    pub session: Option<String>,
}

impl fmt::Debug for ActorIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentiteActeur")
            .field("utilisateur", &"[EXPURGE]")
            .field("porte", &self.listener)
            .field("adresse_source", &"[EXPURGEE]")
            .field("session_presente", &self.session.is_some())
            .finish()
    }
}

impl ActorIdentity {
    /// Validates and builds an identity without address or session.
    ///
    /// # Errors
    ///
    /// [`AuditError::InvalidFormat`]: user empty, more than 256 bytes,
    /// or with a control character.
    ///
    /// ```no_run
    /// use nos_store::audit::{ActorIdentity, EntryListener};
    /// assert!(ActorIdentity::new_value("", EntryListener::Cli).is_err());
    /// ```
    pub fn new_value(user: &str, listener: EntryListener) -> Result<ActorIdentity, AuditError> {
        if user.is_empty() || user.len() > 256 || user.chars().any(char::is_control) {
            return Err(format_error("invalid user: length or control character"));
        }
        Ok(ActorIdentity {
            user: user.to_owned(),
            listener,
            source_address: None,
            session: None,
        })
    }

    /// Adds the source address.
    ///
    /// ```no_run
    /// # use nos_store::audit::ActorIdentity;
    /// # fn example(a: ActorIdentity) {
    /// let a = a.with_address("192.0.2.1".parse().ok());
    /// # }
    /// ```
    pub fn with_address(mut self, address: Option<IpAddr>) -> ActorIdentity {
        self.source_address = address;
        self
    }

    /// Adds the session identifier.
    ///
    /// # Errors
    ///
    /// [`AuditError::InvalidFormat`]: more than 128 bytes or a control character.
    ///
    /// ```no_run
    /// # use nos_store::audit::ActorIdentity;
    /// # fn example(a: ActorIdentity) -> Result<(), nos_store::errors::AuditError> {
    /// let _a = a.with_session("s-42")?;
    /// # Ok(()) }
    /// ```
    pub fn with_session(mut self, session: &str) -> Result<ActorIdentity, AuditError> {
        if session.len() > 128 || session.chars().any(char::is_control) {
            return Err(format_error("invalid session: length or control character"));
        }
        self.session = Some(session.to_owned());
        Ok(self)
    }
}

/// Kind of an audit event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum EventKind {
    /// Configuration commit.
    Commit,
    /// Successful login.
    Connection,
    /// Logout.
    Disconnection,
    /// Authentication failure.
    AuthenticationFailure,
    /// Action (RPC, command without config write).
    Action,
    /// Exception to a security rule.
    Waiver,
    /// Step of a proposal (creation, comment, review, deployment, expiry).
    Proposal,
    /// Step of a staged (wave) deployment.
    Wave,
    /// Rollback.
    Rollback,
    /// Audit purge.
    Purge,
}

/// Operation on a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum OperationPath {
    /// Creation.
    Create,
    /// Modification of a value or a move.
    Modify,
    /// Deletion.
    Delete,
    /// Action YANG.
    Action,
}

/// A path touched by the audited operation.
#[derive(Clone, PartialEq, Eq)]
pub struct TouchPath {
    /// Device, or `None` for service data.
    pub device: Option<DeviceId>,
    /// Text form of the path (`DataPath`).
    pub path: String,
    /// Operation.
    pub operation: OperationPath,
    /// New value of a leaf, **masked** if sensitive; `None` if
    /// `ConfigAudit::record_values` is false or if there is no value.
    pub value: Option<String>,
}

impl fmt::Debug for TouchPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CheminTouche")
            .field("equipement_present", &self.device.is_some())
            .field("chemin_octets", &self.path.len())
            .field("operation", &self.operation)
            .field("valeur_presente", &self.value.is_some())
            .finish()
    }
}

/// Result of the audited operation.
#[derive(Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Success.
    Success,
    /// Failure; `cause` is masked and bounded to 1,024 bytes on write.
    Failure {
        /// Cause before masking; it is never returned by `Debug` or `Display`.
        cause: String,
    },
}

impl fmt::Debug for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Outcome::Success => f.write_str("Success"),
            Outcome::Failure { .. } => f.write_str("Failure { cause: [EXPURGEE] }"),
        }
    }
}

/// What the caller asks to audit.
#[derive(Clone, PartialEq, Eq)]
pub struct AuditEvent {
    /// UTC time, milliseconds (supplied by the caller; the log does not read the clock).
    pub timestamp: Timestamp,
    /// Who.
    pub actor: ActorIdentity,
    /// Kind.
    pub kind: EventKind,
    /// Transaction identifier (text of `IdTransaction`), if the operation has one.
    pub transaction: Option<String>,
    /// OpenTelemetry trace identifier (32 hexadecimal digits), if known.
    pub trace: Option<String>,
    /// Linked store commit; replaced by the commit number in
    /// [`AuditLog::validate_commit_audited`].
    pub commit: Option<CommitNumber>,
    /// Paths touched, in plan order.
    pub paths: Vec<TouchPath>,
    /// Result.
    pub outcome: Outcome,
    /// Free texts (messages, NED trace); at most 256 items of 1 KiB, masked before write.
    pub details: Vec<String>,
}

impl fmt::Debug for AuditEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EvenementAudit")
            .field("horodatage", &self.timestamp)
            .field("genre", &self.kind)
            .field("acteur", &"[EXPURGE]")
            .field("transaction_presente", &self.transaction.is_some())
            .field("trace_presente", &self.trace.is_some())
            .field("commit_present", &self.commit.is_some())
            .field("nombre_chemins", &self.paths.len())
            .field("resultat", &self.outcome)
            .field("nombre_details", &self.details.len())
            .finish()
    }
}

impl AuditEvent {
    /// Minimal event: no path, no detail, success.
    ///
    /// ```no_run
    /// # use nos_store::audit::*;
    /// # use nos_store::engine::Timestamp;
    /// # fn example(a: ActorIdentity) {
    /// let e = AuditEvent::new(Timestamp(1), a, EventKind::Connection);
    /// assert!(e.paths.is_empty());
    /// # }
    /// ```
    pub fn new(timestamp: Timestamp, actor: ActorIdentity, kind: EventKind) -> AuditEvent {
        AuditEvent {
            timestamp,
            actor,
            kind,
            transaction: None,
            trace: None,
            commit: None,
            paths: Vec::new(),
            outcome: Outcome::Success,
            details: Vec::new(),
        }
    }
}

/// SHA-256 fingerprint of an entry (32 bytes). `Display`: 64 lowercase hexadecimal digits.
///
/// ```
/// use nos_store::audit::Fingerprint;
/// assert_eq!(Fingerprint::ZERO.to_string(), "0".repeat(64));
/// assert_eq!(Fingerprint::from_bytes([0xab; 32]).bytes()[0], 0xab);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Fingerprint([u8; 32]);

impl Fingerprint {
    /// "Previous" fingerprint of the very first entry.
    pub const ZERO: Fingerprint = Fingerprint([0; 32]);

    /// Built from 32 bytes.
    pub fn from_bytes(bytes: [u8; 32]) -> Fingerprint {
        Fingerprint(bytes)
    }

    /// The 32 bytes.
    pub fn bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for o in &self.0 {
            write!(f, "{o:02x}")?;
        }
        Ok(())
    }
}

/// A re-read entry: the **masked** event, its index and its fingerprints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntry {
    /// Index (1, 2, 3… with no gaps in write order).
    pub index: u64,
    /// Event as written (masked, `commit` filled in for an atomic write).
    pub event: AuditEvent,
    /// Fingerprint of the previous entry (or of the anchor, or [`Fingerprint::ZERO`]).
    pub fingerprint_previous: Fingerprint,
    /// Fingerprint of this entry.
    pub fingerprint: Fingerprint,
}

impl AuditEntry {
    /// Recomputes the fingerprint this entry must have behind `previous_entry` (pure function,
    /// formula of the module).
    ///
    /// # Errors
    ///
    /// [`AuditError::Encoding`]: a field exceeds the encodable size.
    ///
    /// ```no_run
    /// # fn example(e: &nos_store::audit::AuditEntry) -> Result<(), nos_store::errors::AuditError> {
    /// assert_eq!(e.fingerprint_expected(&e.fingerprint_previous)?, e.fingerprint);
    /// # Ok(()) }
    /// ```
    pub fn fingerprint_expected(
        &self,
        previous_entry: &Fingerprint,
    ) -> Result<Fingerprint, AuditError> {
        compute_hash(self.index, &self.event, *previous_entry)
    }
}

/// What remains of a purged segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IntegrityAnchor {
    /// Last purged index.
    pub index_purge: u64,
    /// Timestamp of this entry.
    pub timestamp: Timestamp,
    /// Fingerprint of this entry: the next entry must carry it as its previous one.
    pub fingerprint_last_purged: Fingerprint,
}

/// Proof of a chain segment (one written entry, or a verified segment).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IntegrityProof {
    /// First index of the segment.
    pub first_index: u64,
    /// Last index of the segment.
    pub last_index: u64,
    /// Number of entries in the segment.
    pub count: u64,
    /// Fingerprint of the last entry of the segment.
    pub fingerprint_head: Fingerprint,
    /// Starting anchor, if the log has been purged.
    pub anchor: Option<IntegrityAnchor>,
}

/// Search criteria, combined with **AND**; output in chronological order (ascending index).
///
/// ```
/// use nos_store::audit::AuditFilter;
/// let f = AuditFilter::page(100);
/// assert_eq!(f.limit, 100);
/// assert!(f.user.is_none());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditFilter {
    /// Minimum timestamp (inclusive).
    pub since: Option<Timestamp>,
    /// Maximum timestamp (inclusive).
    pub until: Option<Timestamp>,
    /// Exact user.
    pub user: Option<String>,
    /// Device affected.
    pub device: Option<DeviceId>,
    /// Path prefix (text) of at least one affected path.
    pub path_prefix: Option<String>,
    /// Entry listener.
    pub listener: Option<EntryListener>,
    /// Kind.
    pub kind: Option<EventKind>,
    /// `Some(true)`: successes only; `Some(false)`: failures only.
    pub success_result: Option<bool>,
    /// Exact transaction identifier.
    pub transaction: Option<String>,
    /// Cursor: entries with an index **strictly** greater.
    pub after_index: Option<u64>,
    /// Maximum number of entries returned (1 to `ConfigAudit::page_max`).
    pub limit: usize,
}

impl AuditFilter {
    /// Filter with no criteria, limited to `limit` entries.
    pub fn page(limit: usize) -> AuditFilter {
        AuditFilter {
            since: None,
            until: None,
            user: None,
            device: None,
            path_prefix: None,
            listener: None,
            kind: None,
            success_result: None,
            transaction: None,
            after_index: None,
            limit,
        }
    }
}

/// Masking rules for sensitive values.
///
/// A value is replaced by `***` if the local name of a step in
/// its path contains a keyword (case ignored), or if its path
/// matches a pattern (`*`: one step, `**`: zero or more steps).
///
/// ```
/// use nos_store::audit::MaskingRules;
/// let r = MaskingRules::by_default();
/// assert!(r.keywords.iter().any(|m| m == "password"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaskingRules {
    /// Keywords (lowercase).
    pub keywords: Vec<String>,
    /// Additional path patterns.
    pub path_patterns: Vec<String>,
}

impl MaskingRules {
    /// Keywords `password`, `passwd`, `secret`, `key`, `community`, `token`, `psk`, `private`,
    /// `credential`, `password`; no pattern.
    pub fn by_default() -> MaskingRules {
        MaskingRules {
            keywords: [
                "password",
                "passwd",
                "secret",
                "key",
                "community",
                "token",
                "psk",
                "private",
                "credential",
                "mot-de-passe",
            ]
            .iter()
            .map(|m| (*m).to_owned())
            .collect(),
            path_patterns: Vec::new(),
        }
    }

    /// `true` if the value at path `path` (text form) must be masked.
    ///
    /// ```no_run
    /// use nos_store::audit::MaskingRules;
    /// let r = MaskingRules::by_default();
    /// assert!(r.is_sensitive("/sys:system/user[name='a']/password"));
    /// assert!(!r.is_sensitive("/if:interfaces/interface[name='e1']/mtu"));
    /// ```
    pub fn is_sensitive(&self, path: &str) -> bool {
        let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        if segments.iter().any(|segment| {
            let local = segment
                .split(':')
                .next_back()
                .unwrap_or(segment)
                .split('[')
                .next()
                .unwrap_or(segment)
                .to_lowercase();
            self.keywords
                .iter()
                .any(|m| local.contains(&m.to_lowercase()))
        }) {
            return true;
        }
        self.path_patterns.iter().any(|pattern| {
            let parts: Vec<&str> = pattern.split('/').filter(|s| !s.is_empty()).collect();
            pattern_matches(&parts, &segments)
        })
    }
}

/// Masks free text: on each line, everything after a keyword (case ignored)
/// up to the end of the line becomes ` ***`. Pure and deterministic.
///
/// ```no_run
/// use nos_store::audit::{mask_text, MaskingRules};
/// let t = mask_text("user admin password s3cr3t\nmtu 1500", &MaskingRules::by_default());
/// assert_eq!(t, "user admin password ***\nmtu 1500");
/// ```
pub fn mask_text(text: &str, rules: &MaskingRules) -> String {
    let lowered_keywords: Vec<String> = rules.keywords.iter().map(|m| m.to_lowercase()).collect();
    text.lines()
        .map(|line| {
            let mut lower = String::with_capacity(line.len());
            let mut spans: Vec<(usize, usize, usize)> = Vec::with_capacity(line.len());
            for (orig_start, ch) in line.char_indices() {
                let orig_end = orig_start + ch.len_utf8();
                for lc in ch.to_lowercase() {
                    lower.push(lc);
                }
                spans.push((lower.len(), orig_start, orig_end));
            }
            let found = lowered_keywords
                .iter()
                .filter_map(|kw| {
                    let low_pos = lower.find(kw.as_str())?;
                    if kw.is_empty() {
                        let orig = spans
                            .iter()
                            .find(|(low_end, _, _)| *low_end > low_pos)
                            .map_or(line.len(), |(_, s, _)| *s);
                        return Some((orig, orig));
                    }
                    let low_end = low_pos.saturating_add(kw.len());
                    let orig_start = spans
                        .iter()
                        .find(|(end, _, _)| *end > low_pos)
                        .map_or(line.len(), |(_, s, _)| *s);
                    let orig_end = spans
                        .iter()
                        .find(|(end, _, _)| *end >= low_end)
                        .map_or(line.len(), |(_, _, e)| *e);
                    Some((orig_start, orig_end))
                })
                .min_by_key(|(start, end)| (*start, *end));
            match found {
                Some((_, orig_end)) => format!("{} ***", line.get(..orig_end).unwrap_or("")),
                None => line.to_owned(),
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn pattern_matches(pattern: &[&str], path: &[&str]) -> bool {
    if pattern.is_empty() {
        return path.is_empty();
    }
    if pattern[0] == "**" {
        return pattern_matches(&pattern[1..], path)
            || (!path.is_empty() && pattern_matches(pattern, &path[1..]));
    }
    !path.is_empty()
        && (pattern[0] == "*" || pattern[0] == path[0])
        && pattern_matches(&pattern[1..], &path[1..])
}

/// Log settings.
///
/// ```
/// use nos_store::audit::ConfigAudit;
/// let c = ConfigAudit::default();
/// assert!(c.quota_bytes.is_none() && c.record_values);
/// assert_eq!(c.page_max, 1000);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigAudit {
    /// Masking rules.
    pub masking: MaskingRules,
    /// Maximum volume of audit attachments, in bytes; exceeded: `FullDisk` without write.
    pub quota_bytes: Option<u64>,
    /// Keep the (masked) values of the affected paths (`NSO-OPS-AUDIT-04`).
    pub record_values: bool,
    /// Maximum limit of a page of `list_entries`.
    pub page_max: usize,
    /// Maximum size of an encoded event.
    pub max_event_size: usize,
}

impl Default for ConfigAudit {
    fn default() -> ConfigAudit {
        ConfigAudit {
            masking: MaskingRules::by_default(),
            quota_bytes: None,
            record_values: true,
            page_max: PAGE_MAX,
            max_event_size: EVENT_SIZE_MAX,
        }
    }
}

/// The audit log. `Send + Sync`; all methods take `&self`.
///
/// ```no_run
/// use std::sync::Arc;
/// use nos_store::audit::*;
/// use nos_store::engine::{Timestamp, Store};
/// # fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let store = Arc::new(Store::in_memory()?);
/// let log = AuditLog::open(store, ConfigAudit::default())?;
/// let alice = ActorIdentity::new_value("alice", EntryListener::Cli)?;
/// let proof = log.record(&AuditEvent::new(Timestamp(1), alice, EventKind::Connection))?;
/// assert_eq!(proof.last_index, 1);
/// log.verify_chain(None)?;
/// # Ok(()) }
/// ```
#[derive(Debug)]
pub struct AuditLog {
    _store: Arc<Store>,
    _config: ConfigAudit,
}

const _: fn() = || {
    fn requires_send_sync<T: Send + Sync>() {}
    requires_send_sync::<AuditLog>();
};

impl AuditLog {
    /// Opens the log stored in `store` (absent head: empty log).
    /// Modifies nothing. Refuses `config.page_max` outside `[1, ABSOLUTE_PAGE_MAX]` by `InvalidFilter` before
    /// any allocation that depends on the configuration.
    ///
    /// # Errors
    ///
    /// `Opening` (read refused), `InvalidFormat` (unreadable head),
    /// `InvalidFilter` (page configured out of bounds).
    ///
    /// ```no_run
    /// # use std::sync::Arc;
    /// # use nos_store::audit::*;
    /// # fn example(m: Arc<nos_store::engine::Store>) -> Result<(), nos_store::errors::AuditError> {
    /// let _j = AuditLog::open(m, ConfigAudit::default())?;
    /// # Ok(()) }
    /// ```
    pub fn open(store: Arc<Store>, config: ConfigAudit) -> Result<AuditLog, AuditError> {
        if !(1..=ABSOLUTE_PAGE_MAX).contains(&config.page_max) {
            return Err(AuditError::InvalidFilter {
                reason: "configured maximum page out of bounds".to_owned(),
            });
        }
        let bytes = store
            .read_annex(ANNEX_HEADER_KEY)
            .map_err(|e| AuditError::Opening {
                message: e.to_string(),
            })?;
        if let Some(b) = bytes {
            decode_header(&b)?;
        }
        Ok(AuditLog {
            _store: store,
            _config: config,
        })
    }

    /// The settings.
    ///
    /// ```no_run
    /// # fn example(j: &nos_store::audit::AuditLog) {
    /// let _ = j.config().page_max;
    /// # }
    /// ```
    pub fn config(&self) -> &ConfigAudit {
        &self._config
    }

    /// Masks, chains and writes an event in **one** store commit (attachments only).
    ///
    /// # Errors
    ///
    /// `Write`, `FullDisk` (disk or quota), `Locked`, `InvalidFormat`, `Encoding`.
    ///
    /// ```no_run
    /// # fn example(j: &nos_store::audit::AuditLog, e: &nos_store::audit::AuditEvent) -> Result<(), nos_store::errors::AuditError> {
    /// let proof = j.record(e)?;
    /// println!("entry {} : {}", proof.last_index, proof.fingerprint_head);
    /// # Ok(()) }
    /// ```
    pub fn record(&self, event: &AuditEvent) -> Result<IntegrityProof, AuditError> {
        let mut r = self.record_batch(std::slice::from_ref(event))?;
        r.pop().ok_or_else(|| format_error("proof absent"))
    }

    /// As [`AuditLog::record`], a single commit for the whole batch (chained in order);
    /// empty batch: no commit; more than [`BATCH_MAX`] events or [`AUDIT_BATCH_MAX_BYTES`] encoded bytes: `LimitExceeded`.
    /// The total is checked before copying, serialization and writing.
    ///
    /// # Errors
    ///
    /// Those of `record`.
    ///
    /// ```no_run
    /// # fn example(j: &nos_store::audit::AuditLog, e: Vec<nos_store::audit::AuditEvent>) -> Result<(), nos_store::errors::AuditError> {
    /// let proofs = j.record_batch(&e)?;
    /// assert_eq!(proofs.len(), e.len());
    /// # Ok(()) }
    /// ```
    pub fn record_batch(&self, events: &[AuditEvent]) -> Result<Vec<IntegrityProof>, AuditError> {
        if events.is_empty() {
            return Ok(Vec::new());
        }
        if events.len() > BATCH_MAX {
            return Err(AuditError::LimitExceeded {
                field: "lot".to_owned(),
                maximum: BATCH_MAX,
            });
        }
        let prepared_list = prepare_events(events, &self._config)?;
        let prepared_bytes = prepared_list
            .iter()
            .try_fold(0usize, |s, e| s.checked_add(encode_entry(e).ok()?.len()))
            .ok_or_else(|| AuditError::LimitExceeded {
                field: "lot".to_owned(),
                maximum: AUDIT_BATCH_MAX_BYTES,
            })?;
        if prepared_bytes > AUDIT_BATCH_MAX_BYTES {
            return Err(AuditError::LimitExceeded {
                field: "lot".to_owned(),
                maximum: AUDIT_BATCH_MAX_BYTES,
            });
        }
        let _audit_guard = self._store.lock_audit();
        let mut tx = self._store.writing().map_err(write_failure)?;
        let current = self
            ._store
            .read_annex(ANNEX_HEADER_KEY)
            .map_err(read_error)?;
        let (mut index, mut previous, mut bytes) = match current {
            Some(b) => decode_header(&b)?,
            None => (0, Fingerprint::ZERO, 0),
        };
        if let Some(q) = self._config.quota_bytes
            && bytes.saturating_add(prepared_bytes as u64) > q
        {
            return Err(AuditError::FullDisk {
                message: "audit quota reached".to_owned(),
            });
        }
        let mut proofs = Vec::with_capacity(prepared_list.len());
        let mut index_users: std::collections::BTreeMap<String, Vec<(u64, Vec<u8>)>> =
            std::collections::BTreeMap::new();
        for mut e in prepared_list {
            index = index
                .checked_add(1)
                .ok_or_else(|| format_error("index exhausted"))?;
            e.index = index;
            e.fingerprint_previous = previous;
            e.fingerprint = compute_hash(index, &e.event, previous)?;
            let raw = encode_entry(&e)?;
            bytes = bytes.saturating_add(raw.len() as u64);
            previous = e.fingerprint;
            let index_key = user_index_key(&e.event.actor.user, index);
            if !index_users.contains_key(&index_key) {
                index_users.insert(
                    index_key.clone(),
                    read_user_index(&self._store, &index_key)?,
                );
            }
            if let Some(indices) = index_users.get_mut(&index_key) {
                indices.push((index, raw.clone()));
            }
            tx.add(crate::engine::DeviceChange::Annex {
                key: annex_entry_key(index),
                bytes: Some(raw),
            })
            .map_err(write_failure)?;
            proofs.push(IntegrityProof {
                first_index: index,
                last_index: index,
                count: 1,
                fingerprint_head: previous,
                anchor: None,
            });
        }
        for (key, indices) in index_users {
            let raw = encoder_index(&indices)?;
            tx.add(crate::engine::DeviceChange::Annex {
                key,
                bytes: Some(raw),
            })
            .map_err(write_failure)?;
        }
        tx.add(crate::engine::DeviceChange::Annex {
            key: ANNEX_HEADER_KEY.to_owned(),
            bytes: Some(encode_header(index, previous, bytes)),
        })
        .map_err(write_failure)?;
        let author = prepares_author(events);
        tx.validate(
            author,
            format!("audit {:?}", events[0].kind),
            events[0].timestamp,
        )
        .map_err(write_failure)?;
        Ok(proofs)
    }

    /// Writes `commit` **and** the audit entries in a single store transaction: all or nothing.
    /// The `commit` field of each entry receives the commit number.
    ///
    /// # Errors
    ///
    /// `EmptyBatch` if no event is provided; `Storage` (a change of the commit is refused: nothing is written),
    /// then those of `record` (the commit is not written). The batch total is checked before any copy,
    /// serialization or write opening.
    ///
    /// ```no_run
    /// # fn example(j: &nos_store::audit::AuditLog, c: nos_store::engine::NewCommit, e: &[nos_store::audit::AuditEvent]) -> Result<(), nos_store::errors::AuditError> {
    /// let (number_value, _preuves) = j.validate_commit_audited(c, e)?;
    /// println!("commit {number_value}");
    /// # Ok(()) }
    /// ```
    pub fn validate_commit_audited(
        &self,
        commit: NewCommit,
        events: &[AuditEvent],
    ) -> Result<(CommitNumber, Vec<IntegrityProof>), AuditError> {
        if events.is_empty() {
            return Err(AuditError::EmptyBatch);
        }
        if events.len() > BATCH_MAX {
            return Err(AuditError::LimitExceeded {
                field: "lot".to_owned(),
                maximum: BATCH_MAX,
            });
        }
        let prepared_list = prepare_events(events, &self._config)?;
        let estimation = prepared_list
            .iter()
            .try_fold(0usize, |s, e| s.checked_add(encode_entry(e).ok()?.len()))
            .ok_or_else(|| AuditError::LimitExceeded {
                field: "lot".to_owned(),
                maximum: AUDIT_BATCH_MAX_BYTES,
            })?;
        if estimation > AUDIT_BATCH_MAX_BYTES {
            return Err(AuditError::LimitExceeded {
                field: "lot".to_owned(),
                maximum: AUDIT_BATCH_MAX_BYTES,
            });
        }
        let _audit_guard = self._store.lock_audit();
        let mut tx = self._store.writing().map_err(write_failure)?;
        let current = self
            ._store
            .read_annex(ANNEX_HEADER_KEY)
            .map_err(read_error)?;
        let (mut index, mut previous, mut bytes) = match current {
            Some(b) => decode_header(&b)?,
            None => (0, Fingerprint::ZERO, 0),
        };
        if self
            ._config
            .quota_bytes
            .is_some_and(|q| bytes.saturating_add(estimation as u64) > q)
        {
            return Err(AuditError::FullDisk {
                message: "audit quota reached".to_owned(),
            });
        }
        let number_value = tx.number_value();
        for change in commit.changes {
            tx.add(change).map_err(AuditError::Storage)?;
        }
        let mut proofs = Vec::with_capacity(prepared_list.len());
        let mut index_users: std::collections::BTreeMap<String, Vec<(u64, Vec<u8>)>> =
            std::collections::BTreeMap::new();
        for mut e in prepared_list {
            e.event.commit = Some(number_value);
            index = index
                .checked_add(1)
                .ok_or_else(|| format_error("index exhausted"))?;
            e.index = index;
            e.fingerprint_previous = previous;
            e.fingerprint = compute_hash(index, &e.event, previous)?;
            let raw = encode_entry(&e)?;
            bytes = bytes.saturating_add(raw.len() as u64);
            previous = e.fingerprint;
            let index_key = user_index_key(&e.event.actor.user, index);
            if !index_users.contains_key(&index_key) {
                index_users.insert(
                    index_key.clone(),
                    read_user_index(&self._store, &index_key)?,
                );
            }
            if let Some(indices) = index_users.get_mut(&index_key) {
                indices.push((index, raw.clone()));
            }
            tx.add(crate::engine::DeviceChange::Annex {
                key: annex_entry_key(index),
                bytes: Some(raw),
            })
            .map_err(write_failure)?;
            proofs.push(IntegrityProof {
                first_index: index,
                last_index: index,
                count: 1,
                fingerprint_head: previous,
                anchor: None,
            });
        }
        for (key, indices) in index_users {
            let raw = encoder_index(&indices)?;
            tx.add(crate::engine::DeviceChange::Annex {
                key,
                bytes: Some(raw),
            })
            .map_err(write_failure)?;
        }
        tx.add(crate::engine::DeviceChange::Annex {
            key: ANNEX_HEADER_KEY.to_owned(),
            bytes: Some(encode_header(index, previous, bytes)),
        })
        .map_err(write_failure)?;
        let number = tx
            .validate(commit.author, commit.message, commit.timestamp)
            .map_err(AuditError::Storage)?;
        Ok((number, proofs))
    }

    /// A page of entries, chronological order, memory bounded by `filter.limit`.
    ///
    /// # Errors
    ///
    /// `Read`, `InvalidFilter`.
    ///
    /// ```no_run
    /// # fn example(j: &nos_store::audit::AuditLog) -> Result<(), nos_store::errors::AuditError> {
    /// let mut filter = nos_store::audit::AuditFilter::page(100);
    /// filter.user = Some("alice".to_owned());
    /// for e in j.list_entries(&filter)? {
    ///     println!("{} {}", e.index, e.event.actor.user);
    /// }
    /// # Ok(()) }
    /// ```
    pub fn list_entries(&self, filter: &AuditFilter) -> Result<Vec<AuditEntry>, AuditError> {
        if filter.limit == 0
            || filter.limit > self._config.page_max
            || filter.since.zip(filter.until).is_some_and(|(a, b)| a > b)
        {
            return Err(AuditError::InvalidFilter {
                reason: "invalid limit or time interval".to_owned(),
            });
        }
        let view = self._store.reading().map_err(read_error)?;
        let index_anchor = match view.read_annex(ANNEX_ANCHOR_KEY).map_err(read_error)? {
            Some(raw) if raw.len() >= 8 => {
                let mut b = [0; 8];
                b.copy_from_slice(&raw[..8]);
                u64::from_le_bytes(b)
            }
            Some(_) => return Err(format_error("audit anchor unreadable")),
            None => 0,
        };
        let mut out = Vec::with_capacity(filter.limit);
        let head = match view.read_annex(ANNEX_HEADER_KEY).map_err(read_error)? {
            Some(b) => decode_header(&b)?.0,
            None => 0,
        };
        if let Some(user) = &filter.user {
            let first_block = filter.after_index.map(|i| i / 16).unwrap_or(0);
            let last_block = head.saturating_sub(1) / 16;
            for block in first_block..=last_block {
                let key = user_index_block_key(user, block);
                let candidates = decoder_index(view.read_annex(&key).map_err(read_error)?)?;
                for (index, raw) in candidates {
                    if filter.after_index.is_some_and(|x| index <= x) || index <= index_anchor {
                        continue;
                    }
                    let e = decode_entry(&raw)?;
                    if corresponds(&e, filter) {
                        out.push(e);
                        if out.len() >= filter.limit {
                            return Ok(out);
                        }
                    }
                }
            }
        } else {
            let keys = view.annex_keys("audit/entree/").map_err(read_error)?;
            for key in keys {
                let index = key
                    .rsplit('/')
                    .next()
                    .and_then(|s| s.parse::<u64>().ok())
                    .ok_or_else(|| format_error("invalid entry key"))?;
                if filter.after_index.is_some_and(|x| index <= x) || index <= index_anchor {
                    continue;
                }
                let Some(raw) = view
                    .read_annex(&annex_entry_key(index))
                    .map_err(read_error)?
                else {
                    return Err(format_error("index without matching entry"));
                };
                let e = decode_entry(&raw)?;
                if corresponds(&e, filter) {
                    out.push(e);
                    if out.len() >= filter.limit {
                        return Ok(out);
                    }
                }
            }
        }
        Ok(out)
    }

    /// Verifies the chain from `since` (otherwise from the anchor or the first entry) to the head,
    /// by bounded pages.
    ///
    /// # Errors
    ///
    /// `Read`, `AlteredChain { index }` (first entry compromised), `AbsentEntry`.
    ///
    /// ```no_run
    /// # fn example(j: &nos_store::audit::AuditLog) -> Result<(), nos_store::errors::AuditError> {
    /// let proof = j.verify_chain(None)?;
    /// println!("{} intact entries", proof.count);
    /// # Ok(()) }
    /// ```
    pub fn verify_chain(&self, since: Option<u64>) -> Result<IntegrityProof, AuditError> {
        let view = self._store.reading().map_err(read_error)?;
        let anchor = load_anchor_view(&view)?;
        let (head, fingerprint_head, _) =
            match view.read_annex(ANNEX_HEADER_KEY).map_err(read_error)? {
                Some(b) => decode_header(&b)?,
                None => (0, Fingerprint::ZERO, 0),
            };
        if let Some(requested) = since
            && (requested == 0
                || requested > head
                || anchor.is_some_and(|a| requested <= a.index_purge))
        {
            return Err(AuditError::AbsentEntry { index: requested });
        }
        let start =
            since.unwrap_or_else(|| anchor.map(|a| a.index_purge.saturating_add(1)).unwrap_or(1));
        let mut previous = if start == 1 {
            Fingerprint::ZERO
        } else if let Some(a) = anchor.filter(|a| start == a.index_purge.saturating_add(1)) {
            a.fingerprint_last_purged
        } else {
            let prev_idx = start.saturating_sub(1);
            let raw = view
                .read_annex(&annex_entry_key(prev_idx))
                .map_err(read_error)?
                .ok_or(AuditError::AbsentEntry { index: prev_idx })?;
            let prev_entry = decode_entry(&raw).map_err(|_| AuditError::AlteredChain {
                index: prev_idx,
                reason: "unreadable entry".to_owned(),
            })?;
            if prev_entry.index != prev_idx {
                return Err(AuditError::AlteredChain {
                    index: prev_idx,
                    reason: "inconsistent index".to_owned(),
                });
            }
            prev_entry.fingerprint
        };
        let mut first = 0;
        let mut last = 0;
        let mut count = 0;
        for idx in start..=head {
            let key = annex_entry_key(idx);
            let raw = view.read_annex(&key).map_err(read_error)?.ok_or_else(|| {
                AuditError::AlteredChain {
                    index: idx,
                    reason: "entry absent".to_owned(),
                }
            })?;
            let e = decode_entry(&raw).map_err(|_| AuditError::AlteredChain {
                index: idx,
                reason: "unreadable entry".to_owned(),
            })?;
            if e.index != idx
                || e.fingerprint_previous != previous
                || e.fingerprint_expected(&previous)? != e.fingerprint
            {
                return Err(AuditError::AlteredChain {
                    index: idx,
                    reason: "inconsistent fingerprint".to_owned(),
                });
            }
            if first == 0 {
                first = idx;
            }
            last = idx;
            count += 1;
            previous = e.fingerprint;
        }
        if last == head && previous != fingerprint_head {
            return Err(AuditError::AlteredChain {
                index: head,
                reason: "inconsistent head".to_owned(),
            });
        }
        Ok(IntegrityProof {
            first_index: first,
            last_index: last,
            count,
            fingerprint_head: previous,
            anchor,
        })
    }

    /// Verifies an entry against its previous one.
    ///
    /// # Errors
    ///
    /// `Read`, `AlteredChain`, `AbsentEntry`.
    ///
    /// ```no_run
    /// # fn example(j: &nos_store::audit::AuditLog) -> Result<(), nos_store::errors::AuditError> {
    /// j.verify_entry(&3)?;
    /// # Ok(()) }
    /// ```
    pub fn verify_entry(&self, index: &u64) -> Result<IntegrityProof, AuditError> {
        let view = self._store.reading().map_err(read_error)?;
        let anchor = load_anchor_view(&view)?;
        if *index == 0 || anchor.is_some_and(|a| *index <= a.index_purge) {
            return Err(AuditError::AbsentEntry { index: *index });
        }
        let raw = view
            .read_annex(&annex_entry_key(*index))
            .map_err(read_error)?
            .ok_or(AuditError::AbsentEntry { index: *index })?;
        let e = decode_entry(&raw)?;
        if e.index != *index {
            return Err(AuditError::AlteredChain {
                index: *index,
                reason: "inconsistent index".to_owned(),
            });
        }
        let (prev, used_anchor) = if *index == 1 {
            (Fingerprint::ZERO, None)
        } else if let Some(a) = anchor.filter(|a| *index == a.index_purge.saturating_add(1)) {
            (a.fingerprint_last_purged, Some(a))
        } else {
            let prev_idx = index.saturating_sub(1);
            let r = view
                .read_annex(&annex_entry_key(prev_idx))
                .map_err(read_error)?
                .ok_or(AuditError::AbsentEntry { index: prev_idx })?;
            let prev_entry = decode_entry(&r)?;
            if prev_entry.index != prev_idx {
                return Err(AuditError::AlteredChain {
                    index: prev_idx,
                    reason: "inconsistent index".to_owned(),
                });
            }
            (prev_entry.fingerprint, None)
        };
        if e.fingerprint_previous != prev || e.fingerprint_expected(&prev)? != e.fingerprint {
            return Err(AuditError::AlteredChain {
                index: *index,
                reason: "inconsistent fingerprint".to_owned(),
            });
        }
        Ok(IntegrityProof {
            first_index: *index,
            last_index: *index,
            count: 1,
            fingerprint_head: e.fingerprint,
            anchor: used_anchor,
        })
    }

    /// Removes the entries older than `instant` (continuous prefix), writes the anchor, then
    /// an `Purge` entry. Returns the number of entries removed. The bytes remain in the store log
    /// (append-only); only the queryable state is purged.
    ///
    /// # Errors
    ///
    /// `Write`, `FullDisk`, `Locked`, `Read`.
    ///
    /// ```no_run
    /// # fn example(j: &nos_store::audit::AuditLog, a: nos_store::audit::ActorIdentity) -> Result<(), nos_store::errors::AuditError> {
    /// let n = j.purge_before(nos_store::engine::Timestamp(1_700_000_000_000), &a)?;
    /// println!("{n} entries purged");
    /// # Ok(()) }
    /// ```
    pub fn purge_before(
        &self,
        instant: Timestamp,
        actor: &ActorIdentity,
    ) -> Result<u64, AuditError> {
        let event = AuditEvent::new(instant, actor.clone(), EventKind::Purge);
        let mut prepared = prepare_events(std::slice::from_ref(&event), &self._config)?;
        let _audit_guard = self._store.lock_audit();
        let mut tx = self._store.writing().map_err(write_failure)?;
        let view = self._store.reading().map_err(read_error)?;
        let old_anchor = load_anchor_view(&view)?;
        let start_idx = old_anchor
            .map(|a| a.index_purge.saturating_add(1))
            .unwrap_or(1);
        let head = view.read_annex(ANNEX_HEADER_KEY).map_err(read_error)?;
        let (mut index, mut previous, mut bytes) = match head {
            Some(raw) => decode_header(&raw)?,
            None => return Ok(0),
        };
        if index < start_idx {
            return Ok(0);
        }
        let mut last: Option<(u64, Timestamp, Fingerprint)> = None;
        let mut count = 0u64;
        let mut purged_bytes = 0u64;
        let mut affected_user_blocks = std::collections::BTreeSet::new();
        for idx in start_idx..=index {
            let Some(raw) = view.read_annex(&annex_entry_key(idx)).map_err(read_error)? else {
                return Err(format_error("entry absent"));
            };
            let e = decode_entry(&raw)?;
            if e.event.timestamp >= instant {
                break;
            }
            last = Some((e.index, e.event.timestamp, e.fingerprint));
            count = count.saturating_add(1);
            purged_bytes = purged_bytes.saturating_add(raw.len() as u64);
            affected_user_blocks.insert(user_index_key(&e.event.actor.user, e.index));
        }
        let Some((index_purge, timestamp, fingerprint)) = last else {
            return Ok(0);
        };
        for purged_idx in start_idx..=index_purge {
            tx.add(crate::engine::DeviceChange::Annex {
                key: annex_entry_key(purged_idx),
                bytes: None,
            })
            .map_err(write_failure)?;
        }
        bytes = bytes.saturating_sub(purged_bytes);
        let anchor = IntegrityAnchor {
            index_purge,
            timestamp,
            fingerprint_last_purged: fingerprint,
        };
        let mut b = Vec::with_capacity(48);
        b.extend_from_slice(&anchor.index_purge.to_le_bytes());
        b.extend_from_slice(&anchor.timestamp.0.to_le_bytes());
        b.extend_from_slice(anchor.fingerprint_last_purged.bytes());
        tx.add(crate::engine::DeviceChange::Annex {
            key: ANNEX_ANCHOR_KEY.to_owned(),
            bytes: Some(b),
        })
        .map_err(write_failure)?;
        let mut entry = prepared
            .pop()
            .ok_or_else(|| format_error("purge event missing"))?;
        index = index
            .checked_add(1)
            .ok_or_else(|| format_error("index exhausted"))?;
        entry.index = index;
        entry.fingerprint_previous = previous;
        entry.fingerprint = compute_hash(index, &entry.event, previous)?;
        let raw = encode_entry(&entry)?;
        bytes = bytes.saturating_add(raw.len() as u64);
        previous = entry.fingerprint;
        let index_copy = raw.clone();
        tx.add(crate::engine::DeviceChange::Annex {
            key: annex_entry_key(index),
            bytes: Some(raw),
        })
        .map_err(write_failure)?;

        let purge_user_key = user_index_key(&actor.user, index);
        affected_user_blocks.insert(purge_user_key.clone());
        for u_key in affected_user_blocks {
            let mut indices = decoder_index(view.read_annex(&u_key).map_err(read_error)?)?;
            indices.retain(|(i, _)| *i > index_purge);
            if u_key == purge_user_key {
                indices.push((index, index_copy.clone()));
            }
            let updated_bytes = if indices.is_empty() {
                None
            } else {
                Some(encoder_index(&indices)?)
            };
            tx.add(crate::engine::DeviceChange::Annex {
                key: u_key,
                bytes: updated_bytes,
            })
            .map_err(write_failure)?;
        }
        tx.add(crate::engine::DeviceChange::Annex {
            key: ANNEX_HEADER_KEY.to_owned(),
            bytes: Some(encode_header(index, previous, bytes)),
        })
        .map_err(write_failure)?;
        tx.validate(actor.user.clone(), "audit purge".to_owned(), instant)
            .map_err(write_failure)?;
        Ok(count)
    }

    /// Page of distinct users present in the log, sorted lexically.
    ///
    /// `after` is an exclusive cursor. `limit` must be within `[1, ABSOLUTE_PAGE_MAX]`;
    /// this check precedes building the page.
    ///
    /// # Errors
    ///
    /// `Read`, `InvalidFilter`.
    ///
    /// ```no_run
    /// # fn example(j: &nos_store::audit::AuditLog) -> Result<(), nos_store::errors::AuditError> {
    /// let _u = j.users(None, 100)?;
    /// # Ok(()) }
    /// ```
    pub fn users(&self, after: Option<&str>, limit: usize) -> Result<Vec<String>, AuditError> {
        if !(1..=ABSOLUTE_PAGE_MAX).contains(&limit) {
            return Err(AuditError::InvalidFilter {
                reason: "user limit out of bounds".to_owned(),
            });
        }
        let view = self._store.reading().map_err(read_error)?;
        let index_anchor = load_anchor_view(&view)?.map_or(0, |a| a.index_purge);
        let keys = view.annex_keys("audit/entree/").map_err(read_error)?;
        let mut users = std::collections::BTreeSet::new();
        for k in keys {
            if let Some(raw) = view.read_annex(&k).map_err(read_error)? {
                let entry = decode_entry(&raw)?;
                if entry.index > index_anchor {
                    users.insert(entry.event.actor.user);
                }
            }
        }
        Ok(users
            .into_iter()
            .filter(|user| after.is_none_or(|cursor| user.as_str() > cursor))
            .take(limit)
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoding_entry_preserves_fields_and_hashes() {
        let actor =
            ActorIdentity::new_value("robot", EntryListener::Internal).unwrap_or_else(|_| {
                ActorIdentity {
                    user: "robot".to_owned(),
                    listener: EntryListener::Internal,
                    source_address: None,
                    session: None,
                }
            });
        let event = AuditEvent::new(Timestamp(u64::MAX), actor, EventKind::Action);
        let entry = AuditEntry {
            index: u64::MAX,
            event,
            fingerprint_previous: Fingerprint::ZERO,
            fingerprint: Fingerprint::from_bytes([7; 32]),
        };
        let bytes = encode_entry(&entry).unwrap_or_default();
        let decoded = decode_entry(&bytes);
        assert!(decoded.is_ok_and(
            |e| e.index == u64::MAX && e.fingerprint == Fingerprint::from_bytes([7; 32])
        ));
    }

    #[test]
    fn masking_recognizes_patterns_and_local_names() {
        let mut rules = MaskingRules::by_default();
        rules
            .path_patterns
            .push("/system/user/*/credential".to_owned());
        assert!(rules.is_sensitive("/system/user/alice/credential"));
        assert!(rules.is_sensitive("/sys:system/user[name='alice']/password"));
        assert!(!rules.is_sensitive("/interfaces/interface[name='eth0']/mtu"));
        assert_eq!(
            mask_text("mtu 1500\npassword abc", &rules),
            "mtu 1500\npassword ***"
        );
    }

    #[test]
    fn index_desynchronized_is_refused() {
        let mut index = Vec::new();
        index.extend_from_slice(&1u32.to_le_bytes());
        index.extend_from_slice(&9u64.to_le_bytes());
        index.extend_from_slice(&100u32.to_le_bytes());
        index.extend_from_slice(b"too short");
        assert!(decoder_index(Some(index)).is_err());
    }

    #[test]
    fn users_page_by_cursor_and_refuses_invalid_limits() -> Result<(), Box<dyn std::error::Error>> {
        let store = Arc::new(Store::in_memory()?);
        let log = AuditLog::open(store, ConfigAudit::default())?;
        for user in ["alice", "zoe", "alice"] {
            let actor = ActorIdentity::new_value(user, EntryListener::Cli)?;
            let event = AuditEvent::new(Timestamp(1), actor, EventKind::Connection);
            log.record(&event)?;
        }

        let first_one = log.users(None, 1);
        assert!(first_one.is_ok(), "first valid page");
        assert_eq!(first_one.unwrap_or_default(), vec!["alice"]);
        let sequence = log.users(Some("alice"), ABSOLUTE_PAGE_MAX);
        assert!(sequence.is_ok(), "valid sequence");
        assert_eq!(sequence.unwrap_or_default(), vec!["zoe"]);
        assert!(matches!(
            log.users(None, 0),
            Err(AuditError::InvalidFilter { .. })
        ));
        assert!(matches!(
            log.users(None, ABSOLUTE_PAGE_MAX + 1),
            Err(AuditError::InvalidFilter { .. })
        ));
        let configuration = ConfigAudit {
            page_max: ABSOLUTE_PAGE_MAX + 1,
            ..ConfigAudit::default()
        };
        let store_invalid = Arc::new(Store::in_memory()?);
        assert!(matches!(
            AuditLog::open(store_invalid, configuration),
            Err(AuditError::InvalidFilter { .. })
        ));
        Ok(())
    }

    #[test]
    fn measure_release_audit_page_100000_entries() -> Result<(), Box<dyn std::error::Error>> {
        let store = Arc::new(Store::in_memory()?);
        let log = AuditLog::open(store, ConfigAudit::default())?;
        for batch in 0..10 {
            let events = (0..10_000)
                .map(|i| {
                    Ok(AuditEvent::new(
                        Timestamp(batch * 10_000 + i),
                        ActorIdentity::new_value("robot", EntryListener::Internal)?,
                        EventKind::Action,
                    ))
                })
                .collect::<Result<Vec<_>, AuditError>>()?;
            log.record_batch(&events)?;
        }

        let mut filter = AuditFilter::page(100);
        filter.user = Some("robot".to_owned());
        let start = std::time::Instant::now();
        let page = log.list_entries(&filter)?;
        let duration = start.elapsed();
        println!("PERF audit page user=robot entries=100000 page=100 duration={duration:?}");
        assert_eq!(page.len(), 100);
        assert!(duration < std::time::Duration::from_millis(200));
        Ok(())
    }

    #[test]
    fn core01_decode_header_reads_bytes_at_offset_40() -> Result<(), Box<dyn std::error::Error>> {
        let fp = Fingerprint::from_bytes([0x5a; 32]);
        let expected_bytes = 0x0102_0304_0506_0708_u64;
        let encoded = encode_header(19, fp, expected_bytes);
        let (idx, decoded_fp, decoded_bytes) = decode_header(&encoded)?;
        assert_eq!(idx, 19);
        assert_eq!(decoded_fp, fp);
        assert_eq!(decoded_bytes, expected_bytes);
        Ok(())
    }

    #[test]
    fn core27_mask_text_unicode_case_expansion_no_offset_shift() {
        let rules = MaskingRules::by_default();
        // 'İ' (U+0130, 2 UTF-8 bytes) lowercases to "i\u{307}" (3 UTF-8 bytes).
        let input = "İİİİ password secretvalue\nİ token tok99";
        let masked = mask_text(input, &rules);
        assert_eq!(masked, "İİİİ password ***\nİ token ***");
        assert!(!masked.contains("secretvalue"));
        assert!(!masked.contains("tok99"));
    }

    #[test]
    fn core13_verify_chain_since_above_purge_plus_one_and_entry_zero()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = Arc::new(Store::in_memory()?);
        let log = AuditLog::open(Arc::clone(&store), ConfigAudit::default())?;
        for ts in 1..=6_u64 {
            let actor = ActorIdentity::new_value("alice", EntryListener::Cli)?;
            let ev = AuditEvent::new(Timestamp(ts * 100), actor, EventKind::Action);
            log.record(&ev)?;
        }

        assert!(matches!(
            log.verify_entry(&0),
            Err(AuditError::AbsentEntry { index: 0 })
        ));
        assert!(matches!(
            log.verify_chain(Some(0)),
            Err(AuditError::AbsentEntry { index: 0 })
        ));

        // Purge entries 1 and 2 (timestamps 100, 200 < 250); appends purge event at index 7.
        let admin = ActorIdentity::new_value("admin", EntryListener::Cli)?;
        let purged = log.purge_before(Timestamp(250), &admin)?;
        assert_eq!(purged, 2);

        // Entry 3 (index_purge + 1) validates against ANNEX_ANCHOR_KEY.
        log.verify_entry(&3)?;
        let proof = log.verify_chain(Some(4))?;
        assert_eq!(proof.first_index, 4);
        assert_eq!(proof.last_index, 7);
        assert_eq!(proof.count, 4);

        // Tamper with entry 3's fingerprint so entry 4's fingerprint_previous no longer matches entry 3.
        let Some(mut raw3) = store.read_annex(&annex_entry_key(3))? else {
            return Err("entry 3 missing".into());
        };
        let last_pos = raw3.len().saturating_sub(1);
        raw3[last_pos] ^= 0xff;
        store.validate_commit(crate::engine::NewCommit {
            author: "test".to_owned(),
            message: "tamper entry 3".to_owned(),
            timestamp: Timestamp(999),
            changes: vec![crate::engine::DeviceChange::Annex {
                key: annex_entry_key(3),
                bytes: Some(raw3),
            }],
        })?;

        // `verify_chain(Some(4))` must verify against entry 3 (not anchor 2) and detect corruption.
        assert!(log.verify_chain(Some(4)).is_err());
        Ok(())
    }

    #[test]
    fn core28_purge_before_deletes_annexes_updates_user_index_and_header_bytes()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = Arc::new(Store::in_memory()?);
        let log = AuditLog::open(Arc::clone(&store), ConfigAudit::default())?;

        let alice = ActorIdentity::new_value("alice", EntryListener::Cli)?;
        log.record(&AuditEvent::new(
            Timestamp(10),
            alice,
            EventKind::Connection,
        ))?;
        let bob = ActorIdentity::new_value("bob", EntryListener::Cli)?;
        log.record(&AuditEvent::new(
            Timestamp(20),
            bob.clone(),
            EventKind::Action,
        ))?;

        let raw_entry_2 = store
            .read_annex(&annex_entry_key(2))?
            .ok_or("entry 2 missing")?;
        let removed = log.purge_before(Timestamp(15), &bob)?;
        assert_eq!(removed, 1);

        // Purged entry annex and empty user index block are removed.
        assert!(store.read_annex(&annex_entry_key(1))?.is_none());
        assert!(
            store
                .read_annex(&user_index_block_key("alice", 0))?
                .is_none()
        );
        assert_eq!(log.users(None, 10)?, vec!["bob".to_owned()]);

        // Header bytes reflects only remaining unpurged entries (entry 2 + purge entry 3).
        let raw_entry_3 = store
            .read_annex(&annex_entry_key(3))?
            .ok_or("entry 3 missing")?;
        let header_raw = store
            .read_annex(ANNEX_HEADER_KEY)?
            .ok_or("header missing")?;
        let (head_idx, _, remaining_bytes) = decode_header(&header_raw)?;
        assert_eq!(head_idx, 3);
        assert_eq!(
            remaining_bytes,
            (raw_entry_2.len() + raw_entry_3.len()) as u64
        );
        Ok(())
    }
}
