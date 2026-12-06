//! Transactional storage engine of M3: opening the store, reading the current config,
//! atomic write of a commit.
//!
//! The store keeps, per device, the reference config (the equivalent of the "intended" config
//! that the tool pushes, RFC 8342 §5.1) and an opaque inventory record. Any change goes through a
//! **commit**: a number, an author, a message, a time and a list of changes,
//! written to the journal and to the current state **in a single transaction** `redb`.
//!
//! - The API is **synchronous**; [`Store`] is `Send + Sync`, and its methods take `&self`. Asynchronous
//!   callers use `tokio::task::spawn_blocking`.
//! - One writer at a time (the others wait), concurrent readers: a reader never sees
//!   a half-written commit (RFC 8342 §5.1.3).
//! - No type of `redb` appears in any public signature (BRIEF-TECH-7).
//!
//! ```no_run
//! use std::path::Path;
//! use nos_store::engine::{Store, StoreOptions};
//!
//! # fn example() -> Result<(), nos_store::errors::StorageError> {
//! let store = Store::open(Path::new("nos-donnees/store.redb"), StoreOptions::default())?;
//! let last = store.last_commit()?;
//! # let _ = last;
//! # Ok(()) }
//! ```

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::fmt::Debug;
use std::marker::PhantomData;
use std::net::IpAddr;
use std::path::Path;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::ThreadId;

use nos_data::diff::Difference;
use nos_data::tree::DataTree;
use nos_yang::context::{SchemaFingerprint, YangContext};
use redb::{ReadableDatabase, ReadableTable, TableDefinition, TableHandle};
use sha2::{Digest, Sha256};

use crate::audit::{
    ANNEX_ANCHOR_KEY, ANNEX_HEADER_KEY, AUDIT_BATCH_MAX_BYTES, ActorIdentity, AuditEntry,
    AuditEvent, BATCH_MAX, EVENT_DETAILS_MAX, EVENT_PATHS_MAX, EVENT_SIZE_MAX, EntryListener,
    EventKind, Fingerprint, OperationPath, Outcome, TouchPath, annex_entry_key,
};
use crate::errors::StorageError;
use crate::format::{LogEntry, RecordedChange, RecordedCommit, SchemasProvider, VERSION_FORMAT};

pub(crate) const LOG_TABLE: TableDefinition<u64, &[u8]> =
    TableDefinition::new(crate::format::LOG_TABLE);
pub(crate) const TABLE_CONFIGS: TableDefinition<&str, &[u8]> =
    TableDefinition::new(crate::format::TABLE_CONFIGS);
pub(crate) const RECORD_TABLE: TableDefinition<&str, &[u8]> =
    TableDefinition::new(crate::format::RECORD_TABLE);
pub(crate) const TABLE_META: TableDefinition<&str, &[u8]> =
    TableDefinition::new(crate::format::TABLE_META);
pub(crate) const TABLE_VERSIONS: TableDefinition<(&str, u64), &[u8]> =
    TableDefinition::new(crate::format::TABLE_VERSIONS);
pub(crate) const TABLE_ANNEXES: TableDefinition<&str, &[u8]> =
    TableDefinition::new(crate::format::TABLE_ANNEXES);
pub(crate) const TABLE_ANNEXES_VERSIONS: TableDefinition<&str, u64> =
    TableDefinition::new(crate::format::TABLE_ANNEXES_VERSIONS);

#[derive(Debug, Clone, Copy)]
struct DeviceTracking {
    a_config: bool,
    consecutive_zeros: u32,
    is_first: bool,
}

fn is_storage_disk_full(e: &redb::StorageError) -> bool {
    if let redb::StorageError::Io(io_err) = e {
        io_err.kind() == std::io::ErrorKind::StorageFull
    } else {
        false
    }
}

/// Device identifier: 1 to 64 characters from `[A-Za-z0-9._-]`.
///
/// Defined here because M3 is the first module that needs it; M4, M5 and M8 reuse it.
/// The order (`Ord`) is the byte order of the text. `Display` writes the text as is.
///
/// ```no_run
/// use nos_store::engine::DeviceId;
///
/// # fn main() -> Result<(), nos_store::errors::StorageError> {
/// let id = DeviceId::new("pe1.SR OS_01")?;
/// assert_eq!(id.to_string(), "pe1.SR OS_01");
/// assert!(DeviceId::new("").is_err());
/// assert!(DeviceId::new("a b").is_err());
/// # Ok(()) }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DeviceId(String);

impl DeviceId {
    /// Validates and builds an identifier.
    ///
    /// # Errors
    ///
    /// [`StorageError::InvalidIdentifier`] if the text is empty, exceeds 64 characters, or
    /// contains a character outside `[A-Za-z0-9._-]`.
    ///
    /// ```no_run
    /// use nos_store::engine::DeviceId;
    /// assert!(DeviceId::new("routeur-1").is_ok());
    /// assert!(DeviceId::new(&"x".repeat(65)).is_err());
    /// ```
    pub fn new(text: &str) -> Result<DeviceId, StorageError> {
        if text.is_empty() || text.len() > 64 {
            return Err(StorageError::InvalidIdentifier {
                value: text.to_owned(),
                reason: format!(
                    "invalid device identifier length {} (expected 1 to 64)",
                    text.len()
                ),
            });
        }
        for c in text.chars() {
            if !c.is_ascii_alphanumeric() && c != '.' && c != '_' && c != '-' {
                return Err(StorageError::InvalidIdentifier {
                    value: text.to_owned(),
                    reason: format!(
                        "character '{c}' not allowed in the identifier (expected [A-Za-z0-9._-])"
                    ),
                });
            }
        }
        Ok(DeviceId(text.to_owned()))
    }

    /// The text of the identifier.
    ///
    /// ```no_run
    /// use nos_store::engine::DeviceId;
    /// # fn main() -> Result<(), nos_store::errors::StorageError> {
    /// let id = DeviceId::new("pe1")?;
    /// assert_eq!(id.as_str(), "pe1");
    /// # Ok(()) }
    /// ```
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for DeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for DeviceId {
    type Err = StorageError;

    /// Same rule as [`DeviceId::new`].
    fn from_str(text: &str) -> Result<DeviceId, StorageError> {
        DeviceId::new(text)
    }
}

/// Number of a commit: starts at 1, strictly increasing, **without gaps**.
///
/// It is also the `index` of the corresponding journal entry (future Raft
/// index). It serves as the "version" of a device's config: the version
/// of a config is the number of the last commit that wrote it.
///
/// ```
/// use nos_store::engine::CommitNumber;
/// assert_eq!(CommitNumber::FIRST, CommitNumber(1));
/// assert_eq!(CommitNumber(41).next(), CommitNumber(42));
/// assert_eq!(CommitNumber(7).to_string(), "7");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CommitNumber(pub u64);

impl CommitNumber {
    /// The first number (1).
    pub const FIRST: CommitNumber = CommitNumber(1);

    /// The next number (saturated at `u64::MAX`, never reached in practice).
    pub fn next(self) -> CommitNumber {
        CommitNumber(self.0.saturating_add(1))
    }
}

impl fmt::Display for CommitNumber {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Time of a commit: milliseconds since the Unix epoch, in UTC.
///
/// **Provided by the caller** (testability; determinism for replication: all servers
/// replay the same value). The store never reads the clock.
///
/// ```
/// use nos_store::engine::Timestamp;
/// assert_eq!(Timestamp(1_700_000_000_000).to_string(), "1700000000000");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Timestamp(pub u64);

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Store opening settings.
///
/// ```
/// use nos_store::engine::StoreOptions;
/// let options = StoreOptions { interval_snapshots: 8, ..StoreOptions::default() };
/// assert_eq!(options.interval_snapshots, 8);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreOptions {
    /// A full config (snapshot) is kept every `interval_snapshots` versions
    /// of a device, to bound the cost of `read_version` (see the proposal, §4.4).
    /// Default: 16. Value 0 is forbidden: treated as 1.
    ///
    /// This interval is recorded in the table `meta` when the store is created (key
    /// `interval_snapshots`, little-endian u64). When opening an existing store, the
    /// recorded value prevails; if the value passed as an option differs, the recorded value
    /// is kept without error.
    pub interval_snapshots: u32,
    /// Page cache size of the engine, in bytes (bounded memory, brief). Default: 64 MiB.
    pub cache_bytes: usize,
}

impl Default for StoreOptions {
    fn default() -> StoreOptions {
        StoreOptions {
            interval_snapshots: 16,
            cache_bytes: 64 * 1024 * 1024,
        }
    }
}

/// Current config of a device, as re-read from the store.
///
/// ```no_run
/// # use std::sync::Arc;
/// # use nos_store::engine::{DeviceId, Store};
/// # use nos_yang::context::YangContext;
/// # fn example(store: &Store, schema: Arc<YangContext>) -> Result<(), nos_store::errors::StorageError> {
/// let eq = DeviceId::new("pe1")?;
/// if let Some(config) = store.read_config(&eq, &schema)? {
///     println!("version {} ({} nodes)", config.version, config.tree.size());
/// }
/// # Ok(()) }
/// ```
#[derive(Debug, Clone)]
pub struct ConfigStored {
    /// The data tree, in the schema requested at read time.
    pub tree: DataTree,
    /// Number of the last commit that wrote this config (to give as `base` to the next commit).
    pub version: CommitNumber,
    /// Fingerprint of the schema with which the config was written (equal to that of the requested schema).
    pub fingerprint_schema: SchemaFingerprint,
}

/// A change targeting a device, in a commit.
///
/// The changes of a commit apply **in order**. Inventory changes go
/// through the journal, like everything that must be replicated by Raft.
///
/// ```no_run
/// # use std::sync::Arc;
/// # use nos_store::engine::{DeviceChange, DeviceId};
/// # use nos_yang::context::YangContext;
/// # use nos_data::diff::Difference;
/// # fn example(difference: Difference) -> Result<(), nos_store::errors::StorageError> {
/// let eq = DeviceId::new("pe1")?;
/// let _fiche = DeviceChange::Record { device: eq.clone(), record: Some(b"record".to_vec()) };
/// let _config = DeviceChange::Config { device: eq, base: None, difference };
/// # Ok(()) }
/// ```
#[derive(Debug, Clone)]
pub enum DeviceChange {
    /// Change to the device's config.
    ///
    /// `base` is the version on which the diff was computed (`None`: no config
    /// up to then, the diff starts from an empty tree). If it does not equal the version of the
    /// config at the moment this change applies → [`StorageError::BaseObsolete`]. The
    /// diff is applied by `nos_data::diff::apply` (strict: a disagreement is a
    /// [`StorageError::Data`]). The device must have a record (already registered, or
    /// added earlier in the same commit), otherwise [`StorageError::UnknownDevice`].
    ///
    /// The config schema is that of the diff (`Difference::schema`); its fingerprint
    /// is recorded in the journal.
    Config {
        /// Targeted device.
        device: DeviceId,
        /// Version of the config on which the diff relies.
        base: Option<CommitNumber>,
        /// What changes (carries its own schema: `Difference::schema`).
        difference: Difference,
    },
    /// Registers (`Some`) or removes (`None`) the inventory record of the device, opaque
    /// bytes encoded by M5. Removing the record also removes the current config of the
    /// device (the journal keeps it). Removing the record of a device that has none is
    /// allowed: no effect on state, but the change is written to the journal.
    Record {
        /// Targeted device.
        device: DeviceId,
        /// New record, or `None` to remove the device.
        record: Option<Vec<u8>>,
    },
    /// Writes (`Some`, replaces) or removes (`None`) an **annex**: opaque bytes stored under a
    /// key, which are neither a config nor a device record (WP325T; for example the
    /// memory of a service, WP316). The annex enters the **same** atomic commit as the
    /// other changes: everything is written or nothing is. Annexes do not count among the
    /// devices touched by the commit. Removing an absent annex is allowed: no effect on
    /// state, but the change is written to the journal. No version per annex: the last
    /// write wins (the number of the commit that wrote it is read via [`Store::commit_number_annex`]).
    ///
    /// The key is validated by [`validate_annex_key`] before any write
    /// ([`StorageError::InvalidIdentifier`]).
    ///
    /// ```no_run
    /// # use nos_store::engine::DeviceChange;
    /// let _ecrit = DeviceChange::Annex { key: "service_memoire/a".to_owned(), bytes: Some(b"x".to_vec()) };
    /// let _retire = DeviceChange::Annex { key: "service_memoire/a".to_owned(), bytes: None };
    /// ```
    Annex {
        /// Key of the annex (see [`validate_annex_key`]).
        key: String,
        /// New bytes, or `None` to remove the annex.
        bytes: Option<Vec<u8>>,
    },
}

/// Maximum length, in **UTF-8 bytes**, of an annex key.
///
/// ```
/// assert_eq!(nos_store::engine::ANNEX_KEY_MAX_LENGTH, 4096);
/// ```
pub const ANNEX_KEY_MAX_LENGTH: usize = 4096;

/// Checks an annex key. Rule set by WP325T (it replaces `[A-Za-z0-9._-]` of 1 to 128
/// characters of the spec, because the WP302 §4.5 contract places the text of a `IdInstance`, for
/// example `/l3vpn:vpn[name='v1']`, after the prefix `service_memoire/`): from 1 to
/// [`ANNEX_KEY_MAX_LENGTH`] **UTF-8 bytes**, no control character (`char::is_control`:
/// NUL, line feed, tab, etc.). Spaces, `/`, `[`, `'`, `:` and accented letters are allowed.
///
/// # Errors
///
/// [`StorageError::InvalidIdentifier`] (empty key, too long, or with a control character).
///
/// ```no_run
/// # fn example() -> Result<(), nos_store::errors::StorageError> {
/// nos_store::engine::validate_annex_key("service_memoire//l3vpn:vpn[name='v1']")?;
/// # Ok(()) }
/// ```
pub fn validate_annex_key(key: &str) -> Result<(), StorageError> {
    if key.is_empty() || key.len() > ANNEX_KEY_MAX_LENGTH || key.chars().any(char::is_control) {
        return Err(StorageError::InvalidIdentifier {
            value: key.to_owned(),
            reason: format!(
                "invalid annex key: expected 1 to {ANNEX_KEY_MAX_LENGTH} UTF-8 bytes without control character"
            ),
        });
    }
    Ok(())
}

fn validate_space(space: &str) -> Result<(), StorageError> {
    if space.is_empty()
        || space.len() > 128
        || !space
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(StorageError::InvalidIdentifier {
            value: space.to_owned(),
            reason: "invalid auxiliary space".to_owned(),
        });
    }
    Ok(())
}

fn validate_key(key: &str) -> Result<(), StorageError> {
    if key.is_empty() || key.len() > ANNEX_KEY_MAX_LENGTH || key.chars().any(char::is_control) {
        return Err(StorageError::InvalidIdentifier {
            value: key.to_owned(),
            reason: "invalid auxiliary key".to_owned(),
        });
    }
    Ok(())
}

/// A commit to record.
///
/// A commit without change is accepted and recorded (refusing an empty commit is M4's job).
///
/// ```no_run
/// # use nos_store::engine::{Timestamp, Store, NewCommit};
/// # fn example(store: &Store) -> Result<(), nos_store::errors::StorageError> {
/// let number_value = store.validate_commit(NewCommit {
///     author: "alice".to_owned(),
///     message: "dry-run commit".to_owned(),
///     timestamp: Timestamp(1_700_000_000_000),
///     changes: Vec::new(),
/// })?;
/// println!("commit {number_value}");
/// # Ok(()) }
/// ```
#[derive(Debug, Clone)]
pub struct NewCommit {
    /// Who makes the change. Non-empty, otherwise [`StorageError::InvalidIdentifier`].
    pub author: String,
    /// Why (may be empty, up to at least 64 KiB).
    pub message: String,
    /// When.
    pub timestamp: Timestamp,
    /// The changes, applied in order.
    pub changes: Vec<DeviceChange>,
}

/// Operation on the atomic auxiliary space, with an applied commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Operation {
    /// Logical space (for example `file` or `migration`).
    pub space: String,
    /// UTF-8 key in this space.
    pub key: String,
    /// Bytes to write, or `None` to delete the key.
    pub value: Option<Vec<u8>>,
    /// Version to compare before modification, or `None` for no comparison.
    pub expected_version: Option<u64>,
}

/// Commit and auxiliary operations proposed together to the Raft journal.
#[derive(Debug, Clone)]
pub struct ReplicatedWrite {
    /// Business commit to apply.
    pub commit: NewCommit,
    /// Atomic modifications of the auxiliary spaces.
    pub auxiliaries: Vec<Operation>,
    /// J7 audit entries, already masked and bounded, included in the same atomic application.
    pub audit: Vec<crate::audit::AuditEntry>,
}

/// Auxiliary value and version of its last modification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuxiliaryValue {
    /// Persisted bytes.
    pub bytes: Vec<u8>,
    /// Version incremented at each modification.
    pub version: u64,
}

/// Idempotent result of applying a Raft index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplicationResult {
    /// The entry advanced the local journal.
    WasApplied,
    /// The entry had already been applied and changed nothing.
    AlreadyApplicable,
}

/// Synchronous gateway used by the store to propose a write to Raft.
pub trait GatewayWrite: Send + Sync + Debug {
    /// Proposes a write and returns its number after majority and local application.
    fn propose(&self, writing: ReplicatedWrite) -> Result<CommitNumber, StorageError>;
}

#[derive(Debug)]
struct WriterLock {
    state: Mutex<Option<ThreadId>>,
    cond: Condvar,
}

impl WriterLock {
    fn new() -> WriterLock {
        WriterLock {
            state: Mutex::new(None),
            cond: Condvar::new(),
        }
    }

    fn acquire(&self) -> Result<WriterGuard<'_>, StorageError> {
        let id_current = std::thread::current().id();
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if *guard == Some(id_current) {
            return Err(StorageError::Engine {
                message: "write transaction already open in this thread".to_owned(),
            });
        }
        while guard.is_some() {
            guard = self.cond.wait(guard).unwrap_or_else(|p| p.into_inner());
            if *guard == Some(id_current) {
                return Err(StorageError::Engine {
                    message: "write transaction already open in this thread".to_owned(),
                });
            }
        }
        *guard = Some(id_current);
        Ok(WriterGuard { lock: self })
    }
}

#[derive(Debug)]
struct WriterGuard<'a> {
    lock: &'a WriterLock,
}

impl Drop for WriterGuard<'_> {
    fn drop(&mut self) {
        let mut guard = self.lock.state.lock().unwrap_or_else(|p| p.into_inner());
        *guard = None;
        self.lock.cond.notify_one();
    }
}

/// The transactional store (a `redb` file, or memory for tests).
///
/// `Send + Sync`. Durability guarantees: see the contract proposal, §6. After an I/O
/// error or a disk-full error during a commit, the store enters the "to
/// reopen" state: any later write returns [`StorageError::Engine`] ("store to reopen"); it must
/// be closed and reopened, and the re-read then gives the state from before
/// the failed commit. Summary: when `validate_commit` (or `TransactionWrite::validate`) returns `Ok`, the commit is
/// on disk; after a sudden stop, the re-read gives the state before or the
/// state after a commit, never an intermediate state.
///
/// ```no_run
/// use nos_store::engine::Store;
/// # fn example() -> Result<(), nos_store::errors::StorageError> {
/// let store = Store::in_memory()?;
/// assert!(store.devices()?.is_empty());
/// # Ok(()) }
/// ```
#[derive(Debug)]
pub struct Store {
    db: Arc<redb::Database>,
    options: StoreOptions,
    lock: Arc<WriterLock>,
    audit_lock: Mutex<()>,
    to_reopen: Arc<AtomicBool>,
    gateway: Mutex<Option<Arc<dyn GatewayWrite>>>,
    read_only: AtomicBool,
}

const _: fn() = || {
    fn requires_send_sync<T: Send + Sync>() {}
    requires_send_sync::<Store>();
};

fn initialize_base(db: &redb::Database, interval_snapshots: u32) -> Result<(), StorageError> {
    let write_tx = db.begin_write().map_err(|e| StorageError::Engine {
        message: format!("cannot open the initialization transaction: {e}"),
    })?;
    {
        let _ = write_tx
            .open_table(LOG_TABLE)
            .map_err(|e| StorageError::Engine {
                message: format!("creating log table: {e}"),
            })?;
        let _ = write_tx
            .open_table(TABLE_CONFIGS)
            .map_err(|e| StorageError::Engine {
                message: format!("creating configs table: {e}"),
            })?;
        let _ = write_tx
            .open_table(RECORD_TABLE)
            .map_err(|e| StorageError::Engine {
                message: format!("creating records table: {e}"),
            })?;
        let _ = write_tx
            .open_table(TABLE_VERSIONS)
            .map_err(|e| StorageError::Engine {
                message: format!("creating versions table: {e}"),
            })?;
        let _ = write_tx
            .open_table(TABLE_ANNEXES)
            .map_err(|e| StorageError::Engine {
                message: format!("creating annexes table: {e}"),
            })?;
        let _ = write_tx
            .open_table(TABLE_ANNEXES_VERSIONS)
            .map_err(|e| StorageError::Engine {
                message: format!("creating annexes_versions table: {e}"),
            })?;
        let mut table_meta = write_tx
            .open_table(TABLE_META)
            .map_err(|e| StorageError::Engine {
                message: format!("creating meta table: {e}"),
            })?;
        table_meta
            .insert("version_format", &VERSION_FORMAT.to_le_bytes()[..])
            .map_err(|e| StorageError::Engine {
                message: format!("writing version_format: {e}"),
            })?;
        let interval = (interval_snapshots.max(1)) as u64;
        table_meta
            .insert("intervalle_instantanes", &interval.to_le_bytes()[..])
            .map_err(|e| StorageError::Engine {
                message: format!("writing intervalle_instantanes: {e}"),
            })?;
    }
    write_tx.commit().map_err(|e| StorageError::Engine {
        message: format!("base initialization validation : {e}"),
    })?;
    Ok(())
}

fn initialize_annex_tables(db: &redb::Database) -> Result<(), StorageError> {
    let write_tx = db.begin_write().map_err(|e| StorageError::Engine {
        message: format!("cannot open the annex creation transaction: {e}"),
    })?;
    let _ = write_tx
        .open_table(TABLE_ANNEXES)
        .map_err(|e| StorageError::Engine {
            message: format!("creating annexes table: {e}"),
        })?;
    let _ = write_tx
        .open_table(TABLE_ANNEXES_VERSIONS)
        .map_err(|e| StorageError::Engine {
            message: format!("creating annexes_versions table: {e}"),
        })?;
    write_tx.commit().map_err(|e| StorageError::Engine {
        message: format!("validating annex table creation: {e}"),
    })
}

/// Repairs a base that was not closed cleanly, by opening it for writing and closing it again.
///
/// Every transaction that was committed (and so synced to disk) before the stop is kept; the one
/// that was running is dropped. A base that cannot be repaired is reported with what to do.
fn repair_unclean_base(path: &Path, options: &StoreOptions) -> Result<(), StorageError> {
    tracing::warn!(
        path = %path.display(),
        "base not closed cleanly by the previous run; repairing it before use"
    );
    let started = std::time::Instant::now();
    let db = redb::Builder::new()
        .set_cache_size(options.cache_bytes)
        .open(path)
        .map_err(|e| match e {
            redb::DatabaseError::DatabaseAlreadyOpen => StorageError::Engine {
                message: format!("file already open elsewhere: {}", path.display()),
            },
            other => StorageError::Corrupted {
                table: "fichier".to_owned(),
                key: path.display().to_string(),
                reason: format!(
                    "redb database not closed cleanly and repair impossible: {other} ; restore the store from a backup or a replica, or move the file to start again with an empty store"
                ),
            },
        })?;
    drop(db);
    tracing::info!(
        path = %path.display(),
        elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        "base repaired"
    );
    Ok(())
}

fn verify_existing_base(
    path: &Path,
    options: &StoreOptions,
) -> Result<(bool, Option<u32>), StorageError> {
    let open_read_only = || {
        redb::Builder::new()
            .set_cache_size(options.cache_bytes)
            .open_read_only(path)
    };
    let first = open_read_only();
    // A process that died while the file was open (SIGKILL, power cut, container removed after
    // its grace period) leaves it flagged as "not shut down cleanly". A read-only open refuses
    // such a file with `RepairAborted` because it cannot repair it; the repair is done by a
    // normal open, which replays nothing that was committed and drops what was not.
    let first = match first {
        Err(redb::DatabaseError::RepairAborted) => {
            repair_unclean_base(path, options)?;
            open_read_only()
        }
        other => other,
    };
    let ro_db = first
        .map_err(|e| match e {
            redb::DatabaseError::DatabaseAlreadyOpen => StorageError::Engine {
                message: format!("file already open elsewhere: {}", path.display()),
            },
            other => StorageError::Corrupted {
                table: "fichier".to_owned(),
                key: path.display().to_string(),
                reason: format!("invalid or corrupted redb database: {other} ; restore the store from a backup or a replica, or move the file to start again with an empty store"),
            },
        })?;

    let rx = ro_db.begin_read().map_err(|e| StorageError::Engine {
        message: format!("begin_read error on {}: {e}", path.display()),
    })?;

    let tables_res = rx.list_tables().map_err(|e| StorageError::Engine {
        message: format!("list_tables error on {}: {e}", path.display()),
    })?;
    let mut tables = Vec::new();
    for h in tables_res {
        tables.push(h.name().to_string());
    }

    if tables.is_empty() {
        return Ok((true, None));
    }

    if !tables.iter().any(|t| t == "meta") {
        return Err(StorageError::UnknownFormat {
            found_entry: 0,
            expected_value: VERSION_FORMAT,
        });
    }

    let table_meta = rx
        .open_table(TABLE_META)
        .map_err(|e| StorageError::Corrupted {
            table: "meta".to_owned(),
            key: "meta".to_owned(),
            reason: format!("cannot open the meta table: {e}"),
        })?;

    let format_val = table_meta
        .get("version_format")
        .map_err(|e| StorageError::Corrupted {
            table: "meta".to_owned(),
            key: "version_format".to_owned(),
            reason: format!("reading version_format: {e}"),
        })?;

    match format_val {
        None => {
            return Err(StorageError::UnknownFormat {
                found_entry: 0,
                expected_value: VERSION_FORMAT,
            });
        }
        Some(val) => {
            let bytes = val.value();
            if bytes.len() != 2 {
                return Err(StorageError::Corrupted {
                    table: "meta".to_owned(),
                    key: "version_format".to_owned(),
                    reason: format!(
                        "invalid size of version_format: {} bytes (expected 2)",
                        bytes.len()
                    ),
                });
            }
            let version = u16::from_le_bytes([bytes[0], bytes[1]]);
            if version != VERSION_FORMAT {
                return Err(StorageError::UnknownFormat {
                    found_entry: version,
                    expected_value: VERSION_FORMAT,
                });
            }
        }
    }

    let interval_recorded =
        match table_meta
            .get("intervalle_instantanes")
            .map_err(|e| StorageError::Corrupted {
                table: "meta".to_owned(),
                key: "intervalle_instantanes".to_owned(),
                reason: format!("reading intervalle_instantanes: {e}"),
            })? {
            Some(val) => {
                let bytes = val.value();
                if bytes.len() != 8 {
                    return Err(StorageError::Corrupted {
                        table: "meta".to_owned(),
                        key: "intervalle_instantanes".to_owned(),
                        reason: format!(
                            "invalid size of intervalle_instantanes: {} bytes (expected 8)",
                            bytes.len()
                        ),
                    });
                }
                let raw = u64::from_le_bytes([
                    bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
                ]);
                let interval_short = raw.clamp(1, u32::MAX as u64) as u32;
                Some(interval_short)
            }
            None => None,
        };

    Ok((false, interval_recorded))
}

pub(crate) type RawLogSnapshot = (Vec<(u64, Vec<u8>)>, Option<CommitNumber>);

impl Store {
    pub(crate) fn lock_audit(&self) -> std::sync::MutexGuard<'_, ()> {
        self.audit_lock.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub(crate) fn read_raw_log_snapshot(&self) -> Result<RawLogSnapshot, StorageError> {
        let view = self.reading()?;
        let table = view
            .rx
            .open_table(LOG_TABLE)
            .map_err(|e| StorageError::Corrupted {
                table: "journal".to_owned(),
                key: "journal".to_owned(),
                reason: e.to_string(),
            })?;
        let mut lines = Vec::new();
        let mut total = 0u64;
        for line in table.iter().map_err(|e| StorageError::Corrupted {
            table: "journal".to_owned(),
            key: "journal".to_owned(),
            reason: e.to_string(),
        })? {
            let (key, value) = line.map_err(|e| StorageError::Corrupted {
                table: "journal".to_owned(),
                key: "journal".to_owned(),
                reason: e.to_string(),
            })?;
            total = total
                .checked_add(value.value().len() as u64)
                .ok_or_else(|| StorageError::InsufficientSpace {
                    message: "history log size overflowed during the snapshot".to_owned(),
                })?;
            if total > 570_425_344 {
                return Err(StorageError::InsufficientSpace {
                    message: "history log above the J8 memory ceiling".to_owned(),
                });
            }
            lines.push((key.value(), value.value().to_vec()));
        }
        let last = view.last_commit()?;
        Ok((lines, last))
    }

    /// Opens the file (creates it if it does not exist; the parent folder must exist) and checks
    /// `VERSION_FORMAT`. Two processes cannot open the same file.
    ///
    /// A missing file, a file of size 0, or a database `redb` with no
    /// table at all is **new**: the five tables, `meta.version_format` and `meta.interval_snapshots` are
    /// created in **a single** transaction (a cut therefore leaves a
    /// new database, never a half-created one). A database that
    /// contains other tables but not our table `meta` with `version_format` is not
    /// ours: it is refused without being modified, by `UnknownFormat { found_entry: 0, expected_value: VERSION_FORMAT }`.
    ///
    /// When opening an existing store, the value of `interval_snapshots` recorded in `meta`
    /// prevails for writing the tags and for `rebuild_from_log`. The value passed
    /// in `options` serves only for creation: if it differs on an existing database, the
    /// recorded value is kept without error.
    ///
    /// # Errors
    ///
    /// [`StorageError::Io`] (inaccessible path), [`StorageError::Engine`] (file already
    /// open elsewhere), [`StorageError::UnknownFormat`] (other format version),
    /// [`StorageError::Corrupted`] (table `meta` unreadable).
    ///
    /// ```no_run
    /// use std::path::Path;
    /// use nos_store::engine::{Store, StoreOptions};
    /// # fn example() -> Result<(), nos_store::errors::StorageError> {
    /// let store = Store::open(Path::new("store.redb"), StoreOptions::default())?;
    /// # let _ = store;
    /// # Ok(()) }
    /// ```
    pub fn open(path: &Path, mut options: StoreOptions) -> Result<Store, StorageError> {
        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        if !parent.exists() {
            return Err(StorageError::Io {
                path: parent.to_path_buf(),
                message: format!("missing parent folder: {}", parent.display()),
            });
        }
        if !parent.is_dir() {
            return Err(StorageError::Io {
                path: parent.to_path_buf(),
                message: format!("the parent is not a folder: {}", parent.display()),
            });
        }

        let new_base = match std::fs::metadata(path) {
            Ok(meta) => meta.len() == 0,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
            Err(e) => {
                return Err(StorageError::Io {
                    path: path.to_path_buf(),
                    message: e.to_string(),
                });
            }
        };

        let db = if new_base {
            let db = redb::Builder::new()
                .set_cache_size(options.cache_bytes)
                .create(path)
                .map_err(|e| match e {
                    redb::DatabaseError::DatabaseAlreadyOpen => StorageError::Engine {
                        message: format!("file already open elsewhere: {}", path.display()),
                    },
                    other => StorageError::Engine {
                        message: format!(
                            "cannot create the database at {}: {other}",
                            path.display()
                        ),
                    },
                })?;
            initialize_base(&db, options.interval_snapshots)?;
            options.interval_snapshots = options.interval_snapshots.max(1);
            db
        } else {
            let (sans_table, interval_recorded) = verify_existing_base(path, &options)?;
            let db = redb::Builder::new()
                .set_cache_size(options.cache_bytes)
                .open(path)
                .map_err(|e| match e {
                    redb::DatabaseError::DatabaseAlreadyOpen => StorageError::Engine {
                        message: format!("file already open elsewhere: {}", path.display()),
                    },
                    other => StorageError::Corrupted {
                        table: "fichier".to_owned(),
                        key: path.display().to_string(),
                        reason: format!("invalid or corrupted redb database: {other} ; restore the store from a backup or a replica, or move the file to start again with an empty store"),
                    },
                })?;
            if sans_table {
                initialize_base(&db, options.interval_snapshots)?;
                options.interval_snapshots = options.interval_snapshots.max(1);
            } else {
                initialize_annex_tables(&db)?;
            }
            if !sans_table {
                options.interval_snapshots =
                    interval_recorded.unwrap_or(options.interval_snapshots.max(1));
            }
            db
        };

        Ok(Store {
            db: Arc::new(db),
            options,
            lock: Arc::new(WriterLock::new()),
            audit_lock: Mutex::new(()),
            to_reopen: Arc::new(AtomicBool::new(false)),
            gateway: Mutex::new(None),
            read_only: AtomicBool::new(false),
        })
    }

    /// In-memory store, empty, lost on close (tests). Same rules as `open`, but
    /// **without durability**: nothing is written to disk, and a process stop loses everything.
    ///
    /// ```no_run
    /// use nos_store::engine::Store;
    /// # fn example() -> Result<(), nos_store::errors::StorageError> {
    /// let store = Store::in_memory()?;
    /// # let _ = store;
    /// # Ok(()) }
    /// ```
    pub fn in_memory() -> Result<Store, StorageError> {
        let mut options = StoreOptions::default();
        options.interval_snapshots = options.interval_snapshots.max(1);
        let backend = redb::backends::InMemoryBackend::new();
        let db = redb::Builder::new()
            .set_cache_size(options.cache_bytes)
            .create_with_backend(backend)
            .map_err(|e| StorageError::Engine {
                message: format!("cannot create the in-memory database: {e}"),
            })?;
        initialize_base(&db, options.interval_snapshots)?;
        Ok(Store {
            db: Arc::new(db),
            options,
            lock: Arc::new(WriterLock::new()),
            audit_lock: Mutex::new(()),
            to_reopen: Arc::new(AtomicBool::new(false)),
            gateway: Mutex::new(None),
            read_only: AtomicBool::new(false),
        })
    }

    /// The settings with which the store was opened.
    ///
    /// ```no_run
    /// # use nos_store::engine::Store;
    /// # fn example(store: &Store) {
    /// println!("{}", store.options().interval_snapshots);
    /// # }
    /// ```
    pub fn options(&self) -> &StoreOptions {
        &self.options
    }

    /// Attaches a replication gateway; a second attachment is refused.
    pub fn attach_replication(&self, gateway: Arc<dyn GatewayWrite>) -> Result<(), StorageError> {
        let mut guard = self.gateway.lock().unwrap_or_else(|p| p.into_inner());
        if guard.is_some() {
            return Err(StorageError::Engine {
                message: "a replication gateway is already attached".to_owned(),
            });
        }
        *guard = Some(gateway);
        Ok(())
    }

    /// Removes the replication gateway from the store.
    pub fn disconnect_replication(&self) {
        *self.gateway.lock().unwrap_or_else(|p| p.into_inner()) = None;
    }

    /// Validates a business commit and its auxiliary writes in a single Raft entry.
    pub fn validate_commit_with(
        &self,
        commit: NewCommit,
        auxiliaries: Vec<Operation>,
    ) -> Result<CommitNumber, StorageError> {
        if self.is_read_only() {
            return Err(StorageError::ReadOnly);
        }
        let gateway = self
            .gateway
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        if let Some(gateway) = gateway {
            return gateway.propose(ReplicatedWrite {
                commit,
                auxiliaries,
                audit: Vec::new(),
            });
        }
        if auxiliaries.is_empty() {
            return self.validate_commit(commit);
        }
        let mut tx = self.writing()?;
        for change in commit.changes {
            tx.add(change)?;
        }
        for operation in auxiliaries {
            tx.add_to(operation)?;
        }
        tx.validate(commit.author, commit.message, commit.timestamp)
    }

    /// Reads a versioned auxiliary value.
    pub fn read_auxiliary(
        &self,
        space: &str,
        key: &str,
    ) -> Result<Option<AuxiliaryValue>, StorageError> {
        validate_space(space)?;
        validate_key(key)?;
        let complete_key = format!("{space}/{key}");
        let view = self.reading()?;
        let Some(bytes) = view.read_annex(&complete_key)? else {
            return Ok(None);
        };
        let version = view
            .commit_number_annex(&complete_key)?
            .map(|n| n.0)
            .unwrap_or(0);
        Ok(Some(AuxiliaryValue { bytes, version }))
    }

    /// Lists values whose key starts with the prefix, in key order.
    pub fn list_items(
        &self,
        space: &str,
        path_prefix: &str,
        limit: Option<usize>,
    ) -> Result<Vec<(String, AuxiliaryValue)>, StorageError> {
        validate_space(space)?;
        if path_prefix.len() > ANNEX_KEY_MAX_LENGTH || path_prefix.chars().any(char::is_control) {
            return Err(StorageError::InvalidIdentifier {
                value: path_prefix.to_owned(),
                reason: "invalid auxiliary prefix".to_owned(),
            });
        }
        if limit == Some(0) {
            return Ok(Vec::new());
        }
        let full_prefix = format!("{space}/{path_prefix}");
        let view = self.reading()?;
        let mut outcome = Vec::new();
        for key in view.annex_keys(&full_prefix)? {
            let Some((_, suffix)) = key.split_once('/') else {
                continue;
            };
            validate_key(suffix)?;
            if let Some(bytes) = view.read_annex(&key)? {
                let version = view.commit_number_annex(&key)?.map(|n| n.0).unwrap_or(0);
                outcome.push((suffix.to_owned(), AuxiliaryValue { bytes, version }));
                if limit.is_some_and(|n| outcome.len() >= n) {
                    break;
                }
            }
        }
        Ok(outcome)
    }

    pub(crate) fn stage_replicated_entry(
        &self,
        number_value: CommitNumber,
        writing: &ReplicatedWrite,
    ) -> Result<StagedReplication<'_>, StorageError> {
        if number_value.0 == 0 {
            return Err(StorageError::Engine {
                message: "gap in replicated commits: expected 1, received 0".to_owned(),
            });
        }
        let last = self.last_commit()?;
        if last.is_some_and(|d| d >= number_value) {
            return Ok(StagedReplication(StagedReplicationInner::AlreadyApplied(
                last.unwrap_or(number_value),
            )));
        }
        let mut tx = self.writing_internal(true)?;
        if tx.number_value > number_value {
            return Ok(StagedReplication(StagedReplicationInner::AlreadyApplied(
                CommitNumber(tx.number_value.0.saturating_sub(1)),
            )));
        }
        if tx.number_value != number_value {
            return Err(StorageError::Engine {
                message: format!(
                    "gap in replicated commits: expected {}, received {}",
                    tx.number_value.0, number_value.0
                ),
            });
        }
        for change in writing.commit.changes.clone() {
            tx.add(change)?;
        }
        for operation in writing.auxiliaries.clone() {
            tx.add_to(operation)?;
        }
        tx.add_audit(&writing.audit, &BTreeMap::new())?;
        let guard = tx._guard.take();
        let prepare = tx.prepare(
            writing.commit.author.clone(),
            writing.commit.message.clone(),
            writing.commit.timestamp,
        )?;
        if prepare.number_value != number_value {
            return Err(StorageError::Engine {
                message: "replicated commit number inconsistent".to_owned(),
            });
        }
        let write_tx = self.db.begin_write().map_err(|e| StorageError::Engine {
            message: format!("cannot open the write transaction: {e}"),
        })?;
        prepare.apply_in_write_tx(self, &write_tx)?;
        Ok(StagedReplication(StagedReplicationInner::Prepared {
            store: self,
            _guard: guard,
            write_tx: Box::new(write_tx),
            number_value,
        }))
    }

    /// Applies a replicated entry at the given commit number, idempotently.
    pub fn apply_replicated_entry(
        &self,
        number_value: CommitNumber,
        writing: &ReplicatedWrite,
    ) -> Result<ApplicationResult, StorageError> {
        if number_value.0 == 0 {
            return Err(StorageError::Engine {
                message: "gap in replicated commits: expected 1, received 0".to_owned(),
            });
        }
        let last = self.last_commit()?;
        if last.is_some_and(|d| d >= number_value) {
            return Ok(ApplicationResult::AlreadyApplicable);
        }
        let mut tx = self.writing_internal(true)?;
        if tx.number_value > number_value {
            return Ok(ApplicationResult::AlreadyApplicable);
        }
        if tx.number_value != number_value {
            return Err(StorageError::Engine {
                message: format!(
                    "gap in replicated commits: expected {}, received {}",
                    tx.number_value.0, number_value.0
                ),
            });
        }
        for change in writing.commit.changes.clone() {
            tx.add(change)?;
        }
        for operation in writing.auxiliaries.clone() {
            tx.add_to(operation)?;
        }
        tx.add_audit(&writing.audit, &BTreeMap::new())?;
        let written = tx.validate_internal(
            writing.commit.author.clone(),
            writing.commit.message.clone(),
            writing.commit.timestamp,
            false,
        )?;
        if written != number_value {
            return Err(StorageError::Engine {
                message: "replicated commit number inconsistent".to_owned(),
            });
        }
        Ok(ApplicationResult::WasApplied)
    }

    /// Atomically applies a continuous batch of replicated entries in a single transaction `redb`.
    pub(crate) fn apply_replicated_batch(
        &self,
        first: CommitNumber,
        writes: &[ReplicatedWrite],
    ) -> Result<(), StorageError> {
        if writes.is_empty() {
            return Ok(());
        }
        if first.0 == 0 {
            return Err(StorageError::SnapshotInvalid {
                reason: "invalid first commit number (0)".to_owned(),
            });
        }
        if self.to_reopen.load(Ordering::SeqCst) {
            return Err(StorageError::Engine {
                message: "store to reopen".to_owned(),
            });
        }
        let _guard = self.lock.acquire()?;
        let last = self.last_commit()?;
        let expected = last.map_or(1, |n| n.0.saturating_add(1));
        if first.0 != expected {
            return Err(StorageError::Engine {
                message: format!(
                    "gap in replicated commits: expected {expected}, received {}",
                    first.0
                ),
            });
        }

        let mut overlay = BatchOverlay {
            records: BTreeMap::new(),
            configs: BTreeMap::new(),
            annexes: BTreeMap::new(),
            annexes_versions: BTreeMap::new(),
        };
        let mut prepared_list = Vec::with_capacity(writes.len());
        for (i, writing) in writes.iter().enumerate() {
            let number = first
                .0
                .checked_add(i as u64)
                .map(CommitNumber)
                .ok_or_else(|| StorageError::InsufficientSpace {
                    message: "commit number overflow during installation".to_owned(),
                })?;
            let mut tx = TransactionWrite::new_in_batch(self, number);
            for change in writing.commit.changes.clone() {
                tx.add_with_overlay(change, Some(&overlay))?;
            }
            for operation in writing.auxiliaries.clone() {
                tx.add_to_with_overlay(operation, Some(&overlay))?;
            }
            tx.add_audit(&writing.audit, &overlay.annexes)?;
            let prepare = tx.prepare(
                writing.commit.author.clone(),
                writing.commit.message.clone(),
                writing.commit.timestamp,
            )?;
            overlay.apply(&prepare);
            prepared_list.push(prepare);
        }

        let write_tx = self.db.begin_write().map_err(|e| StorageError::Engine {
            message: format!("cannot open the write transaction: {e}"),
        })?;
        for prepare in &prepared_list {
            prepare.apply_in_write_tx(self, &write_tx)?;
        }
        validate_write_tx(self, write_tx)
    }

    /// Enables or disables the refusal of local writes.
    pub fn define_read_only(&self, active: bool) {
        self.read_only.store(active, Ordering::SeqCst);
    }

    /// Indicates whether the store refuses local writes.
    pub fn is_read_only(&self) -> bool {
        self.read_only.load(Ordering::SeqCst)
    }

    /// Current config of the device, or `None` if it has none (unknown device, no
    /// config, or record removed). Opens a snapshot for the duration of the call.
    ///
    /// # Errors
    ///
    /// [`StorageError::SchemaIncompatible`] if the recorded fingerprint differs from that
    /// of `schema` (the caller then converts with `nos_data::validation::revalidate_in`,
    /// decoding with the original schema); [`StorageError::Corrupted`]; [`StorageError::Engine`].
    ///
    /// ```no_run
    /// # use std::sync::Arc;
    /// # use nos_store::engine::{DeviceId, Store};
    /// # use nos_yang::context::YangContext;
    /// # fn example(store: &Store, schema: Arc<YangContext>) -> Result<(), nos_store::errors::StorageError> {
    /// let config = store.read_config(&DeviceId::new("pe1")?, &schema)?;
    /// # let _ = config;
    /// # Ok(()) }
    /// ```
    pub fn read_config(
        &self,
        device: &DeviceId,
        schema: &Arc<YangContext>,
    ) -> Result<Option<ConfigStored>, StorageError> {
        self.reading()?.read_config(device, schema)
    }

    /// Records a commit, **atomically**: everything is written in a single transaction `redb`
    /// (journal entry, configs, records, index), or nothing. Returns the commit number.
    ///
    /// If a change fails, the whole commit is rejected and nothing is written.
    /// Timestamps are not checked: a timestamp older than that of the previous
    /// commit is allowed (history order is that of the numbers).
    ///
    /// # Errors
    ///
    /// [`StorageError::InvalidIdentifier`] (empty author), [`StorageError::BaseObsolete`],
    /// [`StorageError::UnknownDevice`], [`StorageError::Data`] (difference that
    /// does not apply), [`StorageError::InsufficientSpace`], [`StorageError::Engine`].
    ///
    /// ```no_run
    /// # use nos_store::engine::{DeviceChange, Timestamp, DeviceId, Store, NewCommit};
    /// # fn example(store: &Store) -> Result<(), nos_store::errors::StorageError> {
    /// let number_value = store.validate_commit(NewCommit {
    ///     author: "alice".to_owned(),
    ///     message: "add pe1".to_owned(),
    ///     timestamp: Timestamp(1_700_000_000_000),
    ///     changes: vec![DeviceChange::Record {
    ///         device: DeviceId::new("pe1")?,
    ///         record: Some(b"record".to_vec()),
    ///     }],
    /// })?;
    /// # let _ = number_value;
    /// # Ok(()) }
    /// ```
    pub fn validate_commit(&self, commit: NewCommit) -> Result<CommitNumber, StorageError> {
        if self.is_read_only() {
            return Err(StorageError::ReadOnly);
        }
        if commit.author.is_empty() {
            return Err(StorageError::InvalidIdentifier {
                value: commit.author,
                reason: "the commit author cannot be empty".to_owned(),
            });
        }
        if let Some(gateway) = self
            .gateway
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
        {
            return gateway.propose(ReplicatedWrite {
                commit,
                auxiliaries: Vec::new(),
                audit: Vec::new(),
            });
        }
        let mut tx = self.writing()?;
        for change in commit.changes {
            tx.add(change)?;
        }
        tx.validate(commit.author, commit.message, commit.timestamp)
    }

    /// Opens an explicit write transaction (for callers that
    /// write over several calls). Only one writer at a time.
    ///
    /// - If a `TransactionWrite` (or a `validate_commit`) is still open **in the same thread**,
    ///   this call immediately returns [`StorageError::Engine`] ("write transaction
    ///   already open in this thread"): no silent blocking.
    /// - From **another thread**, this call waits for the end
    ///   of the previous writer, **with no maximum delay**. Keep
    ///   transactions short; asynchronous callers go through `spawn_blocking`.
    ///
    /// ```no_run
    /// # use nos_store::engine::{Timestamp, Store};
    /// # fn example(store: &Store) -> Result<(), nos_store::errors::StorageError> {
    /// let tx = store.writing()?;
    /// let number_value = tx.validate("alice".to_owned(), "empty".to_owned(), Timestamp(1))?;
    /// # let _ = number_value;
    /// # Ok(()) }
    /// ```
    pub fn writing(&self) -> Result<TransactionWrite<'_>, StorageError> {
        self.writing_internal(false)
    }

    fn writing_internal(
        &self,
        ignore_read_only: bool,
    ) -> Result<TransactionWrite<'_>, StorageError> {
        if !ignore_read_only && self.is_read_only() {
            return Err(StorageError::ReadOnly);
        }
        if self.to_reopen.load(Ordering::SeqCst) {
            return Err(StorageError::Engine {
                message: "store to reopen".to_owned(),
            });
        }
        let guard = self.lock.acquire()?;
        let last = self.last_commit()?;
        let number_value = match last {
            None => CommitNumber::FIRST,
            Some(n) => n.next(),
        };

        Ok(TransactionWrite {
            store: self,
            _guard: Some(guard),
            number_value,
            raw_changes: Vec::new(),
            changes: Vec::new(),
            modified_records: BTreeMap::new(),
            modified_configs: BTreeMap::new(),
            initial_records: HashMap::new(),
            removed_configs: std::collections::BTreeSet::new(),
            removed_then_recreated_configs: std::collections::BTreeSet::new(),
            modified_annexes: BTreeMap::new(),
            annexes: Vec::new(),
            secondary_number: Vec::new(),
        })
    }

    /// Opens a frozen view of the state (snapshot `redb`).
    ///
    /// ```no_run
    /// # use nos_store::engine::Store;
    /// # fn example(store: &Store) -> Result<(), nos_store::errors::StorageError> {
    /// let view = store.reading()?;
    /// let last = view.last_commit()?;
    /// # let _ = last;
    /// # Ok(()) }
    /// ```
    pub fn reading(&self) -> Result<Snapshot<'_>, StorageError> {
        let rx = self.db.begin_read().map_err(|e| StorageError::Engine {
            message: format!("cannot open the redb read: {e}"),
        })?;
        Ok(Snapshot {
            rx,
            _store: PhantomData,
        })
    }

    /// Device inventory record, or `None`.
    ///
    /// ```no_run
    /// # use nos_store::engine::{DeviceId, Store};
    /// # fn example(store: &Store) -> Result<(), nos_store::errors::StorageError> {
    /// let record = store.read_record(&DeviceId::new("pe1")?)?;
    /// # let _ = record;
    /// # Ok(()) }
    /// ```
    pub fn read_record(&self, device: &DeviceId) -> Result<Option<Vec<u8>>, StorageError> {
        self.reading()?.read_record(device)
    }

    /// All records, sorted by identifier.
    ///
    /// ```no_run
    /// # use nos_store::engine::Store;
    /// # fn example(store: &Store) -> Result<(), nos_store::errors::StorageError> {
    /// for (id, record) in store.records()? {
    ///     println!("{id}: {} bytes", record.len());
    /// }
    /// # Ok(()) }
    /// ```
    pub fn records(&self) -> Result<Vec<(DeviceId, Vec<u8>)>, StorageError> {
        self.reading()?.records()
    }

    /// Number of the last commit, or `None` if the journal is empty.
    ///
    /// ```no_run
    /// # use nos_store::engine::Store;
    /// # fn example(store: &Store) -> Result<(), nos_store::errors::StorageError> {
    /// let last = store.last_commit()?;
    /// # let _ = last;
    /// # Ok(()) }
    /// ```
    pub fn last_commit(&self) -> Result<Option<CommitNumber>, StorageError> {
        self.reading()?.last_commit()
    }

    /// Annex bytes, or `None` if it was never written or was
    /// removed. Empty bytes (`Some(vec![])`) are distinct from absence.
    ///
    /// ```no_run
    /// # use nos_store::engine::Store;
    /// # fn example(store: &Store) -> Result<(), nos_store::errors::StorageError> {
    /// let bytes = store.read_annex("service_memoire/a")?;
    /// # let _ = bytes;
    /// # Ok(()) }
    /// ```
    pub fn read_annex(&self, key: &str) -> Result<Option<Vec<u8>>, StorageError> {
        self.reading()?.read_annex(key)
    }

    /// Keys of the present annexes that start with `path_prefix` (`""`: all), sorted by bytes.
    ///
    /// ```no_run
    /// # use nos_store::engine::Store;
    /// # fn example(store: &Store) -> Result<(), nos_store::errors::StorageError> {
    /// let keys = store.annex_keys("service_memoire/")?;
    /// # let _ = keys;
    /// # Ok(()) }
    /// ```
    pub fn annex_keys(&self, path_prefix: &str) -> Result<Vec<String>, StorageError> {
        self.reading()?.annex_keys(path_prefix)
    }

    /// Number of the commit that wrote the **current** value of the annex, or
    /// `None` if it is absent (never written or removed). Used for the freshness
    /// check of `nos-services` (`ServiceFreshness`, WP302 contract §5.3): an annex rewritten with the
    /// same bytes still receives the number of the new commit.
    ///
    /// ```no_run
    /// # use nos_store::engine::Store;
    /// # fn example(store: &Store) -> Result<(), nos_store::errors::StorageError> {
    /// let seen = store.commit_number_annex("service_memoire/a")?;
    /// # let _ = seen;
    /// # Ok(()) }
    /// ```
    pub fn commit_number_annex(&self, key: &str) -> Result<Option<CommitNumber>, StorageError> {
        self.reading()?.commit_number_annex(key)
    }

    /// Devices that have a config, sorted by identifier.
    ///
    /// ```no_run
    /// # use nos_store::engine::Store;
    /// # fn example(store: &Store) -> Result<(), nos_store::errors::StorageError> {
    /// let ids = store.devices()?;
    /// # let _ = ids;
    /// # Ok(()) }
    /// ```
    pub fn devices(&self) -> Result<Vec<DeviceId>, StorageError> {
        let rx = self.db.begin_read().map_err(|e| StorageError::Engine {
            message: format!("cannot open the redb read: {e}"),
        })?;
        let table_configs = rx
            .open_table(TABLE_CONFIGS)
            .map_err(|e| StorageError::Corrupted {
                table: "configs".to_owned(),
                key: "configs".to_owned(),
                reason: e.to_string(),
            })?;
        let mut last_key = String::from("(start)");
        let iter = table_configs.iter().map_err(|e| StorageError::Corrupted {
            table: "configs".to_owned(),
            key: last_key.clone(),
            reason: e.to_string(),
        })?;
        let mut ids = Vec::new();
        for line in iter {
            let (key, _) = line.map_err(|e| StorageError::Corrupted {
                table: "configs".to_owned(),
                key: last_key.clone(),
                reason: e.to_string(),
            })?;
            last_key = key.value().to_string();
            let id_device = DeviceId::new(key.value()).map_err(|e| StorageError::Corrupted {
                table: "configs".to_owned(),
                key: key.value().to_string(),
                reason: e.to_string(),
            })?;
            ids.push(id_device);
        }
        ids.sort();
        Ok(ids)
    }

    pub(crate) fn rebuild_from_internal_log(
        &self,
        schemas: &dyn SchemasProvider,
    ) -> Result<(), StorageError> {
        let view = self.reading()?;
        let table_log = view
            .rx
            .open_table(LOG_TABLE)
            .map_err(|e| StorageError::Corrupted {
                table: "journal".to_owned(),
                key: "journal".to_owned(),
                reason: e.to_string(),
            })?;

        let mut index_log_expected: u64 = 1;
        let iter = table_log.iter().map_err(|e| StorageError::Corrupted {
            table: "journal".to_owned(),
            key: index_log_expected.to_string(),
            reason: e.to_string(),
        })?;

        let mut state = crate::format::AppliedState::empty();
        let mut tracked_map: HashMap<DeviceId, DeviceTracking> = HashMap::new();
        let mut expected_versions: BTreeMap<(String, u64), Vec<u8>> = BTreeMap::new();
        let mut expected_annex_versions: BTreeMap<String, u64> = BTreeMap::new();
        let interval = self.options.interval_snapshots.max(1);

        for line in iter {
            let (key, bytes) = line.map_err(|e| StorageError::Corrupted {
                table: "journal".to_owned(),
                key: index_log_expected.to_string(),
                reason: e.to_string(),
            })?;
            index_log_expected = key.value().saturating_add(1);
            let (entry, annexes) = crate::format::decode_entry_with_annexes(bytes.value(), schemas)
                .map_err(|e| match e {
                    StorageError::Corrupted {
                        table,
                        key: c,
                        reason,
                    } if c == "entree" => StorageError::Corrupted {
                        table,
                        key: key.value().to_string(),
                        reason,
                    },
                    other => other,
                })?;
            if entry.index != key.value() {
                return Err(StorageError::Corrupted {
                    table: "journal".to_owned(),
                    key: key.value().to_string(),
                    reason: format!(
                        "the entry index ({}) does not match the key ({})",
                        entry.index,
                        key.value()
                    ),
                });
            }
            state.apply_with_annexes(&entry, &annexes, schemas)?;
            for annex in &annexes {
                if annex.bytes.is_some() {
                    expected_annex_versions.insert(annex.key.clone(), entry.index);
                } else {
                    expected_annex_versions.remove(&annex.key);
                }
            }

            let mut touched_devices = std::collections::BTreeSet::new();
            for cur_path in &entry.commit.changes {
                touched_devices.insert(cur_path.device().clone());
            }

            for eq in touched_devices {
                let tracked = tracked_map.entry(eq.clone()).or_insert(DeviceTracking {
                    a_config: false,
                    consecutive_zeros: 0,
                    is_first: true,
                });
                let had_config = tracked.a_config;
                let mut removed_then_recreated = false;
                let mut modified_config = false;
                let mut remove_config = false;

                for cur_path in &entry.commit.changes {
                    if cur_path.device() == &eq {
                        match cur_path {
                            RecordedChange::Record { record, .. } => {
                                if record.is_none() {
                                    remove_config = true;
                                    modified_config = false;
                                }
                            }
                            RecordedChange::Config { .. } => {
                                if remove_config && had_config {
                                    removed_then_recreated = true;
                                }
                                modified_config = true;
                                remove_config = false;
                            }
                        }
                    }
                }

                if modified_config {
                    let is_snapshot = removed_then_recreated
                        || tracked.is_first
                        || tracked.consecutive_zeros >= interval.saturating_sub(1);
                    if is_snapshot {
                        tracked.is_first = false;
                        tracked.consecutive_zeros = 0;
                        tracked.a_config = true;
                        let config_replayed =
                            state
                                .configs()
                                .get(&eq)
                                .ok_or_else(|| StorageError::Corrupted {
                                    table: "configs".to_owned(),
                                    key: eq.to_string(),
                                    reason: "config missing after replay".to_owned(),
                                })?;
                        let bytes_cfg = crate::format::encoder_config(
                            config_replayed.version,
                            config_replayed.fingerprint_schema,
                            &config_replayed.tree,
                        )?;
                        let mut val = Vec::with_capacity(1 + bytes_cfg.len());
                        val.push(1u8);
                        val.extend_from_slice(&bytes_cfg);
                        expected_versions.insert((eq.to_string(), entry.index), val);
                    } else {
                        tracked.is_first = false;
                        tracked.consecutive_zeros = tracked.consecutive_zeros.saturating_add(1);
                        tracked.a_config = true;
                        expected_versions.insert((eq.to_string(), entry.index), vec![0u8]);
                    }
                } else if remove_config {
                    tracked.a_config = false;
                    let tag = if had_config { 2u8 } else { 3u8 };
                    if tag == 2 {
                        tracked.is_first = true;
                        tracked.consecutive_zeros = 0;
                    }
                    expected_versions.insert((eq.to_string(), entry.index), vec![tag]);
                } else {
                    expected_versions.insert((eq.to_string(), entry.index), vec![3u8]);
                }
            }
        }

        let last_commit = view.last_commit()?;
        let index_expected = if state.last_index() == 0 {
            None
        } else {
            Some(CommitNumber(state.last_index()))
        };
        if last_commit != index_expected {
            return Err(StorageError::Corrupted {
                table: "meta".to_owned(),
                key: "dernier_index".to_owned(),
                reason: format!(
                    "inconsistent dernier_index: stored {:?}, replayed {:?}",
                    last_commit, index_expected
                ),
            });
        }

        let table_meta = view
            .rx
            .open_table(TABLE_META)
            .map_err(|e| StorageError::Corrupted {
                table: "meta".to_owned(),
                key: "meta".to_owned(),
                reason: e.to_string(),
            })?;
        if let Some(val) =
            table_meta
                .get("intervalle_instantanes")
                .map_err(|e| StorageError::Corrupted {
                    table: "meta".to_owned(),
                    key: "intervalle_instantanes".to_owned(),
                    reason: e.to_string(),
                })?
        {
            let bytes = val.value();
            if bytes.len() != 8 {
                return Err(StorageError::Corrupted {
                    table: "meta".to_owned(),
                    key: "intervalle_instantanes".to_owned(),
                    reason: format!(
                        "invalid size of intervalle_instantanes: {} bytes (expected 8)",
                        bytes.len()
                    ),
                });
            }
        }

        let stored_records = view.records()?;
        let replayed_records: Vec<(DeviceId, Vec<u8>)> = state
            .records()
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        if stored_records != replayed_records {
            return Err(StorageError::Corrupted {
                table: "fiches".to_owned(),
                key: "fiches".to_owned(),
                reason: "replayed records differ from stored records".to_owned(),
            });
        }

        let table_configs =
            view.rx
                .open_table(TABLE_CONFIGS)
                .map_err(|e| StorageError::Corrupted {
                    table: "configs".to_owned(),
                    key: "configs".to_owned(),
                    reason: e.to_string(),
                })?;
        let mut last_key_cfg = String::from("(start)");
        let iter_configs = table_configs.iter().map_err(|e| StorageError::Corrupted {
            table: "configs".to_owned(),
            key: last_key_cfg.clone(),
            reason: e.to_string(),
        })?;
        let mut stored_configs_map: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        for line in iter_configs {
            let (key, val) = line.map_err(|e| StorageError::Corrupted {
                table: "configs".to_owned(),
                key: last_key_cfg.clone(),
                reason: e.to_string(),
            })?;
            last_key_cfg = key.value().to_string();
            stored_configs_map.insert(key.value().to_string(), val.value().to_vec());
        }

        if stored_configs_map.len() != state.configs().len() {
            return Err(StorageError::Corrupted {
                table: "configs".to_owned(),
                key: "taille".to_owned(),
                reason: format!(
                    "number of stored configs ({}) differs from replay ({})",
                    stored_configs_map.len(),
                    state.configs().len()
                ),
            });
        }

        for (eq, config_replayed) in state.configs() {
            let bytes =
                stored_configs_map
                    .get(eq.as_str())
                    .ok_or_else(|| StorageError::Corrupted {
                        table: "configs".to_owned(),
                        key: eq.to_string(),
                        reason: format!("config of {eq} missing from the configs table"),
                    })?;
            let schema = schemas.schema(config_replayed.fingerprint_schema).ok_or(
                StorageError::SchemaAbsent {
                    fingerprint: config_replayed.fingerprint_schema,
                },
            )?;
            let config_stored = crate::format::decoder_config(eq, bytes, &schema)?;
            if config_stored.version != config_replayed.version {
                return Err(StorageError::Corrupted {
                    table: "configs".to_owned(),
                    key: eq.to_string(),
                    reason: format!(
                        "stored version of {eq} ({}) != replayed version ({})",
                        config_stored.version, config_replayed.version
                    ),
                });
            }
            if config_stored.tree != config_replayed.tree {
                return Err(StorageError::Corrupted {
                    table: "configs".to_owned(),
                    key: eq.to_string(),
                    reason: format!("stored tree of {eq} differs from replay"),
                });
            }
        }

        let table_versions =
            view.rx
                .open_table(TABLE_VERSIONS)
                .map_err(|e| StorageError::Corrupted {
                    table: "versions".to_owned(),
                    key: "versions".to_owned(),
                    reason: e.to_string(),
                })?;
        let mut last_key_version = String::from("(start)");
        let iter_versions = table_versions.iter().map_err(|e| StorageError::Corrupted {
            table: "versions".to_owned(),
            key: last_key_version.clone(),
            reason: e.to_string(),
        })?;
        let mut stored_versions_map: BTreeMap<(String, u64), Vec<u8>> = BTreeMap::new();
        for line in iter_versions {
            let (cle_guard, val) = line.map_err(|e| StorageError::Corrupted {
                table: "versions".to_owned(),
                key: last_key_version.clone(),
                reason: e.to_string(),
            })?;
            let (dev_str, number) = cle_guard.value();
            last_key_version = format!("({dev_str}, {number})");
            stored_versions_map.insert((dev_str.to_string(), number), val.value().to_vec());
        }

        if stored_versions_map.len() != expected_versions.len() {
            return Err(StorageError::Corrupted {
                table: "versions".to_owned(),
                key: "taille".to_owned(),
                reason: format!(
                    "number of rows in versions ({}) differs from replay ({})",
                    stored_versions_map.len(),
                    expected_versions.len()
                ),
            });
        }

        for (key, val_attendue) in &expected_versions {
            let val_stored =
                stored_versions_map
                    .get(key)
                    .ok_or_else(|| StorageError::Corrupted {
                        table: "versions".to_owned(),
                        key: format!("({}, {})", key.0, key.1),
                        reason: format!(
                            "row ({}, {}) missing from the versions table",
                            key.0, key.1
                        ),
                    })?;
            if val_stored != val_attendue {
                return Err(StorageError::Corrupted {
                    table: "versions".to_owned(),
                    key: format!("({}, {})", key.0, key.1),
                    reason: "content of the versions table differs from replay".to_owned(),
                });
            }
        }

        let mut stored_annexes = BTreeMap::new();
        for key in view.annex_keys("")? {
            let bytes = view
                .read_annex(&key)?
                .ok_or_else(|| StorageError::Corrupted {
                    table: "annexes".to_owned(),
                    key: key.clone(),
                    reason: "key listed without value".to_owned(),
                })?;
            stored_annexes.insert(key, bytes);
        }
        if stored_annexes != *state.annexes() {
            return Err(StorageError::Corrupted {
                table: "annexes".to_owned(),
                key: "annexes".to_owned(),
                reason: "replayed annexes differ from stored annexes".to_owned(),
            });
        }
        let table_versions_annexes =
            view.rx
                .open_table(TABLE_ANNEXES_VERSIONS)
                .map_err(|e| StorageError::Corrupted {
                    table: "annexes_versions".to_owned(),
                    key: "annexes_versions".to_owned(),
                    reason: e.to_string(),
                })?;
        let mut stored_annex_versions = BTreeMap::new();
        for line in table_versions_annexes
            .iter()
            .map_err(|e| StorageError::Corrupted {
                table: "annexes_versions".to_owned(),
                key: "annexes_versions".to_owned(),
                reason: e.to_string(),
            })?
        {
            let (key, number_value) = line.map_err(|e| StorageError::Corrupted {
                table: "annexes_versions".to_owned(),
                key: "annexes_versions".to_owned(),
                reason: e.to_string(),
            })?;
            stored_annex_versions.insert(key.value().to_owned(), number_value.value());
        }
        if stored_annex_versions != expected_annex_versions {
            return Err(StorageError::Corrupted {
                table: "annexes_versions".to_owned(),
                key: "annexes_versions".to_owned(),
                reason: "annex commit numbers differ from replay".to_owned(),
            });
        }

        Ok(())
    }
}

fn audit_corrupted(key: String, reason: impl Into<String>) -> StorageError {
    StorageError::Corrupted {
        table: "annexes".to_owned(),
        key,
        reason: reason.into(),
    }
}

fn write_audit_chain(output: &mut Vec<u8>, value: &str) -> Result<(), StorageError> {
    let n = u32::try_from(value.len()).map_err(|_| StorageError::InsufficientSpace {
        message: "audit field above u32::MAX".to_owned(),
    })?;
    output.extend_from_slice(&n.to_le_bytes());
    output.extend_from_slice(value.as_bytes());
    Ok(())
}

fn read_audit_byte(b: &[u8], p: &mut usize) -> Result<u8, StorageError> {
    let x = *b
        .get(*p)
        .ok_or_else(|| audit_corrupted("audit".to_owned(), "audit entry truncated"))?;
    *p += 1;
    Ok(x)
}

fn read_u32_audit(b: &[u8], p: &mut usize) -> Result<u32, StorageError> {
    let end = p
        .checked_add(4)
        .ok_or_else(|| audit_corrupted("audit".to_owned(), "invalid audit offset"))?;
    let bytes = b
        .get(*p..end)
        .ok_or_else(|| audit_corrupted("audit".to_owned(), "audit u32 integer truncated"))?;
    *p = end;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn read_u64_audit(b: &[u8], p: &mut usize) -> Result<u64, StorageError> {
    let end = p
        .checked_add(8)
        .ok_or_else(|| audit_corrupted("audit".to_owned(), "invalid audit offset"))?;
    let bytes = b
        .get(*p..end)
        .ok_or_else(|| audit_corrupted("audit".to_owned(), "audit u64 integer truncated"))?;
    *p = end;
    Ok(u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]))
}

fn read_audit_string(b: &[u8], p: &mut usize, max: usize) -> Result<String, StorageError> {
    let n = read_u32_audit(b, p)? as usize;
    if n > max || n > b.len().saturating_sub(*p) {
        return Err(audit_corrupted(
            "audit".to_owned(),
            "audit text length invalid or truncated",
        ));
    }
    let end = *p + n;
    let text = std::str::from_utf8(&b[*p..end])
        .map_err(|_| audit_corrupted("audit".to_owned(), "invalid audit UTF-8 text"))?
        .to_owned();
    *p = end;
    Ok(text)
}

fn read_audit_option_string(
    b: &[u8],
    p: &mut usize,
    max: usize,
) -> Result<Option<String>, StorageError> {
    match read_audit_byte(b, p)? {
        0 => Ok(None),
        1 => Ok(Some(read_audit_string(b, p, max)?)),
        _ => Err(audit_corrupted(
            "audit".to_owned(),
            "invalid audit option flag",
        )),
    }
}

fn validate_audit_entry(entry: &AuditEntry) -> Result<(), StorageError> {
    let evnt = &entry.event;
    let key = annex_entry_key(entry.index);
    if evnt.actor.user.is_empty()
        || evnt.actor.user.len() > 256
        || evnt.actor.user.chars().any(char::is_control)
    {
        return Err(audit_corrupted(key, "invalid audit user"));
    }
    if evnt
        .actor
        .session
        .as_ref()
        .is_some_and(|s| s.len() > 128 || s.chars().any(char::is_control))
    {
        return Err(audit_corrupted(key, "invalid audit session"));
    }
    if evnt.transaction.as_ref().is_some_and(|t| t.len() > 128)
        || evnt.details.len() > EVENT_DETAILS_MAX
        || evnt.paths.len() > EVENT_PATHS_MAX
    {
        return Err(audit_corrupted(key, "audit field limit exceeded"));
    }
    if matches!(&evnt.outcome, Outcome::Failure { cause } if cause.len() > 1024) {
        return Err(audit_corrupted(key, "audit failure cause too long"));
    }
    if evnt
        .trace
        .as_ref()
        .is_some_and(|t| t.len() != 32 || !t.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(audit_corrupted(key, "invalid audit trace identifier"));
    }
    for c in &evnt.paths {
        if c.path.len() > 4096 || c.value.as_ref().is_some_and(|v| v.len() > 16 * 1024) {
            return Err(audit_corrupted(key, "audit path or value too long"));
        }
    }
    for d in &evnt.details {
        if d.len() > 1024 {
            return Err(audit_corrupted(key, "audit detail too long"));
        }
    }
    Ok(())
}

/// Encodes an audit entry according to the exact J7 format (`audit.rs`).
pub(crate) fn encode_audit_entry(e: &AuditEntry) -> Result<Vec<u8>, StorageError> {
    validate_audit_entry(e)?;
    let mut b = Vec::new();
    b.extend_from_slice(&e.index.to_le_bytes());
    b.extend_from_slice(&e.event.timestamp.0.to_le_bytes());
    write_audit_chain(&mut b, &e.event.actor.user)?;
    b.push(e.event.actor.listener as u8);
    match e.event.actor.source_address {
        Some(a) => {
            b.push(1);
            write_audit_chain(&mut b, &a.to_string())?;
        }
        None => b.push(0),
    }
    match &e.event.actor.session {
        Some(s) => {
            b.push(1);
            write_audit_chain(&mut b, s)?;
        }
        None => b.push(0),
    }
    b.push(e.event.kind as u8);
    for option in [&e.event.transaction, &e.event.trace] {
        match option {
            Some(s) => {
                b.push(1);
                write_audit_chain(&mut b, s)?;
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
    let paths_count = u32::try_from(e.event.paths.len())
        .map_err(|_| audit_corrupted(annex_entry_key(e.index), "too many paths in the audit"))?;
    b.extend_from_slice(&paths_count.to_le_bytes());
    for c in &e.event.paths {
        match &c.device {
            Some(id) => {
                b.push(1);
                write_audit_chain(&mut b, id.as_str())?;
            }
            None => b.push(0),
        }
        write_audit_chain(&mut b, &c.path)?;
        b.push(c.operation as u8);
        match &c.value {
            Some(v) => {
                b.push(1);
                write_audit_chain(&mut b, v)?;
            }
            None => b.push(0),
        }
    }
    match &e.event.outcome {
        Outcome::Success => b.push(0),
        Outcome::Failure { cause } => {
            b.push(1);
            write_audit_chain(&mut b, cause)?;
        }
    }
    let details_count = u32::try_from(e.event.details.len())
        .map_err(|_| audit_corrupted(annex_entry_key(e.index), "too many details in the audit"))?;
    b.extend_from_slice(&details_count.to_le_bytes());
    for d in &e.event.details {
        write_audit_chain(&mut b, d)?;
    }
    b.extend_from_slice(e.fingerprint_previous.bytes());
    b.extend_from_slice(e.fingerprint.bytes());
    if b.len() > EVENT_SIZE_MAX {
        return Err(audit_corrupted(
            annex_entry_key(e.index),
            "audit event above the maximum size",
        ));
    }
    Ok(b)
}

/// Decodes and validates an audit entry according to the exact J7 format (`audit.rs`).
pub(crate) fn decode_audit_entry(b: &[u8]) -> Result<AuditEntry, StorageError> {
    if b.len() > EVENT_SIZE_MAX {
        return Err(audit_corrupted(
            "audit".to_owned(),
            "audit event above the maximum size",
        ));
    }
    let mut p = 0usize;
    let index = read_u64_audit(b, &mut p)?;
    let timestamp = Timestamp(read_u64_audit(b, &mut p)?);
    let user = read_audit_string(b, &mut p, 256)?;
    let listener = match read_audit_byte(b, &mut p)? {
        0 => EntryListener::Netconf,
        1 => EntryListener::Restconf,
        2 => EntryListener::Cli,
        3 => EntryListener::JsonRpc,
        4 => EntryListener::Python,
        5 => EntryListener::Internal,
        _ => {
            return Err(audit_corrupted("audit".to_owned(), "unknown audit gate"));
        }
    };
    let source_address = match read_audit_byte(b, &mut p)? {
        0 => None,
        1 => {
            let s = read_audit_string(b, &mut p, 64)?;
            let ip: IpAddr = s
                .parse()
                .map_err(|_| audit_corrupted("audit".to_owned(), "invalid audit address"))?;
            Some(ip)
        }
        _ => {
            return Err(audit_corrupted(
                "audit".to_owned(),
                "invalid audit address flag",
            ));
        }
    };
    let session = read_audit_option_string(b, &mut p, 128)?;
    let kind = match read_audit_byte(b, &mut p)? {
        0 => EventKind::Commit,
        1 => EventKind::Connection,
        2 => EventKind::Disconnection,
        3 => EventKind::AuthenticationFailure,
        4 => EventKind::Action,
        5 => EventKind::Waiver,
        6 => EventKind::Proposal,
        7 => EventKind::Wave,
        8 => EventKind::Rollback,
        9 => EventKind::Purge,
        _ => return Err(audit_corrupted("audit".to_owned(), "unknown audit kind")),
    };
    let transaction = read_audit_option_string(b, &mut p, 128)?;
    let trace = read_audit_option_string(b, &mut p, 32)?;
    let commit = match read_audit_byte(b, &mut p)? {
        0 => None,
        1 => Some(CommitNumber(read_u64_audit(b, &mut p)?)),
        _ => {
            return Err(audit_corrupted(
                "audit".to_owned(),
                "invalid audit commit flag",
            ));
        }
    };
    let n_paths = read_u32_audit(b, &mut p)? as usize;
    if n_paths > EVENT_PATHS_MAX || n_paths > b.len().saturating_sub(p) / 6 {
        return Err(audit_corrupted(
            "audit".to_owned(),
            "number of audit paths above remaining bytes",
        ));
    }
    let mut paths = Vec::with_capacity(n_paths);
    for _ in 0..n_paths {
        let device = match read_audit_byte(b, &mut p)? {
            0 => None,
            1 => {
                let s = read_audit_string(b, &mut p, 64)?;
                Some(
                    DeviceId::new(&s)
                        .map_err(|_| audit_corrupted("audit".to_owned(), "invalid audit device"))?,
                )
            }
            _ => {
                return Err(audit_corrupted(
                    "audit".to_owned(),
                    "invalid audit device flag",
                ));
            }
        };
        let path = read_audit_string(b, &mut p, 4096)?;
        let operation = match read_audit_byte(b, &mut p)? {
            0 => OperationPath::Create,
            1 => OperationPath::Modify,
            2 => OperationPath::Delete,
            3 => OperationPath::Action,
            _ => {
                return Err(audit_corrupted(
                    "audit".to_owned(),
                    "unknown audit operation",
                ));
            }
        };
        let value = read_audit_option_string(b, &mut p, 16 * 1024)?;
        paths.push(TouchPath {
            device,
            path,
            operation,
            value,
        });
    }
    let outcome = match read_audit_byte(b, &mut p)? {
        0 => Outcome::Success,
        1 => Outcome::Failure {
            cause: read_audit_string(b, &mut p, 1024)?,
        },
        _ => {
            return Err(audit_corrupted("audit".to_owned(), "unknown audit result"));
        }
    };
    let n_details = read_u32_audit(b, &mut p)? as usize;
    if n_details > EVENT_DETAILS_MAX || n_details > b.len().saturating_sub(p) / 4 {
        return Err(audit_corrupted(
            "audit".to_owned(),
            "number of audit details above remaining bytes",
        ));
    }
    let mut details = Vec::with_capacity(n_details);
    for _ in 0..n_details {
        details.push(read_audit_string(b, &mut p, 1024)?);
    }
    let end = p
        .checked_add(64)
        .ok_or_else(|| audit_corrupted("audit".to_owned(), "invalid fingerprint offset"))?;
    let hashes = b
        .get(p..end)
        .ok_or_else(|| audit_corrupted("audit".to_owned(), "audit fingerprints truncated"))?;
    if end != b.len() {
        return Err(audit_corrupted(
            "audit".to_owned(),
            "extra bytes in the audit entry",
        ));
    }
    let mut previous = [0u8; 32];
    previous.copy_from_slice(&hashes[..32]);
    let mut fingerprint = [0u8; 32];
    fingerprint.copy_from_slice(&hashes[32..]);
    let entry = AuditEntry {
        index,
        event: AuditEvent {
            timestamp,
            actor: ActorIdentity {
                user,
                listener,
                source_address,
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
        fingerprint_previous: Fingerprint::from_bytes(previous),
        fingerprint: Fingerprint::from_bytes(fingerprint),
    };
    validate_audit_entry(&entry)?;
    Ok(entry)
}

fn encode_audit_header(index: u64, fingerprint: Fingerprint, bytes: u64) -> Vec<u8> {
    let mut b = Vec::with_capacity(48);
    b.extend_from_slice(&index.to_le_bytes());
    b.extend_from_slice(fingerprint.bytes());
    b.extend_from_slice(&bytes.to_le_bytes());
    b
}

fn decode_audit_header(b: &[u8]) -> Result<(u64, Fingerprint, u64), StorageError> {
    if b.len() != 48 {
        return Err(audit_corrupted(
            ANNEX_HEADER_KEY.to_owned(),
            "unreadable audit head",
        ));
    }
    let mut p = 0usize;
    let index = read_u64_audit(b, &mut p)?;
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&b[8..40]);
    p = 40;
    let bytes = read_u64_audit(b, &mut p)?;
    Ok((index, Fingerprint::from_bytes(hash), bytes))
}

fn user_index_audit_key(user: &str, index: u64) -> String {
    let hash = Sha256::digest(user.as_bytes());
    let mut hex = String::with_capacity(64);
    for byte in hash {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    format!(
        "audit/index/utilisateur/{hex}/{:020}",
        index.saturating_sub(1) / 16
    )
}

fn decoder_index_audit(
    key: &str,
    raw: Option<Vec<u8>>,
) -> Result<Vec<(u64, Vec<u8>)>, StorageError> {
    let Some(raw) = raw else {
        return Ok(Vec::new());
    };
    if raw.len() > AUDIT_BATCH_MAX_BYTES {
        return Err(audit_corrupted(
            key.to_owned(),
            "audit user index too large",
        ));
    }
    let mut p = 0usize;
    let n = read_u32_audit(&raw, &mut p)? as usize;
    if n > 16 || n > raw.len().saturating_sub(p) / 12 {
        return Err(audit_corrupted(
            key.to_owned(),
            "invalid number of user index entries",
        ));
    }
    let mut values = Vec::with_capacity(n);
    for _ in 0..n {
        let index = read_u64_audit(&raw, &mut p)?;
        let len = read_u32_audit(&raw, &mut p)? as usize;
        if len > EVENT_SIZE_MAX.saturating_add(1024) || len > raw.len().saturating_sub(p) {
            return Err(audit_corrupted(
                key.to_owned(),
                "user index entry truncated or too long",
            ));
        }
        let end = p + len;
        values.push((index, raw[p..end].to_vec()));
        p = end;
    }
    if p != raw.len() {
        return Err(audit_corrupted(
            key.to_owned(),
            "extra bytes in the audit user index",
        ));
    }
    Ok(values)
}

fn encoder_index_audit(key: &str, values: &[(u64, Vec<u8>)]) -> Result<Vec<u8>, StorageError> {
    let mut raw = Vec::new();
    let n = u32::try_from(values.len())
        .map_err(|_| audit_corrupted(key.to_owned(), "audit user index too long"))?;
    raw.extend_from_slice(&n.to_le_bytes());
    for (index, bytes) in values {
        raw.extend_from_slice(&index.to_le_bytes());
        let len = u32::try_from(bytes.len())
            .map_err(|_| audit_corrupted(key.to_owned(), "audit user index entry too long"))?;
        raw.extend_from_slice(&len.to_le_bytes());
        raw.extend_from_slice(bytes);
    }
    if raw.len() > AUDIT_BATCH_MAX_BYTES {
        return Err(StorageError::InsufficientSpace {
            message: "audit user index above the batch ceiling".to_owned(),
        });
    }
    Ok(raw)
}

struct BatchOverlay {
    records: BTreeMap<DeviceId, Option<Vec<u8>>>,
    configs: BTreeMap<DeviceId, Option<ConfigStored>>,
    annexes: BTreeMap<String, Option<Vec<u8>>>,
    annexes_versions: BTreeMap<String, Option<u64>>,
}

impl BatchOverlay {
    fn apply(&mut self, prepare: &CommitPrepare) {
        for (eq, record) in &prepare.modified_records {
            self.records.insert(eq.clone(), record.clone());
        }
        for (eq, config) in &prepare.modified_configs {
            self.configs.insert(eq.clone(), config.clone());
        }
        for (key, bytes) in &prepare.modified_annexes {
            self.annexes.insert(key.clone(), bytes.clone());
            self.annexes_versions
                .insert(key.clone(), bytes.as_ref().map(|_| prepare.number_value.0));
        }
    }
}

struct CommitPrepare {
    number_value: CommitNumber,
    entry_bytes: Vec<u8>,
    modified_records: BTreeMap<DeviceId, Option<Vec<u8>>>,
    modified_configs: BTreeMap<DeviceId, Option<ConfigStored>>,
    removed_then_recreated_configs: std::collections::BTreeSet<DeviceId>,
    modified_annexes: BTreeMap<String, Option<Vec<u8>>>,
}

impl CommitPrepare {
    fn apply_in_write_tx(
        &self,
        store: &Store,
        write_tx: &redb::WriteTransaction,
    ) -> Result<(), StorageError> {
        let convert_insert_error = |e: redb::StorageError, operation: &str| -> StorageError {
            store.to_reopen.store(true, Ordering::SeqCst);
            let msg = format!("{operation} : {e}");
            if is_storage_disk_full(&e) {
                StorageError::InsufficientSpace { message: msg }
            } else {
                StorageError::Engine { message: msg }
            }
        };

        let convert_table_error = |e: redb::TableError, operation: &str| -> StorageError {
            store.to_reopen.store(true, Ordering::SeqCst);
            let msg = format!("{operation} : {e}");
            if let redb::TableError::Storage(storage) = &e
                && is_storage_disk_full(storage)
            {
                return StorageError::InsufficientSpace { message: msg };
            }
            StorageError::Engine { message: msg }
        };

        {
            let mut table_log = write_tx
                .open_table(LOG_TABLE)
                .map_err(|e| convert_table_error(e, "access to log table"))?;
            table_log
                .insert(self.number_value.0, self.entry_bytes.as_slice())
                .map_err(|e| {
                    convert_insert_error(e, &format!("writing log {}", self.number_value.0))
                })?;
        }

        {
            let mut table_records = write_tx
                .open_table(RECORD_TABLE)
                .map_err(|e| convert_table_error(e, "access to records table"))?;
            for (eq, fiche_opt) in &self.modified_records {
                match fiche_opt {
                    Some(bytes) => {
                        table_records
                            .insert(eq.as_str(), bytes.as_slice())
                            .map_err(|e| {
                                convert_insert_error(e, &format!("record insertion {eq}"))
                            })?;
                    }
                    None => {
                        table_records.remove(eq.as_str()).map_err(|e| {
                            convert_insert_error(e, &format!("record removal {eq}"))
                        })?;
                    }
                }
            }
        }

        let mut written_config_bytes: HashMap<DeviceId, Vec<u8>> = HashMap::new();
        {
            let mut table_configs = write_tx
                .open_table(TABLE_CONFIGS)
                .map_err(|e| convert_table_error(e, "access to configs table"))?;
            for (eq, config_opt) in &self.modified_configs {
                match config_opt {
                    Some(config) => {
                        let bytes = crate::format::encoder_config(
                            config.version,
                            config.fingerprint_schema,
                            &config.tree,
                        )?;
                        table_configs
                            .insert(eq.as_str(), bytes.as_slice())
                            .map_err(|e| {
                                convert_insert_error(e, &format!("config insertion {eq}"))
                            })?;
                        written_config_bytes.insert(eq.clone(), bytes);
                    }
                    None => {
                        table_configs.remove(eq.as_str()).map_err(|e| {
                            convert_insert_error(e, &format!("config removal {eq}"))
                        })?;
                    }
                }
            }
        }

        let mut touched_devices = BTreeMap::new();
        for eq in self.modified_records.keys() {
            touched_devices.insert(eq.clone(), ());
        }
        for eq in self.modified_configs.keys() {
            touched_devices.insert(eq.clone(), ());
        }

        let interval = store.options.interval_snapshots.max(1);

        {
            let mut table_versions = write_tx
                .open_table(TABLE_VERSIONS)
                .map_err(|e| convert_table_error(e, "access to versions table"))?;

            for eq in touched_devices.keys() {
                let range = table_versions
                    .range((eq.as_str(), 0)..=(eq.as_str(), self.number_value.0.saturating_sub(1)))
                    .map_err(|e| {
                        convert_insert_error(e, &format!("walking earlier versions {eq}"))
                    })?;

                let mut consecutive_zeros = 0u32;
                let mut is_first = true;
                let mut had_config = false;

                for r in range.rev() {
                    let (cle_guard, val) =
                        r.map_err(|e| convert_insert_error(e, &format!("version reading {eq}")))?;
                    let (_, number) = cle_guard.value();
                    let bytes = val.value();
                    let tag = if bytes.is_empty() {
                        return Err(StorageError::Corrupted {
                            table: "versions".to_owned(),
                            key: format!("({eq}, {number})"),
                            reason: "empty version record".to_owned(),
                        });
                    } else {
                        bytes[0]
                    };

                    match tag {
                        0 => {
                            is_first = false;
                            consecutive_zeros = consecutive_zeros.saturating_add(1);
                        }
                        1 => {
                            is_first = false;
                            had_config = true;
                            break;
                        }
                        2 => {
                            is_first = true;
                            had_config = false;
                            break;
                        }
                        3 => {}
                        unknown_entry => {
                            return Err(StorageError::Corrupted {
                                table: "versions".to_owned(),
                                key: format!("({eq}, {number})"),
                                reason: format!(
                                    "unknown tag {unknown_entry} in the versions table"
                                ),
                            });
                        }
                    }
                }

                if consecutive_zeros > 0 && !had_config {
                    had_config = true;
                }

                if let Some(Some(_)) = self.modified_configs.get(eq) {
                    let forced_snapshot = self.removed_then_recreated_configs.contains(eq);
                    let is_snapshot = forced_snapshot
                        || is_first
                        || consecutive_zeros >= interval.saturating_sub(1);

                    let bytes_cfg = written_config_bytes
                        .get(eq)
                        .map(Vec::as_slice)
                        .unwrap_or(&[]);
                    let mut datum =
                        Vec::with_capacity(1 + if is_snapshot { bytes_cfg.len() } else { 0 });
                    if is_snapshot {
                        datum.push(1u8);
                        datum.extend_from_slice(bytes_cfg);
                    } else {
                        datum.push(0u8);
                    }

                    table_versions
                        .insert((eq.as_str(), self.number_value.0), datum.as_slice())
                        .map_err(|e| convert_insert_error(e, &format!("version insertion {eq}")))?;
                } else if let Some(None) = self.modified_configs.get(eq) {
                    let tag = if had_config { 2u8 } else { 3u8 };
                    table_versions
                        .insert((eq.as_str(), self.number_value.0), &[tag][..])
                        .map_err(|e| convert_insert_error(e, &format!("version removal {eq}")))?;
                } else {
                    table_versions
                        .insert((eq.as_str(), self.number_value.0), &[3u8][..])
                        .map_err(|e| {
                            convert_insert_error(e, &format!("version record insertion {eq}"))
                        })?;
                }
            }
        }

        if !self.modified_annexes.is_empty() {
            let mut table_annexes = write_tx
                .open_table(TABLE_ANNEXES)
                .map_err(|e| convert_table_error(e, "access to annexes table"))?;
            let mut table_annexes_versions = write_tx
                .open_table(TABLE_ANNEXES_VERSIONS)
                .map_err(|e| convert_table_error(e, "access to annexes_versions table"))?;
            for (key, bytes) in &self.modified_annexes {
                match bytes {
                    Some(value) => {
                        table_annexes
                            .insert(key.as_str(), value.as_slice())
                            .map_err(|e| {
                                convert_insert_error(e, &format!("writing annex {key:?}"))
                            })?;
                        table_annexes_versions
                            .insert(key.as_str(), self.number_value.0)
                            .map_err(|e| {
                                convert_insert_error(e, &format!("annex indexing {key:?}"))
                            })?;
                    }
                    None => {
                        table_annexes.remove(key.as_str()).map_err(|e| {
                            convert_insert_error(e, &format!("annex removal {key:?}"))
                        })?;
                        table_annexes_versions.remove(key.as_str()).map_err(|e| {
                            convert_insert_error(e, &format!("annex index removal {key:?}"))
                        })?;
                    }
                }
            }
        }

        {
            let mut table_meta = write_tx
                .open_table(TABLE_META)
                .map_err(|e| convert_table_error(e, "access to meta table"))?;
            table_meta
                .insert("dernier_index", &self.number_value.0.to_le_bytes()[..])
                .map_err(|e| convert_insert_error(e, "updating dernier_index"))?;
        }

        Ok(())
    }
}

fn validate_write_tx(store: &Store, write_tx: redb::WriteTransaction) -> Result<(), StorageError> {
    match write_tx.commit() {
        Ok(()) => Ok(()),
        Err(e) => {
            store.to_reopen.store(true, Ordering::SeqCst);
            let full = match &e {
                redb::CommitError::Storage(storage) => is_storage_disk_full(storage),
                _ => false,
            };
            let msg = e.to_string();
            if full {
                Err(StorageError::InsufficientSpace { message: msg })
            } else {
                Err(StorageError::Engine { message: msg })
            }
        }
    }
}

pub(crate) struct StagedReplication<'a>(StagedReplicationInner<'a>);

enum StagedReplicationInner<'a> {
    AlreadyApplied(CommitNumber),
    Prepared {
        store: &'a Store,
        _guard: Option<WriterGuard<'a>>,
        write_tx: Box<redb::WriteTransaction>,
        number_value: CommitNumber,
    },
}

impl StagedReplication<'_> {
    pub(crate) fn commit(self) -> Result<(ApplicationResult, CommitNumber), StorageError> {
        match self.0 {
            StagedReplicationInner::AlreadyApplied(n) => {
                Ok((ApplicationResult::AlreadyApplicable, n))
            }
            StagedReplicationInner::Prepared {
                store,
                _guard,
                write_tx,
                number_value,
            } => {
                validate_write_tx(store, *write_tx)?;
                drop(_guard);
                Ok((ApplicationResult::WasApplied, number_value))
            }
        }
    }
}

/// Explicit write transaction: several calls, a
/// single commit, same guarantee as [`Store::validate_commit`].
///
/// Nothing is visible to readers before `validate`. A transaction dropped
/// without `validate` is abandoned and leaves no trace (no number consumed).
///
/// ```no_run
/// # use nos_store::engine::{DeviceChange, Timestamp, DeviceId, Store};
/// # fn example(store: &Store) -> Result<(), nos_store::errors::StorageError> {
/// let mut tx = store.writing()?;
/// tx.add(DeviceChange::Record {
///     device: DeviceId::new("pe1")?,
///     record: Some(b"record".to_vec()),
/// })?;
/// let number_value = tx.validate("alice".to_owned(), "add pe1".to_owned(), Timestamp(1))?;
/// # let _ = number_value;
/// # Ok(()) }
/// ```
#[derive(Debug)]
pub struct TransactionWrite<'a> {
    store: &'a Store,
    _guard: Option<WriterGuard<'a>>,
    number_value: CommitNumber,
    raw_changes: Vec<DeviceChange>,
    changes: Vec<RecordedChange>,
    modified_records: BTreeMap<DeviceId, Option<Vec<u8>>>,
    modified_configs: BTreeMap<DeviceId, Option<ConfigStored>>,
    initial_records: HashMap<DeviceId, Option<Vec<u8>>>,
    removed_configs: std::collections::BTreeSet<DeviceId>,
    removed_then_recreated_configs: std::collections::BTreeSet<DeviceId>,
    modified_annexes: BTreeMap<String, Option<Vec<u8>>>,
    annexes: Vec<crate::format::RecordedAnnex>,
    secondary_number: Vec<Operation>,
}

impl TransactionWrite<'_> {
    fn new_in_batch(store: &Store, number_value: CommitNumber) -> TransactionWrite<'_> {
        TransactionWrite {
            store,
            _guard: None,
            number_value,
            raw_changes: Vec::new(),
            changes: Vec::new(),
            modified_records: BTreeMap::new(),
            modified_configs: BTreeMap::new(),
            initial_records: HashMap::new(),
            removed_configs: std::collections::BTreeSet::new(),
            removed_then_recreated_configs: std::collections::BTreeSet::new(),
            modified_annexes: BTreeMap::new(),
            annexes: Vec::new(),
            secondary_number: Vec::new(),
        }
    }

    fn add_to(&mut self, operation: Operation) -> Result<(), StorageError> {
        self.add_to_with_overlay(operation, None)
    }

    fn add_to_with_overlay(
        &mut self,
        operation: Operation,
        overlay: Option<&BatchOverlay>,
    ) -> Result<(), StorageError> {
        validate_space(&operation.space)?;
        validate_key(&operation.key)?;
        let complete_key = format!("{}/{}", operation.space, operation.key);
        let found_entry = if let Some(modification) = self.modified_annexes.get(&complete_key) {
            modification.as_ref().map(|_| self.number_value.0)
        } else if let Some(v) = overlay.and_then(|o| o.annexes_versions.get(&complete_key)) {
            *v
        } else {
            self.store.commit_number_annex(&complete_key)?.map(|n| n.0)
        };
        if operation.expected_version.is_some() && operation.expected_version != found_entry {
            return Err(StorageError::WithConflict {
                space: operation.space,
                key: operation.key,
                expected_value: operation.expected_version,
                found_entry,
            });
        }
        self.add_with_overlay(
            DeviceChange::Annex {
                key: complete_key,
                bytes: operation.value.clone(),
            },
            overlay,
        )?;
        self.secondary_number.push(operation);
        Ok(())
    }

    fn read_current_annex(
        &self,
        key: &str,
        overlay: &BTreeMap<String, Option<Vec<u8>>>,
    ) -> Result<Option<Vec<u8>>, StorageError> {
        if let Some(modification) = self.modified_annexes.get(key) {
            return Ok(modification.clone());
        }
        if let Some(modification) = overlay.get(key) {
            return Ok(modification.clone());
        }
        self.store.read_annex(key)
    }

    fn add_audit(
        &mut self,
        entries: &[AuditEntry],
        overlay: &BTreeMap<String, Option<Vec<u8>>>,
    ) -> Result<(), StorageError> {
        if entries.is_empty() {
            return Ok(());
        }
        if entries.len() > BATCH_MAX {
            return Err(audit_corrupted(
                ANNEX_HEADER_KEY.to_owned(),
                "replicated audit batch above LOT_MAX",
            ));
        }
        let (mut index, mut previous, mut bytes) =
            match self.read_current_annex(ANNEX_HEADER_KEY, overlay)? {
                Some(b) => decode_audit_header(&b)?,
                None => match self.read_current_annex(ANNEX_ANCHOR_KEY, overlay)? {
                    Some(b) => {
                        if b.len() != 48 {
                            return Err(audit_corrupted(
                                ANNEX_ANCHOR_KEY.to_owned(),
                                "audit anchor unreadable",
                            ));
                        }
                        let mut p = 0usize;
                        let i = read_u64_audit(&b, &mut p)?;
                        let mut h = [0u8; 32];
                        h.copy_from_slice(&b[16..48]);
                        (i, Fingerprint::from_bytes(h), 0)
                    }
                    None => (0, Fingerprint::ZERO, 0),
                },
            };

        let mut total_batch = 0usize;
        let mut index_users: BTreeMap<String, Vec<(u64, Vec<u8>)>> = BTreeMap::new();
        for entry in entries {
            let expected_idx = index.checked_add(1).ok_or_else(|| {
                audit_corrupted(ANNEX_HEADER_KEY.to_owned(), "audit index exhausted")
            })?;
            let entry_key = annex_entry_key(expected_idx);
            if entry.index != expected_idx {
                return Err(audit_corrupted(
                    entry_key,
                    format!(
                        "audit index inconsistent: expected {expected_idx}, received {}",
                        entry.index
                    ),
                ));
            }
            if entry.fingerprint_previous != previous {
                return Err(audit_corrupted(
                    entry_key,
                    "previous audit fingerprint diverges",
                ));
            }
            let expected_value = entry
                .fingerprint_expected(&previous)
                .map_err(|e| audit_corrupted(entry_key.clone(), e.to_string()))?;
            if entry.fingerprint != expected_value {
                return Err(audit_corrupted(
                    entry_key,
                    "invalid audit entry fingerprint",
                ));
            }
            let raw = encode_audit_entry(entry)?;
            total_batch = total_batch
                .checked_add(raw.len())
                .ok_or_else(|| audit_corrupted(entry_key.clone(), "audit batch size overflowed"))?;
            if total_batch > AUDIT_BATCH_MAX_BYTES {
                return Err(audit_corrupted(
                    entry_key,
                    "audit batch above LOT_AUDIT_MAX_OCTETS",
                ));
            }
            bytes = bytes.saturating_add(raw.len() as u64);
            index = expected_idx;
            previous = entry.fingerprint;

            let index_key = user_index_audit_key(&entry.event.actor.user, index);
            if !index_users.contains_key(&index_key) {
                let existing =
                    decoder_index_audit(&index_key, self.read_current_annex(&index_key, overlay)?)?;
                index_users.insert(index_key.clone(), existing);
            }
            if let Some(indices) = index_users.get_mut(&index_key) {
                indices.push((index, raw.clone()));
            }
            self.add(DeviceChange::Annex {
                key: entry_key,
                bytes: Some(raw),
            })?;
        }
        for (key, indices) in index_users {
            let raw = encoder_index_audit(&key, &indices)?;
            self.add(DeviceChange::Annex {
                key,
                bytes: Some(raw),
            })?;
        }
        self.add(DeviceChange::Annex {
            key: ANNEX_HEADER_KEY.to_owned(),
            bytes: Some(encode_audit_header(index, previous, bytes)),
        })?;
        Ok(())
    }

    /// Number the commit will take if validated (stable: only one writer
    /// at a time). It is also the "version" that a config written earlier
    /// by this same transaction takes within this transaction.
    ///
    /// ```no_run
    /// # use nos_store::engine::Store;
    /// # fn example(store: &Store) -> Result<(), nos_store::errors::StorageError> {
    /// let tx = store.writing()?;
    /// println!("will be commit {}", tx.number_value());
    /// # Ok(()) }
    /// ```
    pub fn number_value(&self) -> CommitNumber {
        self.number_value
    }

    /// Adds a change, **applying it immediately** to the
    /// transaction state (same checks and same errors as `validate_commit`). An
    /// error adds nothing and leaves the transaction usable.
    ///
    /// ```no_run
    /// # use nos_store::engine::{DeviceChange, DeviceId, TransactionWrite};
    /// # fn example(tx: &mut TransactionWrite<'_>) -> Result<(), nos_store::errors::StorageError> {
    /// tx.add(DeviceChange::Record { device: DeviceId::new("pe1")?, record: None })?;
    /// # Ok(()) }
    /// ```
    pub fn add(&mut self, change: DeviceChange) -> Result<(), StorageError> {
        self.add_with_overlay(change.clone(), None)?;
        self.raw_changes.push(change);
        Ok(())
    }

    fn add_with_overlay(
        &mut self,
        change: DeviceChange,
        overlay: Option<&BatchOverlay>,
    ) -> Result<(), StorageError> {
        match change {
            DeviceChange::Annex { key, bytes } => {
                validate_annex_key(&key)?;
                if bytes.as_ref().is_some_and(|o| o.len() > u32::MAX as usize) {
                    return Err(StorageError::InsufficientSpace {
                        message: format!("annex {key:?} exceeds u32::MAX bytes"),
                    });
                }
                self.modified_annexes.insert(key.clone(), bytes.clone());
                self.annexes
                    .push(crate::format::RecordedAnnex { key, bytes });
                Ok(())
            }
            DeviceChange::Record { device, record } => {
                if record.is_none() {
                    let had_config = match self.modified_configs.get(&device) {
                        Some(c_opt) => c_opt.is_some(),
                        None => match overlay.and_then(|o| o.configs.get(&device)) {
                            Some(c_opt) => c_opt.is_some(),
                            None => {
                                let rx = self.store.db.begin_read().map_err(|e| {
                                    StorageError::Engine {
                                        message: format!("reading config check {device}: {e}"),
                                    }
                                })?;
                                let table = rx.open_table(TABLE_CONFIGS).map_err(|e| {
                                    StorageError::Corrupted {
                                        table: "configs".to_owned(),
                                        key: device.to_string(),
                                        reason: e.to_string(),
                                    }
                                })?;
                                table
                                    .get(device.as_str())
                                    .map_err(|e| StorageError::Corrupted {
                                        table: "configs".to_owned(),
                                        key: device.to_string(),
                                        reason: e.to_string(),
                                    })?
                                    .is_some()
                            }
                        },
                    };
                    if had_config {
                        self.removed_configs.insert(device.clone());
                    }
                    self.modified_configs.insert(device.clone(), None);
                }
                self.modified_records.insert(device.clone(), record.clone());
                self.changes.push(RecordedChange::Record { device, record });
                Ok(())
            }
            DeviceChange::Config {
                device,
                base,
                difference,
            } => {
                let has_record = if let Some(f_opt) = self.modified_records.get(&device) {
                    f_opt.is_some()
                } else if let Some(f_opt) = overlay.and_then(|o| o.records.get(&device)) {
                    f_opt.is_some()
                } else {
                    if !self.initial_records.contains_key(&device) {
                        let f = self.store.read_record(&device)?;
                        self.initial_records.insert(device.clone(), f);
                    }
                    self.initial_records
                        .get(&device)
                        .and_then(|f| f.as_ref())
                        .is_some()
                };

                if !has_record {
                    return Err(StorageError::UnknownDevice {
                        device: device.clone(),
                    });
                }

                let config_current = if let Some(c_opt) = self.modified_configs.get(&device) {
                    c_opt.clone()
                } else if let Some(c_opt) = overlay.and_then(|o| o.configs.get(&device)) {
                    c_opt.clone()
                } else {
                    let view = self.store.reading()?;
                    let table_configs =
                        view.transaction_read()
                            .open_table(TABLE_CONFIGS)
                            .map_err(|e| StorageError::Corrupted {
                                table: "configs".to_owned(),
                                key: device.to_string(),
                                reason: e.to_string(),
                            })?;
                    let raw = table_configs.get(device.as_str()).map_err(|e| {
                        StorageError::Corrupted {
                            table: "configs".to_owned(),
                            key: device.to_string(),
                            reason: e.to_string(),
                        }
                    })?;
                    match raw {
                        None => None,
                        Some(val) => {
                            let bytes = val.value();
                            match crate::format::decoder_config(&device, bytes, difference.schema())
                            {
                                Ok(cfg) => Some(cfg),
                                Err(StorageError::SchemaIncompatible {
                                    stored, requested, ..
                                }) => {
                                    if let Some(ver_bytes) = bytes.get(6..14) {
                                        let mut arr = [0u8; 8];
                                        arr.copy_from_slice(ver_bytes);
                                        let present = Some(CommitNumber(u64::from_le_bytes(arr)));
                                        if base != present {
                                            return Err(StorageError::BaseObsolete {
                                                device: device.clone(),
                                                expected_value: base,
                                                present,
                                            });
                                        }
                                    }
                                    return Err(StorageError::SchemaIncompatible {
                                        device,
                                        stored,
                                        requested,
                                    });
                                }
                                Err(other) => return Err(other),
                            }
                        }
                    }
                };

                let current_version = config_current.as_ref().map(|c| c.version);
                if base != current_version {
                    return Err(StorageError::BaseObsolete {
                        device: device.clone(),
                        expected_value: base,
                        present: current_version,
                    });
                }

                let new_config = match config_current {
                    Some(mut c) => {
                        if c.fingerprint_schema != difference.fingerprint_schema() {
                            return Err(StorageError::SchemaIncompatible {
                                device: device.clone(),
                                stored: c.fingerprint_schema,
                                requested: difference.fingerprint_schema(),
                            });
                        }
                        if !difference.is_empty() {
                            nos_data::diff::apply(&mut c.tree, &difference)
                                .map_err(StorageError::Data)?;
                        }
                        c.version = self.number_value;
                        c
                    }
                    None => {
                        let mut tree = DataTree::new(difference.schema().clone());
                        if !difference.is_empty() {
                            nos_data::diff::apply(&mut tree, &difference)
                                .map_err(StorageError::Data)?;
                        }
                        ConfigStored {
                            tree,
                            version: self.number_value,
                            fingerprint_schema: difference.fingerprint_schema(),
                        }
                    }
                };

                if self.removed_configs.contains(&device) {
                    self.removed_then_recreated_configs.insert(device.clone());
                }

                self.modified_configs
                    .insert(device.clone(), Some(new_config));
                let fingerprint = difference.fingerprint_schema();
                self.changes.push(RecordedChange::Config {
                    device,
                    base,
                    fingerprint_schema: fingerprint,
                    difference,
                });
                Ok(())
            }
        }
    }

    /// Writes the commit (journal entry and state, in the same transaction `redb`)
    /// and returns its number. Same errors as `validate_commit` for the author and the disk.
    ///
    /// ```no_run
    /// # use nos_store::engine::{Timestamp, TransactionWrite};
    /// # fn example(tx: TransactionWrite<'_>) -> Result<(), nos_store::errors::StorageError> {
    /// let number_value = tx.validate("alice".to_owned(), "message".to_owned(), Timestamp(1))?;
    /// # let _ = number_value;
    /// # Ok(()) }
    /// ```
    pub fn validate(
        self,
        author: String,
        message: String,
        timestamp: Timestamp,
    ) -> Result<CommitNumber, StorageError> {
        if self.store.is_read_only() {
            return Err(StorageError::ReadOnly);
        }
        self.validate_internal(author, message, timestamp, true)
    }

    fn validate_internal(
        mut self,
        author: String,
        message: String,
        timestamp: Timestamp,
        using_gateway: bool,
    ) -> Result<CommitNumber, StorageError> {
        if using_gateway {
            let gateway = self
                .store
                .gateway
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone();
            if let Some(gateway) = gateway {
                if author.is_empty() {
                    return Err(StorageError::InvalidIdentifier {
                        value: author,
                        reason: "the commit author cannot be empty".to_owned(),
                    });
                }
                let changes = std::mem::take(&mut self.raw_changes);
                let secondary_number = std::mem::take(&mut self.secondary_number);
                // Releases the writer lock before waiting for the quorum and the replicated application.
                let _ = self._guard.take();
                return gateway.propose(ReplicatedWrite {
                    commit: NewCommit {
                        author,
                        message,
                        timestamp,
                        changes,
                    },
                    auxiliaries: secondary_number,
                    audit: Vec::new(),
                });
            }
        }

        let guard = self._guard.take();
        let store = self.store;
        let prepare = self.prepare(author, message, timestamp)?;
        let write_tx = store.db.begin_write().map_err(|e| StorageError::Engine {
            message: format!("cannot open the write transaction: {e}"),
        })?;
        prepare.apply_in_write_tx(store, &write_tx)?;
        validate_write_tx(store, write_tx)?;
        drop(guard);
        Ok(prepare.number_value)
    }

    fn prepare(
        self,
        author: String,
        message: String,
        timestamp: Timestamp,
    ) -> Result<CommitPrepare, StorageError> {
        if author.is_empty() {
            return Err(StorageError::InvalidIdentifier {
                value: author,
                reason: "the commit author cannot be empty".to_owned(),
            });
        }
        let entry = LogEntry {
            index: self.number_value.0,
            term: 0,
            commit: RecordedCommit {
                author,
                message,
                timestamp,
                changes: self.changes,
            },
        };
        let entry_bytes = crate::format::encode_entry_with_annexes(&entry, &self.annexes)?;
        Ok(CommitPrepare {
            number_value: self.number_value,
            entry_bytes,
            modified_records: self.modified_records,
            modified_configs: self.modified_configs,
            removed_then_recreated_configs: self.removed_then_recreated_configs,
            modified_annexes: self.modified_annexes,
        })
    }

    /// Abandons the transaction (equivalent to dropping it).
    ///
    /// ```no_run
    /// # use nos_store::engine::TransactionWrite;
    /// # fn example(tx: TransactionWrite<'_>) {
    /// tx.abandon();
    /// # }
    /// ```
    pub fn abandon(self) {}
}

/// Frozen view of the store state (snapshot `redb`).
///
/// A snapshot opened before a write sees the state from before, even after that write
/// is committed. Several reads within the same snapshot are consistent with each other.
///
/// ```no_run
/// # use std::sync::Arc;
/// # use nos_store::engine::{DeviceId, Store};
/// # use nos_yang::context::YangContext;
/// # fn example(store: &Store, schema: Arc<YangContext>) -> Result<(), nos_store::errors::StorageError> {
/// let view = store.reading()?;
/// let eq = DeviceId::new("pe1")?;
/// let config = view.read_config(&eq, &schema)?;
/// let record = view.read_record(&eq)?;
/// # let _ = (config, record);
/// # Ok(()) }
/// ```
#[derive(Debug)]
pub struct Snapshot<'a> {
    rx: redb::ReadTransaction,
    _store: PhantomData<&'a Store>,
}

impl Snapshot<'_> {
    /// Internal access to the read transaction `redb` for the crate's modules
    /// (notably `history_log` to traverse the version and journal tables).
    pub(crate) fn transaction_read(&self) -> &redb::ReadTransaction {
        &self.rx
    }

    /// Same as [`Store::read_config`], on the frozen state.
    ///
    /// ```no_run
    /// # use std::sync::Arc;
    /// # use nos_store::engine::{DeviceId, Snapshot};
    /// # use nos_yang::context::YangContext;
    /// # fn example(view: &Snapshot<'_>, schema: Arc<YangContext>) -> Result<(), nos_store::errors::StorageError> {
    /// let config = view.read_config(&DeviceId::new("pe1")?, &schema)?;
    /// # let _ = config;
    /// # Ok(()) }
    /// ```
    pub fn read_config(
        &self,
        device: &DeviceId,
        schema: &Arc<YangContext>,
    ) -> Result<Option<ConfigStored>, StorageError> {
        let table_configs = self
            .transaction_read()
            .open_table(TABLE_CONFIGS)
            .map_err(|e| StorageError::Corrupted {
                table: "configs".to_owned(),
                key: device.to_string(),
                reason: e.to_string(),
            })?;
        let res = table_configs
            .get(device.as_str())
            .map_err(|e| StorageError::Corrupted {
                table: "configs".to_owned(),
                key: device.to_string(),
                reason: e.to_string(),
            })?;
        match res {
            None => Ok(None),
            Some(val) => {
                let config = crate::format::decoder_config(device, val.value(), schema)?;
                Ok(Some(config))
            }
        }
    }

    /// Same as [`Store::read_record`], on the frozen state.
    ///
    /// ```no_run
    /// # use nos_store::engine::{DeviceId, Snapshot};
    /// # fn example(view: &Snapshot<'_>) -> Result<(), nos_store::errors::StorageError> {
    /// let record = view.read_record(&DeviceId::new("pe1")?)?;
    /// # let _ = record;
    /// # Ok(()) }
    /// ```
    pub fn read_record(&self, device: &DeviceId) -> Result<Option<Vec<u8>>, StorageError> {
        let table_records =
            self.rx
                .open_table(RECORD_TABLE)
                .map_err(|e| StorageError::Corrupted {
                    table: "fiches".to_owned(),
                    key: device.to_string(),
                    reason: e.to_string(),
                })?;
        let res = table_records
            .get(device.as_str())
            .map_err(|e| StorageError::Corrupted {
                table: "fiches".to_owned(),
                key: device.to_string(),
                reason: e.to_string(),
            })?;
        Ok(res.map(|v| v.value().to_vec()))
    }

    /// Same as [`Store::records`], on the frozen state.
    ///
    /// ```no_run
    /// # use nos_store::engine::Snapshot;
    /// # fn example(view: &Snapshot<'_>) -> Result<(), nos_store::errors::StorageError> {
    /// let records = view.records()?;
    /// # let _ = records;
    /// # Ok(()) }
    /// ```
    pub fn records(&self) -> Result<Vec<(DeviceId, Vec<u8>)>, StorageError> {
        let table_records =
            self.rx
                .open_table(RECORD_TABLE)
                .map_err(|e| StorageError::Corrupted {
                    table: "fiches".to_owned(),
                    key: "fiches".to_owned(),
                    reason: e.to_string(),
                })?;
        let mut last_key = String::from("(start)");
        let iter = table_records.iter().map_err(|e| StorageError::Corrupted {
            table: "fiches".to_owned(),
            key: last_key.clone(),
            reason: e.to_string(),
        })?;
        let mut records = Vec::new();
        for line in iter {
            let (key, val) = line.map_err(|e| StorageError::Corrupted {
                table: "fiches".to_owned(),
                key: last_key.clone(),
                reason: e.to_string(),
            })?;
            last_key = key.value().to_string();
            let id_device = DeviceId::new(key.value()).map_err(|e| StorageError::Corrupted {
                table: "fiches".to_owned(),
                key: key.value().to_string(),
                reason: e.to_string(),
            })?;
            records.push((id_device, val.value().to_vec()));
        }
        records.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(records)
    }

    /// Same as [`Store::read_annex`], on the frozen state.
    ///
    /// ```no_run
    /// # use nos_store::engine::Snapshot;
    /// # fn example(view: &Snapshot<'_>) -> Result<(), nos_store::errors::StorageError> {
    /// let bytes = view.read_annex("service_memoire/a")?;
    /// # let _ = bytes;
    /// # Ok(()) }
    /// ```
    pub fn read_annex(&self, key: &str) -> Result<Option<Vec<u8>>, StorageError> {
        validate_annex_key(key)?;
        let table = self
            .rx
            .open_table(TABLE_ANNEXES)
            .map_err(|e| StorageError::Corrupted {
                table: "annexes".to_owned(),
                key: key.to_owned(),
                reason: e.to_string(),
            })?;
        table
            .get(key)
            .map(|v| v.map(|g| g.value().to_vec()))
            .map_err(|e| StorageError::Corrupted {
                table: "annexes".to_owned(),
                key: key.to_owned(),
                reason: e.to_string(),
            })
    }

    /// Same as [`Store::annex_keys`], on the frozen state.
    ///
    /// ```no_run
    /// # use nos_store::engine::Snapshot;
    /// # fn example(view: &Snapshot<'_>) -> Result<(), nos_store::errors::StorageError> {
    /// let keys = view.annex_keys("")?;
    /// # let _ = keys;
    /// # Ok(()) }
    /// ```
    pub fn annex_keys(&self, path_prefix: &str) -> Result<Vec<String>, StorageError> {
        let table = self
            .rx
            .open_table(TABLE_ANNEXES)
            .map_err(|e| StorageError::Corrupted {
                table: "annexes".to_owned(),
                key: path_prefix.to_owned(),
                reason: e.to_string(),
            })?;
        let mut keys = Vec::new();
        let mut latest = String::new();
        for line in table.iter().map_err(|e| StorageError::Corrupted {
            table: "annexes".to_owned(),
            key: path_prefix.to_owned(),
            reason: e.to_string(),
        })? {
            let (key, _) = line.map_err(|e| StorageError::Corrupted {
                table: "annexes".to_owned(),
                key: latest.clone(),
                reason: e.to_string(),
            })?;
            latest = key.value().to_owned();
            if latest.starts_with(path_prefix) {
                validate_annex_key(&latest).map_err(|e| StorageError::Corrupted {
                    table: "annexes".to_owned(),
                    key: latest.clone(),
                    reason: e.to_string(),
                })?;
                keys.push(latest.clone());
            }
        }
        Ok(keys)
    }

    /// Same as [`Store::commit_number_annex`], on the frozen state.
    ///
    /// ```no_run
    /// # use nos_store::engine::Snapshot;
    /// # fn example(view: &Snapshot<'_>) -> Result<(), nos_store::errors::StorageError> {
    /// let seen = view.commit_number_annex("service_memoire/a")?;
    /// # let _ = seen;
    /// # Ok(()) }
    /// ```
    pub fn commit_number_annex(&self, key: &str) -> Result<Option<CommitNumber>, StorageError> {
        validate_annex_key(key)?;
        let table =
            self.rx
                .open_table(TABLE_ANNEXES_VERSIONS)
                .map_err(|e| StorageError::Corrupted {
                    table: "annexes_versions".to_owned(),
                    key: key.to_owned(),
                    reason: e.to_string(),
                })?;
        let number_value = table
            .get(key)
            .map_err(|e| StorageError::Corrupted {
                table: "annexes_versions".to_owned(),
                key: key.to_owned(),
                reason: e.to_string(),
            })?
            .map(|v| v.value());
        Ok(number_value.map(CommitNumber))
    }

    /// Same as [`Store::last_commit`], on the frozen state.
    ///
    /// ```no_run
    /// # use nos_store::engine::Snapshot;
    /// # fn example(view: &Snapshot<'_>) -> Result<(), nos_store::errors::StorageError> {
    /// let last = view.last_commit()?;
    /// # let _ = last;
    /// # Ok(()) }
    /// ```
    pub fn last_commit(&self) -> Result<Option<CommitNumber>, StorageError> {
        let table_meta = self
            .rx
            .open_table(TABLE_META)
            .map_err(|e| StorageError::Corrupted {
                table: "meta".to_owned(),
                key: "dernier_index".to_owned(),
                reason: e.to_string(),
            })?;
        let res = table_meta
            .get("dernier_index")
            .map_err(|e| StorageError::Corrupted {
                table: "meta".to_owned(),
                key: "dernier_index".to_owned(),
                reason: e.to_string(),
            })?;
        match res {
            None => Ok(None),
            Some(val) => {
                let b = val.value();
                if b.len() != 8 {
                    return Err(StorageError::Corrupted {
                        table: "meta".to_owned(),
                        key: "dernier_index".to_owned(),
                        reason: format!("invalid size {} bytes for dernier_index", b.len()),
                    });
                }
                let idx = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
                if idx == 0 {
                    Ok(None)
                } else {
                    Ok(Some(CommitNumber(idx)))
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // exigence: BRIEF-TECH-7
    #[test]
    fn test_device_id_valid_and_invalid() {
        assert!(DeviceId::new("r1").is_ok());
        assert!(DeviceId::new("routeur-01.dc_nord").is_ok());
        assert!(DeviceId::new("").is_err());
        assert!(DeviceId::new("a b").is_err());
        assert!(DeviceId::new("r1/2").is_err());
        assert!(DeviceId::new(&"a".repeat(64)).is_ok());
        assert!(DeviceId::new(&"a".repeat(65)).is_err());
    }

    // exigence: BRIEF-TECH-8
    #[test]
    fn test_commit_number_next() {
        let n = CommitNumber::FIRST;
        assert_eq!(n, CommitNumber(1));
        assert_eq!(n.next(), CommitNumber(2));
        assert_eq!(CommitNumber(u64::MAX).next(), CommitNumber(u64::MAX));
        assert_eq!(n.to_string(), "1");
    }

    // exigence: BRIEF-TECH-7
    #[test]
    fn test_timestamp_display() {
        let h = Timestamp(123456789);
        assert_eq!(h.to_string(), "123456789");
    }

    // exigence: BRIEF-TECH-7
    #[test]
    fn test_store_options_default() {
        let opt = StoreOptions::default();
        assert_eq!(opt.interval_snapshots, 16);
        assert_eq!(opt.cache_bytes, 64 * 1024 * 1024);
    }

    // exigence: RFC8342-5.1.3-MUST-2
    #[test]
    fn test_store_in_memory_and_records() {
        let m = Store::in_memory().expect("creating in-memory store");
        assert_eq!(m.last_commit().expect("last"), None);
        assert!(m.records().expect("records").is_empty());
        assert!(m.devices().expect("devices").is_empty());

        let id1 = DeviceId::new("r1").expect("id1");
        let id2 = DeviceId::new("r2").expect("id2");

        let mut tx = m.writing().expect("tx");
        assert_eq!(tx.number_value(), CommitNumber(1));
        tx.add(DeviceChange::Record {
            device: id2.clone(),
            record: Some(b"record2".to_vec()),
        })
        .expect("add id2");
        tx.add(DeviceChange::Record {
            device: id1.clone(),
            record: Some(b"record1".to_vec()),
        })
        .expect("add id1");

        let n = tx
            .validate("alice".to_owned(), "init".to_owned(), Timestamp(100))
            .expect("validate");
        assert_eq!(n, CommitNumber(1));

        assert_eq!(m.last_commit().expect("last"), Some(CommitNumber(1)));
        assert_eq!(
            m.read_record(&id1).expect("record r1"),
            Some(b"record1".to_vec())
        );
        let records = m.records().expect("records");
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].0, id1);
        assert_eq!(records[1].0, id2);
    }

    // exigence: RFC8342-5.1.3-MUST-1
    #[test]
    fn test_store_transaction_abort() {
        let m = Store::in_memory().expect("creating store");
        let id = DeviceId::new("r1").expect("id");
        let mut tx = m.writing().expect("tx");
        tx.add(DeviceChange::Record {
            device: id.clone(),
            record: Some(b"temp".to_vec()),
        })
        .expect("add");
        tx.abandon();

        assert_eq!(m.last_commit().expect("last"), None);
        assert_eq!(m.read_record(&id).expect("record"), None);

        // Reopening a tx without gap
        let mut tx2 = m.writing().expect("tx2");
        assert_eq!(tx2.number_value(), CommitNumber(1));
        tx2.add(DeviceChange::Record {
            device: id.clone(),
            record: Some(b"persiste".to_vec()),
        })
        .expect("add");
        let number = tx2
            .validate("bob".to_owned(), "msg".to_owned(), Timestamp(200))
            .expect("validate");
        assert_eq!(number, CommitNumber(1));
        assert_eq!(m.last_commit().expect("last"), Some(CommitNumber(1)));
    }

    // exigence: BRIEF-TECH-7
    #[test]
    fn test_store_real_file_and_reopening() {
        let path = std::env::temp_dir().join(format!(
            "store-test-{}-{}.nos",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_file(&path);

        {
            let m = Store::open(&path, StoreOptions::default()).expect("open new");
            assert_eq!(m.options().interval_snapshots, 16);
            assert_eq!(m.last_commit().expect("last"), None);

            let id = DeviceId::new("r1").expect("id");
            let mut tx = m.writing().expect("tx");
            tx.add(DeviceChange::Record {
                device: id.clone(),
                record: Some(b"record-r1".to_vec()),
            })
            .expect("add");
            let n = tx
                .validate("alice".to_owned(), "c1".to_owned(), Timestamp(10))
                .expect("validate");
            assert_eq!(n, CommitNumber(1));
            assert_eq!(
                m.read_record(&id).expect("record"),
                Some(b"record-r1".to_vec())
            );
        }

        // Reopening
        {
            let m = Store::open(&path, StoreOptions::default()).expect("reopen");
            let id = DeviceId::new("r1").expect("id");
            assert_eq!(m.last_commit().expect("last"), Some(CommitNumber(1)));
            assert_eq!(
                m.read_record(&id).expect("record"),
                Some(b"record-r1".to_vec())
            );
        }
        let _ = std::fs::remove_file(&path);
    }

    // exigence: RFC8342-5.1.3-MUST-1
    #[test]
    fn test_store_denial_double_write_same_thread() {
        let m = Store::in_memory().expect("in memory");
        let _tx = m.writing().expect("first tx");
        let err = m.writing().unwrap_err();
        assert!(matches!(err, StorageError::Engine { .. }));

        let err2 = m
            .validate_commit(NewCommit {
                author: "alice".to_owned(),
                message: "msg".to_owned(),
                timestamp: Timestamp(10),
                changes: Vec::new(),
            })
            .unwrap_err();
        assert!(matches!(err2, StorageError::Engine { .. }));
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn test_store_validate_commit_empty_author() {
        let m = Store::in_memory().expect("in memory");
        let err = m
            .validate_commit(NewCommit {
                author: "".to_owned(),
                message: "empty".to_owned(),
                timestamp: Timestamp(1),
                changes: Vec::new(),
            })
            .unwrap_err();
        assert!(matches!(err, StorageError::InvalidIdentifier { .. }));
    }

    // exigence: BRIEF-TECH-8
    #[test]
    fn test_store_rebuild_log_with_records() {
        let m = Store::in_memory().expect("in memory");
        let id1 = DeviceId::new("r1").expect("id1");
        let id2 = DeviceId::new("r2").expect("id2");

        let n1 = m
            .validate_commit(NewCommit {
                author: "alice".to_owned(),
                message: "add r1".to_owned(),
                timestamp: Timestamp(10),
                changes: vec![DeviceChange::Record {
                    device: id1.clone(),
                    record: Some(b"f1".to_vec()),
                }],
            })
            .expect("commit 1");
        assert_eq!(n1, CommitNumber(1));

        let n2 = m
            .validate_commit(NewCommit {
                author: "bob".to_owned(),
                message: "add r2".to_owned(),
                timestamp: Timestamp(20),
                changes: vec![DeviceChange::Record {
                    device: id2.clone(),
                    record: Some(b"f2".to_vec()),
                }],
            })
            .expect("commit 2");
        assert_eq!(n2, CommitNumber(2));

        struct NoSchemas;
        impl SchemasProvider for NoSchemas {
            fn schema(&self, _fingerprint: SchemaFingerprint) -> Option<Arc<YangContext>> {
                None
            }
        }

        m.rebuild_from_log(&NoSchemas)
            .expect("reconstruction succeeded");
    }

    // exigence: RFC8342-5.1.3-MUST-1
    #[test]
    fn test_store_read_snapshot() {
        let m = Store::in_memory().expect("in memory");
        let id = DeviceId::new("r1").expect("id");

        let view_before = m.reading().expect("view before");
        assert_eq!(view_before.last_commit().expect("last"), None);

        m.validate_commit(NewCommit {
            author: "alice".to_owned(),
            message: "c1".to_owned(),
            timestamp: Timestamp(1),
            changes: vec![DeviceChange::Record {
                device: id.clone(),
                record: Some(b"record".to_vec()),
            }],
        })
        .expect("commit");

        // vue_avant stays frozen on None
        assert_eq!(view_before.last_commit().expect("last"), None);
        assert_eq!(view_before.read_record(&id).expect("record"), None);

        let view_after = m.reading().expect("view after");
        assert_eq!(
            view_after.last_commit().expect("last"),
            Some(CommitNumber(1))
        );
        assert_eq!(
            view_after.read_record(&id).expect("record"),
            Some(b"record".to_vec())
        );
    }

    // exigence: BRIEF-TECH-7
    #[test]
    fn test_device_id_display_fromstr_as_str() {
        let id = DeviceId::new("r1").expect("id");
        assert_eq!(id.as_str(), "r1");
        assert_eq!(format!("{id}"), "r1");
        let parsed: DeviceId = "r1".parse().expect("parse");
        assert_eq!(parsed, id);
    }

    // exigence: BRIEF-TECH-7
    #[test]
    fn test_store_open_path_without_parent() {
        let name = format!(
            "store_sans_parent_{}_{}.nos",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        let path = Path::new(&name);
        let m = Store::open(path, StoreOptions::default()).expect("open relative");
        assert_eq!(m.last_commit().expect("last"), None);
        drop(m);
        let _ = std::fs::remove_file(path);
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn test_store_verify_existing_base_corrupted_or_unknown() {
        let dir = std::env::temp_dir();
        // 1. Meta table without version_format
        let p1 = dir.join(format!("test_meta_sans_vf_{}.nos", std::process::id()));
        {
            let db = redb::Database::create(&p1).expect("create");
            let tx = db.begin_write().expect("tx");
            let _ = tx.open_table(TABLE_META).expect("meta");
            tx.commit().expect("commit");
        }
        let err1 = Store::open(&p1, StoreOptions::default()).unwrap_err();
        assert!(matches!(
            err1,
            StorageError::UnknownFormat {
                found_entry: 0,
                expected_value: 1
            }
        ));
        let _ = std::fs::remove_file(&p1);

        // 2. Meta table with version_format of wrong size
        let p2 = dir.join(format!("test_meta_bad_len_{}.nos", std::process::id()));
        {
            let db = redb::Database::create(&p2).expect("create");
            let tx = db.begin_write().expect("tx");
            {
                let mut meta = tx.open_table(TABLE_META).expect("meta");
                meta.insert("version_format", &[1u8, 2, 3, 4][..])
                    .expect("insert");
            }
            tx.commit().expect("commit");
        }
        let err2 = Store::open(&p2, StoreOptions::default()).unwrap_err();
        assert!(matches!(err2, StorageError::Corrupted { .. }));
        let _ = std::fs::remove_file(&p2);

        // 3. Meta table with unknown version_format
        let p3 = dir.join(format!("test_meta_bad_ver_{}.nos", std::process::id()));
        {
            let db = redb::Database::create(&p3).expect("create");
            let tx = db.begin_write().expect("tx");
            {
                let mut meta = tx.open_table(TABLE_META).expect("meta");
                meta.insert("version_format", &99u16.to_le_bytes()[..])
                    .expect("insert");
            }
            tx.commit().expect("commit");
        }
        let err3 = Store::open(&p3, StoreOptions::default()).unwrap_err();
        assert!(matches!(
            err3,
            StorageError::UnknownFormat {
                found_entry: 99,
                expected_value: 1
            }
        ));
        let _ = std::fs::remove_file(&p3);
    }

    // exigence: BRIEF-TECH-7
    #[test]
    fn test_store_state_reopen() {
        let m = Store::in_memory().expect("in memory");
        let tx = m.writing().expect("tx");
        tx.abandon();

        // Flag test a_rouvrir
        m.to_reopen.store(true, Ordering::SeqCst);
        let err_reopen = m.writing().unwrap_err();
        assert!(matches!(err_reopen, StorageError::Engine { .. }));
    }

    // exigence: RFC8342-5.1.3-MUST-1
    #[test]
    fn test_store_concurrent_transaction_between_threads() {
        let m = Arc::new(Store::in_memory().expect("in memory"));
        let m_clone = Arc::clone(&m);
        let (tx_start, rx_start) = std::sync::mpsc::channel();
        let (tx_done, rx_done) = std::sync::mpsc::channel();

        let handle = std::thread::spawn(move || {
            let mut tx = m_clone.writing().expect("tx thread 1");
            tx_start.send(()).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(50));
            tx.add(DeviceChange::Record {
                device: DeviceId::new("r1").unwrap(),
                record: Some(b"record1".to_vec()),
            })
            .expect("add");
            tx.validate("alice".to_owned(), "c1".to_owned(), Timestamp(1))
                .expect("validate");
            tx_done.send(()).unwrap();
        });

        rx_start.recv().unwrap();
        // Second thread waits for the first one to finish
        let tx2 = m.writing().expect("tx thread 2");
        rx_done.recv().unwrap();
        handle.join().unwrap();
        assert_eq!(tx2.number_value(), CommitNumber(2));
        tx2.validate("bob".to_owned(), "c2".to_owned(), Timestamp(2))
            .expect("validate");
        assert_eq!(m.last_commit().expect("last"), Some(CommitNumber(2)));
    }

    // exigence: RFC8342-5.1.3-MUST-1
    #[test]
    fn test_store_write_failure_in_middle_leaves_no_commit() {
        let m = Store::in_memory().expect("in memory");
        let id1 = DeviceId::new("r1").unwrap();
        let id2 = DeviceId::new("unknown").unwrap();

        let ctx = Arc::new(
            nos_yang::context::ContextBuilder::new()
                .add_module_text(
                    r#"module t-min { yang-version 1.1; namespace "urn:t"; prefix t; leaf x { type string; } }"#,
                    nos_yang::context::FormatSource::Yang,
                )
                .unwrap()
                .compile()
                .unwrap(),
        );

        // 1. Transaction with a first valid change (record), then an invalid change (config on id2 without record)
        let mut tx = m.writing().expect("tx");
        tx.add(DeviceChange::Record {
            device: id1.clone(),
            record: Some(b"f1".to_vec()),
        })
        .expect("valid record addition");

        let err = tx
            .add(DeviceChange::Config {
                device: id2,
                base: None,
                difference: nos_data::diff::Difference::empty(ctx),
            })
            .unwrap_err();
        assert!(matches!(err, StorageError::UnknownDevice { .. }));

        // Transaction abandoned
        tx.abandon();

        // The store contains no entry and no record
        assert_eq!(m.last_commit().expect("last"), None);
        assert_eq!(m.read_record(&id1).expect("record"), None);

        // 2. Transaction via valider_commit with empty author
        let err2 = m
            .validate_commit(NewCommit {
                author: "".to_owned(),
                message: "msg".to_owned(),
                timestamp: Timestamp(10),
                changes: vec![DeviceChange::Record {
                    device: id1,
                    record: Some(b"f1".to_vec()),
                }],
            })
            .unwrap_err();
        assert!(matches!(err2, StorageError::InvalidIdentifier { .. }));
        assert_eq!(m.last_commit().expect("last"), None);
    }

    // exigence: RFC8342-5.1.3-MUST-2
    #[test]
    fn test_store_multiple_configs_in_same_tx_and_existing_records() {
        let yang = r#"module test-cfg {
            yang-version 1.1;
            namespace "urn:test:cfg";
            prefix tc;
            container c { leaf v { type string; } }
        }"#;
        let c = nos_yang::context::ContextBuilder::new()
            .add_module_text(yang, nos_yang::context::FormatSource::Yang)
            .unwrap()
            .compile()
            .unwrap();
        let ctx = Arc::new(c);

        let m = Store::in_memory().expect("in memory");
        let id = DeviceId::new("r1").unwrap();

        // Commit 1: records record
        m.validate_commit(NewCommit {
            author: "alice".to_owned(),
            message: "record".to_owned(),
            timestamp: Timestamp(1),
            changes: vec![DeviceChange::Record {
                device: id.clone(),
                record: Some(b"record".to_vec()),
            }],
        })
        .expect("commit 1");

        // Commit 2: opens tx, applies a first config (loads the record from the store),
        // then applies a second config in the same tx (uses configs_modifiees)
        let mut a1 = nos_data::tree::DataTree::new(Arc::clone(&ctx));
        let path = nos_data::path::DataPath::parse("/test-cfg:c/v").unwrap();
        a1.define_text(&path, "val1").unwrap();
        let diff1 =
            nos_data::diff::diff(&nos_data::tree::DataTree::new(Arc::clone(&ctx)), &a1).unwrap();

        let mut a2 = a1.clone();
        a2.define_text(&path, "val2").unwrap();
        let diff2 = nos_data::diff::diff(&a1, &a2).unwrap();

        let mut tx = m.writing().expect("tx");
        tx.add(DeviceChange::Config {
            device: id.clone(),
            base: None,
            difference: diff1,
        })
        .expect("add diff 1");

        // Second config in the same transaction: base must be the current version of the transaction
        tx.add(DeviceChange::Config {
            device: id.clone(),
            base: Some(CommitNumber(2)),
            difference: diff2,
        })
        .expect("add diff 2");

        let n = tx
            .validate("alice".to_owned(), "c2".to_owned(), Timestamp(2))
            .expect("validate");
        assert_eq!(n, CommitNumber(2));

        let read_data = m.read_config(&id, &ctx).expect("read").expect("some");
        assert_eq!(read_data.version, CommitNumber(2));
        assert_eq!(read_data.tree, a2);
    }

    // exigence: RFC8342-5.1.3-MUST-2
    #[test]
    fn test_store_table_versions_snapshots_and_removals() {
        let opt = StoreOptions {
            interval_snapshots: 2,
            cache_bytes: 1024 * 1024,
        };
        let m = Store::in_memory().expect("in memory");
        {
            let wtx = m.db.begin_write().unwrap();
            {
                let mut meta = wtx.open_table(TABLE_META).unwrap();
                meta.insert("intervalle_instantanes", &2u64.to_le_bytes()[..])
                    .unwrap();
            }
            wtx.commit().unwrap();
        }
        let m = Store {
            db: m.db,
            options: opt,
            lock: m.lock,
            audit_lock: Mutex::new(()),
            to_reopen: m.to_reopen,
            gateway: Mutex::new(None),
            read_only: AtomicBool::new(false),
        };

        let yang = r#"module test-v {
            yang-version 1.1;
            namespace "urn:test:v";
            prefix tv;
            leaf l { type string; }
        }"#;
        let ctx = Arc::new(
            nos_yang::context::ContextBuilder::new()
                .add_module_text(yang, nos_yang::context::FormatSource::Yang)
                .unwrap()
                .compile()
                .unwrap(),
        );
        let id = DeviceId::new("r1").unwrap();
        let path = nos_data::path::DataPath::parse("/test-v:l").unwrap();

        // 1. Record alone -> tag 3
        m.validate_commit(NewCommit {
            author: "alice".to_owned(),
            message: "f".to_owned(),
            timestamp: Timestamp(1),
            changes: vec![DeviceChange::Record {
                device: id.clone(),
                record: Some(b"f1".to_vec()),
            }],
        })
        .expect("c1");

        // 2. First config -> tag 1 (snapshot)
        let mut a1 = nos_data::tree::DataTree::new(Arc::clone(&ctx));
        a1.define_text(&path, "1").unwrap();
        let d1 =
            nos_data::diff::diff(&nos_data::tree::DataTree::new(Arc::clone(&ctx)), &a1).unwrap();
        m.validate_commit(NewCommit {
            author: "alice".to_owned(),
            message: "cfg1".to_owned(),
            timestamp: Timestamp(2),
            changes: vec![DeviceChange::Config {
                device: id.clone(),
                base: None,
                difference: d1,
            }],
        })
        .expect("c2");

        // 3. Second config -> tag 0 (delta)
        let mut a2 = a1.clone();
        a2.define_text(&path, "2").unwrap();
        let d2 = nos_data::diff::diff(&a1, &a2).unwrap();
        m.validate_commit(NewCommit {
            author: "alice".to_owned(),
            message: "cfg2".to_owned(),
            timestamp: Timestamp(3),
            changes: vec![DeviceChange::Config {
                device: id.clone(),
                base: Some(CommitNumber(2)),
                difference: d2,
            }],
        })
        .expect("c3");

        // 4. Third config -> interval reached -> tag 1 (snapshot)
        let mut a3 = a2.clone();
        a3.define_text(&path, "3").unwrap();
        let d3 = nos_data::diff::diff(&a2, &a3).unwrap();
        m.validate_commit(NewCommit {
            author: "alice".to_owned(),
            message: "cfg3".to_owned(),
            timestamp: Timestamp(4),
            changes: vec![DeviceChange::Config {
                device: id.clone(),
                base: Some(CommitNumber(3)),
                difference: d3,
            }],
        })
        .expect("c4");

        // 5. Record removal -> tag 2
        m.validate_commit(NewCommit {
            author: "alice".to_owned(),
            message: "removal".to_owned(),
            timestamp: Timestamp(5),
            changes: vec![DeviceChange::Record {
                device: id.clone(),
                record: None,
            }],
        })
        .expect("c5");

        // 6. Record removal on a device that had no config -> tag 3
        let id_empty = DeviceId::new("r2").unwrap();
        m.validate_commit(NewCommit {
            author: "alice".to_owned(),
            message: "empty removal".to_owned(),
            timestamp: Timestamp(6),
            changes: vec![DeviceChange::Record {
                device: id_empty,
                record: None,
            }],
        })
        .expect("c6");

        // 7. Record re-added then config -> tag 1 after removal (tag 2 earlier)
        m.validate_commit(NewCommit {
            author: "alice".to_owned(),
            message: "re-record".to_owned(),
            timestamp: Timestamp(7),
            changes: vec![DeviceChange::Record {
                device: id.clone(),
                record: Some(b"f1bis".to_vec()),
            }],
        })
        .expect("c7");

        let mut a4 = nos_data::tree::DataTree::new(Arc::clone(&ctx));
        a4.define_text(&path, "re").unwrap();
        let d4 =
            nos_data::diff::diff(&nos_data::tree::DataTree::new(Arc::clone(&ctx)), &a4).unwrap();
        m.validate_commit(NewCommit {
            author: "alice".to_owned(),
            message: "re-cfg".to_owned(),
            timestamp: Timestamp(8),
            changes: vec![DeviceChange::Config {
                device: id,
                base: None,
                difference: d4,
            }],
        })
        .expect("c8");

        assert_eq!(m.last_commit().expect("last"), Some(CommitNumber(8)));
    }

    // exigence: BRIEF-TECH-8
    #[test]
    fn test_store_rebuild_detected_inconsistencies() {
        let m = Store::in_memory().expect("in memory");
        let id = DeviceId::new("r1").unwrap();
        m.validate_commit(NewCommit {
            author: "alice".to_owned(),
            message: "c1".to_owned(),
            timestamp: Timestamp(1),
            changes: vec![DeviceChange::Record {
                device: id,
                record: Some(b"f".to_vec()),
            }],
        })
        .expect("c1");

        struct EmptySchema;
        impl SchemasProvider for EmptySchema {
            fn schema(&self, _borrowed: SchemaFingerprint) -> Option<Arc<YangContext>> {
                None
            }
        }

        // Direct alteration of meta.dernier_index
        {
            let wtx = m.db.begin_write().unwrap();
            {
                let mut meta = wtx.open_table(TABLE_META).unwrap();
                meta.insert("dernier_index", &42u64.to_le_bytes()[..])
                    .unwrap();
            }
            wtx.commit().unwrap();
        }
        let err = m.rebuild_from_log(&EmptySchema).unwrap_err();
        assert!(matches!(err, StorageError::Corrupted { .. }));

        // Restoration of dernier_index but alteration of records
        {
            let wtx = m.db.begin_write().unwrap();
            {
                let mut meta = wtx.open_table(TABLE_META).unwrap();
                meta.insert("dernier_index", &1u64.to_le_bytes()[..])
                    .unwrap();
                let mut records = wtx.open_table(RECORD_TABLE).unwrap();
                records.remove("r1").unwrap();
            }
            wtx.commit().unwrap();
        }
        let err2 = m.rebuild_from_log(&EmptySchema).unwrap_err();
        assert!(matches!(err2, StorageError::Corrupted { .. }));
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn test_store_snapshot_last_commit_corrupted_or_zero() {
        let m = Store::in_memory().expect("in memory");
        // Insertion of dernier_index = 0 into meta
        {
            let wtx = m.db.begin_write().unwrap();
            {
                let mut meta = wtx.open_table(TABLE_META).unwrap();
                meta.insert("dernier_index", &0u64.to_le_bytes()[..])
                    .unwrap();
            }
            wtx.commit().unwrap();
        }
        let view = m.reading().unwrap();
        assert_eq!(view.last_commit().unwrap(), None);

        // Insertion of dernier_index with invalid size (e.g. 3 bytes)
        {
            let wtx = m.db.begin_write().unwrap();
            {
                let mut meta = wtx.open_table(TABLE_META).unwrap();
                meta.insert("dernier_index", &[1u8, 2, 3][..]).unwrap();
            }
            wtx.commit().unwrap();
        }
        let vue2 = m.reading().unwrap();
        let err = vue2.last_commit().unwrap_err();
        assert!(matches!(err, StorageError::Corrupted { .. }));
    }

    // exigence: BRIEF-TECH-8
    #[test]
    fn test_meta_small_endians() {
        let dir = std::env::temp_dir();
        let p = dir.join(format!("test_meta_le_{}.nos", std::process::id()));
        let _ = std::fs::remove_file(&p);

        {
            let m = Store::open(&p, StoreOptions::default()).unwrap();
            let mut tx = m.writing().unwrap();
            tx.add(DeviceChange::Record {
                device: DeviceId::new("r1").unwrap(),
                record: Some(b"f".to_vec()),
            })
            .unwrap();
            tx.validate("alice".to_owned(), "c1".to_owned(), Timestamp(1))
                .unwrap();

            // Direct check of the bytes in redb: everything must be little-endian
            let rx = m.db.begin_read().unwrap();
            let table = rx.open_table(TABLE_META).unwrap();
            let vf_bytes = table
                .get("version_format")
                .unwrap()
                .unwrap()
                .value()
                .to_vec();
            assert_eq!(vf_bytes, VERSION_FORMAT.to_le_bytes().to_vec());
            let di_bytes = table
                .get("dernier_index")
                .unwrap()
                .unwrap()
                .value()
                .to_vec();
            assert_eq!(di_bytes, 1u64.to_le_bytes().to_vec());
            let ii_bytes = table
                .get("intervalle_instantanes")
                .unwrap()
                .unwrap()
                .value()
                .to_vec();
            assert_eq!(ii_bytes, 16u64.to_le_bytes().to_vec());
        }

        // If version_format is written big-endian [0, 1] instead of [1, 0], from_le_bytes
        // gives 256, which must fail with FormatInconnu { trouvee: 256, attendue: 1 }
        {
            let db = redb::Database::open(&p).unwrap();
            let wtx = db.begin_write().unwrap();
            {
                let mut meta = wtx.open_table(TABLE_META).unwrap();
                meta.insert("version_format", &1u16.to_be_bytes()[..])
                    .unwrap();
            }
            wtx.commit().unwrap();
        }

        let err = Store::open(&p, StoreOptions::default()).unwrap_err();
        assert!(matches!(
            err,
            StorageError::UnknownFormat {
                found_entry: 256,
                expected_value: 1
            }
        ));
        let _ = std::fs::remove_file(&p);
    }

    // exigence: RFC8342-5.1.3-MUST-2
    #[test]
    fn test_removal_then_recreation_same_commit_forces_snapshot() {
        use nos_yang::context::{ContextBuilder, FormatSource};
        let yang = r#"module test-inst {
            yang-version 1.1;
            namespace "urn:test:inst";
            prefix ti;
            container c {
                presence "oui";
                leaf val { type string; }
            }
        }"#;
        let ctx = Arc::new(
            ContextBuilder::new()
                .add_module_text(yang, FormatSource::Yang)
                .unwrap()
                .compile()
                .unwrap(),
        );

        let m = Store::in_memory().unwrap();
        let eq = DeviceId::new("pe1").unwrap();

        // Commit 1: Record Some and Config
        let route_c = nos_data::path::DataPath::parse("/test-inst:c").unwrap();
        let mut tree = DataTree::new(ctx.clone());
        tree.create(&route_c).unwrap();
        let diff1 = nos_data::diff::diff(&DataTree::new(ctx.clone()), &tree).unwrap();

        let mut tx1 = m.writing().unwrap();
        tx1.add(DeviceChange::Record {
            device: eq.clone(),
            record: Some(b"record1".to_vec()),
        })
        .unwrap();
        tx1.add(DeviceChange::Config {
            device: eq.clone(),
            base: None,
            difference: diff1.clone(),
        })
        .unwrap();
        tx1.validate("alice".to_owned(), "c1".to_owned(), Timestamp(1))
            .unwrap();

        // Commit 2: Record None, Record Some, Config base None
        let mut tx2 = m.writing().unwrap();
        tx2.add(DeviceChange::Record {
            device: eq.clone(),
            record: None,
        })
        .unwrap();
        tx2.add(DeviceChange::Record {
            device: eq.clone(),
            record: Some(b"record2".to_vec()),
        })
        .unwrap();
        tx2.add(DeviceChange::Config {
            device: eq.clone(),
            base: None,
            difference: diff1,
        })
        .unwrap();
        let num2 = tx2
            .validate("alice".to_owned(), "migration".to_owned(), Timestamp(2))
            .unwrap();
        assert_eq!(num2, CommitNumber(2));

        // Check in table_versions: must be tag 1 (snapshot)
        let rx = m.db.begin_read().unwrap();
        let table_version = rx.open_table(TABLE_VERSIONS).unwrap();
        let bytes = table_version
            .get((eq.as_str(), 2))
            .unwrap()
            .unwrap()
            .value()
            .to_vec();
        assert_eq!(bytes[0], 1u8); // Tag 1: forced snapshot
    }

    // exigence: BRIEF-TECH-8
    #[test]
    fn test_reconstruction_detected_corruption_versions() {
        use nos_yang::context::{ContextBuilder, FormatSource};
        let yang = r#"module test-rec {
            yang-version 1.1;
            namespace "urn:test:rec";
            prefix tr;
            leaf dummy { type string; }
        }"#;
        let ctx = Arc::new(
            ContextBuilder::new()
                .add_module_text(yang, FormatSource::Yang)
                .unwrap()
                .compile()
                .unwrap(),
        );

        let m = Store::in_memory().unwrap();
        let eq = DeviceId::new("r1").unwrap();
        let mut tx = m.writing().unwrap();
        tx.add(DeviceChange::Record {
            device: eq.clone(),
            record: Some(b"f1".to_vec()),
        })
        .unwrap();
        tx.validate("alice".to_owned(), "c1".to_owned(), Timestamp(1))
            .unwrap();

        // Normal reconstruction: Ok
        m.rebuild_from_log(&ctx).unwrap();

        // Direct alteration of table_versions
        {
            let wtx = m.db.begin_write().unwrap();
            {
                let mut table_version = wtx.open_table(TABLE_VERSIONS).unwrap();
                table_version.remove((eq.as_str(), 1)).unwrap();
            }
            wtx.commit().unwrap();
        }

        let err = m.rebuild_from_log(&ctx).unwrap_err();
        match err {
            StorageError::Corrupted { table, .. } => {
                assert_eq!(table, "versions");
            }
            other => panic!("expected Corrupted versions, received: {other:?}"),
        }
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn test_device_id_invalid_on_corrupted_disk() {
        let m = Store::in_memory().unwrap();
        {
            let wtx = m.db.begin_write().unwrap();
            {
                let mut records = wtx.open_table(RECORD_TABLE).unwrap();
                records.insert("bad/eq", b"val".as_slice()).unwrap();
            }
            wtx.commit().unwrap();
        }

        let err = m.reading().unwrap().records().unwrap_err();
        match err {
            StorageError::Corrupted { table, key, .. } => {
                assert_eq!(table, "fiches");
                assert_eq!(key, "bad/eq");
            }
            other => panic!("expected Corrupted records, received: {other:?}"),
        }

        {
            let wtx = m.db.begin_write().unwrap();
            {
                let mut configs = wtx.open_table(TABLE_CONFIGS).unwrap();
                configs.insert("bad/eq", b"val".as_slice()).unwrap();
            }
            wtx.commit().unwrap();
        }

        let err2 = m.devices().unwrap_err();
        match err2 {
            StorageError::Corrupted { table, key, .. } => {
                assert_eq!(table, "configs");
                assert_eq!(key, "bad/eq");
            }
            other => panic!("expected Corrupted configs, received: {other:?}"),
        }
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn test_errors_real_keys_and_paths() {
        let dir = std::env::temp_dir();
        let p = dir.join(format!("test_err_cle_{}.nos", std::process::id()));
        let _ = std::fs::remove_file(&p);

        {
            let m = Store::open(&p, StoreOptions::default()).unwrap();
            let mut tx = m.writing().unwrap();
            tx.add(DeviceChange::Record {
                device: DeviceId::new("r1").unwrap(),
                record: Some(b"f1".to_vec()),
            })
            .unwrap();
            tx.validate("alice".to_owned(), "c1".to_owned(), Timestamp(1))
                .unwrap();

            // Alteration of entry 1 in the journal
            {
                let wtx = m.db.begin_write().unwrap();
                {
                    let mut log = wtx.open_table(LOG_TABLE).unwrap();
                    let val = log.get(1).unwrap().unwrap().value().to_vec();
                    let mut bad = val;
                    let last = bad.len() - 1;
                    bad[last] ^= 0xFF;
                    log.insert(1, bad.as_slice()).unwrap();
                }
                wtx.commit().unwrap();
            }

            struct EmptySchema;
            impl SchemasProvider for EmptySchema {
                fn schema(&self, _borrowed: SchemaFingerprint) -> Option<Arc<YangContext>> {
                    None
                }
            }

            let err = m.rebuild_from_log(&EmptySchema).unwrap_err();
            match err {
                StorageError::Corrupted { table, key, .. } => {
                    assert_eq!(table, "journal");
                    assert_eq!(key, "1"); // Real key (index 1), not "entree"
                }
                other => panic!("expected Corrupted log key 1, received: {other:?}"),
            }
        }

        // Path present in the error message
        let nonexistent_path = Path::new("/dossier_totalement_inexistant/sub/db.nos");
        let err_io = Store::open(nonexistent_path, StoreOptions::default()).unwrap_err();
        let msg = err_io.to_string();
        assert!(msg.contains("dossier_totalement_inexistant"));
        let _ = std::fs::remove_file(&p);
    }

    // exigence: BRIEF-TECH-7
    #[test]
    fn test_is_disk_full_and_reopen() {
        let err_full =
            redb::StorageError::Io(std::io::Error::from(std::io::ErrorKind::StorageFull));
        assert!(is_storage_disk_full(&err_full));

        let err_other =
            redb::StorageError::Io(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        assert!(!is_storage_disk_full(&err_other));

        let m = Store::in_memory().unwrap();
        m.to_reopen.store(true, Ordering::SeqCst);
        let err = m.writing().unwrap_err();
        match err {
            StorageError::Engine { message } => {
                assert!(message.contains("to reopen"));
            }
            other => panic!("expected Engine to reopen, received: {other:?}"),
        }
    }

    // exigence: BRIEF-TECH-8
    #[test]
    fn test_reopening_with_other_interval_guard_recorded_and_reconstruction_ok() {
        use nos_yang::context::{ContextBuilder, FormatSource};
        let yang = r#"module test-interv {
            yang-version 1.1;
            namespace "urn:test:interv";
            prefix ti;
            leaf val { type string; }
        }"#;
        let ctx = Arc::new(
            ContextBuilder::new()
                .add_module_text(yang, FormatSource::Yang)
                .unwrap()
                .compile()
                .unwrap(),
        );

        let dir = std::env::temp_dir();
        let p = dir.join(format!(
            "test_interv_reouv_{}_{}.nos",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_file(&p);

        let id = DeviceId::new("r1").unwrap();
        let route = nos_data::path::DataPath::parse("/test-interv:val").unwrap();

        // 1. Creation with intervalle_instantanes = 3
        {
            let opt = StoreOptions {
                interval_snapshots: 3,
                cache_bytes: 1024 * 1024,
            };
            let m = Store::open(&p, opt).expect("open 3");
            assert_eq!(m.options().interval_snapshots, 3);

            // Initialized with record
            let mut tx = m.writing().unwrap();
            tx.add(DeviceChange::Record {
                device: id.clone(),
                record: Some(b"f1".to_vec()),
            })
            .unwrap();
            tx.validate("alice".to_owned(), "c1".to_owned(), Timestamp(1))
                .unwrap();

            // Commit 2 (config version 1) -> tag 1 (first snapshot)
            let mut a1 = nos_data::tree::DataTree::new(Arc::clone(&ctx));
            a1.define_text(&route, "1").unwrap();
            let d1 = nos_data::diff::diff(&nos_data::tree::DataTree::new(Arc::clone(&ctx)), &a1)
                .unwrap();
            let mut tx = m.writing().unwrap();
            tx.add(DeviceChange::Config {
                device: id.clone(),
                base: None,
                difference: d1,
            })
            .unwrap();
            tx.validate("alice".to_owned(), "c2".to_owned(), Timestamp(2))
                .unwrap();

            // Commit 3 (config version 2) -> tag 0 (delta 1)
            let mut a2 = a1.clone();
            a2.define_text(&route, "2").unwrap();
            let d2 = nos_data::diff::diff(&a1, &a2).unwrap();
            let mut tx = m.writing().unwrap();
            tx.add(DeviceChange::Config {
                device: id.clone(),
                base: Some(CommitNumber(2)),
                difference: d2,
            })
            .unwrap();
            tx.validate("alice".to_owned(), "c3".to_owned(), Timestamp(3))
                .unwrap();

            // Commit 4 (config version 3) -> tag 0 (delta 2)
            let mut a3 = a2.clone();
            a3.define_text(&route, "3").unwrap();
            let d3 = nos_data::diff::diff(&a2, &a3).unwrap();
            let mut tx = m.writing().unwrap();
            tx.add(DeviceChange::Config {
                device: id.clone(),
                base: Some(CommitNumber(3)),
                difference: d3,
            })
            .unwrap();
            tx.validate("alice".to_owned(), "c4".to_owned(), Timestamp(4))
                .unwrap();

            // Commit 5 (config version 4) -> tag 1 (snapshot, interval 3 reached!)
            let mut a4 = a3.clone();
            a4.define_text(&route, "4").unwrap();
            let d4 = nos_data::diff::diff(&a3, &a4).unwrap();
            let mut tx = m.writing().unwrap();
            tx.add(DeviceChange::Config {
                device: id.clone(),
                base: Some(CommitNumber(4)),
                difference: d4,
            })
            .unwrap();
            tx.validate("alice".to_owned(), "c5".to_owned(), Timestamp(5))
                .unwrap();
        }

        // 2. Reopening with a different interval (e.g. 10)
        {
            let opt_other = StoreOptions {
                interval_snapshots: 10,
                cache_bytes: 1024 * 1024,
            };
            let m = Store::open(&p, opt_other).expect("reopen with opt 10");
            // The recorded value (3) prevails
            assert_eq!(m.options().interval_snapshots, 3);

            // No corruption error, the reconstruction succeeds because it uses the recorded interval 3
            m.rebuild_from_log(&ctx).expect("reconstruction ok");

            // Check that the tags are unchanged
            let rx = m.db.begin_read().unwrap();
            let tbl = rx.open_table(TABLE_VERSIONS).unwrap();
            assert_eq!(
                tbl.get((id.as_str(), 1)).unwrap().unwrap().value(),
                &[3u8][..]
            ); // Record alone
            assert_eq!(tbl.get((id.as_str(), 2)).unwrap().unwrap().value()[0], 1u8); // Snapshot 1
            assert_eq!(
                tbl.get((id.as_str(), 3)).unwrap().unwrap().value(),
                &[0u8][..]
            ); // Delta 1
            assert_eq!(
                tbl.get((id.as_str(), 4)).unwrap().unwrap().value(),
                &[0u8][..]
            ); // Delta 2
            assert_eq!(tbl.get((id.as_str(), 5)).unwrap().unwrap().value()[0], 1u8); // Snapshot 2 (every 3)
        }

        let _ = std::fs::remove_file(&p);
    }

    // exigence: BRIEF-TECH-8
    #[test]
    fn test_meta_interval_snapshots_corrupted() {
        let dir = std::env::temp_dir();
        let p = dir.join(format!(
            "test_meta_ii_corrompu_{}_{}.nos",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_file(&p);

        {
            let db = redb::Database::create(&p).unwrap();
            let tx = db.begin_write().unwrap();
            {
                let mut meta = tx.open_table(TABLE_META).unwrap();
                meta.insert("version_format", &VERSION_FORMAT.to_le_bytes()[..])
                    .unwrap();
                // 5 bytes instead of 8
                meta.insert("intervalle_instantanes", &[1u8, 2, 3, 4, 5][..])
                    .unwrap();
            }
            tx.commit().unwrap();
        }

        let err = Store::open(&p, StoreOptions::default()).unwrap_err();
        match err {
            StorageError::Corrupted { table, key, .. } => {
                assert_eq!(table, "meta");
                assert_eq!(key, "intervalle_instantanes");
            }
            other => panic!("expected Corrupted meta intervalle_instantanes, received: {other:?}"),
        }
        let _ = std::fs::remove_file(&p);
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn test_error_real_io_during_validate_sets_reopen() {
        #[derive(Debug)]
        struct BackendFailureIo {
            inner: redb::backends::InMemoryBackend,
            failure: Arc<AtomicBool>,
        }

        impl redb::StorageBackend for BackendFailureIo {
            fn len(&self) -> Result<u64, std::io::Error> {
                self.inner.len()
            }
            fn read(&self, offset: u64, out: &mut [u8]) -> Result<(), std::io::Error> {
                self.inner.read(offset, out)
            }
            fn set_len(&self, len: u64) -> Result<(), std::io::Error> {
                if self.failure.load(Ordering::SeqCst) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "simulated I/O failure on set_len",
                    ));
                }
                self.inner.set_len(len)
            }
            fn sync_data(&self) -> Result<(), std::io::Error> {
                if self.failure.load(Ordering::SeqCst) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "simulated I/O failure on sync_data",
                    ));
                }
                self.inner.sync_data()
            }
            fn write(&self, offset: u64, data: &[u8]) -> Result<(), std::io::Error> {
                if self.failure.load(Ordering::SeqCst) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "simulated I/O failure on write",
                    ));
                }
                self.inner.write(offset, data)
            }
        }

        let failure = Arc::new(AtomicBool::new(false));
        let backend = BackendFailureIo {
            inner: redb::backends::InMemoryBackend::new(),
            failure: Arc::clone(&failure),
        };

        let opt = StoreOptions::default();
        let db = redb::Builder::new()
            .set_cache_size(opt.cache_bytes)
            .create_with_backend(backend)
            .expect("create db");
        initialize_base(&db, opt.interval_snapshots).expect("init");

        let m = Store {
            db: Arc::new(db),
            options: opt,
            lock: Arc::new(WriterLock::new()),
            audit_lock: Mutex::new(()),
            to_reopen: Arc::new(AtomicBool::new(false)),
            gateway: Mutex::new(None),
            read_only: AtomicBool::new(false),
        };

        let id = DeviceId::new("r1").unwrap();
        let mut tx = m.writing().expect("tx");
        tx.add(DeviceChange::Record {
            device: id,
            record: Some(b"f1".to_vec()),
        })
        .expect("add");

        // Triggers a real I/O failure at the backend level
        failure.store(true, Ordering::SeqCst);

        // Validation fails following the storage I/O error
        let err_validate = tx.validate("alice".to_owned(), "c1".to_owned(), Timestamp(1));
        assert!(err_validate.is_err());

        // The store is now marked as needing reopening
        assert!(m.to_reopen.load(Ordering::SeqCst));

        // Any new write attempt is refused with "needs reopening"
        let err_write = m.writing().unwrap_err();
        match err_write {
            StorageError::Engine { message } => {
                assert!(message.contains("to reopen"));
            }
            other => panic!("expected ErreurStockage::Moteur (to reopen), received: {other:?}"),
        }
    }

    // exigence: BRIEF-TECH-7
    #[test]
    fn test_access_transaction_read_on_snapshot() {
        let m = Store::in_memory().expect("store");
        let view = m.reading().expect("reading");
        let rx = view.transaction_read();
        let table = rx.open_table(TABLE_META);
        assert!(table.is_ok());
    }

    #[test]
    fn annex_key_bound_and_replacement_in_transaction() {
        let key = "k".repeat(ANNEX_KEY_MAX_LENGTH);
        assert!(validate_annex_key(&key).is_ok());
        assert!(validate_annex_key(&(key.clone() + "x")).is_err());

        let store = Store::in_memory().expect("store");
        let mut tx = store.writing().expect("transaction");
        tx.add(DeviceChange::Annex {
            key: "same".to_owned(),
            bytes: Some(Vec::new()),
        })
        .expect("empty annex");
        tx.add(DeviceChange::Annex {
            key: "same".to_owned(),
            bytes: Some(vec![7; 1_048_576]),
        })
        .expect("large replacement");
        tx.validate("alice".to_owned(), "annex".to_owned(), Timestamp(1))
            .expect("commit");
        assert_eq!(
            store.read_annex("same").expect("reading"),
            Some(vec![7; 1_048_576])
        );
    }

    // exigence: BRIEF-TECH-8
    #[test]
    fn measure_annexes_on_real_disk() {
        use std::io::Write;
        use std::time::Instant;

        let folder = Path::new("../../target/wp325-mesures-annexes");
        std::fs::create_dir_all(folder).expect("create the measurement folder");
        let path = folder.join(format!("annexes-{}.nos", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let store = Store::open(&path, StoreOptions::default()).expect("on-disk store");

        let mut change = Vec::with_capacity(10_000);
        for index in 0..10_000_u32 {
            let mut bytes = vec![0_u8; 200];
            let mut state = index.wrapping_add(0x9e37_79b9);
            for byte in &mut bytes {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                *byte = state as u8;
            }
            change.push(DeviceChange::Annex {
                key: format!("service/{index:05}"),
                bytes: Some(bytes),
            });
        }
        let log_number = store
            .validate_commit(NewCommit {
                author: "measure".to_owned(),
                message: "10,000 annexes of 200 bytes".to_owned(),
                timestamp: Timestamp(1),
                changes: change,
            })
            .expect("measurement annex commit");
        let log_length = {
            let reading = store.db.begin_read().expect("reading the log");
            let log = reading.open_table(LOG_TABLE).expect("log table");
            log.get(log_number.0)
                .expect("log entry")
                .expect("entry present")
                .value()
                .len()
        };
        assert_eq!(store.annex_keys("").expect("measured keys").len(), 10_000);

        let mut durations_without = Vec::new();
        let mut durations_with = Vec::new();
        for repetition in 0..2_u64 {
            let transaction = store.writing().expect("transaction without annex");
            let start = Instant::now();
            transaction
                .validate(
                    "measure".to_owned(),
                    format!("commit without annex {repetition}"),
                    Timestamp(2 + repetition * 2),
                )
                .expect("commit without annex");
            durations_without.push(start.elapsed().as_nanos());

            let mut transaction = store.writing().expect("transaction with annex");
            transaction
                .add(DeviceChange::Annex {
                    key: format!("measure/{repetition}"),
                    bytes: Some(
                        (0..200)
                            .map(|v| (v * 37 + repetition as usize) as u8)
                            .collect(),
                    ),
                })
                .expect("measurement annex addition");
            let start = Instant::now();
            transaction
                .validate(
                    "measure".to_owned(),
                    format!("commit with annex {repetition}"),
                    Timestamp(3 + repetition * 2),
                )
                .expect("commit with annex");
            durations_with.push(start.elapsed().as_nanos());
        }

        let mut output = std::fs::File::create("../../target/wp325-mesures-annexes.txt")
            .expect("measurement file");
        writeln!(output, "journal_10k_annexes_octets={log_length}").expect("write log measurement");
        writeln!(output, "commit_sans_annexe_ns={durations_without:?}")
            .expect("write measurements without annex");
        writeln!(output, "commit_avec_annexe_ns={durations_with:?}")
            .expect("write measurements with annex");
        assert_eq!(durations_without.len(), 2);
        assert_eq!(durations_with.len(), 2);
        drop(store);
        let _ = std::fs::remove_file(path);
    }

    #[derive(Debug)]
    struct GatewayCounter {
        calls: std::sync::atomic::AtomicUsize,
    }

    impl GatewayWrite for GatewayCounter {
        fn propose(&self, _write: ReplicatedWrite) -> Result<CommitNumber, StorageError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Err(StorageError::Engine {
                message: "gateway must not be called again during application".to_owned(),
            })
        }
    }

    fn chained_audit_entry(
        index: u64,
        previous_entry: Fingerprint,
        user: &str,
        timestamp: Timestamp,
    ) -> AuditEntry {
        let actor = ActorIdentity::new_value(user, EntryListener::Cli).expect("valid actor");
        let event = AuditEvent::new(timestamp, actor, EventKind::Commit);
        let mut entry = AuditEntry {
            index,
            event,
            fingerprint_previous: previous_entry,
            fingerprint: Fingerprint::ZERO,
        };
        entry.fingerprint = entry
            .fingerprint_expected(&previous_entry)
            .expect("audit hash");
        entry
    }

    // exigence: BRIEF-TECH-8
    #[test]
    fn apply_replicated_entry_ignore_gateway_and_read_only() {
        let store = Store::in_memory().expect("in-memory store");
        let gateway = Arc::new(GatewayCounter {
            calls: std::sync::atomic::AtomicUsize::new(0),
        });
        store
            .attach_replication(Arc::clone(&gateway) as Arc<dyn GatewayWrite>)
            .expect("attach gateway");
        store.define_read_only(true);

        let writing = ReplicatedWrite {
            commit: NewCommit {
                author: "raft".to_owned(),
                message: "c1".to_owned(),
                timestamp: Timestamp(10),
                changes: vec![DeviceChange::Record {
                    device: DeviceId::new("pe1").expect("id"),
                    record: Some(b"ok".to_vec()),
                }],
            },
            auxiliaries: vec![Operation {
                space: "file".to_owned(),
                key: "c1".to_owned(),
                value: Some(vec![7]),
                expected_version: None,
            }],
            audit: vec![chained_audit_entry(
                1,
                Fingerprint::ZERO,
                "alice",
                Timestamp(10),
            )],
        };

        assert_eq!(
            store
                .apply_replicated_entry(CommitNumber(1), &writing)
                .expect("direct application"),
            ApplicationResult::WasApplied
        );
        assert_eq!(gateway.calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            store
                .apply_replicated_entry(CommitNumber(1), &writing)
                .expect("idempotence"),
            ApplicationResult::AlreadyApplicable
        );
        assert!(matches!(
            store.apply_replicated_entry(CommitNumber(0), &writing),
            Err(StorageError::Engine { .. })
        ));
        assert!(matches!(store.writing(), Err(StorageError::ReadOnly)));
        assert_eq!(store.last_commit().expect("last"), Some(CommitNumber(1)));
        assert_eq!(
            store
                .read_auxiliary("file", "c1")
                .expect("auxiliary")
                .map(|v| v.bytes),
            Some(vec![7])
        );
    }

    // exigence: BRIEF-SIG-1
    #[test]
    fn apply_replicated_entry_atomic_audit_and_rollback_conflict() {
        let store = Arc::new(Store::in_memory().expect("store"));
        store
            .validate_commit_with(
                NewCommit {
                    author: "alice".to_owned(),
                    message: "init".to_owned(),
                    timestamp: Timestamp(1),
                    changes: Vec::new(),
                },
                vec![Operation {
                    space: "file".to_owned(),
                    key: "version".to_owned(),
                    value: Some(vec![1]),
                    expected_version: None,
                }],
            )
            .expect("commit 1");

        let e1 = chained_audit_entry(1, Fingerprint::ZERO, "alice", Timestamp(2));
        let conflict = ReplicatedWrite {
            commit: NewCommit {
                author: "alice".to_owned(),
                message: "conflict".to_owned(),
                timestamp: Timestamp(2),
                changes: vec![DeviceChange::Record {
                    device: DeviceId::new("rollback-eq").expect("id"),
                    record: Some(b"non".to_vec()),
                }],
            },
            auxiliaries: vec![Operation {
                space: "file".to_owned(),
                key: "version".to_owned(),
                value: Some(vec![2]),
                expected_version: Some(99),
            }],
            audit: vec![e1.clone()],
        };

        assert!(matches!(
            store.apply_replicated_entry(CommitNumber(2), &conflict),
            Err(StorageError::WithConflict { .. })
        ));
        assert_eq!(store.last_commit().expect("last"), Some(CommitNumber(1)));
        assert!(
            store
                .read_annex(ANNEX_HEADER_KEY)
                .expect("read head")
                .is_none()
        );
        assert!(
            store
                .read_record(&DeviceId::new("rollback-eq").expect("id"))
                .expect("record")
                .is_none()
        );

        let valid = ReplicatedWrite {
            auxiliaries: vec![Operation {
                space: "file".to_owned(),
                key: "version".to_owned(),
                value: Some(vec![2]),
                expected_version: Some(1),
            }],
            ..conflict
        };
        assert_eq!(
            store
                .apply_replicated_entry(CommitNumber(2), &valid)
                .expect("apply with audit"),
            ApplicationResult::WasApplied
        );
        let audit_log =
            crate::audit::AuditLog::open(Arc::clone(&store), crate::audit::ConfigAudit::default())
                .expect("open audit");
        let proof = audit_log.verify_chain(None).expect("valid chain");
        assert_eq!(proof.last_index, 1);
        assert_eq!(proof.fingerprint_head, e1.fingerprint);
        let by_user = audit_log
            .list_entries(&crate::audit::AuditFilter {
                user: Some("alice".to_owned()),
                ..crate::audit::AuditFilter::page(10)
            })
            .expect("list by user");
        assert_eq!(by_user.len(), 1);
        assert_eq!(by_user[0].index, 1);
    }

    #[test]
    fn core25_read_auxiliary_and_list_items_consistent_snapshot()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = Store::in_memory()?;
        store.validate_commit_with(
            NewCommit {
                author: "alice".to_owned(),
                message: "aux1".to_owned(),
                timestamp: Timestamp(1),
                changes: Vec::new(),
            },
            vec![
                Operation {
                    space: "svc".to_owned(),
                    key: "k1".to_owned(),
                    value: Some(b"v1".to_vec()),
                    expected_version: None,
                },
                Operation {
                    space: "svc".to_owned(),
                    key: "k2".to_owned(),
                    value: Some(b"v2".to_vec()),
                    expected_version: None,
                },
            ],
        )?;
        let v = store.read_auxiliary("svc", "k1")?.ok_or("k1 missing")?;
        assert_eq!(v.bytes, b"v1".to_vec());
        assert_eq!(v.version, 1);
        let items = store.list_items("svc", "k", Some(1))?;
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].0, "k1");
        assert_eq!(items[0].1.version, 1);
        Ok(())
    }

    #[test]
    fn core33a_add_config_prioritizes_base_obsolete_over_schema_incompatible()
    -> Result<(), Box<dyn std::error::Error>> {
        use nos_yang::context::{ContextBuilder, FormatSource};

        let yang1 = r#"
module eng-prio-v1 {
  yang-version 1.1;
  namespace "urn:nos:test:engpriov1";
  prefix ep1;
  leaf host { type string; }
}
"#;
        let yang2 = r#"
module eng-prio-v2 {
  yang-version 1.1;
  namespace "urn:nos:test:engpriov2";
  prefix ep2;
  leaf host { type uint32; }
}
"#;
        let s1 = Arc::new(
            ContextBuilder::new()
                .add_module_text(yang1, FormatSource::Yang)?
                .compile()?,
        );
        let s2 = Arc::new(
            ContextBuilder::new()
                .add_module_text(yang2, FormatSource::Yang)?
                .compile()?,
        );
        let store = Store::in_memory()?;
        let r1 = DeviceId::new("r1")?;

        let mut tree1 = DataTree::new(Arc::clone(&s1));
        tree1.define_text(
            &nos_data::path::DataPath::parse("/eng-prio-v1:host")?,
            "pe1",
        )?;
        let d1 = nos_data::diff::diff(&DataTree::new(Arc::clone(&s1)), &tree1)?;
        store.validate_commit(NewCommit {
            author: "alice".to_owned(),
            message: "init".to_owned(),
            timestamp: Timestamp(1),
            changes: vec![
                DeviceChange::Record {
                    device: r1.clone(),
                    record: Some(b"rec".to_vec()),
                },
                DeviceChange::Config {
                    device: r1.clone(),
                    base: None,
                    difference: d1,
                },
            ],
        })?;

        // Both wrong base (Some(99) != Some(1)) and wrong schema (s2 != s1): BaseObsolete wins!
        let stale_err = store.validate_commit(NewCommit {
            author: "alice".to_owned(),
            message: "stale".to_owned(),
            timestamp: Timestamp(2),
            changes: vec![DeviceChange::Config {
                device: r1.clone(),
                base: Some(CommitNumber(99)),
                difference: nos_data::diff::Difference::empty(Arc::clone(&s2)),
            }],
        });
        assert!(matches!(
            stale_err,
            Err(StorageError::BaseObsolete {
                expected_value: Some(CommitNumber(99)),
                present: Some(CommitNumber(1)),
                ..
            })
        ));

        // Matching base (Some(1)) with wrong schema (s2 != s1): SchemaIncompatible!
        let schema_err = store.validate_commit(NewCommit {
            author: "alice".to_owned(),
            message: "wrong schema".to_owned(),
            timestamp: Timestamp(3),
            changes: vec![DeviceChange::Config {
                device: r1,
                base: Some(CommitNumber(1)),
                difference: nos_data::diff::Difference::empty(s2),
            }],
        });
        assert!(matches!(
            schema_err,
            Err(StorageError::SchemaIncompatible { .. })
        ));
        Ok(())
    }
}
