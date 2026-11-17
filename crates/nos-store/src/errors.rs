//! Typed errors of `nos-store` (J1, five J2 variants added by WP202, and in J7 `AuditError` and `GitError` added by WP701).
//!
//! All fallible functions of module M3 return a [`StorageError`]. The messages state
//! which device, which commit and why (brief, « Rust »). An error of `redb` is never
//! converted into `panic!` and no type of `redb` appears here: it becomes
//! [`StorageError::Engine`], [`StorageError::Io`] or [`StorageError::InsufficientSpace`]. A
//! byte read from disk that does not have the expected format becomes [`StorageError::Corrupted`], never
//! a `panic!`.
//!
//! The variants carry public fields so that callers (and tests) can
//! recognize them with `matches!`. The enum is deliberately not `#[non_exhaustive]`: any variant
//! added later (WP202, WP801) is a contract change reviewed by a human. It
//! derives only `Debug`: `DataError` (WP102) is not necessarily comparable.
//!
//! ```
//! use nos_store::errors::StorageError;
//!
//! let e = StorageError::UnknownFormat { found_entry: 7, expected_value: 1 };
//! assert_eq!(
//!     e.to_string(),
//!     "format de stockage inconnu : version 7 trouvée, version 1 attendue"
//! );
//! ```

use std::path::PathBuf;

use nos_data::path::DataPath;
use nos_data::errors::DataError;
use nos_yang::context::SchemaFingerprint;
use thiserror::Error;

use crate::migration::MigrationProblem;
use crate::engine::{Timestamp, DeviceId, CommitNumber};

/// Written `none_one` when there is no version, the number otherwise (helper for formatting messages).
fn version_text(version: &Option<CommitNumber>) -> String {
    match version {
        Some(n) => format!("{n}"),
        None => "aucune".to_owned(),
    }
}

/// Writes the paths separated by a comma (helper for formatting conflict messages).
fn paths_text(paths: &[DataPath]) -> String {
    paths
        .iter()
        .map(|c| c.to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

/// Error of module M3 (`nos-store`).
///
/// Each variant says **which device or which commit**, and **why**.
/// The table gives, for each variant, when it is returned (the WP103
/// contract proposal details it function by function).
///
/// | Variant | Returned when |
/// |---|---|
/// | `Io` | the file does not open, is not created, is not read |
/// | `Engine` | `redb` refuses an operation (lock taken by another process, transaction broken…) |
/// | `Corrupted` | bytes read do not respect the format (checksum, length, index) |
/// | `UnknownFormat` | the file's format version is not `VERSION_FORMAT` |
/// | `BaseObsolete` | the config has changed since the version the commit relies on |
/// | `UnknownDevice` | a config change targets a device with no inventory record |
/// | `UnknownCommit` | a commit number does not exist in the log |
/// | `SchemaIncompatible` | the stored config was written with a different YANG model set |
/// | `SchemaAbsent` | a schema needed to re-read the log is not provided |
/// | `InvalidIdentifier` | a device identifier, an author… does not respect the rules |
/// | `InsufficientSpace` | the disk is full, or an entry exceeds the size allowed by the format |
/// | `Data` | an operation of `nos-data` (applying a diff, decoding) fails |
/// | `VersionConflict` | (J2) a prepared rollback is no longer applicable: a branch it touches has changed since |
/// | `RollbackImpossible` | (J2) an explicitly requested device cannot be brought back to the target version |
/// | `InstantInvalid` | (J2) a time interval is reversed (`since` after `until`) |
/// | `InvalidPath` | (J2) a data path does not respect the schema, or is not normalized |
/// | `UnknownFingerprintFormat` | (J2) a text is not a branch fingerprint (64 hexadecimal digits) |
///
/// ```
/// use nos_store::errors::StorageError;
/// use nos_store::engine::CommitNumber;
///
/// let e = StorageError::UnknownCommit { number_value: CommitNumber(42) };
/// assert_eq!(e.to_string(), "le commit 42 n'existe pas dans le journal");
/// ```
#[derive(Debug, Error)]
pub enum StorageError {
    /// File-system error (open, create, read).
    /// `path` is the path as the caller gave it.
    #[error("erreur d'entrée-sortie sur {} : {message}", .path.display())]
    Io {
        /// File concerned.
        path: PathBuf,
        /// System message, in plain text.
        message: String,
    },

    /// Error of the `redb` engine, translated to text (no type of `redb` leaves the contract).
    #[error("erreur du moteur de stockage : {message}")]
    Engine {
        /// Engine message, in plain text.
        message: String,
    },

    /// Bytes read from disk do not respect the storage format.
    #[error("stockage corrompu (table {table}, clé {key}) : {reason}")]
    Corrupted {
        /// Table name (`log`, `configs`, `records`, `meta`, `versions`).
        table: String,
        /// Record key, in plain text (log index, device identifier…).
        key: String,
        /// What is wrong (wrong checksum, announced
        /// length too large, non-consecutive index…).
        reason: String,
    },

    /// The file's format version is not the one this code knows how to read.
    #[error("format de stockage inconnu : version {found_entry} trouvée, version {expected_value} attendue")]
    UnknownFormat {
        /// Version written in the file.
        found_entry: u16,
        /// Version this code knows how to read (`VERSION_FORMAT`).
        expected_value: u16,
    },

    /// Optimistic concurrency: the device's config is
    /// no longer at the version the commit relied on.
    #[error(
        "équipement {device} : base obsolète (le commit s'appuie sur la version {}, la config est à la version {})",
        version_text(.expected_value),
        version_text(.present)
    )]
    BaseObsolete {
        /// Device concerned.
        device: DeviceId,
        /// Version given by the caller (`None`: it believed there was no config).
        expected_value: Option<CommitNumber>,
        /// Version actually current (`None`: no config).
        present: Option<CommitNumber>,
    },

    /// A config change targets a device that has no inventory record.
    #[error("équipement {device} : inconnu du stockage (aucune fiche d'inventaire)")]
    UnknownDevice {
        /// Device concerned.
        device: DeviceId,
    },

    /// The requested commit number does not exist in the log.
    #[error("le commit {number_value} n'existe pas dans le journal")]
    UnknownCommit {
        /// Requested number.
        number_value: CommitNumber,
    },

    /// The stored config was written with a different YANG model set than the one requested.
    /// The caller converts with `nos_data::validation::revalidate_in`.
    #[error(
        "équipement {device} : schéma incompatible (config enregistrée avec l'empreinte {stored}, schéma demandé {requested})"
    )]
    SchemaIncompatible {
        /// Device concerned.
        device: DeviceId,
        /// Fingerprint of the schema the config was written with.
        stored: SchemaFingerprint,
        /// Fingerprint of the schema the caller provided.
        requested: SchemaFingerprint,
    },

    /// A schema needed to decode a log entry was not provided by the
    /// `SchemasProvider`.
    #[error("schéma absent : aucun contexte YANG disponible pour l'empreinte {fingerprint}")]
    SchemaAbsent {
        /// Requested fingerprint.
        fingerprint: SchemaFingerprint,
    },

    /// An identifier (device, commit author…) does not respect the contract rules.
    #[error("identifiant invalide {value:?} : {reason}")]
    InvalidIdentifier {
        /// Refused value, as received.
        value: String,
        /// Rule not respected.
        reason: String,
    },

    /// The disk is full, or a value to write exceeds the format's maximum size (`u32::MAX` bytes for a record body, a field or a record).
    #[error("espace insuffisant : {message}")]
    InsufficientSpace {
        /// Explanation in plain text.
        message: String,
    },

    /// An operation of `nos-data` (applying a diff, decoding a tree) failed.
    #[error("erreur sur les données : {0}")]
    Data(#[from] DataError),
    /// (J2) A prepared rollback is no longer applicable: since preparation, a
    /// branch that the rollback's diff touches has changed in the device's
    /// config. Writes to other branches do **not** cause this conflict.
    #[error(
        "équipement {device} : conflit de version (le retour a été préparé sur la version {expected_value}, la config est à la version {found_entry}) ; branches modifiées entre-temps : {}",
        paths_text(.branches)
    )]
    VersionConflict {
        /// Device concerned.
        device: DeviceId,
        /// Config version at the time the rollback was prepared.
        expected_value: CommitNumber,
        /// Current config version.
        found_entry: CommitNumber,
        /// Branches touched by the rollback whose content has changed,
        /// sorted (`DataPath` order), without duplicates, never empty.
        branches: Vec<DataPath>,
    },

    /// (J2) A device named explicitly cannot be brought back to the target version (no
    /// config at that version, removed since, or no config today). A device selected by
    /// the scope `All` is never an error: it is listed under the ignored ones.
    #[error("équipement {device} : retour impossible ({reason})")]
    RollbackImpossible {
        /// Device concerned.
        device: DeviceId,
        /// Why, in plain text.
        reason: String,
    },

    /// (J2) Time interval reversed: `since` is strictly after `until`.
    #[error("intervalle de temps invalide : depuis {since} est après jusqu'à {until}")]
    InstantInvalid {
        /// Requested lower bound.
        since: Timestamp,
        /// Requested upper bound.
        until: Timestamp,
    },

    /// (J2) A data path does not resolve in the schema (unknown
    /// name, missing keys, list without predicate…), or, for a
    /// path's history, is not normalized (a step without module).
    #[error("chemin invalide {path} : {reason}")]
    InvalidPath {
        /// Path refused, as received.
        path: DataPath,
        /// Rule not respected.
        reason: String,
    },

    /// (J2) The given text is not a branch fingerprint:
    /// exactly 64 hexadecimal digits are required.
    #[error("empreinte de branche {text:?} invalide : {reason}")]
    UnknownFingerprintFormat {
        /// Text refused, as received.
        text: String,
        /// What is wrong (length, forbidden character).
        reason: String,
    },

    /// The local node is not the leader; the known address is provided if available.
    #[error("écriture refusée : ce nœud n'est pas meneur (meneur connu : {known_leader:?})")]
    LeaderStep {
        /// Address of the leader known locally, if available.
        known_leader: Option<String>,
    },
    /// The majority required for a Raft decision is not reachable before the deadline.
    #[error("quorum Raft perdu : la majorité n'a pas répondu dans le délai prévu")]
    QuorumLost,
    /// The local term is older than the one announced by the peer.
    #[error("mandat Raft obsolète : mandat local {local_term}, mandat du pair {paired_term}")]
    ObsoleteTerm {
        /// Term kept locally.
        local_term: u64,
        /// Term announced by the peer.
        paired_term: u64,
    },
    /// A received snapshot does not match the expected daily stream.
    #[error("instantané Raft invalide : {reason}")]
    SnapshotInvalid {
        /// Check that failed.
        reason: String,
    },
    /// A peer was refused before its admission to the cluster.
    #[error("pair {pair} refusé : {reason}")]
    PairRefused {
        /// Address or name of the refused peer.
        pair: String,
        /// Reason for refusal, without secret data.
        reason: String,
    },
    /// The peers share no supported protocol version.
    #[error("versions de protocole incompatibles : locale {local}, distante {remote}")]
    ProtocolVersion {
        /// Maximum local version announced.
        local: u16,
        /// Maximum version announced by the peer.
        remote: u16,
    },
    /// A cluster creation was requested while a log already exists.
    #[error("une grappe existe déjà dans le journal Raft local")]
    ExistingCluster,
    /// A start was requested without a log nor a leader invitation.
    #[error("aucune grappe Raft connue pour ce nœud")]
    UnknownCluster,
    /// The requested node identifier is not among the known members.
    #[error("nœud Raft inconnu : {id}")]
    NodeUnknown {
        /// Identifier not among the known members.
        id: u64,
    },
    /// The membership operation does not respect quorum or state rules.
    #[error("adhésion à la grappe refusée : {reason}")]
    JoinRefused {
        /// Admission rule not satisfied.
        reason: String,
    },
    /// A write was refused during administered read-only mode.
    #[error("écriture refusée : le magasin est en lecture seule")]
    ReadOnly,
    /// The current auxiliary version does not match the expected version.
    #[error(
        "conflit auxiliaire dans {space}/{key} : version attendue {expected_value:?}, trouvée {found_entry:?}"
    )]
    WithConflict {
        /// Key space concerned.
        space: String,
        /// Key whose version differs.
        key: String,
        /// Version requested by the caller.
        expected_value: Option<u64>,
        /// Version present at the time of comparison.
        found_entry: Option<u64>,
    },
    /// The new schema does not allow the migration of all targeted configurations.
    #[error("migration de schéma incompatible : {problems:?}")]
    MigrationIncompatible {
        /// Conversion problems that block startup.
        problems: Vec<MigrationProblem>,
    },
    /// A migration in progress was interrupted by a storage failure.
    #[error("migration interrompue pendant l'application d'un lot")]
    MigrationInterrupted,
    /// A second migration was started while another is active.
    #[error("une migration est déjà en cours")]
    MigrationInProgress,
    /// No persistent migration state was found.
    #[error("aucune migration persistante n'est connue")]
    MigrationUnknown,
}

/// Audit log error (J7, contract WP701 §2.7; body: WP711).
///
/// No message contains an unmasked audited value.
/// It derives only `Debug` (it may carry a [`StorageError`]).
///
/// | Variant | Returned when |
/// |---|---|
/// | `Opening` | the store refuses reading the head at opening |
/// | `InvalidFormat` | head unreadable, identity or event malformed, event too large, batch too large |
/// | `LimitExceeded` | total encoded size of the batch greater than the cap, checked before writing |
/// | `EmptyBatch` | `validate_commit_audited` receives zero events |
/// | `Write` | writing the audit commit fails (cause other than space) |
/// | `FullDisk` | disk full, or audit quota exceeded (nothing is written) |
/// | `Locked` | a store write is already open in this thread |
/// | `Read` | a store read fails |
/// | `InvalidFilter` | inconsistent filter (`since` after `until`, limit 0 or too large) |
/// | `AlteredChain` | a fingerprint, an index or the head does not match |
/// | `AbsentEntry` | the requested entry does not exist |
/// | `Encoding` | an entry cannot be encoded (size out of bounds) |
/// | `Storage` | the audited commit is refused by the store (`BaseObsolete`…) |
///
/// ```
/// use nos_store::errors::AuditError;
///
/// let e = AuditError::AlteredChain { index: 7, reason: "empreinte différente".to_owned() };
/// assert_eq!(e.to_string(), "chaîne d'audit altérée à l'entrée 7");
/// ```
#[derive(Error)]
pub enum AuditError {
    /// The log cannot be opened.
    #[error("ouverture du journal d'audit impossible")]
    Opening {
        /// Explanation in plain text.
        message: String,
    },
    /// Malformed data (head, identity, event, batch).
    #[error("audit : format invalide")]
    InvalidFormat {
        /// Rule not respected.
        reason: String,
    },
    /// Write refused by the store (other than lack of space).
    #[error("écriture de l'audit impossible")]
    Write {
        /// Explanation in plain text.
        message: String,
    },
    /// Disk full or audit quota exceeded; nothing is written.
    #[error("audit : place insuffisante")]
    FullDisk {
        /// Explanation in plain text.
        message: String,
    },
    /// A store write is already open in this thread.
    #[error("audit : écriture déjà ouverte dans ce fil")]
    Locked,
    /// Read refused by the store.
    #[error("lecture de l'audit impossible")]
    Read {
        /// Explanation in plain text.
        message: String,
    },
    /// Inconsistent filter.
    #[error("filtre d'audit invalide")]
    InvalidFilter {
        /// Rule not respected.
        reason: String,
    },
    /// The chain is broken; `index` is the first compromised entry.
    #[error("chaîne d'audit altérée à l'entrée {index}")]
    AlteredChain {
        /// First compromised entry.
        index: u64,
        /// What does not match.
        reason: String,
    },
    /// The entry does not exist (or has been purged).
    #[error("entrée d'audit {index} absente")]
    AbsentEntry {
        /// Requested index.
        index: u64,
    },
    /// Encoding impossible.
    #[error("encodage de l'entrée d'audit impossible")]
    Encoding {
        /// Explanation in plain text.
        reason: String,
    },
    /// An encoded size limit is exceeded; the size is checked before allocation/writing.
    #[error("limite d'audit dépassée pour {field} (maximum {maximum} octets)")]
    LimitExceeded {
        /// Data concerned, without including its content.
        field: String,
        /// Contractual limit in bytes.
        maximum: usize,
    },
    /// An atomic commit must contain at least one audit event.
    #[error("commit audité refusé : aucun événement d'audit")]
    EmptyBatch,
    /// The audited commit is refused by the store; nothing is written.
    #[error("commit audité refusé")]
    Storage(StorageError),
}

impl std::fmt::Debug for AuditError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AuditError::Opening { .. } => f.write_str("Ouverture { details: [EXPURGES] }"),
            AuditError::InvalidFormat { .. } => {
                f.write_str("FormatInvalide { details: [EXPURGES] }")
            }
            AuditError::Write { .. } => f.write_str("Ecriture { details: [EXPURGES] }"),
            AuditError::FullDisk { .. } => f.write_str("DisquePlein { details: [EXPURGES] }"),
            AuditError::Locked => f.write_str("Verrouille"),
            AuditError::Read { .. } => f.write_str("Lecture { details: [EXPURGES] }"),
            AuditError::InvalidFilter { .. } => {
                f.write_str("FiltreInvalide { details: [EXPURGES] }")
            }
            AuditError::AlteredChain { index, .. } => f
                .debug_struct("ChaineAlteree")
                .field("index", index)
                .finish(),
            AuditError::AbsentEntry { index } => f
                .debug_struct("EntreeAbsente")
                .field("index", index)
                .finish(),
            AuditError::Encoding { .. } => f.write_str("Encodage { details: [EXPURGES] }"),
            AuditError::LimitExceeded { field, maximum } => f
                .debug_struct("LimiteDepassee")
                .field("champ", field)
                .field("maximum_octets", maximum)
                .finish(),
            AuditError::EmptyBatch => f.write_str("LotVide"),
            AuditError::Storage(_) => f.write_str("Stockage { details: [EXPURGES] }"),
        }
    }
}

/// Git export error (J7, contract WP701 §3.4; body: WP719).
///
/// No message contains a configuration value.
///
/// ```
/// use std::path::PathBuf;
/// use nos_store::errors::GitError;
///
/// let e = GitError::Locked { path: PathBuf::from("depot/.git/index.lock") };
/// assert_eq!(e.to_string(), "dépôt Git verrouillé");
/// ```
#[derive(Clone, PartialEq, Eq, Error)]
pub enum GitError {
    /// The directory is not a usable Git repository.
    #[error("dépôt Git invalide")]
    InvalidRepository {
        /// Repository directory.
        path: PathBuf,
        /// Explanation in plain text.
        reason: String,
    },
    /// The export branch does not exist in a non-empty repository.
    #[error("branche Git absente")]
    AbsentBranch {
        /// Branch name.
        branch: String,
    },
    /// Repository error (objects, references).
    #[error("opération du dépôt Git impossible")]
    Repository {
        /// Explanation in plain text.
        message: String,
    },
    /// The branch head is not the last commit written by the export.
    #[error("conflit sur la branche d'export")]
    Conflict {
        /// Branch name.
        branch: String,
    },
    /// Writing an object or a reference is impossible.
    #[error("écriture Git impossible")]
    Write {
        /// Explanation in plain text.
        message: String,
    },
    /// A sensitive value is not masked after masking; nothing is written.
    #[error("secret détecté : export refusé")]
    SecretDetected {
        /// Related file concerned (never the value).
        file: String,
    },
    /// Repository read impossible.
    #[error("lecture Git impossible")]
    Read {
        /// Explanation in plain text.
        message: String,
    },
    /// Impossible file name (empty component, `.`, `..`, too long, outside the tree).
    #[error("chemin invalide")]
    InvalidPath {
        /// Path refused.
        path: String,
        /// Rule not respected.
        reason: String,
    },
    /// XML encoding impossible.
    #[error("encodage Git impossible")]
    Encoding {
        /// Related file concerned.
        file: String,
        /// Explanation in plain text.
        reason: String,
    },
    /// A Git lock (`index.lock`, reference lock) is present; nothing is written.
    #[error("dépôt Git verrouillé")]
    Locked {
        /// Lock file found.
        path: PathBuf,
    },
    /// The export queue is stopped.
    #[error("file d'export Git arrêtée")]
    QueueStopped,
    /// The snapshot source (store) failed.
    #[error("source des instantanés : {message}")]
    Source {
        /// Explanation in plain text.
        message: String,
    },
    /// A size or count limit was exceeded before allocation or decoding.
    #[error("limite Git dépassée pour {field} (maximum {maximum})")]
    LimitExceeded {
        /// Data concerned, without including its content.
        field: String,
        /// Contractual limit.
        maximum: usize,
    },
}

impl std::fmt::Debug for GitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GitError::InvalidRepository { .. } => f.write_str("DepotInvalide { details: [EXPURGES] }"),
            GitError::AbsentBranch { .. } => {
                f.write_str("BrancheAbsente { details: [EXPURGES] }")
            }
            GitError::Repository { .. } => f.write_str("Depot { details: [EXPURGES] }"),
            GitError::Conflict { .. } => f.write_str("Conflit { details: [EXPURGES] }"),
            GitError::Write { .. } => f.write_str("Ecriture { details: [EXPURGES] }"),
            GitError::SecretDetected { .. } => f.write_str("SecretDetecte { details: [EXPURGES] }"),
            GitError::Read { .. } => f.write_str("Lecture { details: [EXPURGES] }"),
            GitError::InvalidPath { .. } => {
                f.write_str("CheminInvalide { details: [EXPURGES] }")
            }
            GitError::Encoding { .. } => f.write_str("Encodage { details: [EXPURGES] }"),
            GitError::Locked { .. } => f.write_str("Verrouille { details: [EXPURGES] }"),
            GitError::QueueStopped => f.write_str("FileArretee"),
            GitError::Source { .. } => f.write_str("Source { details: [EXPURGES] }"),
            GitError::LimitExceeded { field, maximum } => f
                .debug_struct("LimiteDepassee")
                .field("champ", field)
                .field("maximum", maximum)
                .finish(),
        }
    }
}
