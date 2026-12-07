//! Export of the configuration to Git (J7; contract WP701 §3, body WP719).
//!
//! Each store commit gives **at most one** Git commit on a
//! dedicated branch of a **local** repository (`BRIEF-SIG-3`). The export is
//! **asynchronous**: the store commit never waits for Git ([`GitFileExport`]).
//!
//! # Layout
//!
//! - `devices/<name>.xml`: device config, canonical XML (`encoder_xml`, envelope
//!   `<config>`, 2-space indentation, `\n` final);
//! - `services/<type>/<id>.xml`: data of a service instance; `<type>` and `<id>` go
//!   through [`encode_component`];
//! - `.nos-export`: canonical UTF-8 file `version=1\ncommit=<u64>\n`, included in each
//!   commit that changes the export. It is a verifiable index;
//!   the truth is the `nos-commit:` line of the last Git commit.
//!
//! # Guarantees
//!
//! - no network: no `remote`, nor `push` nor `fetch`, no `git` process (crate `gix`);
//! - additive history: never a rewrite; a rollback is a new commit;
//! - no secret: masking then check ([`DisposeFiles::prepare`],
//!   [`GitError::SecretDetected`]);
//! - determinism: same [`ConfigTree`] → same bytes and same Git objects.
//!
//! ```
//! use nos_store::git_export::{device_file_path, encode_component};
//! use nos_store::engine::DeviceId;
//!
//! # fn example() -> Result<(), nos_store::errors::StorageError> {
//! assert_eq!(device_file_path(&DeviceId::new("pe1")?), "equipements/pe1.xml");
//! assert_eq!(encode_component("a/b c"), "a%2Fb%20c");
//! # Ok(()) }
//! ```

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use nos_data::tree::DataTree;

use crate::audit::{ActorIdentity, MaskingRules};
use crate::engine::{CommitNumber, DeviceId, Timestamp};
use crate::errors::GitError;

fn git_error(message: impl std::fmt::Display) -> GitError {
    GitError::Repository {
        message: format!("local operation failed: {message}"),
    }
}

fn invalid_path(path: &str, reason: &str) -> GitError {
    GitError::InvalidPath {
        path: path.to_owned(),
        reason: reason.to_owned(),
    }
}

fn limit_error(field: &str, maximum: usize) -> GitError {
    GitError::LimitExceeded {
        field: field.to_owned(),
        maximum,
    }
}

fn sensitive_path(path: &nos_data::path::DataPath, rules: &MaskingRules) -> bool {
    if rules.is_sensitive(&path.to_string()) {
        return true;
    }
    // Infrastructure keys are often named in French in YANG models.
    // Comparing whole words avoids wrongly classifying "client" as a key.
    path.steps().iter().any(|step| {
        step.name
            .split(|character: char| !character.is_alphanumeric())
            .any(|word| matches!(word.to_lowercase().as_str(), "cle" | "clé" | "clef"))
    })
}

fn xml_tree(tree: &DataTree, masked: &MaskingRules, path: &str) -> Result<Vec<u8>, GitError> {
    use nos_data::codec_xml::{EncodingOptions, Envelope, encoder_xml};
    let mut copy = tree.clone();
    let sensitive: Vec<_> = copy
        .browse()
        .filter_map(|(p, n)| (n.value().is_some() && sensitive_path(&p, masked)).then_some(p))
        .collect();
    for p in sensitive {
        copy.define_text(&p, "***")
            .map_err(|_| GitError::SecretDetected {
                file: path.to_owned(),
            })?;
    }
    let mut xml = encoder_xml(
        &copy,
        &EncodingOptions {
            indentation: Some(2),
            envelope: Some(Envelope::Config),
            mark_defaults: false,
        },
    );
    xml.push('\n');
    let bytes = xml.into_bytes();
    if bytes.len() > EXPORT_FILE_MAX_BYTES {
        return Err(limit_error("file", EXPORT_FILE_MAX_BYTES));
    }
    Ok(bytes)
}

fn xml_bound_size(tree: &DataTree) -> Result<usize, GitError> {
    // Conservative estimate made before allocating the XML string.
    let mut size = 64usize;
    for (_, n) in tree.browse() {
        let name = n.name().len();
        let base = name
            .checked_mul(2)
            .and_then(|x| x.checked_add(8))
            .ok_or_else(|| limit_error("file", EXPORT_FILE_MAX_BYTES))?;
        size = size
            .checked_add(base)
            .ok_or_else(|| limit_error("file", EXPORT_FILE_MAX_BYTES))?;
        if let Some(value) = n.value() {
            use nos_data::value::DataValue;
            let val = match value {
                DataValue::Chain(text) | DataValue::Enumeration(text) => text
                    .bytes()
                    .try_fold(0usize, |accent, b| {
                        accent.checked_add(if matches!(b, b'&' | b'<' | b'>' | b'\r') {
                            5
                        } else {
                            1
                        })
                    })
                    .ok_or_else(|| limit_error("file", EXPORT_FILE_MAX_BYTES))?,
                DataValue::Binary(bytes) => bytes
                    .len()
                    .checked_add(2)
                    .and_then(|n| n.checked_div(3))
                    .and_then(|n| n.checked_mul(4))
                    .ok_or_else(|| limit_error("file", EXPORT_FILE_MAX_BYTES))?,
                DataValue::Bits(bits) => bits
                    .iter()
                    .try_fold(bits.len().saturating_sub(1), |accent, s| {
                        accent.checked_add(s.len())
                    })
                    .ok_or_else(|| limit_error("file", EXPORT_FILE_MAX_BYTES))?,
                _ => 128,
            };
            size = size
                .checked_add(val)
                .ok_or_else(|| limit_error("file", EXPORT_FILE_MAX_BYTES))?;
        }
        if size > EXPORT_FILE_MAX_BYTES {
            return Err(limit_error("file", EXPORT_FILE_MAX_BYTES));
        }
    }
    Ok(size)
}

/// Folder of device files.
pub const DEVICES_FOLDER: &str = "equipements";

/// Folder of service files.
pub const SERVICES_FOLDER: &str = "services";

/// Index file of the last export.
pub const METADATA_FILE: &str = ".nos-export";

/// Default export branch.
pub const BRANCH_DEFAULT: &str = "nos-config";

/// Prefix of the message line that carries the store commit number.
pub const LINE_COMMIT: &str = "nos-commit: ";

/// Prefix of the line that carries the transaction identifier.
pub const LINE_TRANSACTION: &str = "nos-transaction: ";

/// Prefix of the line that carries the trace identifier.
pub const LINE_TRACE: &str = "nos-trace: ";

fn sanitize_user_message(message: &str) -> String {
    if !message.lines().any(|line| {
        let trimmed = line.trim_start();
        trimmed.starts_with("nos-commit:")
            || trimmed.starts_with("nos-transaction:")
            || trimmed.starts_with("nos-trace:")
    }) {
        return message.to_owned();
    }
    let mut sanitized = String::with_capacity(message.len().saturating_add(8));
    for (idx, line) in message.split('\n').enumerate() {
        if idx > 0 {
            sanitized.push('\n');
        }
        let trimmed = line.trim_start();
        if trimmed.starts_with("nos-commit:")
            || trimmed.starts_with("nos-transaction:")
            || trimmed.starts_with("nos-trace:")
        {
            sanitized.push('>');
            sanitized.push(' ');
        }
        sanitized.push_str(line);
    }
    sanitized
}

fn sanitize_trailer_token(value: &str) -> String {
    value.chars().filter(|c| !c.is_control()).collect()
}

fn extract_number(message: &[u8]) -> Result<Option<CommitNumber>, GitError> {
    let text = std::str::from_utf8(message).map_err(|_| GitError::Read {
        message: "commit message not UTF-8".to_owned(),
    })?;
    for line in text.lines().rev() {
        if let Some(value) = line.strip_prefix(LINE_COMMIT) {
            return value
                .parse::<u64>()
                .map(CommitNumber)
                .map(Some)
                .map_err(|_| GitError::Read {
                    message: "invalid nos-commit number".to_owned(),
                });
        }
    }
    Ok(None)
}

fn read_internal_branch(export: &ExportGit, branch: &str) -> Result<DisposeFiles, GitError> {
    let repo = gix::open(&export._config.repository).map_err(git_error)?;
    let reference = format!("refs/heads/{branch}");
    let Some(mut r) = repo
        .try_find_reference(reference.as_str())
        .map_err(git_error)?
    else {
        return Err(GitError::AbsentBranch {
            branch: branch.to_owned(),
        });
    };
    let commit = r.peel_to_commit().map_err(git_error)?;
    let tree = commit.tree().map_err(git_error)?;
    let mut output = DisposeFiles::default();
    let mut total = 0usize;
    let mut stack = vec![(tree, String::new())];
    while let Some((tree, path_prefix)) = stack.pop() {
        for entry in tree.decode().map_err(git_error)?.entries.iter() {
            let name = std::str::from_utf8(entry.filename).map_err(|_| GitError::Read {
                message: "Git file name not UTF-8".to_owned(),
            })?;
            let path = if path_prefix.is_empty() {
                name.to_owned()
            } else {
                format!("{path_prefix}/{name}")
            };
            if entry.mode.kind() == gix::objs::tree::EntryKind::Tree {
                stack.push((
                    repo.find_object(entry.oid.to_owned())
                        .map_err(git_error)?
                        .try_into_tree()
                        .map_err(git_error)?,
                    path,
                ));
                continue;
            }
            if path == METADATA_FILE {
                let blob = repo
                    .find_object(entry.oid.to_owned())
                    .map_err(git_error)?
                    .try_into_blob()
                    .map_err(git_error)?;
                let content = std::str::from_utf8(blob.data.as_ref())
                    .map_err(|_| invalid_path(&path, "metadata not UTF-8"))?;
                let canonical_form = content
                    .strip_prefix("version=1\n")
                    .and_then(|s| s.strip_prefix("commit="))
                    .and_then(|s| s.strip_suffix('\n'))
                    .and_then(|s| s.parse::<u64>().ok())
                    .map(|n| format!("version=1\ncommit={n}\n"));
                if canonical_form.as_deref() != Some(content) {
                    return Err(invalid_path(&path, "invalid .nos-export format"));
                }
                continue;
            }
            let components: Vec<_> = path.split('/').collect();
            let valid_config = (components.len() == 2
                && components[0] == "equipements"
                && components[1].ends_with(".xml")
                && components[1].len() > 4)
                || (components.len() == 3
                    && components[0] == "services"
                    && !components[1].is_empty()
                    && components[2].ends_with(".xml")
                    && components[2].len() > 4);
            if !valid_config {
                return Err(invalid_path(&path, "file outside the allowed tree"));
            }
            if output.files.len() >= BRANCH_FILES_MAX {
                return Err(limit_error("files", BRANCH_FILES_MAX));
            }
            let blob = repo
                .find_object(entry.oid.to_owned())
                .map_err(git_error)?
                .try_into_blob()
                .map_err(git_error)?;
            if blob.data.len() > BRANCH_FILE_MAX_BYTES {
                return Err(limit_error("file", BRANCH_FILE_MAX_BYTES));
            }
            total = total
                .checked_add(blob.data.len())
                .ok_or_else(|| limit_error("total", BRANCH_MAX_BYTES))?;
            if total > BRANCH_MAX_BYTES {
                return Err(limit_error("total", BRANCH_MAX_BYTES));
            }
            output.files.insert(path, blob.data.to_vec());
        }
    }
    Ok(output)
}

/// Paths of the files under `services/` in the tree of `commit`, sorted.
fn service_files(
    repo: &gix::Repository,
    commit: &gix::Commit<'_>,
) -> Result<Vec<String>, GitError> {
    let tree = commit.tree().map_err(git_error)?;
    let mut paths = Vec::new();
    let mut stack = Vec::new();
    for entry in tree.decode().map_err(git_error)?.entries.iter() {
        if entry.filename == SERVICES_FOLDER.as_bytes()
            && entry.mode.kind() == gix::objs::tree::EntryKind::Tree
        {
            let sub = repo
                .find_object(entry.oid.to_owned())
                .map_err(git_error)?
                .try_into_tree()
                .map_err(git_error)?;
            stack.push((sub, SERVICES_FOLDER.to_owned()));
        }
    }
    while let Some((tree, prefix)) = stack.pop() {
        for entry in tree.decode().map_err(git_error)?.entries.iter() {
            let name = std::str::from_utf8(entry.filename).map_err(|_| GitError::Read {
                message: "Git file name not UTF-8".to_owned(),
            })?;
            let path = format!("{prefix}/{name}");
            if entry.mode.kind() == gix::objs::tree::EntryKind::Tree {
                let sub = repo
                    .find_object(entry.oid.to_owned())
                    .map_err(git_error)?
                    .try_into_tree()
                    .map_err(git_error)?;
                stack.push((sub, path));
            } else {
                paths.push(path);
            }
        }
    }
    paths.sort();
    Ok(paths)
}

/// Maximum length of an encoded component (bytes).
pub const COMPONENT_MAX: usize = 255;

/// Maximum number of tracked files per branch read.
pub const BRANCH_FILES_MAX: usize = 20_000;

/// Maximum size of a file read from a branch, checked before allocation.
pub const BRANCH_FILE_MAX_BYTES: usize = 16 * 1024 * 1024;

/// Maximum total size of an imported branch, checked before the full read.
pub const BRANCH_MAX_BYTES: usize = 256 * 1024 * 1024;

/// Maximum number of files accepted in an export preparation.
pub const EXPORT_FILES_MAX: usize = 20_000;

/// Maximum size of a file produced by an export preparation.
pub const EXPORT_FILE_MAX_BYTES: usize = 16 * 1024 * 1024;

/// Maximum total size of an export preparation.
pub const EXPORT_MAX_BYTES: usize = 256 * 1024 * 1024;

/// Encodes a path component: bytes outside `[A-Za-z0-9._-]` written `%XX`
/// (uppercase hexadecimal). Pure. The refusal of `.`, `..`,
/// of empty and of overly long components is done by [`DisposeFiles::prepare`].
///
/// ```
/// assert_eq!(nos_store::git_export::encode_component("l3vpn"), "l3vpn");
/// assert_eq!(nos_store::git_export::encode_component("é"), "%C3%A9");
/// ```
pub fn encode_component(text: &str) -> String {
    let mut output = String::with_capacity(text.len());
    for o in text.bytes() {
        if o.is_ascii_alphanumeric() || o == b'.' || o == b'_' || o == b'-' {
            output.push(char::from(o));
        } else {
            output.push_str(&format!("%{o:02X}"));
        }
    }
    output
}

/// Relative path of a device's file: `devices/<name>.xml`.
///
/// ```
/// # fn example() -> Result<(), nos_store::errors::StorageError> {
/// let id = nos_store::engine::DeviceId::new("r1")?;
/// assert_eq!(nos_store::git_export::device_file_path(&id), "equipements/r1.xml");
/// # Ok(()) }
/// ```
pub fn device_file_path(device: &DeviceId) -> String {
    format!("{DEVICES_FOLDER}/{device}.xml")
}

/// Identifier of a service instance.
///
/// ```
/// use nos_store::git_export::IdService;
/// let s = IdService { type_service: "l3vpn".to_owned(), instance: "v1".to_owned() };
/// assert_eq!(s.file_path(), "services/l3vpn/v1.xml");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IdService {
    /// Type (service point name).
    pub type_service: String,
    /// Key of the instance, as text.
    pub instance: String,
}

impl IdService {
    /// Relative path: `services/<encoded type>/<encoded instance>.xml`.
    pub fn file_path(&self) -> String {
        format!(
            "{SERVICES_FOLDER}/{}/{}.xml",
            encode_component(&self.type_service),
            encode_component(&self.instance)
        )
    }
}

/// Content to export. `None` = removed (the file is deleted).
#[derive(Clone, Default)]
pub struct ConfigTree {
    /// Device configs.
    pub devices: BTreeMap<DeviceId, Option<DataTree>>,
    /// Service instance data.
    pub services: BTreeMap<IdService, Option<DataTree>>,
    /// Every service instance that exists in the store when the snapshot is taken, whether or
    /// not it is part of `services`. When `Some`, [`ExportGit::export`] deletes from the branch
    /// each file under `services/` that belongs to no instance of this set (nor of `services`),
    /// so a deleted service disappears from the next export commit without the source having to
    /// remember what it exported. `None`: no such cleaning, only the explicit `None` entries of
    /// `services` delete files.
    pub services_present: Option<BTreeSet<IdService>>,
}

impl std::fmt::Debug for ConfigTree {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ArbreConfig")
            .field("equipements", &self.devices.len())
            .field("services", &self.services.len())
            .finish()
    }
}

/// What a store commit gives to export.
#[derive(Clone)]
pub struct SnapshotConfig {
    /// Store commit.
    pub commit: CommitNumber,
    /// Commit time (Git commit date).
    pub timestamp: Timestamp,
    /// Transaction identifier, if known.
    pub transaction: Option<String>,
    /// Trace identifier, if known.
    pub trace: Option<String>,
    /// What changed (or everything, for a first export).
    pub tree: ConfigTree,
}

impl std::fmt::Debug for SnapshotConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InstantaneConfig")
            .field("commit", &self.commit)
            .field("horodatage", &self.timestamp)
            .field("transaction_presente", &self.transaction.is_some())
            .field("trace_presente", &self.trace.is_some())
            .field("arbre", &self.tree)
            .finish()
    }
}

/// Exact files to write and to delete (relative paths, sorted).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct DisposeFiles {
    /// Files written: relative path → bytes.
    pub files: BTreeMap<String, Vec<u8>>,
    /// Deleted files.
    pub deleted_items: BTreeSet<String>,
}

impl std::fmt::Debug for DisposeFiles {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DisposeFichiers")
            .field("fichiers", &self.files.len())
            .field("supprimes", &self.deleted_items.len())
            .finish()
    }
}

impl DisposeFiles {
    /// Computes the files: checks the predictable counts and sizes before
    /// serialization or allocation, encodes canonical XML, masks, then
    /// checks that no sensitive leaf kept its value. At most [`EXPORT_FILES_MAX`] files,
    /// [`EXPORT_FILE_MAX_BYTES`] per file and [`EXPORT_MAX_BYTES`] in total. Pure and deterministic.
    ///
    /// # Errors
    ///
    /// `InvalidPath` (empty component, `.`, `..`, more than [`COMPONENT_MAX`] bytes),
    /// `LimitExceeded` (cap by count/file/total before serialization or allocation),
    /// `SecretDetected`, `Encoding`.
    ///
    /// ```no_run
    /// # use nos_store::git_export::*;
    /// # use nos_store::audit::MaskingRules;
    /// # fn example(a: &ConfigTree) -> Result<(), nos_store::errors::GitError> {
    /// let d = DisposeFiles::prepare(a, &MaskingRules::by_default())?;
    /// for path in d.files.keys() { println!("{path}"); }
    /// # Ok(()) }
    /// ```
    pub fn prepare(tree: &ConfigTree, masking: &MaskingRules) -> Result<DisposeFiles, GitError> {
        let paths = tree
            .devices
            .len()
            .checked_add(tree.services.len())
            .ok_or_else(|| limit_error("chemins", EXPORT_FILES_MAX))?;
        if paths > EXPORT_FILES_MAX {
            return Err(limit_error("chemins", EXPORT_FILES_MAX));
        }
        let mut estimated_total = 0usize;
        for (id, config) in &tree.devices {
            let path = device_file_path(id);
            if id.as_str() == "." || id.as_str() == ".." {
                return Err(invalid_path(&path, "reserved device name"));
            }
            if let Some(config) = config {
                estimated_total = estimated_total
                    .checked_add(xml_bound_size(config)?)
                    .ok_or_else(|| limit_error("total", EXPORT_MAX_BYTES))?;
            }
        }
        for (id, config) in &tree.services {
            let path = id.file_path();
            for (piece, name) in [(&id.type_service, "type"), (&id.instance, "instance")] {
                if piece.is_empty()
                    || piece == "."
                    || piece == ".."
                    || encode_component(piece).len() > COMPONENT_MAX
                {
                    return Err(invalid_path(&path, &format!("invalid component of {name}")));
                }
            }
            if let Some(config) = config {
                estimated_total = estimated_total
                    .checked_add(xml_bound_size(config)?)
                    .ok_or_else(|| limit_error("total", EXPORT_MAX_BYTES))?;
            }
        }
        if estimated_total > EXPORT_MAX_BYTES {
            return Err(limit_error("total", EXPORT_MAX_BYTES));
        }
        let mut outputs = DisposeFiles::default();
        let mut total = 0usize;
        for (id, value) in &tree.devices {
            let path = device_file_path(id);
            if id.as_str() == "." || id.as_str() == ".." {
                return Err(invalid_path(&path, "reserved device name"));
            }
            match value {
                None => {
                    outputs.deleted_items.insert(path);
                }
                Some(config) => {
                    let estimation = xml_bound_size(config)?;
                    total = total
                        .checked_add(estimation)
                        .ok_or_else(|| limit_error("total", EXPORT_MAX_BYTES))?;
                    if total > EXPORT_MAX_BYTES {
                        return Err(limit_error("total", EXPORT_MAX_BYTES));
                    }
                    let bytes = xml_tree(config, masking, &path)?;
                    total = total
                        .checked_sub(estimation)
                        .and_then(|x| x.checked_add(bytes.len()))
                        .ok_or_else(|| limit_error("total", EXPORT_MAX_BYTES))?;
                    if total > EXPORT_MAX_BYTES {
                        return Err(limit_error("total", EXPORT_MAX_BYTES));
                    }
                    outputs.files.insert(path, bytes);
                }
            }
        }
        for (id, value) in &tree.services {
            let path = id.file_path();
            for (piece, name) in [(&id.type_service, "type"), (&id.instance, "instance")] {
                let code = encode_component(piece);
                if piece.is_empty() || piece == "." || piece == ".." || code.len() > COMPONENT_MAX {
                    return Err(invalid_path(&path, &format!("invalid component of {name}")));
                }
            }
            match value {
                None => {
                    outputs.deleted_items.insert(path);
                }
                Some(config) => {
                    let estimation = xml_bound_size(config)?;
                    total = total
                        .checked_add(estimation)
                        .ok_or_else(|| limit_error("total", EXPORT_MAX_BYTES))?;
                    if total > EXPORT_MAX_BYTES {
                        return Err(limit_error("total", EXPORT_MAX_BYTES));
                    }
                    let bytes = xml_tree(config, masking, &path)?;
                    total = total
                        .checked_sub(estimation)
                        .and_then(|x| x.checked_add(bytes.len()))
                        .ok_or_else(|| limit_error("total", EXPORT_MAX_BYTES))?;
                    if total > EXPORT_MAX_BYTES {
                        return Err(limit_error("total", EXPORT_MAX_BYTES));
                    }
                    outputs.files.insert(path, bytes);
                }
            }
        }
        if outputs.files.len() + outputs.deleted_items.len() > EXPORT_FILES_MAX {
            return Err(limit_error("chemins", EXPORT_FILES_MAX));
        }
        Ok(outputs)
    }
}

/// Export settings.
///
/// ```
/// use nos_store::git_export::ConfigExportGit;
/// let c = ConfigExportGit::new_value("/var/lib/nos/config-git".into());
/// assert_eq!(c.branch, "nos-config");
/// assert_eq!(c.capability_queue, 1024);
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct ConfigExportGit {
    /// Repository folder (created if it does not exist).
    pub repository: PathBuf,
    /// Export branch.
    pub branch: String,
    /// Masking rules.
    pub masking: MaskingRules,
    /// Queue capacity (1 to 65,536).
    pub capability_queue: usize,
    /// Committer name (the server).
    pub committer_name: String,
    /// Committer email.
    pub committer_email: String,
}

impl std::fmt::Debug for ConfigExportGit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfigExportGit")
            .field("depot_configure", &true)
            .field("branche_configuree", &true)
            .field("masquage", &"[EXPURGE]")
            .field("capacite_file", &self.capability_queue)
            .field("identite_commit_configuree", &true)
            .finish()
    }
}

impl ConfigExportGit {
    /// Default settings for this repository.
    pub fn new_value(repository: PathBuf) -> ConfigExportGit {
        ConfigExportGit {
            repository,
            branch: BRANCH_DEFAULT.to_owned(),
            masking: MaskingRules::by_default(),
            capability_queue: 1024,
            committer_name: "nos-server".to_owned(),
            committer_email: "nos-server@localhost".to_owned(),
        }
    }
}

/// Result of exporting a commit.
#[derive(Clone, PartialEq, Eq)]
pub struct ExportReport {
    /// Exported store commit.
    pub commit_nos: CommitNumber,
    /// Identifier (hexadecimal) of the Git commit; `None`: no file changed, no commit.
    pub commit_git: Option<String>,
    /// Files written or deleted, sorted.
    pub modified_files: Vec<String>,
}

impl std::fmt::Debug for ExportReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RapportExport")
            .field("commit_nos", &self.commit_nos)
            .field("commit_git_present", &self.commit_git.is_some())
            .field("fichiers_modifies", &self.modified_files.len())
            .finish()
    }
}

/// Source of the commits to export (provided by the server, on top of the store and the schemas).
pub trait SnapshotSource: Send + Sync {
    /// Last store commit (`None`: empty store).
    ///
    /// # Errors
    ///
    /// [`GitError::Source`].
    fn last_commit(&self) -> Result<Option<CommitNumber>, GitError>;

    /// Content of commit `number_value` (changes of this commit, with author and message).
    ///
    /// # Errors
    ///
    /// [`GitError::Source`].
    fn snapshot(
        &self,
        number_value: CommitNumber,
    ) -> Result<(SnapshotConfig, ActorIdentity, String), GitError>;
}

/// Observer called by the export (measurements; the tests simulate a slow write with it).
pub trait ExportObserver: Send + Sync {
    /// Called just before writing the Git commit of `commit`.
    fn before_write(&self, commit: CommitNumber);
}

/// The synchronous export. `Send + Sync`.
///
/// ```no_run
/// use nos_store::git_export::{ConfigExportGit, ExportGit};
/// # fn example() -> Result<(), nos_store::errors::GitError> {
/// let export = ExportGit::new(ConfigExportGit::new_value("/tmp/depot".into()))?;
/// println!("{:?}", export.last_exported()?);
/// # Ok(()) }
/// ```
pub struct ExportGit {
    _config: ConfigExportGit,
    observer: Option<Arc<dyn ExportObserver>>,
}

impl std::fmt::Debug for ExportGit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExportGit")
            .field("depot_configure", &true)
            .field("branche_configuree", &true)
            .finish()
    }
}

const _: fn() = || {
    fn requires_send_sync<T: Send + Sync>() {}
    requires_send_sync::<ExportGit>();
};

impl ExportGit {
    /// Opens (or creates, without `remote`) the repository.
    ///
    /// # Errors
    ///
    /// `InvalidRepository`, `AbsentBranch` (non-empty repository without the branch).
    ///
    /// ```no_run
    /// # fn example() -> Result<(), nos_store::errors::GitError> {
    /// let _e = nos_store::git_export::ExportGit::new(nos_store::git_export::ConfigExportGit::new_value("d".into()))?;
    /// # Ok(()) }
    /// ```
    pub fn new(config: ConfigExportGit) -> Result<ExportGit, GitError> {
        if !(1..=65_536).contains(&config.capability_queue) {
            return Err(limit_error("capacite_file", 65_536));
        }
        if !config.repository.join(".git").exists() {
            fs::create_dir_all(&config.repository).map_err(git_error)?;
            gix::init(&config.repository).map_err(git_error)?;
            fs::write(
                config.repository.join(".git").join("HEAD"),
                format!("ref: refs/heads/{}\n", config.branch),
            )
            .map_err(git_error)?;
        }
        let repo = gix::open(&config.repository).map_err(|e| GitError::InvalidRepository {
            path: config.repository.clone(),
            reason: format!("local repository unreadable: {e}"),
        })?;
        let refname = format!("refs/heads/{}", config.branch);
        if repo
            .try_find_reference(refname.as_str())
            .map_err(git_error)?
            .is_none()
        {
            let refs = repo.references().map_err(git_error)?;
            let mut any = false;
            for r in refs.all().map_err(git_error)? {
                if r.is_ok() {
                    any = true;
                    break;
                }
            }
            if any {
                return Err(GitError::AbsentBranch {
                    branch: config.branch,
                });
            }
        }
        Ok(ExportGit {
            _config: config,
            observer: None,
        })
    }

    /// The settings.
    ///
    /// ```no_run
    /// # fn example(e: &nos_store::git_export::ExportGit) { let _ = &e.config().branch; }
    /// ```
    pub fn config(&self) -> &ConfigExportGit {
        &self._config
    }

    /// Adds an observer.
    ///
    /// ```no_run
    /// # fn example(e: nos_store::git_export::ExportGit, o: std::sync::Arc<dyn nos_store::git_export::ExportObserver>) {
    /// let _e = e.with_observer(o);
    /// # }
    /// ```
    pub fn with_observer(mut self, observer: Arc<dyn ExportObserver>) -> ExportGit {
        self.observer = Some(observer);
        self
    }

    /// Exports a commit: a Git commit (author = `actor.user`,
    /// date = timestamp, message then lines `nos-commit:`, `nos-transaction:`,
    /// `nos-trace:`). No file changed: no Git commit.
    ///
    /// # Errors
    ///
    /// `Repository`, `Conflict`, `Write`, `SecretDetected`, `Locked`, `InvalidPath`, `Encoding`.
    ///
    /// ```no_run
    /// # fn example(e: &nos_store::git_export::ExportGit, i: &nos_store::git_export::SnapshotConfig, a: &nos_store::audit::ActorIdentity) -> Result<(), nos_store::errors::GitError> {
    /// let r = e.export(i, a, "deploy vpn")?;
    /// println!("{:?}", r.commit_git);
    /// # Ok(()) }
    /// ```
    pub fn export(
        &self,
        snapshot: &SnapshotConfig,
        actor: &ActorIdentity,
        message: &str,
    ) -> Result<ExportReport, GitError> {
        let mut dispose = DisposeFiles::prepare(&snapshot.tree, &self._config.masking)?;
        let repo = gix::open(&self._config.repository).map_err(git_error)?;
        let lock = repo.git_dir().join("index.lock");
        if lock.exists() {
            return Err(GitError::Locked { path: lock });
        }
        let reference = format!("refs/heads/{}", self._config.branch);
        let head = repo
            .try_find_reference(reference.as_str())
            .map_err(git_error)?;
        let parent = match head {
            Some(mut r) => {
                let commit = r.peel_to_commit().map_err(git_error)?;
                let number_value =
                    extract_number(commit.message_raw().map_err(git_error)?.as_ref())?;
                if number_value.is_none() || self.last_exported()? != number_value {
                    return Err(GitError::Conflict {
                        branch: self._config.branch.clone(),
                    });
                }
                Some(commit)
            }
            None => None,
        };
        if let (Some(present), Some(parent)) = (&snapshot.tree.services_present, &parent) {
            let mut keep: BTreeSet<String> = present.iter().map(IdService::file_path).collect();
            keep.extend(snapshot.tree.services.keys().map(IdService::file_path));
            for path in service_files(&repo, parent)? {
                if !keep.contains(&path) {
                    dispose.deleted_items.insert(path);
                }
            }
        }
        if dispose.files.is_empty() && dispose.deleted_items.is_empty() {
            return Ok(ExportReport {
                commit_nos: snapshot.commit,
                commit_git: None,
                modified_files: Vec::new(),
            });
        }
        if let Some(observation) = &self.observer {
            observation.before_write(snapshot.commit);
        }
        let mut editor = match &parent {
            Some(c) => c.tree().map_err(git_error)?.edit().map_err(git_error)?,
            None => repo.empty_tree().edit().map_err(git_error)?,
        };
        let mut modified_files = Vec::new();
        for (path, bytes) in &dispose.files {
            let blob = repo
                .write_object(gix::objs::Blob {
                    data: bytes.clone(),
                })
                .map_err(git_error)?;
            editor
                .to_cursor()
                .upsert(
                    path.as_str(),
                    gix::objs::tree::EntryKind::Blob,
                    blob.detach(),
                )
                .map_err(git_error)?;
            modified_files.push(path.clone());
        }
        for path in &dispose.deleted_items {
            // `Editor::get` only sees the trees already loaded by an edit, so ask the parent tree.
            let existing = match &parent {
                Some(c) => c
                    .tree()
                    .map_err(git_error)?
                    .lookup_entry_by_path(path.as_str())
                    .map_err(git_error)?
                    .is_some(),
                None => false,
            };
            if existing {
                editor
                    .to_cursor()
                    .remove(path.as_str())
                    .map_err(git_error)?;
                modified_files.push(path.clone());
            }
        }
        let meta_content = format!("version=1\ncommit={}\n", snapshot.commit.0).into_bytes();
        let blob = repo
            .write_object(gix::objs::Blob { data: meta_content })
            .map_err(git_error)?;
        editor
            .to_cursor()
            .upsert(
                METADATA_FILE,
                gix::objs::tree::EntryKind::Blob,
                blob.detach(),
            )
            .map_err(git_error)?;
        let tree = editor.write().map_err(git_error)?.detach();
        let mut text = sanitize_user_message(message);
        if !text.ends_with('\n') {
            text.push('\n');
        }
        text.push_str(&format!("{LINE_COMMIT}{}\n", snapshot.commit.0));
        if let Some(txn) = &snapshot.transaction {
            text.push_str(&format!(
                "{LINE_TRANSACTION}{}\n",
                sanitize_trailer_token(txn)
            ));
        }
        if let Some(trace) = &snapshot.trace {
            text.push_str(&format!("{LINE_TRACE}{}\n", sanitize_trailer_token(trace)));
        }
        let timestamp = i64::try_from(snapshot.timestamp.0 / 1000).unwrap_or(i64::MAX);
        use gix::bstr::ByteSlice;
        let author_time = format!("{timestamp} +0000");
        let committer_time = author_time.clone();
        let author_name = actor.user.as_bytes().as_bstr();
        let author_email = "nos@localhost".as_bytes().as_bstr();
        let committer_name = self._config.committer_name.as_bytes().as_bstr();
        let committer_email = self._config.committer_email.as_bytes().as_bstr();
        let author = gix::actor::SignatureRef {
            name: author_name,
            email: author_email,
            time: &author_time,
        };
        let committer = gix::actor::SignatureRef {
            name: committer_name,
            email: committer_email,
            time: &committer_time,
        };
        let parents: Vec<_> = parent.iter().map(|p| p.id().detach()).collect();
        let commit = repo
            .commit_as(committer, author, reference, text, tree, parents)
            .map_err(|e| {
                if lock.exists() {
                    GitError::Locked { path: lock.clone() }
                } else {
                    GitError::Write {
                        message: format!("local commit write failed: {e}"),
                    }
                }
            })?;
        modified_files.sort();
        Ok(ExportReport {
            commit_nos: snapshot.commit,
            commit_git: Some(commit.detach().to_string()),
            modified_files,
        })
    }

    /// Latest exports of a branch (default: that of the export), from newest to oldest,
    /// up to `limit`.
    ///
    /// # Errors
    ///
    /// `Repository`, `Read`.
    ///
    /// ```no_run
    /// # fn example(e: &nos_store::git_export::ExportGit) -> Result<(), nos_store::errors::GitError> {
    /// let _r = e.list_entries(None, 10)?;
    /// # Ok(()) }
    /// ```
    pub fn list_entries(
        &self,
        branch: Option<&str>,
        limit: usize,
    ) -> Result<Vec<ExportReport>, GitError> {
        if limit == 0 {
            return Err(limit_error("limite", BRANCH_FILES_MAX));
        }
        let repo = gix::open(&self._config.repository).map_err(git_error)?;
        let refname = format!("refs/heads/{}", branch.unwrap_or(&self._config.branch));
        let Some(mut commit) = repo
            .try_find_reference(refname.as_str())
            .map_err(git_error)?
        else {
            return Ok(Vec::new());
        };
        let mut output = Vec::new();
        let mut commit = commit.peel_to_commit().map_err(git_error)?;
        loop {
            let msg = commit.message_raw().map_err(git_error)?;
            let Some(number_value) = extract_number(msg.as_ref())? else {
                break;
            };
            output.push(ExportReport {
                commit_nos: number_value,
                commit_git: Some(commit.id().to_string()),
                modified_files: Vec::new(),
            });
            if output.len() >= limit {
                break;
            }
            let Some(parent) = commit.parent_ids().next() else {
                break;
            };
            commit = parent
                .object()
                .map_err(git_error)?
                .try_into_commit()
                .map_err(git_error)?;
        }
        Ok(output)
    }

    /// Last commit of the exported store (line `nos-commit:` of the branch head).
    ///
    /// # Errors
    ///
    /// `Repository`, `Read`.
    ///
    /// ```no_run
    /// # fn example(e: &nos_store::git_export::ExportGit) -> Result<(), nos_store::errors::GitError> {
    /// let _n = e.last_exported()?;
    /// # Ok(()) }
    /// ```
    pub fn last_exported(&self) -> Result<Option<CommitNumber>, GitError> {
        Ok(self.list_entries(None, 1)?.first().map(|r| r.commit_nos))
    }

    /// Exports, in order, each commit after [`ExportGit::last_exported`] up to the last one
    /// of the source; stops at the first error (no gap, no duplicate).
    ///
    /// # Errors
    ///
    /// Those of [`ExportGit::export`], `Source`.
    ///
    /// ```no_run
    /// # fn example(e: &nos_store::git_export::ExportGit, s: &dyn nos_store::git_export::SnapshotSource) -> Result<(), nos_store::errors::GitError> {
    /// let r = e.catch_up(s)?;
    /// println!("{} commit(s) exported", r.len());
    /// # Ok(()) }
    /// ```
    pub fn catch_up(&self, source: &dyn SnapshotSource) -> Result<Vec<ExportReport>, GitError> {
        let last = source.last_commit()?;
        let Some(last) = last else {
            return Ok(Vec::new());
        };
        let start = self.last_exported()?.map_or(1, |n| n.0.saturating_add(1));
        if start > last.0 {
            return Ok(Vec::new());
        }
        let mut results = Vec::new();
        for n in start..=last.0 {
            let (snapshot, actor, message) = source.snapshot(CommitNumber(n))?;
            results.push(self.export(&snapshot, &actor, &message)?);
        }
        Ok(results)
    }

    /// Files `devices/` and `services/` of another local branch (proposals, WP720),
    /// as well as the canonical metadata `.nos-export`, which is validated and ignored. Any other
    /// file is refused. The bounds apply to configuration files only.
    /// Refuses before allocation if it contains more than [`BRANCH_FILES_MAX`] files, if a
    /// file exceeds [`BRANCH_FILE_MAX_BYTES`], or if the total exceeds
    /// [`BRANCH_MAX_BYTES`].
    ///
    /// # Errors
    ///
    /// `AbsentBranch`, `Read`, `InvalidPath` (file outside the allowed folders or invalid
    /// metadata), `LimitExceeded`.
    ///
    /// ```no_run
    /// # fn example(e: &nos_store::git_export::ExportGit) -> Result<(), nos_store::errors::GitError> {
    /// let d = e.read_branch("proposition-42")?;
    /// println!("{} file(s)", d.files.len());
    /// # Ok(()) }
    /// ```
    pub fn read_branch(&self, branch: &str) -> Result<DisposeFiles, GitError> {
        read_internal_branch(self, branch)
    }
}

/// Bounded queue that exports in the background (`tokio`). `submit` never blocks.
///
/// ```no_run
/// # async fn example(e: std::sync::Arc<nos_store::git_export::ExportGit>, s: std::sync::Arc<dyn nos_store::git_export::SnapshotSource>) -> Result<(), nos_store::errors::GitError> {
/// use nos_store::git_export::GitFileExport;
/// let file = GitFileExport::start(e, s)?;
/// file.submit(nos_store::engine::CommitNumber(7))?;
/// file.stop().await?;
/// # Ok(()) }
/// ```
#[derive(Debug)]
pub struct GitFileExport {
    sender: tokio::sync::mpsc::Sender<Option<CommitNumber>>,
    delay: Arc<std::sync::atomic::AtomicU64>,
    task: tokio::task::JoinHandle<Result<(), GitError>>,
}

impl GitFileExport {
    /// Starts the task (in the current `tokio` runtime); it begins with `catch_up`.
    ///
    /// # Errors
    ///
    /// `QueueStopped` (no runtime).
    pub fn start(
        export: Arc<ExportGit>,
        source: Arc<dyn SnapshotSource>,
    ) -> Result<GitFileExport, GitError> {
        tokio::runtime::Handle::try_current().map_err(|_| GitError::QueueStopped)?;
        let (sender, mut receiver) =
            tokio::sync::mpsc::channel::<Option<CommitNumber>>(export._config.capability_queue);
        let delay = Arc::new(AtomicU64::new(0));
        let task_delay = Arc::clone(&delay);
        let bootstrap_export = Arc::clone(&export);
        let bootstrap_source = Arc::clone(&source);
        let bootstrap = tokio::task::spawn_blocking(move || {
            bootstrap_export.catch_up(bootstrap_source.as_ref())
        });
        let task = tokio::spawn(async move {
            bootstrap.await.map_err(|_| GitError::QueueStopped)??;
            while let Some(signal) = receiver.recv().await {
                let stop = signal.is_none();
                let export = Arc::clone(&export);
                let source = Arc::clone(&source);
                let outcome = tokio::task::spawn_blocking(move || export.catch_up(source.as_ref()))
                    .await
                    .map_err(|_| GitError::QueueStopped)??;
                let _ = outcome;
                task_delay.store(0, Ordering::Relaxed);
                if stop {
                    break;
                }
            }
            Ok(())
        });
        Ok(GitFileExport {
            sender,
            delay,
            task,
        })
    }

    /// Signals a commit to export, without waiting. Queue full: the number is forgotten
    /// and the task will catch up (nothing is lost).
    ///
    /// # Errors
    ///
    /// `QueueStopped`.
    pub fn submit(&self, commit: CommitNumber) -> Result<(), GitError> {
        match self.sender.try_send(Some(commit)) {
            Ok(()) => Ok(()),
            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                self.delay.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => Err(GitError::QueueStopped),
        }
    }

    /// Number of commits behind (measure `nos_git_lag_commits`).
    pub fn delay(&self) -> u64 {
        self.delay.load(Ordering::Relaxed)
    }

    /// Empties the queue, catches up, then stops the task.
    ///
    /// # Errors
    ///
    /// The last export error, or `QueueStopped`.
    pub async fn stop(self) -> Result<(), GitError> {
        self.sender
            .send(None)
            .await
            .map_err(|_| GitError::QueueStopped)?;
        self.task.await.map_err(|_| GitError::QueueStopped)??;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::OnceLock;

    use nos_data::path::DataPath;
    use nos_yang::context::{ContextBuilder, FormatSource, YangContext};

    const SCHEMA_TEST: &str = r#"module git-export-unit {
      yang-version 1.1; namespace "urn:nos:test:git-export-unit"; prefix geu;
      container systeme { leaf nom-hote { type string; } leaf mot-de-passe { type string; } }
    }"#;

    fn schema_test() -> Arc<YangContext> {
        static SCHEMA: OnceLock<Arc<YangContext>> = OnceLock::new();
        Arc::clone(SCHEMA.get_or_init(|| {
            let builder = ContextBuilder::new()
                .add_module_text(SCHEMA_TEST, FormatSource::Yang)
                .expect("built-in unit schema is valid");
            Arc::new(builder.compile().expect("unit schema compilation"))
        }))
    }

    fn config_test() -> DataTree {
        config_test_with_name("router-1")
    }

    fn config_test_with_name(host_name: &str) -> DataTree {
        let mut config = DataTree::new(schema_test());
        let name = DataPath::parse("/git-export-unit:systeme/nom-hote").expect("valid YANG path");
        let secret =
            DataPath::parse("/git-export-unit:systeme/mot-de-passe").expect("valid YANG path");
        config
            .define_text(&name, host_name)
            .expect("valid text value");
        config
            .define_text(&secret, "password-secret")
            .expect("valid secret value");
        config
    }

    fn actor_test() -> ActorIdentity {
        ActorIdentity {
            user: "user-test".to_owned(),
            listener: crate::audit::EntryListener::Internal,
            source_address: None,
            session: None,
        }
    }

    struct TemporaryRepository(PathBuf);

    impl TemporaryRepository {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let number_value = NEXT.fetch_add(1, Ordering::Relaxed);
            Self(std::env::temp_dir().join(format!(
                "nos-wp719-unitaire-{}-{number_value}",
                std::process::id()
            )))
        }
    }

    impl Drop for TemporaryRepository {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn snapshot_test(commit: u64, host_name: &str) -> SnapshotConfig {
        let id = DeviceId::new("router-1").expect("valid identifier");
        SnapshotConfig {
            commit: CommitNumber(commit),
            timestamp: Timestamp(1_700_000_000_000 + commit),
            transaction: Some(format!("txn-{commit}")),
            trace: None,
            tree: ConfigTree {
                devices: [(id, Some(config_test_with_name(host_name)))].into(),
                ..ConfigTree::default()
            },
        }
    }

    struct SourceTest {
        snapshots: BTreeMap<u64, SnapshotConfig>,
    }

    impl SnapshotSource for SourceTest {
        fn last_commit(&self) -> Result<Option<CommitNumber>, GitError> {
            Ok(self.snapshots.keys().next_back().copied().map(CommitNumber))
        }

        fn snapshot(
            &self,
            number_value: CommitNumber,
        ) -> Result<(SnapshotConfig, ActorIdentity, String), GitError> {
            self.snapshots
                .get(&number_value.0)
                .cloned()
                .map(|snapshot| (snapshot, actor_test(), "update".to_owned()))
                .ok_or_else(|| GitError::Source {
                    message: "test snapshot missing".to_owned(),
                })
        }
    }

    // exigence: BRIEF-TEST-6
    #[test]
    fn extraction_commit_number_valid_and_invalid() {
        assert_eq!(
            extract_number(b"msg\nnos-commit: 42\n"),
            Ok(Some(CommitNumber(42)))
        );
        assert_eq!(extract_number(b"msg without index\n"), Ok(None));
        assert!(extract_number(b"nos-commit: x\n").is_err());
    }

    #[test]
    fn export_list_and_read_persisted_branch() {
        let directory = TemporaryRepository::new();
        let export = ExportGit::new(ConfigExportGit::new_value(directory.0.clone()))
            .expect("local repository creation");
        let report = export
            .export(&snapshot_test(1, "router-1"), &actor_test(), "first export")
            .expect("local export");

        assert!(report.commit_git.is_some());
        assert_eq!(
            export.last_exported().expect("last commit"),
            Some(CommitNumber(1))
        );
        assert_eq!(export.list_entries(None, 1).expect("history").len(), 1);
        let branch = export
            .read_branch(&export.config().branch)
            .expect("branch read");
        assert!(branch.files.contains_key("equipements/router-1.xml"));
        assert!(!branch.files.contains_key(METADATA_FILE));
    }

    #[test]
    fn catch_up_exported_instants_in_order() {
        let directory = TemporaryRepository::new();
        let export = ExportGit::new(ConfigExportGit::new_value(directory.0.clone()))
            .expect("local repository creation");
        let source = SourceTest {
            snapshots: [
                (1, snapshot_test(1, "router-1")),
                (2, snapshot_test(2, "router-2")),
            ]
            .into(),
        };

        let reports = export.catch_up(&source).expect("full catch-up");

        assert_eq!(
            reports.iter().map(|r| r.commit_nos).collect::<Vec<_>>(),
            [CommitNumber(1), CommitNumber(2)]
        );
        assert_eq!(
            export.last_exported().expect("head caught up"),
            Some(CommitNumber(2))
        );
    }

    // exigence: BRIEF-SIG-3
    #[test]
    fn service_path_encodes_components_and_rejects_traversals() {
        let service = IdService {
            type_service: "vpn/site a".to_owned(),
            instance: "site-1".to_owned(),
        };
        assert_eq!(service.file_path(), "services/vpn%2Fsite%20a/site-1.xml");
        let invalid = IdService {
            type_service: "vpn".to_owned(),
            instance: "..".to_owned(),
        };
        let tree = ConfigTree {
            services: [(invalid, None)].into(),
            ..ConfigTree::default()
        };
        assert!(matches!(
            DisposeFiles::prepare(&tree, &MaskingRules::by_default()),
            Err(GitError::InvalidPath { .. })
        ));
    }

    // exigence: BRIEF-SEC-1
    #[test]
    fn prepare_masks_sensitive_leaves_and_redacts_debug() {
        let id = DeviceId::new("router-1").expect("valid identifier");
        let mut tree = ConfigTree::default();
        tree.devices.insert(id, Some(config_test()));
        let output =
            DisposeFiles::prepare(&tree, &MaskingRules::by_default()).expect("XML preparation");
        let xml =
            std::str::from_utf8(&output.files["equipements/router-1.xml"]).expect("XML UTF-8");
        assert!(xml.contains("***"));
        assert!(!xml.contains("password-secret"));
        assert!(!format!("{tree:?}").contains("password-secret"));
    }

    #[test]
    fn prepare_applies_path_patterns() {
        let id = DeviceId::new("router-1").expect("valid identifier");
        let rules = MaskingRules {
            keywords: Vec::new(),
            path_patterns: vec!["**/nom-hote".to_owned()],
        };
        let tree = ConfigTree {
            devices: [(id, Some(config_test()))].into(),
            ..ConfigTree::default()
        };

        let output = DisposeFiles::prepare(&tree, &rules).expect("XML prepared");
        let xml =
            std::str::from_utf8(&output.files["equipements/router-1.xml"]).expect("XML UTF-8");

        assert!(xml.contains("***"));
        assert!(!xml.contains("router-1</"));
    }

    #[test]
    fn list_refused_null_limit_and_absent_branch_is_empty() {
        let directory = TemporaryRepository::new();
        let export = ExportGit::new(ConfigExportGit::new_value(directory.0.clone()))
            .expect("local repository creation");

        assert!(matches!(
            export.list_entries(None, 0),
            Err(GitError::LimitExceeded { .. })
        ));
        assert!(
            export
                .list_entries(Some("branche-inexistante"), 1)
                .expect("branch missing")
                .is_empty()
        );
        assert!(matches!(
            extract_number(&[0xff]),
            Err(GitError::Read { .. })
        ));
    }

    #[test]
    fn new_rejects_invalid_queue_capacity() {
        let directory = TemporaryRepository::new();
        let mut config = ConfigExportGit::new_value(directory.0.clone());
        config.capability_queue = 0;

        assert!(matches!(
            ExportGit::new(config),
            Err(GitError::LimitExceeded { .. })
        ));
    }

    // exigence: BRIEF-PERF-8
    #[test]
    fn measure_prepare_near_path_and_byte_cap() {
        use std::time::Instant;

        let path = DataPath::parse("/git-export-unit:systeme/nom-hote").expect("valid path");
        let mut small = DataTree::new(schema_test());
        small.define_text(&path, "x").expect("valid value");
        let masked = MaskingRules::by_default();
        let small_prepared = DisposeFiles::prepare(
            &ConfigTree {
                services: [(
                    IdService {
                        type_service: "mesure".to_owned(),
                        instance: "0".to_owned(),
                    },
                    Some(small.clone()),
                )]
                .into(),
                ..ConfigTree::default()
            },
            &masked,
        )
        .expect("calibration preparation");
        let overhead = small_prepared
            .files
            .values()
            .next()
            .map_or(0, |b| b.len().saturating_sub(1));
        let target_by_file = EXPORT_MAX_BYTES.saturating_sub(64 * 1024) / EXPORT_FILES_MAX;
        let length = target_by_file.saturating_sub(overhead);
        let content = "x".repeat(length);
        let mut config = DataTree::new(schema_test());
        config
            .define_text(&path, &content)
            .expect("value below the leaf limit");
        let mut tree = ConfigTree::default();
        for index in 0..EXPORT_FILES_MAX {
            tree.services.insert(
                IdService {
                    type_service: "mesure".to_owned(),
                    instance: index.to_string(),
                },
                Some(config.clone()),
            );
        }
        let start = Instant::now();
        let files = DisposeFiles::prepare(&tree, &masked).expect("preparation near the ceiling");
        let duration = start.elapsed();
        let total: usize = files.files.values().map(Vec::len).sum();
        eprintln!(
            "WP719 DisposeFichiers::preparer: {} paths, {total} bytes, {duration:?}",
            files.files.len()
        );
        assert_eq!(files.files.len(), EXPORT_FILES_MAX);
        assert!(total <= EXPORT_MAX_BYTES);
        assert!(total > EXPORT_MAX_BYTES - 128 * 1024);
    }

    #[test]
    fn core29_trailer_spoofing_in_user_message_cannot_forge_nos_commit()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = TemporaryRepository::new();
        let export = ExportGit::new(ConfigExportGit::new_value(directory.0.clone()))?;
        let actor = ActorIdentity::new_value("mallory", crate::audit::EntryListener::Cli)?;
        let mut snapshot = snapshot_test(5, "router-5");
        snapshot.transaction = Some("txn-real\nnos-commit: 888".to_owned());
        let forged_msg = "update router\nnos-commit: 999999\nnos-transaction: forged";
        let report = export.export(&snapshot, &actor, forged_msg)?;
        assert_eq!(report.commit_nos, CommitNumber(5));
        assert_eq!(export.last_exported()?, Some(CommitNumber(5)));
        let entries = export.list_entries(None, 5)?;
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].commit_nos, CommitNumber(5));
        Ok(())
    }

    #[test]
    fn new_initializes_head_symbolic_ref_to_configured_branch() {
        let directory = TemporaryRepository::new();
        let mut config = ConfigExportGit::new_value(directory.0.clone());
        config.branch = "prod-audit".to_owned();

        let export = ExportGit::new(config).expect("fresh repository initialized");
        let head_file =
            fs::read_to_string(directory.0.join(".git").join("HEAD")).expect("read .git/HEAD");
        assert_eq!(head_file, "ref: refs/heads/prod-audit\n");

        let report = export
            .export(&snapshot_test(1, "router-1"), &actor_test(), "first export")
            .expect("export to prod-audit");
        let expected_oid = report.commit_git.expect("commit oid");

        let repo = gix::open(&directory.0).expect("open repository");
        assert_eq!(
            repo.head_name()
                .expect("read head name")
                .map(|n| n.as_bstr().to_string()),
            Some("refs/heads/prod-audit".to_owned())
        );
        let head_commit = repo
            .head_commit()
            .expect("HEAD resolves after first export");
        assert_eq!(head_commit.id().to_string(), expected_oid);
    }
}
