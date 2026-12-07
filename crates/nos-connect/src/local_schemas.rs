//! Confined local YANG/YIN schema directory indexer (`modules.source: local-dir`).
//!
//! Provides deterministic offline and hybrid schema loading from local directories while
//! enforcing strict filesystem confinement (`canonicalize` + symlink-escape rejection),
//! pre-read DoS caps (per-file bytes, cumulative bytes, file count, recursion depth),
//! `<!DOCTYPE` rejection on `.yin` files, optional SHA-256 manifest verification, and
//! first-class handling of YANG submodules (`include` without `namespace`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};

use nos_yang::context::{DependencyKind, FormatSource, ModuleDependency, parse_module};
use nos_yang::errors::YangError;
use nos_yang::library::{Conformance, ModuleEntry, ModuleSet, SourceModules};
use quick_xml::Reader;
use quick_xml::events::Event;
use sha2::{Digest, Sha256};

use crate::errors::ConnectionError;
use crate::profile::{DeviceProfile, LocalModelsDir};
use crate::schemas::{MODULE_CAP, is_identifier, is_revision};

/// Default maximum size of a single `.yang` or `.yin` file (16 MiB).
pub const DEFAULT_MAX_FILE_BYTES: usize = 16 * 1024 * 1024;

/// Maximum configurable per-file cap (64 MiB).
pub const HARD_MAX_FILE_BYTES: usize = 64 * 1024 * 1024;

/// Default cumulative byte limit across all files in a local schema directory (256 MiB).
pub const DEFAULT_MAX_TOTAL_BYTES: usize = 256 * 1024 * 1024;

/// Default maximum directory recursion depth.
pub const DEFAULT_MAX_DEPTH: usize = 16;

/// Maximum size of a SHA-256 checksums manifest file (16 MiB).
const MAX_CHECKSUMS_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Deterministic SHA-256 digest of `bytes` (`[u8; 32]`).
pub fn sha256_digest(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher.finalize().into()
}

/// Resource limits enforced while indexing a [`LocalSchemaDirectory`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalSchemaLimits {
    /// Maximum size of a single YANG/YIN file in bytes (default: 16 MiB).
    pub max_file_bytes: usize,
    /// Maximum cumulative bytes across all indexed files (default: 256 MiB).
    pub max_total_bytes: usize,
    /// Maximum number of indexed files (default: [`MODULE_CAP`] = 4,096).
    pub max_files: usize,
    /// Maximum recursion depth when `recursive: true` (default: 16).
    pub max_depth: usize,
}

impl Default for LocalSchemaLimits {
    fn default() -> Self {
        Self {
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            max_total_bytes: DEFAULT_MAX_TOTAL_BYTES,
            max_files: MODULE_CAP,
            max_depth: DEFAULT_MAX_DEPTH,
        }
    }
}

impl LocalSchemaLimits {
    /// Builds limits from a configured per-file MiB cap (clamped to `1..=64` MiB).
    pub fn with_max_file_mib(mib: usize) -> Self {
        let clamped_mib = mib.clamp(1, 64);
        let max_file_bytes = clamped_mib
            .saturating_mul(1024 * 1024)
            .min(HARD_MAX_FILE_BYTES);
        Self {
            max_file_bytes,
            ..Self::default()
        }
    }
}

/// Metadata of one indexed `.yang` or `.yin` file inside a [`LocalSchemaDirectory`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedYangFile {
    /// Declared module or submodule identifier.
    pub identifier: String,
    /// Declared latest revision (`YYYY-MM-DD`), if any.
    pub revision: Option<String>,
    /// Format (`Yang` or `Yin`).
    pub format: FormatSource,
    /// `true` if the file declares a `submodule`, `false` if it declares a `module`.
    pub is_submodule: bool,
    /// Parent module name declared in `belongs-to` when `is_submodule == true`.
    pub belongs_to: Option<String>,
    /// XML namespace declared by a root `module` (`None` for submodules).
    pub namespace: Option<String>,
    /// Module prefix (`prefix` statement, or `belongs-to { prefix ... }`).
    pub prefix: Option<String>,
    /// `true` when the file declares `yang-version 1.1`.
    pub yang_version_1_1: bool,
    /// Parsed `import` and `include` dependencies.
    pub dependencies: Vec<ModuleDependency>,
    /// Canonical filesystem path of the file (verified inside `canonical_roots`).
    pub canonical_path: PathBuf,
    /// Index of the search path (`0..paths.len()`) where this file was discovered.
    pub search_rank: usize,
    /// SHA-256 digest of the file's raw bytes.
    pub sha256: [u8; 32],
}

/// Indexed, confined local directory of YANG/YIN modules and submodules.
///
/// Implements [`SourceModules`] so `nos_yang::context::ContextBuilder::from_set` can resolve
/// both `import` modules and `include` submodules (which carry no XML `namespace`) without
/// ever passing a `submodule` as a root module.
#[derive(Debug, Clone)]
pub struct LocalSchemaDirectory {
    canonical_roots: Vec<PathBuf>,
    by_identifier: HashMap<String, Vec<IndexedYangFile>>,
    missing_submodule_stubs: HashMap<String, String>,
    allow_missing_submodules: bool,
    index_digest: [u8; 32],
    limits: LocalSchemaLimits,
    total_files: usize,
    total_bytes: usize,
}

impl LocalSchemaDirectory {
    /// Validates confinement, checks limits and optional SHA-256 checksums, and indexes all
    /// `.yang` / `.yin` files configured in `config`.
    ///
    /// - Relative entries in `config.paths` are resolved against `profile_dir` (or the first
    ///   entry of `allowed_roots` if `profile_dir` is `None`).
    /// - Absolute entries in `config.paths` must fall under `allowed_roots`; otherwise they are
    ///   rejected before touching the target directory.
    /// - Every traversed directory and indexed file is checked via `symlink_metadata` and
    ///   `canonicalize` to ensure its real target stays inside the allowed canonical roots.
    pub fn index(
        config: &LocalModelsDir,
        profile_dir: Option<&Path>,
        allowed_roots: &[PathBuf],
        limits: LocalSchemaLimits,
    ) -> Result<Self, ConnectionError> {
        if config.paths.is_empty() || config.paths.len() > 16 {
            return Err(ConnectionError::DeniedOperation {
                reason: "local_dir requires between 1 and 16 search paths".to_owned(),
            });
        }

        let canonical_profile_dir = match profile_dir {
            Some(dir) => Some(fs::canonicalize(dir).map_err(|e| ConnectionError::Io {
                path: dir.to_path_buf(),
                message: e.to_string(),
            })?),
            None => None,
        };

        let mut canonical_server_roots = Vec::with_capacity(allowed_roots.len());
        for root in allowed_roots {
            let canon = fs::canonicalize(root).map_err(|e| ConnectionError::Io {
                path: root.clone(),
                message: e.to_string(),
            })?;
            if !canonical_server_roots.contains(&canon) {
                canonical_server_roots.push(canon);
            }
        }

        let mut canonical_roots = Vec::new();
        if let Some(ref pdir) = canonical_profile_dir {
            canonical_roots.push(pdir.clone());
        }
        for sr in &canonical_server_roots {
            if !canonical_roots.contains(sr) {
                canonical_roots.push(sr.clone());
            }
        }
        if canonical_roots.is_empty() {
            return Err(ConnectionError::DeniedOperation {
                reason: "no allowed root directory configured for local-dir".to_owned(),
            });
        }

        let expected_checksums = match &config.checksums_file {
            Some(rel_manifest) => {
                let pdir = canonical_profile_dir.as_ref().ok_or_else(|| {
                    ConnectionError::DeniedOperation {
                        reason: "checksums_file requires a profile directory".to_owned(),
                    }
                })?;
                Some(load_checksums_manifest(pdir, rel_manifest)?)
            }
            None => None,
        };

        let mut by_identifier: HashMap<String, Vec<IndexedYangFile>> = HashMap::new();
        let mut total_files = 0usize;
        let mut total_bytes = 0usize;

        for (search_rank, raw_path) in config.paths.iter().enumerate() {
            validate_no_parent_or_control(raw_path)?;
            let raw_p = Path::new(raw_path);
            let candidate_dir = if raw_p.is_absolute() {
                if canonical_server_roots.is_empty() {
                    return Err(ConnectionError::DeniedOperation {
                        reason: format!(
                            "absolute local-dir path '{}' is not permitted without configured local_models_roots",
                            raw_p.display()
                        ),
                    });
                }
                let lexically_under_allowed = allowed_roots.iter().any(|r| raw_p.starts_with(r))
                    || canonical_server_roots.iter().any(|r| raw_p.starts_with(r));
                if !lexically_under_allowed {
                    return Err(ConnectionError::DeniedOperation {
                        reason: format!(
                            "absolute local-dir path '{}' is outside allowed local_models_roots",
                            raw_p.display()
                        ),
                    });
                }
                raw_p.to_path_buf()
            } else if let Some(ref pdir) = canonical_profile_dir {
                pdir.join(raw_p)
            } else if let Some(first_root) = canonical_server_roots.first() {
                first_root.join(raw_p)
            } else {
                return Err(ConnectionError::DeniedOperation {
                    reason: "relative local-dir path cannot be resolved without profile_dir"
                        .to_owned(),
                });
            };

            let allowed_for_this_path: &[PathBuf] = if raw_p.is_absolute() {
                &canonical_server_roots
            } else {
                &canonical_roots
            };

            let canonical_search_dir =
                verify_confined_target(&candidate_dir, allowed_for_this_path)?;
            let dir_meta =
                fs::metadata(&canonical_search_dir).map_err(|e| ConnectionError::Io {
                    path: canonical_search_dir.clone(),
                    message: e.to_string(),
                })?;
            if !dir_meta.is_dir() {
                return Err(ConnectionError::DeniedOperation {
                    reason: format!(
                        "local-dir path '{}' is not a directory",
                        candidate_dir.display()
                    ),
                });
            }

            let mut active_ancestors = HashSet::new();
            active_ancestors.insert(canonical_search_dir.clone());

            let walk_ctx = WalkContext {
                allowed_roots: allowed_for_this_path,
                canonical_profile_dir: canonical_profile_dir.as_deref(),
                raw_search_prefix: raw_path,
                canonical_search_dir: &canonical_search_dir,
                recursive: config.recursive,
                limits,
                search_rank,
                expected_checksums: expected_checksums.as_ref(),
            };

            walk_directory(
                &canonical_search_dir,
                0,
                &mut active_ancestors,
                &walk_ctx,
                &mut total_files,
                &mut total_bytes,
                &mut by_identifier,
            )?;
        }

        // Sort candidates for each identifier deterministically:
        // 1. Revision descending (Some(r) > None, newer date first)
        // 2. Search path rank ascending (earlier search path wins)
        // 3. Format: YANG before YIN
        // 4. Canonical path ascending
        for list in by_identifier.values_mut() {
            list.sort_by(|a, b| {
                b.revision
                    .cmp(&a.revision)
                    .then_with(|| a.search_rank.cmp(&b.search_rank))
                    .then_with(|| format_order(a.format).cmp(&format_order(b.format)))
                    .then_with(|| a.canonical_path.cmp(&b.canonical_path))
            });
        }

        let missing_submodule_stubs = if config.allow_missing_submodules {
            build_missing_submodule_stubs(&by_identifier)
        } else {
            HashMap::new()
        };

        let index_digest = compute_index_digest(&by_identifier, config.allow_missing_submodules);

        Ok(Self {
            canonical_roots,
            by_identifier,
            missing_submodule_stubs,
            allow_missing_submodules: config.allow_missing_submodules,
            index_digest,
            limits,
            total_files,
            total_bytes,
        })
    }

    /// Deterministic SHA-256 digest of all indexed files and their content hashes.
    pub fn index_digest(&self) -> [u8; 32] {
        self.index_digest
    }

    /// Deterministic SHA-256 digest combining [`Self::index_digest`] and `set.fingerprint()`,
    /// suitable for keying a shared compiled [`nos_yang::context::YangContext`] cache.
    pub fn combined_schema_digest(&self, set: &ModuleSet) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"nos-compiled-schema-v1\0");
        hasher.update(self.index_digest);
        hasher.update(set.fingerprint().bytes());
        hasher.finalize().into()
    }

    /// Canonical allowed roots governing this directory.
    pub fn canonical_roots(&self) -> &[PathBuf] {
        &self.canonical_roots
    }

    /// Number of indexed YANG/YIN files.
    pub fn total_files(&self) -> usize {
        self.total_files
    }

    /// Cumulative byte count of all indexed YANG/YIN files.
    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Resource limits applied to this index.
    pub fn limits(&self) -> LocalSchemaLimits {
        self.limits
    }

    /// Returns `true` if `name` is present in the local index (module or submodule).
    pub fn contains_identifier(&self, name: &str) -> bool {
        self.by_identifier.contains_key(name)
    }

    /// Returns `true` if `name` is indexed and all its candidates are submodules.
    pub fn is_submodule(&self, name: &str) -> bool {
        self.by_identifier
            .get(name)
            .is_some_and(|list| !list.is_empty() && list.iter().all(|f| f.is_submodule))
    }

    /// Looks up candidate metadata entries for `name`.
    pub fn entries_for(&self, name: &str) -> Option<&[IndexedYangFile]> {
        self.by_identifier.get(name).map(Vec::as_slice)
    }

    /// Reads a module or submodule strictly from the indexed local files (ignoring synthetic
    /// missing-submodule stubs). Used by [`crate::schemas::CacheSchemas::fill_missing_with_local`]
    /// so `<get-schema>` fallback is attempted before any missing-submodule stub.
    pub fn local_text(
        &self,
        name: &str,
        revision: Option<&str>,
    ) -> Result<Option<(String, FormatSource)>, YangError> {
        if !is_identifier(name) {
            return Ok(None);
        }
        if revision.is_some_and(|r| !is_revision(r)) {
            return Ok(None);
        }
        let Some(candidates) = self.by_identifier.get(name) else {
            return Ok(None);
        };
        let chosen = match revision {
            Some(rev) => candidates
                .iter()
                .find(|c| c.revision.as_deref() == Some(rev)),
            None => candidates.first(),
        };
        let Some(entry) = chosen else {
            return Ok(None);
        };
        self.read_verified_entry(entry).map(Some)
    }

    /// Synthesizes a [`ModuleSet`] from all indexed root `module` entries (`!is_submodule`),
    /// choosing the highest revision per module name so it satisfies `ModuleSet` invariants
    /// (at most one `Implemented` revision per module). Submodules are never added as root
    /// entries.
    pub fn to_module_set(&self) -> Result<ModuleSet, ConnectionError> {
        let mut entries = Vec::new();
        let mut names: Vec<&String> = self.by_identifier.keys().collect();
        names.sort();

        for name in names {
            let Some(candidates) = self.by_identifier.get(name) else {
                continue;
            };
            // Only pick a root `module`, never a `submodule`.
            let Some(best_module) = candidates.iter().find(|c| !c.is_submodule) else {
                continue;
            };
            let mut sub_modules = Vec::new();
            for dep in &best_module.dependencies {
                if matches!(dep.kind, DependencyKind::Inclusion) {
                    let resolved_rev = dep.revision.clone().or_else(|| {
                        self.by_identifier
                            .get(&dep.name)
                            .and_then(|subs| subs.first())
                            .and_then(|s| s.revision.clone())
                    });
                    if self.by_identifier.contains_key(&dep.name) || self.allow_missing_submodules {
                        sub_modules.push((dep.name.clone(), resolved_rev));
                    }
                }
            }
            entries.push(ModuleEntry {
                name: best_module.identifier.clone(),
                revision: best_module.revision.clone(),
                namespace: best_module.namespace.clone(),
                conformance: Conformance::Implemented,
                features: Vec::new(),
                deviations: Vec::new(),
                sub_modules,
                locations: Vec::new(),
            });
        }

        ModuleSet::from_entries(entries).map_err(ConnectionError::Schema)
    }

    /// Builds and filters the [`ModuleSet`] for `profile`, optionally reconciling against
    /// modules `announced` by a live device (`<hello>` or `ietf-yang-library`).
    ///
    /// Submodules (`is_submodule == true`) are always stripped from root entries before
    /// `profile.apply_selection` runs, preventing `Compilation` failures on devices (such as
    /// SR Linux or IOS-XR) whose capabilities or local folders include submodules.
    pub fn prepare_module_set(
        &self,
        profile: &DeviceProfile,
        announced: Option<&ModuleSet>,
    ) -> Result<ModuleSet, ConnectionError> {
        let fallback_allowed = profile
            .extensions
            .local_models
            .as_ref()
            .is_some_and(|lm| lm.fallback_get_schema);

        let mut base_set = match announced {
            Some(dev_set)
                if dev_set.entries().iter().any(|e| {
                    e.conformance == Conformance::Implemented && !self.is_submodule(&e.name)
                }) =>
            {
                let mut filtered_entries = Vec::new();
                for entry in dev_set.entries() {
                    if self.is_submodule(&entry.name) {
                        continue;
                    }
                    let mut adjusted = entry.clone();
                    // If the device announced a module without a revision (or if we have local
                    // candidates and fallback is disabled), keep explicit revisions intact so
                    // mismatches are caught, while letting `None` bind to the local index.
                    if adjusted.revision.is_none()
                        && let Some(local_best) = self
                            .by_identifier
                            .get(&adjusted.name)
                            .and_then(|cands| cands.iter().find(|c| !c.is_submodule))
                    {
                        adjusted.revision = local_best.revision.clone();
                        if adjusted.namespace.is_none() {
                            adjusted.namespace = local_best.namespace.clone();
                        }
                    }
                    if !fallback_allowed && !self.contains_identifier(&adjusted.name) {
                        // Ignore unindexed device modules unless selected by `departure`, which
                        // `apply_selection` will enforce below.
                        continue;
                    }
                    filtered_entries.push(adjusted);
                }
                if filtered_entries.is_empty() {
                    self.to_module_set()?
                } else {
                    ModuleSet::from_entries(filtered_entries).map_err(ConnectionError::Schema)?
                }
            }
            _ => self.to_module_set()?,
        };

        profile.apply_selection(&mut base_set)?;
        Ok(base_set)
    }

    fn read_verified_entry(
        &self,
        entry: &IndexedYangFile,
    ) -> Result<(String, FormatSource), YangError> {
        // Re-verify confinement and file size on read to prevent TOCTOU swaps.
        let canon = fs::canonicalize(&entry.canonical_path).map_err(|e| YangError::Io {
            path: entry.canonical_path.clone(),
            message: e.to_string(),
        })?;
        if !self.canonical_roots.iter().any(|r| canon.starts_with(r)) {
            return Err(YangError::Io {
                path: entry.canonical_path.clone(),
                message: "file escaped allowed local-dir roots".to_owned(),
            });
        }
        let meta = fs::metadata(&canon).map_err(|e| YangError::Io {
            path: canon.clone(),
            message: e.to_string(),
        })?;
        if meta.len() > self.limits.max_file_bytes as u64 {
            return Err(YangError::Syntax {
                module: entry.identifier.clone(),
                line: None,
                message: format!(
                    "file exceeds max_file_bytes limit ({} bytes)",
                    self.limits.max_file_bytes
                ),
            });
        }
        let bytes = fs::read(&canon).map_err(|e| YangError::Io {
            path: canon.clone(),
            message: e.to_string(),
        })?;
        let digest: [u8; 32] = Sha256::digest(&bytes).into();
        if digest != entry.sha256 {
            return Err(YangError::Io {
                path: canon,
                message: "file content changed after local-dir indexing (SHA-256 mismatch)"
                    .to_owned(),
            });
        }
        let text = String::from_utf8(bytes).map_err(|e| YangError::Syntax {
            module: entry.identifier.clone(),
            line: None,
            message: format!("invalid UTF-8: {e}"),
        })?;
        if entry.format == FormatSource::Yin && text.contains("<!DOCTYPE") {
            return Err(YangError::Syntax {
                module: entry.identifier.clone(),
                line: None,
                message: "<!DOCTYPE declaration forbidden in a YIN file".to_owned(),
            });
        }
        Ok((text, entry.format))
    }
}

impl SourceModules for LocalSchemaDirectory {
    fn module_text(
        &self,
        name: &str,
        revision: Option<&str>,
    ) -> Result<Option<(String, FormatSource)>, YangError> {
        if let Some(found) = self.local_text(name, revision)? {
            return Ok(Some(found));
        }
        if self.allow_missing_submodules {
            let key = match revision {
                Some(r) => format!("{name}@{r}"),
                None => name.to_owned(),
            };
            if let Some(stub) = self
                .missing_submodule_stubs
                .get(&key)
                .or_else(|| self.missing_submodule_stubs.get(name))
            {
                return Ok(Some((stub.clone(), FormatSource::Yang)));
            }
        }
        Ok(None)
    }
}

/// Composite module source serving first from [`LocalSchemaDirectory`] and falling back to a
/// secondary [`SourceModules`] (typically [`crate::schemas::CacheSchemas`]) when
/// `fallback_get_schema: true`.
pub struct CompositeSourceModules<'a> {
    primary: &'a LocalSchemaDirectory,
    fallback: &'a dyn SourceModules,
}

impl<'a> CompositeSourceModules<'a> {
    /// Creates a composite source with `primary` checked before `fallback`.
    pub fn new(primary: &'a LocalSchemaDirectory, fallback: &'a dyn SourceModules) -> Self {
        Self { primary, fallback }
    }
}

impl SourceModules for CompositeSourceModules<'_> {
    fn module_text(
        &self,
        name: &str,
        revision: Option<&str>,
    ) -> Result<Option<(String, FormatSource)>, YangError> {
        if let Some(local) = self.primary.local_text(name, revision)? {
            return Ok(Some(local));
        }
        if let Some(remote) = self.fallback.module_text(name, revision)? {
            return Ok(Some(remote));
        }
        // Only after `fallback` misses do we consult `allow_missing_submodules` stubs.
        self.primary.module_text(name, revision)
    }
}

struct WalkContext<'a> {
    allowed_roots: &'a [PathBuf],
    canonical_profile_dir: Option<&'a Path>,
    raw_search_prefix: &'a str,
    canonical_search_dir: &'a Path,
    recursive: bool,
    limits: LocalSchemaLimits,
    search_rank: usize,
    expected_checksums: Option<&'a HashMap<String, String>>,
}

fn walk_directory(
    dir: &Path,
    depth: usize,
    active_ancestors: &mut HashSet<PathBuf>,
    ctx: &WalkContext<'_>,
    total_files: &mut usize,
    total_bytes: &mut usize,
    by_identifier: &mut HashMap<String, Vec<IndexedYangFile>>,
) -> Result<(), ConnectionError> {
    let read_dir = fs::read_dir(dir).map_err(|e| ConnectionError::Io {
        path: dir.to_path_buf(),
        message: e.to_string(),
    })?;

    let mut entries = Vec::new();
    for item in read_dir {
        let entry = item.map_err(|e| ConnectionError::Io {
            path: dir.to_path_buf(),
            message: e.to_string(),
        })?;
        entries.push(entry.path());
    }
    entries.sort();

    for entry_path in entries {
        let sym_meta = fs::symlink_metadata(&entry_path).map_err(|e| ConnectionError::Io {
            path: entry_path.clone(),
            message: e.to_string(),
        })?;

        let canonical_target = verify_confined_target(&entry_path, ctx.allowed_roots)?;
        let target_meta = fs::metadata(&canonical_target).map_err(|e| ConnectionError::Io {
            path: canonical_target.clone(),
            message: e.to_string(),
        })?;

        if target_meta.is_dir() {
            if !ctx.recursive {
                continue;
            }
            let next_depth = depth.saturating_add(1);
            if next_depth > ctx.limits.max_depth {
                return Err(ConnectionError::DeniedOperation {
                    reason: format!(
                        "local-dir recursion depth limit ({}) exceeded at '{}'",
                        ctx.limits.max_depth,
                        entry_path.display()
                    ),
                });
            }
            if !active_ancestors.insert(canonical_target.clone()) {
                return Err(ConnectionError::DeniedOperation {
                    reason: format!(
                        "symlink directory cycle detected at '{}'",
                        entry_path.display()
                    ),
                });
            }
            let res = walk_directory(
                &canonical_target,
                next_depth,
                active_ancestors,
                ctx,
                total_files,
                total_bytes,
                by_identifier,
            );
            active_ancestors.remove(&canonical_target);
            res?;
            continue;
        }

        if !target_meta.is_file() && !sym_meta.file_type().is_symlink() {
            continue;
        }
        if !target_meta.is_file() {
            return Err(ConnectionError::DeniedOperation {
                reason: format!(
                    "local-dir entry '{}' does not point to a regular file",
                    entry_path.display()
                ),
            });
        }

        let Some(format) = detect_format(&entry_path) else {
            continue;
        };

        // Pre-read DoS enforcement!
        if total_files.saturating_add(1) > ctx.limits.max_files {
            return Err(ConnectionError::DeniedOperation {
                reason: format!(
                    "local-dir file count limit ({}) exceeded",
                    ctx.limits.max_files
                ),
            });
        }
        let file_len_u64 = target_meta.len();
        if file_len_u64 > ctx.limits.max_file_bytes as u64 {
            return Err(ConnectionError::MessageTooBig {
                limit: ctx.limits.max_file_bytes,
            });
        }
        let file_len =
            usize::try_from(file_len_u64).map_err(|_| ConnectionError::MessageTooBig {
                limit: ctx.limits.max_file_bytes,
            })?;
        if total_bytes.saturating_add(file_len) > ctx.limits.max_total_bytes {
            return Err(ConnectionError::MessageTooBig {
                limit: ctx.limits.max_total_bytes,
            });
        }

        let bytes = fs::read(&canonical_target).map_err(|e| ConnectionError::Io {
            path: canonical_target.clone(),
            message: e.to_string(),
        })?;
        if bytes.len() > ctx.limits.max_file_bytes {
            return Err(ConnectionError::MessageTooBig {
                limit: ctx.limits.max_file_bytes,
            });
        }
        if total_bytes.saturating_add(bytes.len()) > ctx.limits.max_total_bytes {
            return Err(ConnectionError::MessageTooBig {
                limit: ctx.limits.max_total_bytes,
            });
        }

        *total_files = total_files.saturating_add(1);
        *total_bytes = total_bytes.saturating_add(bytes.len());

        let sha256: [u8; 32] = Sha256::digest(&bytes).into();
        if let Some(manifest) = ctx.expected_checksums {
            verify_file_checksum(&entry_path, &canonical_target, &sha256, manifest, ctx)?;
        }

        let stem_name = entry_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("<unknown>");

        let text = String::from_utf8(bytes).map_err(|e| {
            ConnectionError::Schema(YangError::Syntax {
                module: stem_name.to_owned(),
                line: None,
                message: format!("invalid UTF-8 in {}: {e}", entry_path.display()),
            })
        })?;

        if format == FormatSource::Yin && text.contains("<!DOCTYPE") {
            return Err(ConnectionError::Schema(YangError::Syntax {
                module: stem_name.to_owned(),
                line: None,
                message: "<!DOCTYPE declaration forbidden in a YIN file".to_owned(),
            }));
        }

        let analysis = parse_module(&text, format).map_err(ConnectionError::Schema)?;
        validate_filename_matches_header(
            &entry_path,
            &analysis.name,
            analysis.revision.as_deref(),
        )?;
        let header_meta = extract_header_meta(&text, format)?;

        if header_meta.is_submodule && header_meta.belongs_to.is_none() {
            return Err(ConnectionError::Schema(YangError::Syntax {
                module: analysis.name,
                line: None,
                message: "submodule is missing a belongs-to statement".to_owned(),
            }));
        }

        let indexed = IndexedYangFile {
            identifier: analysis.name.clone(),
            revision: analysis.revision,
            format,
            is_submodule: header_meta.is_submodule,
            belongs_to: header_meta.belongs_to,
            namespace: header_meta.namespace,
            prefix: header_meta.prefix,
            yang_version_1_1: header_meta.yang_version_1_1,
            dependencies: analysis.dependencies,
            canonical_path: canonical_target,
            search_rank: ctx.search_rank,
            sha256,
        };

        by_identifier
            .entry(analysis.name)
            .or_default()
            .push(indexed);
    }

    Ok(())
}

fn validate_no_parent_or_control(raw_path: &str) -> Result<(), ConnectionError> {
    if raw_path.trim().is_empty() || raw_path.chars().any(char::is_control) {
        return Err(ConnectionError::DeniedOperation {
            reason: "local-dir path cannot be empty or contain control characters".to_owned(),
        });
    }
    if Path::new(raw_path)
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(ConnectionError::DeniedOperation {
            reason: format!("path traversal '..' forbidden in local-dir path '{raw_path}'"),
        });
    }
    Ok(())
}

fn verify_confined_target(
    target: &Path,
    allowed_roots: &[PathBuf],
) -> Result<PathBuf, ConnectionError> {
    let _sym = fs::symlink_metadata(target).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            ConnectionError::Io {
                path: target.to_path_buf(),
                message: e.to_string(),
            }
        } else {
            ConnectionError::DeniedOperation {
                reason: format!("cannot inspect '{}': {e}", target.display()),
            }
        }
    })?;

    let canonical = fs::canonicalize(target).map_err(|e| ConnectionError::DeniedOperation {
        reason: format!(
            "cannot canonicalize '{}' (broken or looping symlink): {e}",
            target.display()
        ),
    })?;

    if !allowed_roots.iter().any(|root| canonical.starts_with(root)) {
        return Err(ConnectionError::DeniedOperation {
            reason: format!(
                "path '{}' resolves outside allowed local-dir roots",
                target.display()
            ),
        });
    }

    Ok(canonical)
}

fn detect_format(path: &Path) -> Option<FormatSource> {
    let ext = path.extension()?.to_str()?;
    if ext.eq_ignore_ascii_case("yang") {
        Some(FormatSource::Yang)
    } else if ext.eq_ignore_ascii_case("yin") {
        Some(FormatSource::Yin)
    } else {
        None
    }
}

fn format_order(fmt: FormatSource) -> u8 {
    match fmt {
        FormatSource::Yang => 0,
        FormatSource::Yin => 1,
    }
}

fn validate_filename_matches_header(
    path: &Path,
    declared_name: &str,
    declared_rev: Option<&str>,
) -> Result<(), ConnectionError> {
    let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
        return Err(ConnectionError::Schema(YangError::InvalidLibrary {
            reason: format!("non-UTF-8 file name: {}", path.display()),
        }));
    };
    if let Some((file_mod, file_rev)) = stem.split_once('@') {
        if file_mod != declared_name {
            return Err(ConnectionError::Schema(YangError::InvalidLibrary {
                reason: format!(
                    "file '{}' declares identifier '{}', expected '{file_mod}'",
                    path.display(),
                    declared_name
                ),
            }));
        }
        if !is_revision(file_rev) || declared_rev != Some(file_rev) {
            return Err(ConnectionError::Schema(YangError::InvalidLibrary {
                reason: format!(
                    "file '{}' revision '{file_rev}' does not match declared revision '{}'",
                    path.display(),
                    declared_rev.unwrap_or("<none>")
                ),
            }));
        }
    } else if stem != declared_name {
        return Err(ConnectionError::Schema(YangError::InvalidLibrary {
            reason: format!(
                "file '{}' declares identifier '{}', expected '{stem}'",
                path.display(),
                declared_name
            ),
        }));
    }
    Ok(())
}

fn normalize_manifest_relpath(raw: &str) -> Result<String, ConnectionError> {
    let replaced = raw.trim().replace('\\', "/");
    let stripped = replaced.strip_prefix("./").unwrap_or(&replaced);
    if stripped.is_empty() || stripped.starts_with('/') || stripped.chars().any(char::is_control) {
        return Err(ConnectionError::DeniedOperation {
            reason: format!("invalid path '{raw}' in SHA-256 checksums manifest"),
        });
    }
    let mut parts = Vec::new();
    for seg in stripped.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(ConnectionError::DeniedOperation {
                reason: format!("path traversal '..' in SHA-256 checksums manifest: '{raw}'"),
            });
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        return Err(ConnectionError::DeniedOperation {
            reason: format!("empty path in SHA-256 checksums manifest: '{raw}'"),
        });
    }
    Ok(parts.join("/"))
}

fn load_checksums_manifest(
    canonical_profile_dir: &Path,
    rel_manifest: &str,
) -> Result<HashMap<String, String>, ConnectionError> {
    validate_no_parent_or_control(rel_manifest)?;
    if Path::new(rel_manifest).is_absolute() {
        return Err(ConnectionError::DeniedOperation {
            reason: "checksums_file must be relative to the profile directory".to_owned(),
        });
    }
    let candidate = canonical_profile_dir.join(rel_manifest);
    let canonical = verify_confined_target(&candidate, &[canonical_profile_dir.to_path_buf()])?;
    let meta = fs::metadata(&canonical).map_err(|e| ConnectionError::Io {
        path: canonical.clone(),
        message: e.to_string(),
    })?;
    if !meta.is_file() || meta.len() > MAX_CHECKSUMS_FILE_BYTES {
        return Err(ConnectionError::DeniedOperation {
            reason: format!(
                "checksums_file '{}' must be a regular file <= 16 MiB",
                candidate.display()
            ),
        });
    }
    let content = fs::read_to_string(&canonical).map_err(|e| ConnectionError::Io {
        path: canonical,
        message: e.to_string(),
    })?;

    let mut map = HashMap::new();
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((hex_part, rest)) = trimmed.split_once(char::is_whitespace) else {
            return Err(ConnectionError::DeniedOperation {
                reason: format!("malformed checksums_file at line {}", idx + 1),
            });
        };
        if hex_part.len() != 64 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ConnectionError::DeniedOperation {
                reason: format!(
                    "invalid SHA-256 hex digest in checksums_file at line {}",
                    idx + 1
                ),
            });
        }
        let rest_trimmed = rest.trim_start();
        let file_part = rest_trimmed.strip_prefix('*').unwrap_or(rest_trimmed);
        let norm_path = normalize_manifest_relpath(file_part)?;
        if map
            .insert(norm_path.clone(), hex_part.to_ascii_lowercase())
            .is_some()
        {
            return Err(ConnectionError::DeniedOperation {
                reason: format!("duplicate entry '{norm_path}' in checksums_file"),
            });
        }
    }
    Ok(map)
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn verify_file_checksum(
    entry_path: &Path,
    canonical_target: &Path,
    sha256: &[u8; 32],
    manifest: &HashMap<String, String>,
    ctx: &WalkContext<'_>,
) -> Result<(), ConnectionError> {
    let mut candidate_keys = Vec::new();
    if let Some(pdir) = ctx.canonical_profile_dir
        && let Ok(rel) = canonical_target.strip_prefix(pdir)
        && let Ok(norm) = normalize_manifest_relpath(&rel.to_string_lossy())
    {
        candidate_keys.push(norm);
    }
    if let Ok(rel_in_search) = entry_path.strip_prefix(ctx.canonical_search_dir) {
        let combined = Path::new(ctx.raw_search_prefix).join(rel_in_search);
        if let Ok(norm) = normalize_manifest_relpath(&combined.to_string_lossy())
            && !candidate_keys.contains(&norm)
        {
            candidate_keys.push(norm);
        }
        if let Ok(norm_short) = normalize_manifest_relpath(&rel_in_search.to_string_lossy())
            && !candidate_keys.contains(&norm_short)
        {
            candidate_keys.push(norm_short);
        }
    }

    let expected = candidate_keys
        .iter()
        .find_map(|k| manifest.get(k))
        .ok_or_else(|| ConnectionError::DeniedOperation {
            reason: format!(
                "indexed file '{}' is not listed in checksums_file",
                entry_path.display()
            ),
        })?;

    let actual = hex_encode(sha256);
    if &actual != expected {
        return Err(ConnectionError::DeniedOperation {
            reason: format!(
                "SHA-256 checksum mismatch for '{}': expected {expected}, computed {actual}",
                entry_path.display()
            ),
        });
    }
    Ok(())
}

struct HeaderMeta {
    is_submodule: bool,
    belongs_to: Option<String>,
    namespace: Option<String>,
    prefix: Option<String>,
    yang_version_1_1: bool,
}

#[derive(Debug, PartialEq, Eq)]
enum SimpleYangTok {
    Word(String),
    Plus,
    LBrace,
    RBrace,
    Semi,
}

struct SimpleYangTokenizer<'a> {
    text: &'a str,
    chars: std::iter::Peekable<std::str::CharIndices<'a>>,
}

impl<'a> SimpleYangTokenizer<'a> {
    fn new(text: &'a str) -> Self {
        Self {
            text,
            chars: text.char_indices().peekable(),
        }
    }

    fn skip_ws_and_comments(&mut self) {
        loop {
            while self
                .chars
                .peek()
                .is_some_and(|&(_, c)| matches!(c, ' ' | '\t' | '\r' | '\n'))
            {
                let _ = self.chars.next();
            }
            let Some(&(idx, '/')) = self.chars.peek() else {
                break;
            };
            let rest = &self.text[idx..];
            if rest.starts_with("//") {
                for (_, ch) in self.chars.by_ref() {
                    if ch == '\n' {
                        break;
                    }
                }
            } else if rest.starts_with("/*") {
                let _ = self.chars.next();
                let _ = self.chars.next();
                let mut prev_star = false;
                for (_, ch) in self.chars.by_ref() {
                    if prev_star && ch == '/' {
                        break;
                    }
                    prev_star = ch == '*';
                }
            } else {
                break;
            }
        }
    }

    fn next_raw_token(&mut self) -> Option<SimpleYangTok> {
        self.skip_ws_and_comments();
        let &(start_idx, ch) = self.chars.peek()?;
        match ch {
            '{' => {
                let _ = self.chars.next();
                Some(SimpleYangTok::LBrace)
            }
            '}' => {
                let _ = self.chars.next();
                Some(SimpleYangTok::RBrace)
            }
            ';' => {
                let _ = self.chars.next();
                Some(SimpleYangTok::Semi)
            }
            '+' => {
                let _ = self.chars.next();
                Some(SimpleYangTok::Plus)
            }
            '\'' => {
                let _ = self.chars.next();
                let mut val = String::new();
                for (_, c) in self.chars.by_ref() {
                    if c == '\'' {
                        break;
                    }
                    val.push(c);
                }
                Some(SimpleYangTok::Word(val))
            }
            '"' => {
                let _ = self.chars.next();
                let mut val = String::new();
                while let Some((_, c)) = self.chars.next() {
                    if c == '"' {
                        break;
                    }
                    if c == '\\' {
                        if let Some((_, esc)) = self.chars.next() {
                            match esc {
                                'n' => val.push('\n'),
                                't' => val.push('\t'),
                                '"' => val.push('"'),
                                '\\' => val.push('\\'),
                                other => {
                                    val.push('\\');
                                    val.push(other);
                                }
                            }
                        }
                    } else {
                        val.push(c);
                    }
                }
                Some(SimpleYangTok::Word(val))
            }
            _ => {
                let mut end_idx = self.text.len();
                while let Some(&(idx, c)) = self.chars.peek() {
                    if matches!(
                        c,
                        ' ' | '\t' | '\r' | '\n' | '{' | '}' | ';' | '\'' | '"' | '+'
                    ) {
                        end_idx = idx;
                        break;
                    }
                    if c == '/' {
                        let rest = &self.text[idx..];
                        if rest.starts_with("//") || rest.starts_with("/*") {
                            end_idx = idx;
                            break;
                        }
                    }
                    let _ = self.chars.next();
                }
                Some(SimpleYangTok::Word(
                    self.text[start_idx..end_idx].to_owned(),
                ))
            }
        }
    }

    fn collect_all(mut self) -> Vec<SimpleYangTok> {
        let mut out: Vec<SimpleYangTok> = Vec::new();
        while let Some(tok) = self.next_raw_token() {
            if tok == SimpleYangTok::Plus {
                if let Some(SimpleYangTok::Word(rhs)) = self.next_raw_token()
                    && let Some(SimpleYangTok::Word(lhs)) = out.last_mut()
                {
                    lhs.push_str(&rhs);
                    continue;
                }
            } else {
                out.push(tok);
            }
        }
        out
    }
}

fn extract_header_meta(text: &str, format: FormatSource) -> Result<HeaderMeta, ConnectionError> {
    match format {
        FormatSource::Yang => Ok(extract_yang_meta(text)),
        FormatSource::Yin => extract_yin_meta(text),
    }
}

fn extract_yang_meta(text: &str) -> HeaderMeta {
    let tokens = SimpleYangTokenizer::new(text).collect_all();
    let is_submodule = matches!(tokens.first(), Some(SimpleYangTok::Word(w)) if w == "submodule");

    let mut belongs_to = None;
    let mut namespace = None;
    let mut prefix = None;
    let mut yang_version_1_1 = false;

    let mut depth = 0usize;
    let mut in_belongs_to = false;
    let mut stmt_words: Vec<String> = Vec::new();

    for tok in tokens {
        match tok {
            SimpleYangTok::Word(w) => {
                if depth <= 2 {
                    stmt_words.push(w);
                }
            }
            SimpleYangTok::LBrace => {
                if depth == 1 {
                    if stmt_words.first().map(String::as_str) == Some("belongs-to")
                        && let Some(parent) = stmt_words.get(1)
                    {
                        belongs_to = Some(parent.clone());
                        in_belongs_to = true;
                    }
                    check_depth1_stmt(
                        &stmt_words,
                        &mut namespace,
                        &mut prefix,
                        &mut yang_version_1_1,
                    );
                }
                stmt_words.clear();
                depth = depth.saturating_add(1);
            }
            SimpleYangTok::Semi => {
                if depth == 1 {
                    check_depth1_stmt(
                        &stmt_words,
                        &mut namespace,
                        &mut prefix,
                        &mut yang_version_1_1,
                    );
                } else if depth == 2
                    && in_belongs_to
                    && stmt_words.first().map(String::as_str) == Some("prefix")
                    && let Some(p) = stmt_words.get(1)
                {
                    prefix = Some(p.clone());
                }
                stmt_words.clear();
            }
            SimpleYangTok::RBrace => {
                if depth == 2 {
                    in_belongs_to = false;
                }
                depth = depth.saturating_sub(1);
                stmt_words.clear();
            }
            SimpleYangTok::Plus => {}
        }
    }

    HeaderMeta {
        is_submodule,
        belongs_to,
        namespace,
        prefix,
        yang_version_1_1,
    }
}

fn check_depth1_stmt(
    words: &[String],
    namespace: &mut Option<String>,
    prefix: &mut Option<String>,
    yang_version_1_1: &mut bool,
) {
    match words.first().map(String::as_str) {
        Some("namespace") => {
            if namespace.is_none()
                && let Some(ns) = words.get(1)
            {
                *namespace = Some(ns.clone());
            }
        }
        Some("prefix") => {
            if prefix.is_none()
                && let Some(p) = words.get(1)
            {
                *prefix = Some(p.clone());
            }
        }
        Some("yang-version") if words.get(1).map(String::as_str) == Some("1.1") => {
            *yang_version_1_1 = true;
        }
        _ => {}
    }
}

fn extract_yin_meta(text: &str) -> Result<HeaderMeta, ConnectionError> {
    let mut reader = Reader::from_str(text);
    reader.config_mut().trim_text(true);

    let mut depth = 0usize;
    let mut is_submodule = false;
    let mut belongs_to = None;
    let mut namespace = None;
    let mut prefix = None;
    let mut yang_version_1_1 = false;
    let mut in_belongs_to = false;

    loop {
        match reader.read_event() {
            Ok(Event::Start(ref e)) => {
                let local = e.local_name();
                if depth == 0 {
                    is_submodule = local.as_ref() == "submodule";
                } else if depth == 1 {
                    match local.as_ref() {
                        "namespace" => {
                            if let Some(uri) = yin_attr(e, "uri") {
                                namespace = Some(uri);
                            }
                        }
                        "prefix" => {
                            if let Some(val) = yin_attr(e, "value") {
                                prefix = Some(val);
                            }
                        }
                        "yang-version" => {
                            if yin_attr(e, "value").as_deref() == Some("1.1") {
                                yang_version_1_1 = true;
                            }
                        }
                        "belongs-to" => {
                            belongs_to = yin_attr(e, "module");
                            in_belongs_to = true;
                        }
                        _ => {}
                    }
                } else if depth == 2 && in_belongs_to && local.as_ref() == "prefix" {
                    prefix = yin_attr(e, "value");
                }
                depth = depth.saturating_add(1);
            }
            Ok(Event::Empty(ref e)) => {
                let local = e.local_name();
                if depth == 0 {
                    is_submodule = local.as_ref() == "submodule";
                } else if depth == 1 {
                    match local.as_ref() {
                        "namespace" => {
                            if let Some(uri) = yin_attr(e, "uri") {
                                namespace = Some(uri);
                            }
                        }
                        "prefix" => {
                            if let Some(val) = yin_attr(e, "value") {
                                prefix = Some(val);
                            }
                        }
                        "yang-version" => {
                            if yin_attr(e, "value").as_deref() == Some("1.1") {
                                yang_version_1_1 = true;
                            }
                        }
                        "belongs-to" => {
                            belongs_to = yin_attr(e, "module");
                        }
                        _ => {}
                    }
                } else if depth == 2 && in_belongs_to && local.as_ref() == "prefix" {
                    prefix = yin_attr(e, "value");
                }
            }
            Ok(Event::End(_)) => {
                if depth == 2 {
                    in_belongs_to = false;
                }
                depth = depth.saturating_sub(1);
            }
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(e) => {
                return Err(ConnectionError::XmlInvalid {
                    reason: format!("invalid YIN XML: {e}"),
                });
            }
        }
    }

    Ok(HeaderMeta {
        is_submodule,
        belongs_to,
        namespace,
        prefix,
        yang_version_1_1,
    })
}

fn yin_attr(e: &quick_xml::events::BytesStart<'_>, attr_name: &str) -> Option<String> {
    for attr in e.attributes().flatten() {
        if attr.key.local_name().as_ref() == attr_name
            && let Ok(val) = quick_xml::escape::unescape(attr.value.as_ref())
        {
            return Some(val.into_owned());
        }
    }
    None
}

fn build_missing_submodule_stubs(
    by_identifier: &HashMap<String, Vec<IndexedYangFile>>,
) -> HashMap<String, String> {
    let mut stubs = HashMap::new();
    let mut sorted_ids: Vec<&String> = by_identifier.keys().collect();
    sorted_ids.sort();

    for id in sorted_ids {
        let Some(cands) = by_identifier.get(id) else {
            continue;
        };
        for parent in cands {
            let parent_module = if parent.is_submodule {
                parent.belongs_to.as_deref().unwrap_or(&parent.identifier)
            } else {
                parent.identifier.as_str()
            };
            let prefix = parent.prefix.as_deref().unwrap_or("p");
            let version_stmt = if parent.yang_version_1_1 {
                "  yang-version 1.1;\n"
            } else {
                ""
            };
            for dep in &parent.dependencies {
                if !matches!(dep.kind, DependencyKind::Inclusion) {
                    continue;
                }
                let exact_present = match &dep.revision {
                    Some(r) => by_identifier
                        .get(&dep.name)
                        .is_some_and(|list| list.iter().any(|f| f.revision.as_deref() == Some(r))),
                    None => by_identifier.contains_key(&dep.name),
                };
                if exact_present {
                    continue;
                }
                let rev_stmt = match &dep.revision {
                    Some(r) => format!("  revision {r};\n"),
                    None => String::new(),
                };
                let stub_text = format!(
                    "submodule {} {{\n{version_stmt}  belongs-to {parent_module} {{\n    prefix {prefix};\n  }}\n{rev_stmt}}}\n",
                    dep.name
                );
                if let Some(ref r) = dep.revision {
                    stubs
                        .entry(format!("{}@{r}", dep.name))
                        .or_insert_with(|| stub_text.clone());
                }
                stubs.entry(dep.name.clone()).or_insert(stub_text);
            }
        }
    }
    stubs
}

fn compute_index_digest(
    by_identifier: &HashMap<String, Vec<IndexedYangFile>>,
    allow_missing_submodules: bool,
) -> [u8; 32] {
    let mut ordered: BTreeMap<&str, &[IndexedYangFile]> = BTreeMap::new();
    for (k, v) in by_identifier {
        ordered.insert(k.as_str(), v.as_slice());
    }
    let mut hasher = Sha256::new();
    hasher.update(b"nos-local-schemas-v1\n");
    hasher.update(if allow_missing_submodules {
        b"allow_missing_submodules=1\n"
    } else {
        b"allow_missing_submodules=0\n"
    });
    for (id, list) in ordered {
        for item in list {
            hasher.update(id.as_bytes());
            hasher.update(b"\t");
            hasher.update(item.revision.as_deref().unwrap_or("-").as_bytes());
            hasher.update(b"\t");
            hasher.update(if item.is_submodule {
                b"sub\t"
            } else {
                b"mod\t"
            });
            hasher.update(item.search_rank.to_le_bytes());
            hasher.update(b"\t");
            hasher.update(item.sha256);
            hasher.update(b"\n");
        }
    }
    hasher.finalize().into()
}
