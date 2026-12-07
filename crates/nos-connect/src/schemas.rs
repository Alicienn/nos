//! Retrieval of device schemas: module list, `get-schema` (RFC 6022) and
//! local cache.
//!
//! The brief forbids copying a vendor's models into the repository: they
//! are downloaded **from the device** (`get-schema`) to a cache directory chosen by
//! configuration, outside the repository. This module provides:
//!
//! - [`list_schemas`]: the device's `/netconf-state/schemas` list (RFC 6022 §2);
//! - [`download_schema`]: one module per `get-schema` (RFC 6022 §3.1);
//! - [`read_library`]: the device's module set (YANG library RFC 8525, otherwise
//!   `modules-state` RFC 7895, completed by the `<hello>`) in the form of a
//!   `nos_yang::library::ModuleSet`;
//! - [`CacheSchemas`]: the cache, which implements `nos_yang::library::SourceModules` so that
//!   `ContextBuilder::from_set` compiles the models.
//!
//! Known risk: a `import` without `revision-date` may be resolved to a different revision
//! than the one the device uses (open point, see the proposal).
//!
//! M5 call chain: `read_library` → `DeviceProfile::apply_selection` →
//! `CacheSchemas::fill` → `ContextBuilder::from_set(set, cache).compile()`.
//!
//! ```no_run
//! use std::path::PathBuf;
//! use nos_connect::netconf_client::DeviceSession;
//! use nos_connect::schemas::{read_library, CacheSchemas};
//! use nos_yang::context::ContextBuilder;
//! # async fn example<S: DeviceSession>(session: &mut S) -> Result<(), Box<dyn std::error::Error>> {
//! let set = read_library(session).await?;
//! let mut cache = CacheSchemas::new(PathBuf::from("/var/cache/nos/modeles/pe1"))?;
//! cache.fill(session, &set).await?;
//! let _context = ContextBuilder::from_set(&set, &cache)?.compile()?;
//! # Ok(()) }
//! ```

use std::collections::{HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

use nos_yang::context::{FormatSource, parse_module};
use nos_yang::errors::YangError;
use nos_yang::library::{LibraryIdentifier, ModuleSet, SourceModules};
use quick_xml::Reader;
use quick_xml::events::Event;

use crate::errors::ConnectionError;
use crate::netconf_client::{CAP_MONITORING, DeviceSession, Filter};

/// A schema from the list `/netconf-state/schemas` (RFC 6022 §2.1.3). Each version of a module
/// is a separate entry.
///
/// ```
/// use nos_connect::schemas::RemoteSchema;
/// let s = RemoteSchema {
///     identifier: "ex-conf".to_owned(),
///     version: Some("2024-01-10".to_owned()),
///     format: "yang".to_owned(),
///     namespace: "urn:ex:conf".to_owned(),
///     locations: vec!["NETCONF".to_owned()],
/// };
/// assert!(s.is_yang());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteSchema {
    /// `identifier`: module name.
    pub identifier: String,
    /// `version`: revision; `None` if the device leaves it empty.
    pub version: Option<String>,
    /// `format`: `yang`, `yin`... (the identity name, without module prefix).
    pub format: String,
    /// `namespace`.
    pub namespace: String,
    /// `location`: `NETCONF` (get-schema) or URLs. URLs are **never** followed.
    pub locations: Vec<String>,
}

impl RemoteSchema {
    /// `true` if `format` equals `yang`.
    pub fn is_yang(&self) -> bool {
        self.format == "yang"
    }
}

/// Reads `/netconf-state/schemas` through a filtered `<get>` (subtree): list of all schemas
/// the device serves via `get-schema`, sorted by identifier then version.
pub async fn list_schemas<S: DeviceSession>(
    session: &mut S,
) -> Result<Vec<RemoteSchema>, ConnectionError> {
    if !session.capabilities().monitoring {
        return Err(ConnectionError::AbsentCapability {
            capability: "ietf-netconf-monitoring".to_owned(),
        });
    }

    let filter = Filter::Subtree(
        format!("<netconf-state xmlns=\"{CAP_MONITORING}\"><schemas/></netconf-state>")
            .into_bytes(),
    );

    let response = session.read_state(Some(&filter)).await?;
    let mut list = parse_xml_schemas(&response)?;
    list.sort_by(|a, b| {
        a.identifier
            .cmp(&b.identifier)
            .then_with(|| a.version.cmp(&b.version))
    });
    Ok(list)
}

fn parse_xml_schemas(xml: &[u8]) -> Result<Vec<RemoteSchema>, ConnectionError> {
    let text = std::str::from_utf8(xml).map_err(|e| ConnectionError::XmlInvalid {
        reason: format!("invalid UTF-8: {e}"),
    })?;

    if text.contains("<!DOCTYPE") {
        return Err(ConnectionError::XmlInvalid {
            reason: "<!DOCTYPE declaration forbidden".to_owned(),
        });
    }

    let mut reader = Reader::from_str(text);
    reader.config_mut().trim_text(true);

    let mut buf = Vec::new();
    let mut list = Vec::new();

    let mut in_schema = false;
    let mut field_current: Option<String> = None;
    let mut ongoing_text = String::new();

    let mut id_opt: Option<String> = None;
    let mut version_opt: Option<String> = None;
    let mut format_opt: Option<String> = None;
    let mut ns_opt: Option<String> = None;
    let mut locations = Vec::new();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(ref e)) => {
                let local = e.local_name();
                let name = local.as_ref().to_owned();
                if name == "schema" {
                    in_schema = true;
                    id_opt = None;
                    version_opt = None;
                    format_opt = None;
                    ns_opt = None;
                    locations.clear();
                } else if in_schema {
                    field_current = Some(name);
                    ongoing_text.clear();
                }
            }
            Ok(Event::Empty(ref e)) => {
                let local = e.local_name();
                if local.as_ref() == "schema" {
                    return Err(ConnectionError::XmlInvalid {
                        reason: "<identifier> element missing in <schema>".to_owned(),
                    });
                }
            }
            Ok(Event::Text(ref e)) => {
                if in_schema {
                    let dec = quick_xml::escape::unescape(e.as_ref()).map_err(|err| {
                        ConnectionError::XmlInvalid {
                            reason: format!("invalid XML entity: {err}"),
                        }
                    })?;
                    ongoing_text.push_str(&dec);
                }
            }
            Ok(Event::GeneralRef(ref r)) => {
                if in_schema {
                    let ref_str = format!("&{};", r.as_ref());
                    let s = quick_xml::escape::unescape(&ref_str).map_err(|err| {
                        ConnectionError::XmlInvalid {
                            reason: format!("invalid XML entity: {err}"),
                        }
                    })?;
                    ongoing_text.push_str(&s);
                }
            }
            Ok(Event::End(ref e)) => {
                let local = e.local_name();
                let name = local.as_ref().to_owned();
                if name == "schema" {
                    in_schema = false;
                    let id = id_opt.take().filter(|s| !s.is_empty()).ok_or_else(|| {
                        ConnectionError::XmlInvalid {
                            reason: "<identifier> element missing in <schema>".to_owned(),
                        }
                    })?;
                    let format = format_opt.take().filter(|s| !s.is_empty()).ok_or_else(|| {
                        ConnectionError::XmlInvalid {
                            reason: "<format> element missing in <schema>".to_owned(),
                        }
                    })?;
                    let space = ns_opt.take().unwrap_or_default();

                    list.push(RemoteSchema {
                        identifier: id,
                        version: version_opt.take(),
                        format,
                        namespace: space,
                        locations: std::mem::take(&mut locations),
                    });
                } else if in_schema {
                    if let Some(field) = field_current.take() {
                        let txt = ongoing_text.trim().to_owned();
                        match field.as_str() {
                            "identifier" => id_opt = Some(txt),
                            "version" if !txt.is_empty() => version_opt = Some(txt),
                            // An identityref is sent as `ncm:yang`: keep the identity name only.
                            "format" => {
                                format_opt = Some(match txt.rsplit_once(':') {
                                    Some((_, name)) => name.to_owned(),
                                    None => txt,
                                });
                            }
                            "namespace" => ns_opt = Some(txt),
                            "location" if !txt.is_empty() => locations.push(txt),
                            _ => {}
                        }
                    }
                    ongoing_text.clear();
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => {
                return Err(ConnectionError::XmlInvalid {
                    reason: format!("XML error: {e}"),
                });
            }
            _ => {}
        }
        buf.clear();
    }

    Ok(list)
}

/// Downloads the text of a module by `get-schema` (format `yang`).
pub async fn download_schema<S: DeviceSession>(
    session: &mut S,
    identifier: &str,
    version: Option<&str>,
) -> Result<String, ConnectionError> {
    if !session.capabilities().monitoring {
        return Err(ConnectionError::AbsentCapability {
            capability: "ietf-netconf-monitoring".to_owned(),
        });
    }

    session.obtain_schema(identifier, version, "yang").await
}

/// Maximum cap on the number of modules processed in the cache (DoS protection against hostile devices).
pub const MODULE_CAP: usize = 4_096;

/// Maximum cap on the cumulative bytes of YANG models processed in the cache (64 MiB, DoS protection).
pub const BYTES_CAP: usize = 64 * 1024 * 1024;

/// Reads the device's module set.
pub async fn read_library<S: DeviceSession>(session: &mut S) -> Result<ModuleSet, ConnectionError> {
    let caps = session.capabilities().clone();
    let mut library_read: Option<ModuleSet> = None;

    let attempts: Vec<&str> = match caps.library {
        Some(LibraryIdentifier::Rfc8525 { .. }) | None => {
            vec!["yang-library", "modules-state"]
        }
        Some(LibraryIdentifier::Rfc7895 { .. }) => vec!["modules-state"],
    };

    for attempt in attempts {
        let filter_xml = if attempt == "yang-library" {
            b"<yang-library xmlns=\"urn:ietf:params:xml:ns:yang:ietf-yang-library\"/>".to_vec()
        } else {
            b"<modules-state xmlns=\"urn:ietf:params:xml:ns:yang:ietf-yang-library\"/>".to_vec()
        };
        let filter = Filter::Subtree(filter_xml);

        match session.read_state(Some(&filter)).await {
            Ok(bytes) => {
                if !bytes.is_empty() {
                    match ModuleSet::from_library_xml(&bytes, "ietf-datastores:running") {
                        Ok(j) => {
                            library_read = Some(j);
                            break;
                        }
                        Err(e) => {
                            tracing::debug!("library decoding failed for {attempt}: {e}");
                        }
                    }
                }
            }
            Err(e) => {
                if let ConnectionError::Rpc { .. } = e.cause() {
                    tracing::debug!("RPC error while reading {attempt}: {e}");
                } else {
                    return Err(e);
                }
            }
        }
    }

    let set_hello =
        ModuleSet::from_capabilities(&caps.all_of_them).map_err(ConnectionError::Schema);

    match (library_read, set_hello) {
        (Some(mut library), Ok(hello)) => {
            library
                .complete_with(&hello)
                .map_err(ConnectionError::Schema)?;
            Ok(library)
        }
        (Some(library), Err(_)) => Ok(library),
        (None, Ok(hello)) => Ok(hello),
        (None, Err(e)) => Err(e),
    }
}

/// Cache of downloaded models: one `name@revision.yang` file per module (`name.yang` if the
/// revision is unknown), in a directory **outside the repository**.
#[derive(Debug, Clone)]
pub struct CacheSchemas {
    _directory: PathBuf,
}

impl CacheSchemas {
    /// Opens (and creates if needed, with its parents) the cache directory.
    pub fn new(directory: PathBuf) -> Result<CacheSchemas, ConnectionError> {
        verify_outside_repository(&directory)?;

        fs::create_dir_all(&directory).map_err(|e| ConnectionError::Io {
            path: directory.clone(),
            message: e.to_string(),
        })?;

        Ok(CacheSchemas {
            _directory: directory,
        })
    }

    /// Cache directory.
    pub fn directory(&self) -> &Path {
        &self._directory
    }

    /// Downloads into the cache the modules of the set that are not there,
    /// with their dependencies, and returns the **number of files written**.
    ///
    /// # Limits (DoS protection)
    ///
    /// To prevent a hostile device from serving modules indefinitely or exhausting resources,
    /// two strict caps are applied:
    /// - [`MODULE_CAP`]: at most 4,096 modules processed; beyond that, returns
    ///   [`ConnectionError::DeniedOperation`].
    /// - [`BYTES_CAP`]: at most 64 MiB of cumulative schema bytes; beyond that, returns
    ///   [`ConnectionError::MessageTooBig`].
    pub async fn fill<S: DeviceSession>(
        &mut self,
        session: &mut S,
        set: &ModuleSet,
    ) -> Result<usize, ConnectionError> {
        let mut written_files = 0;
        let mut total_bytes = 0usize;
        let mut queue_to_process: VecDeque<(String, Option<String>)> = VecDeque::new();
        let mut already_seen: HashSet<(String, Option<String>)> = HashSet::new();

        // Adds all entries of the set and their submodules
        for e in set.entries() {
            if already_seen.len() >= MODULE_CAP {
                return Err(ConnectionError::DeniedOperation {
                    reason: format!("module count limit ({MODULE_CAP}) exceeded"),
                });
            }
            validate_name_and_revision(&e.name, e.revision.as_deref())?;
            queue_to_process.push_back((e.name.clone(), e.revision.clone()));
            already_seen.insert((e.name.clone(), e.revision.clone()));

            for (sm_nom, sm_rev) in &e.sub_modules {
                if already_seen.len() >= MODULE_CAP {
                    return Err(ConnectionError::DeniedOperation {
                        reason: format!("module count limit ({MODULE_CAP}) exceeded"),
                    });
                }
                validate_name_and_revision(sm_nom, sm_rev.as_deref())?;
                if already_seen.insert((sm_nom.clone(), sm_rev.clone())) {
                    queue_to_process.push_back((sm_nom.clone(), sm_rev.clone()));
                }
            }
        }

        // Cache of the remote schema list (read at most once)
        let mut schemas_remote: Option<Vec<RemoteSchema>> = None;

        while let Some((name, revision)) = queue_to_process.pop_front() {
            let file_name = match &revision {
                Some(r) => format!("{name}@{r}.yang"),
                None => format!("{name}.yang"),
            };
            let path_target = self._directory.join(&file_name);

            let yang_text = if path_target.exists() {
                // Already present in the cache
                let content =
                    fs::read_to_string(&path_target).map_err(|e| ConnectionError::Io {
                        path: path_target.clone(),
                        message: e.to_string(),
                    })?;
                if total_bytes.saturating_add(content.len()) > BYTES_CAP {
                    return Err(ConnectionError::MessageTooBig { limit: BYTES_CAP });
                }
                total_bytes = total_bytes.saturating_add(content.len());
                content
            } else {
                // Download needed
                if !session.capabilities().monitoring {
                    return Err(ConnectionError::AbsentCapability {
                        capability: "ietf-netconf-monitoring".to_owned(),
                    });
                }

                let content = session
                    .obtain_schema(&name, revision.as_deref(), "yang")
                    .await?;

                if total_bytes.saturating_add(content.len()) > BYTES_CAP {
                    return Err(ConnectionError::MessageTooBig { limit: BYTES_CAP });
                }
                total_bytes = total_bytes.saturating_add(content.len());

                // Checks that the text parses and matches the requested module
                let analysis =
                    parse_module(&content, FormatSource::Yang).map_err(ConnectionError::Schema)?;
                if analysis.name != name {
                    return Err(ConnectionError::Schema(YangError::InvalidLibrary {
                        reason: format!(
                            "expected module name '{}', found '{}'",
                            name, analysis.name
                        ),
                    }));
                }
                let rev_different = match (&revision, &analysis.revision) {
                    (Some(r), Some(r_ann)) => r != r_ann,
                    _ => false,
                };
                if rev_different {
                    return Err(ConnectionError::Schema(YangError::InvalidLibrary {
                        reason: format!(
                            "expected revision '{}', found '{}'",
                            revision.as_deref().unwrap_or_default(),
                            analysis.revision.as_deref().unwrap_or_default()
                        ),
                    }));
                }

                // Atomic write
                write_file_atomic(&path_target, &content)?;
                written_files += 1;
                content
            };

            // Recursive dependency analysis
            let analysis =
                parse_module(&yang_text, FormatSource::Yang).map_err(ConnectionError::Schema)?;

            for dep_item in analysis.dependencies {
                let dependency_name = dep_item.name;
                let mut dependency_revision = dep_item.revision;

                // If no revision is specified in the import/include, look for the latest
                if dependency_revision.is_none() {
                    if schemas_remote.is_none() && session.capabilities().monitoring {
                        schemas_remote = Some(list_schemas(session).await?);
                    }
                    if let Some(list) = &schemas_remote {
                        let mut revisions_candidates: Vec<&String> = list
                            .iter()
                            .filter(|s| s.identifier == dependency_name)
                            .filter_map(|s| s.version.as_ref())
                            .collect();
                        revisions_candidates.sort();
                        if let Some(more_recent_entry) = revisions_candidates.last() {
                            dependency_revision = Some((*more_recent_entry).clone());
                        }
                    }
                }

                if already_seen.insert((dependency_name.clone(), dependency_revision.clone())) {
                    if already_seen.len() > MODULE_CAP {
                        return Err(ConnectionError::DeniedOperation {
                            reason: format!("module count limit ({MODULE_CAP}) exceeded"),
                        });
                    }
                    validate_name_and_revision(&dependency_name, dependency_revision.as_deref())?;
                    queue_to_process.push_back((dependency_name, dependency_revision));
                }
            }
        }

        Ok(written_files)
    }

    /// Downloads into the cache only the modules of `set` (and their transitive dependencies)
    /// that are **absent** from `local`, returning the number of newly downloaded files.
    ///
    /// Modules already served by `local` or bundled with `libyang` trigger **zero**
    /// `<get-schema>` RPCs on `session`.
    pub async fn fill_missing_with_local<S: DeviceSession>(
        &mut self,
        session: &mut S,
        set: &ModuleSet,
        local: &crate::local_schemas::LocalSchemaDirectory,
    ) -> Result<usize, ConnectionError> {
        const LIBYANG_BUILTINS: [&str; 7] = [
            "ietf-yang-metadata",
            "yang",
            "ietf-inet-types",
            "ietf-yang-types",
            "ietf-datastores",
            "ietf-yang-schema-mount",
            "ietf-yang-structure-ext",
        ];

        let mut written_files = 0;
        let mut total_bytes = 0usize;
        let mut queue_to_process: VecDeque<(String, Option<String>, bool)> = VecDeque::new();
        let mut already_seen: HashSet<(String, Option<String>)> = HashSet::new();

        for e in set.entries() {
            if already_seen.len() >= MODULE_CAP {
                return Err(ConnectionError::DeniedOperation {
                    reason: format!("module count limit ({MODULE_CAP}) exceeded"),
                });
            }
            validate_name_and_revision(&e.name, e.revision.as_deref())?;
            queue_to_process.push_back((e.name.clone(), e.revision.clone(), false));
            already_seen.insert((e.name.clone(), e.revision.clone()));

            for (sm_name, sm_rev) in &e.sub_modules {
                if already_seen.len() >= MODULE_CAP {
                    return Err(ConnectionError::DeniedOperation {
                        reason: format!("module count limit ({MODULE_CAP}) exceeded"),
                    });
                }
                validate_name_and_revision(sm_name, sm_rev.as_deref())?;
                if already_seen.insert((sm_name.clone(), sm_rev.clone())) {
                    queue_to_process.push_back((sm_name.clone(), sm_rev.clone(), true));
                }
            }
        }

        let mut schemas_remote: Option<Vec<RemoteSchema>> = None;

        while let Some((name, revision, is_inclusion)) = queue_to_process.pop_front() {
            let (text, format) = if let Some((local_text, local_fmt)) = local
                .local_text(&name, revision.as_deref())
                .map_err(ConnectionError::Schema)?
            {
                (local_text, local_fmt)
            } else if !is_inclusion && LIBYANG_BUILTINS.contains(&name.as_str()) {
                continue;
            } else {
                let file_name = match &revision {
                    Some(r) => format!("{name}@{r}.yang"),
                    None => format!("{name}.yang"),
                };
                let path_target = self._directory.join(&file_name);
                if path_target.exists() {
                    let content =
                        fs::read_to_string(&path_target).map_err(|e| ConnectionError::Io {
                            path: path_target.clone(),
                            message: e.to_string(),
                        })?;
                    if total_bytes.saturating_add(content.len()) > BYTES_CAP {
                        return Err(ConnectionError::MessageTooBig { limit: BYTES_CAP });
                    }
                    total_bytes = total_bytes.saturating_add(content.len());
                    (content, FormatSource::Yang)
                } else {
                    if !session.capabilities().monitoring {
                        return Err(ConnectionError::AbsentCapability {
                            capability: "ietf-netconf-monitoring".to_owned(),
                        });
                    }
                    let content = session
                        .obtain_schema(&name, revision.as_deref(), "yang")
                        .await?;
                    if total_bytes.saturating_add(content.len()) > BYTES_CAP {
                        return Err(ConnectionError::MessageTooBig { limit: BYTES_CAP });
                    }
                    total_bytes = total_bytes.saturating_add(content.len());
                    let analysis = parse_module(&content, FormatSource::Yang)
                        .map_err(ConnectionError::Schema)?;
                    if analysis.name != name {
                        return Err(ConnectionError::Schema(YangError::InvalidLibrary {
                            reason: format!(
                                "expected module name '{}', found '{}'",
                                name, analysis.name
                            ),
                        }));
                    }
                    if let (Some(r), Some(r_ann)) = (&revision, &analysis.revision)
                        && r != r_ann
                    {
                        return Err(ConnectionError::Schema(YangError::InvalidLibrary {
                            reason: format!("expected revision '{r}', found '{r_ann}'"),
                        }));
                    }
                    write_file_atomic(&path_target, &content)?;
                    written_files += 1;
                    (content, FormatSource::Yang)
                }
            };

            let analysis = parse_module(&text, format).map_err(ConnectionError::Schema)?;
            for dep_item in analysis.dependencies {
                let dep_is_inclusion =
                    matches!(dep_item.kind, nos_yang::context::DependencyKind::Inclusion);
                let dependency_name = dep_item.name;
                let mut dependency_revision = dep_item.revision;

                if dependency_revision.is_none()
                    && !local.contains_identifier(&dependency_name)
                    && (dep_is_inclusion || !LIBYANG_BUILTINS.contains(&dependency_name.as_str()))
                {
                    if schemas_remote.is_none() && session.capabilities().monitoring {
                        schemas_remote = Some(list_schemas(session).await?);
                    }
                    if let Some(list) = &schemas_remote {
                        let mut revisions_candidates: Vec<&String> = list
                            .iter()
                            .filter(|s| s.identifier == dependency_name)
                            .filter_map(|s| s.version.as_ref())
                            .collect();
                        revisions_candidates.sort();
                        if let Some(more_recent_entry) = revisions_candidates.last() {
                            dependency_revision = Some((*more_recent_entry).clone());
                        }
                    }
                }

                if already_seen.insert((dependency_name.clone(), dependency_revision.clone())) {
                    if already_seen.len() > MODULE_CAP {
                        return Err(ConnectionError::DeniedOperation {
                            reason: format!("module count limit ({MODULE_CAP}) exceeded"),
                        });
                    }
                    validate_name_and_revision(&dependency_name, dependency_revision.as_deref())?;
                    queue_to_process.push_back((
                        dependency_name,
                        dependency_revision,
                        dep_is_inclusion,
                    ));
                }
            }
        }

        Ok(written_files)
    }
}

fn verify_outside_repository(path: &Path) -> Result<(), ConnectionError> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        match std::env::current_dir() {
            Ok(cwd) => cwd.join(path),
            Err(e) => {
                return Err(ConnectionError::Io {
                    path: path.to_path_buf(),
                    message: e.to_string(),
                });
            }
        }
    };

    for ancestor in absolute.ancestors() {
        let git = ancestor.join(".git");
        let crates = ancestor.join("crates");
        if git.exists() && crates.is_dir() {
            return Err(ConnectionError::CacheInRepository {
                path: path.to_path_buf(),
            });
        }
    }

    Ok(())
}

pub(crate) fn validate_name_and_revision(
    name: &str,
    revision: Option<&str>,
) -> Result<(), ConnectionError> {
    if !is_identifier(name) {
        return Err(ConnectionError::Schema(YangError::InvalidLibrary {
            reason: format!("invalid module identifier: '{name}'"),
        }));
    }
    if let Some(r) = revision.filter(|r| !is_revision(r)) {
        return Err(ConnectionError::Schema(YangError::InvalidLibrary {
            reason: format!("invalid revision (expected YYYY-MM-DD): '{r}'"),
        }));
    }
    Ok(())
}

pub(crate) fn is_identifier(s: &str) -> bool {
    if s.is_empty() || s.len() > 255 {
        return false;
    }
    let mut chars = s.chars();
    let first = match chars.next() {
        Some(c) => c,
        None => return false,
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
}

pub(crate) fn is_revision(s: &str) -> bool {
    if s.len() != 10 {
        return false;
    }
    let b = s.as_bytes();
    b[4] == b'-'
        && b[7] == b'-'
        && b[0..4].iter().all(u8::is_ascii_digit)
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[8..10].iter().all(u8::is_ascii_digit)
}

fn write_file_atomic(path: &Path, content: &str) -> Result<(), ConnectionError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    // Two tasks of the same process may write the same module: the temporary name carries a
    // process-wide unique counter next to the pid so that they never share a temporary file.
    static TEMP_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let temp_file = parent.join(format!(
        ".tmp-{}-{}-{}",
        path.file_name().unwrap_or_default().to_string_lossy(),
        std::process::id(),
        TEMP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));

    fs::write(&temp_file, content).map_err(|e| ConnectionError::Io {
        path: temp_file.clone(),
        message: e.to_string(),
    })?;

    fs::rename(&temp_file, path).map_err(|e| {
        let _ = fs::remove_file(&temp_file);
        ConnectionError::Io {
            path: path.to_path_buf(),
            message: e.to_string(),
        }
    })
}

impl SourceModules for CacheSchemas {
    fn module_text(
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

        if let Some(r) = revision {
            // 2. revision: Some(r) -> name@r.yang, name@r.yin, name.yang, name.yin
            let candidate_yang_rev = self._directory.join(format!("{name}@{r}.yang"));
            if candidate_yang_rev.is_file() {
                return read_source(&candidate_yang_rev, FormatSource::Yang);
            }
            let candidate_yin_rev = self._directory.join(format!("{name}@{r}.yin"));
            if candidate_yin_rev.is_file() {
                return read_source(&candidate_yin_rev, FormatSource::Yin);
            }

            let test_without_revision =
                |ext: &str,
                 format: FormatSource|
                 -> Result<Option<(String, FormatSource)>, YangError> {
                    let candidate_short = self._directory.join(format!("{name}.{ext}"));
                    if candidate_short.is_file() {
                        let source = read_source(&candidate_short, format)?;
                        let corresponds = source.as_ref().is_some_and(|(txt, fmt)| {
                            parse_module(txt, *fmt)
                                .map(|a| a.revision.as_deref() == Some(r))
                                .unwrap_or(false)
                        });
                        if corresponds {
                            return Ok(source);
                        }
                    }
                    Ok(None)
                };

            if let Some(res) = test_without_revision("yang", FormatSource::Yang)? {
                return Ok(Some(res));
            }
            if let Some(res) = test_without_revision("yin", FormatSource::Yin)? {
                return Ok(Some(res));
            }

            Ok(None)
        } else {
            // 3. revision: None -> highest revision among name@*.yang / name@*.yin, otherwise name.yang, name.yin
            let mut candidates = Vec::new();
            let entries = match fs::read_dir(&self._directory) {
                Ok(rd) => rd,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(e) => {
                    return Err(YangError::Io {
                        path: self._directory.clone(),
                        message: e.to_string(),
                    });
                }
            };

            for entry in entries.flatten() {
                let fname = entry.file_name().to_string_lossy().into_owned();
                let prefix = format!("{name}@");
                if let Some(remains) = fname.strip_prefix(&prefix) {
                    if let Some(rev) = remains.strip_suffix(".yang").filter(|r| is_revision(r)) {
                        candidates.push((rev.to_owned(), FormatSource::Yang, entry.path()));
                    } else if let Some(rev) =
                        remains.strip_suffix(".yin").filter(|r| is_revision(r))
                    {
                        candidates.push((rev.to_owned(), FormatSource::Yin, entry.path()));
                    }
                }
            }

            if !candidates.is_empty() {
                // Sort by descending revision, YANG before YIN at equal revision
                candidates.sort_by(|a, b| {
                    b.0.cmp(&a.0).then_with(|| match (a.1, b.1) {
                        (FormatSource::Yang, FormatSource::Yin) => std::cmp::Ordering::Less,
                        (FormatSource::Yin, FormatSource::Yang) => std::cmp::Ordering::Greater,
                        _ => std::cmp::Ordering::Equal,
                    })
                });
                let first = &candidates[0];
                return read_source(&first.2, first.1);
            }

            let candidate_yang = self._directory.join(format!("{name}.yang"));
            if candidate_yang.is_file() {
                return read_source(&candidate_yang, FormatSource::Yang);
            }
            let candidate_yin = self._directory.join(format!("{name}.yin"));
            if candidate_yin.is_file() {
                return read_source(&candidate_yin, FormatSource::Yin);
            }

            Ok(None)
        }
    }
}

fn read_source(
    path: &Path,
    format: FormatSource,
) -> Result<Option<(String, FormatSource)>, YangError> {
    let module_name = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("<unknown>")
        .to_string();

    let bytes = fs::read(path).map_err(|e| YangError::Io {
        path: path.to_path_buf(),
        message: e.to_string(),
    })?;

    let text = String::from_utf8(bytes).map_err(|e| YangError::Syntax {
        module: module_name.clone(),
        line: None,
        message: format!("invalid UTF-8 in {}: {e}", path.display()),
    })?;

    if format == FormatSource::Yin && text.contains("<!DOCTYPE") {
        return Err(YangError::Syntax {
            module: module_name,
            line: None,
            message: "<!DOCTYPE declaration forbidden in a YIN file".to_owned(),
        });
    }

    Ok(Some((text, format)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netconf_client::{Capabilities, OptionsEdition};
    use crate::profile::EffectiveSettings;
    use nos_data::tree::IdDatastore;
    use std::fs;

    fn create_temp_directory() -> (PathBuf, impl Drop) {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        struct Cleaner(PathBuf);
        impl Drop for Cleaner {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let id = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("test-cache-{}-{id}", std::process::id()));
        let _ = fs::create_dir_all(&p);
        (p.clone(), Cleaner(p))
    }

    // exigence: RFC6022-2.1.3-MUST-1
    #[test]
    fn schema_remote_is_yang() {
        let s_yang = RemoteSchema {
            identifier: "ex".to_owned(),
            version: Some("2024-01-01".to_owned()),
            format: "yang".to_owned(),
            namespace: "urn:ex".to_owned(),
            locations: vec!["NETCONF".to_owned()],
        };
        assert!(s_yang.is_yang());

        let s_yin = RemoteSchema {
            format: "yin".to_owned(),
            ..s_yang.clone()
        };
        assert!(!s_yin.is_yang());

        let s_other = RemoteSchema {
            format: "other".to_owned(),
            ..s_yang
        };
        assert!(!s_other.is_yang());
    }

    // exigence: RFC7895-2.1.2-MUST-1
    #[test]
    fn validation_name_and_revision() {
        assert!(validate_name_and_revision("mon-module", Some("2024-01-01")).is_ok());
        assert!(validate_name_and_revision("mon_mod.v1", None).is_ok());

        assert!(validate_name_and_revision("", None).is_err());
        assert!(validate_name_and_revision("1module", None).is_err());
        assert!(validate_name_and_revision("-module", None).is_err());
        assert!(validate_name_and_revision("mod ule", None).is_err());

        assert!(validate_name_and_revision("module", Some("2024")).is_err());
        assert!(validate_name_and_revision("module", Some("2024-1-1")).is_err());
        assert!(validate_name_and_revision("module", Some("2024-01-01a")).is_err());
    }

    // exigence: BRIEF-JUR-5
    #[test]
    fn cached_file_name_without_revision() {
        let name = "ex-simple";
        let rev: Option<&str> = None;
        validate_name_and_revision(name, rev).expect("valid name");
        let file_name = match rev {
            Some(r) => format!("{name}@{r}.yang"),
            None => format!("{name}.yang"),
        };
        assert_eq!(file_name, "ex-simple.yang");

        let rev_with = Some("2024-01-01");
        validate_name_and_revision(name, rev_with).expect("valid name and revision");
        let file_name_with = match rev_with {
            Some(r) => format!("{name}@{r}.yang"),
            None => format!("{name}.yang"),
        };
        assert_eq!(file_name_with, "ex-simple@2024-01-01.yang");
    }

    // exigence: BRIEF-JUR-5
    #[test]
    fn detection_repository_relative_path() {
        // The current working directory contains a repository (.git and crates/)
        let path_in_repository = PathBuf::from("crates/nos-connect/cache_test");
        let res = CacheSchemas::new(path_in_repository.clone());
        assert!(
            matches!(res, Err(ConnectionError::CacheInRepository { path }) if path == path_in_repository),
            "a relative path pointing into the repository must be rejected"
        );
    }

    // exigence: NSO-DEVICE-SCHEMAS-03
    #[test]
    fn cache_text_module_resolution() {
        let (dir_path, _nettoyeur) = create_temp_directory();
        let cache = CacheSchemas::new(dir_path.clone()).expect("cache");
        assert_eq!(cache.directory(), &dir_path);

        // 1. Invalid identifier or revision
        assert_eq!(cache.module_text("1invalide", None).unwrap(), None);
        assert_eq!(
            cache.module_text("mod", Some("pas-une-date")).unwrap(),
            None
        );

        // 2. Exact match name@rev.yang
        let mod_a_content = "module mod-a { yang-version 1.1; namespace \"urn:a\"; prefix a; revision 2024-01-01; }";
        fs::write(dir_path.join("mod-a@2024-01-01.yang"), mod_a_content).unwrap();
        let (txt, fmt) = cache
            .module_text("mod-a", Some("2024-01-01"))
            .unwrap()
            .expect("found");
        assert_eq!(txt, mod_a_content);
        assert_eq!(fmt, FormatSource::Yang);

        // 3. Exact match name@rev.yin
        let mod_b_yin = "<module name=\"mod-b\" xmlns=\"urn:ietf:params:xml:ns:yang:yin:1\"><namespace uri=\"urn:b\"/><prefix value=\"b\"/><revision date=\"2024-02-01\"/></module>";
        fs::write(dir_path.join("mod-b@2024-02-01.yin"), mod_b_yin).unwrap();
        let (txt, fmt) = cache
            .module_text("mod-b", Some("2024-02-01"))
            .unwrap()
            .expect("found yin");
        assert_eq!(txt, mod_b_yin);
        assert_eq!(fmt, FormatSource::Yin);

        // 4. Fallback name.yang with revision analysis
        let mod_c_content = "module mod-c { yang-version 1.1; namespace \"urn:c\"; prefix c; revision 2024-03-01; }";
        fs::write(dir_path.join("mod-c.yang"), mod_c_content).unwrap();
        let (txt, fmt) = cache
            .module_text("mod-c", Some("2024-03-01"))
            .unwrap()
            .expect("found fallback");
        assert_eq!(txt, mod_c_content);
        assert_eq!(fmt, FormatSource::Yang);
        // Requests another revision on mod-c -> not found
        assert_eq!(
            cache.module_text("mod-c", Some("2020-01-01")).unwrap(),
            None
        );

        // 5. Without requested revision (None): selects the latest
        let mod_old = "module mod-d { yang-version 1.1; namespace \"urn:d\"; prefix d; revision 2023-01-01; }";
        let mod_new = "module mod-d { yang-version 1.1; namespace \"urn:d\"; prefix d; revision 2024-01-01; }";
        fs::write(dir_path.join("mod-d@2023-01-01.yang"), mod_old).unwrap();
        fs::write(dir_path.join("mod-d@2024-01-01.yang"), mod_new).unwrap();
        let (txt, _) = cache
            .module_text("mod-d", None)
            .unwrap()
            .expect("most recent");
        assert_eq!(txt, mod_new);

        // 6. Without requested revision (None): YANG preference over YIN at equal revision
        let mod_e_yang = "module mod-e { yang-version 1.1; namespace \"urn:e\"; prefix e; revision 2024-05-01; }";
        let mod_e_yin = "<module name=\"mod-e\" xmlns=\"urn:ietf:params:xml:ns:yang:yin:1\"><namespace uri=\"urn:e\"/><prefix value=\"e\"/><revision date=\"2024-05-01\"/></module>";
        fs::write(dir_path.join("mod-e@2024-05-01.yang"), mod_e_yang).unwrap();
        fs::write(dir_path.join("mod-e@2024-05-01.yin"), mod_e_yin).unwrap();
        let (txt, fmt) = cache
            .module_text("mod-e", None)
            .unwrap()
            .expect("prefers yang");
        assert_eq!(txt, mod_e_yang);
        assert_eq!(fmt, FormatSource::Yang);

        // 7. Without revision: falls back to name.yang if no versioned one
        let mod_f_content = "module mod-f { yang-version 1.1; namespace \"urn:f\"; prefix f; }";
        fs::write(dir_path.join("mod-f.yang"), mod_f_content).unwrap();
        let (txt, _) = cache
            .module_text("mod-f", None)
            .unwrap()
            .expect("fallback name.yang");
        assert_eq!(txt, mod_f_content);

        // 8. File with invalid UTF-8
        fs::write(dir_path.join("mod-bad@2024-01-01.yang"), [0xFF, 0xFE, 0xFD]).unwrap();
        assert!(matches!(
            cache.module_text("mod-bad", Some("2024-01-01")),
            Err(YangError::Syntax { .. })
        ));

        // 9. YIN file with forbidden <!DOCTYPE
        let mod_doctype =
            "<!DOCTYPE foo><module name=\"mod-doc\" xmlns=\"urn:ietf:params:xml:ns:yang:yin:1\"/>";
        fs::write(dir_path.join("mod-doc@2024-01-01.yin"), mod_doctype).unwrap();
        assert!(matches!(
            cache.module_text("mod-doc", Some("2024-01-01")),
            Err(YangError::Syntax { .. })
        ));
    }

    struct MockSession {
        caps: Capabilities,
        response_state: Option<Result<Vec<u8>, ConnectionError>>,
        schema_response: Option<Result<String, ConnectionError>>,
    }

    impl DeviceSession for MockSession {
        fn capabilities(&self) -> &Capabilities {
            &self.caps
        }
        fn is_usable(&self) -> bool {
            true
        }
        fn settings(&self) -> Option<&EffectiveSettings> {
            None
        }
        async fn read_config(
            &mut self,
            _source: IdDatastore,
            _filter: Option<&Filter>,
        ) -> Result<Vec<u8>, ConnectionError> {
            Ok(Vec::new())
        }
        async fn read_state(
            &mut self,
            _filter: Option<&Filter>,
        ) -> Result<Vec<u8>, ConnectionError> {
            self.response_state.take().unwrap_or(Ok(Vec::new()))
        }
        async fn obtain_schema(
            &mut self,
            _id: &str,
            _version: Option<&str>,
            _fmt: &str,
        ) -> Result<String, ConnectionError> {
            self.schema_response
                .take()
                .unwrap_or_else(|| Ok("module m {}".to_owned()))
        }
        async fn edit(
            &mut self,
            _target: IdDatastore,
            _config: &[u8],
            _options: &OptionsEdition,
        ) -> Result<(), ConnectionError> {
            Ok(())
        }
        async fn acquire_lock(&mut self, _target: IdDatastore) -> Result<(), ConnectionError> {
            Ok(())
        }
        async fn unlock(&mut self, _target: IdDatastore) -> Result<(), ConnectionError> {
            Ok(())
        }
        async fn validate(&mut self, _source: IdDatastore) -> Result<(), ConnectionError> {
            Ok(())
        }
        async fn validate_candidate(&mut self) -> Result<(), ConnectionError> {
            Ok(())
        }
        async fn abandon(&mut self) -> Result<(), ConnectionError> {
            Ok(())
        }
        async fn close(self) -> Result<(), ConnectionError> {
            Ok(())
        }
    }

    // exigence: NSO-DEVICE-SCHEMAS-04
    #[tokio::test]
    async fn list_and_download_session_schemas() {
        let mut session = MockSession {
            caps: Capabilities {
                monitoring: true,
                ..Capabilities::default()
            },
            response_state: Some(Ok(concat!(
                "<data><netconf-state xmlns=\"urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring\">",
                "<schemas>",
                "<schema><identifier>mod-z</identifier><version>2024-02-01</version><format>yang</format><namespace>urn:z</namespace></schema>",
                "<schema><identifier>mod-a</identifier><version>2024-01-01</version><format>yang</format><namespace>urn:a</namespace></schema>",
                "</schemas></netconf-state></data>"
            ).as_bytes().to_vec())),
            schema_response: Some(Ok("module mod-a { yang-version 1.1; namespace \"urn:a\"; prefix a; revision 2024-01-01; }".to_owned())),
        };

        let list = list_schemas(&mut session).await.expect("lister_schemas");
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].identifier, "mod-a");
        assert_eq!(list[1].identifier, "mod-z");

        let text = download_schema(&mut session, "mod-a", Some("2024-01-01"))
            .await
            .expect("download");
        assert!(text.contains("module mod-a"));

        // Other methods of the SessionEquipement trait on MockSession
        let _ = session.read_config(IdDatastore::Running, None).await;
        let _ = session
            .edit(IdDatastore::Candidate, b"", &OptionsEdition::default())
            .await;
        let _ = session.acquire_lock(IdDatastore::Candidate).await;
        let _ = session.unlock(IdDatastore::Candidate).await;
        let _ = session.validate(IdDatastore::Candidate).await;
        let _ = session.validate_candidate().await;
        let _ = session.abandon().await;
        let _ = session.close().await;

        let mut session_err = MockSession {
            caps: Capabilities {
                monitoring: true,
                ..Capabilities::default()
            },
            response_state: Some(Ok(
                b"<data><netconf-state xmlns=\"urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring\"><schemas><schema><version>2024</version></schema></schemas></netconf-state></data>".to_vec(),
            )),
            schema_response: None,
        };
        assert!(matches!(
            list_schemas(&mut session_err).await,
            Err(ConnectionError::XmlInvalid { .. })
        ));

        let mut session_doc = MockSession {
            caps: Capabilities {
                monitoring: true,
                ..Capabilities::default()
            },
            response_state: Some(Ok(b"<!DOCTYPE html><data/>".to_vec())),
            schema_response: None,
        };
        assert!(matches!(
            list_schemas(&mut session_doc).await,
            Err(ConnectionError::XmlInvalid { .. })
        ));

        let mut session_rpc_err = MockSession {
            caps: Capabilities {
                monitoring: true,
                ..Capabilities::default()
            },
            response_state: None,
            schema_response: Some(Err(ConnectionError::TimeoutExceeded {
                operation: "get-schema".to_owned(),
                duration: std::time::Duration::from_secs(1),
            })),
        };
        assert!(
            download_schema(&mut session_rpc_err, "mod-a", None)
                .await
                .is_err()
        );

        // Without monitoring -> CapaciteAbsente
        let mut session_without_my = MockSession {
            caps: Capabilities::default(),
            response_state: None,
            schema_response: None,
        };
        assert!(matches!(
            list_schemas(&mut session_without_my).await,
            Err(ConnectionError::AbsentCapability { .. })
        ));
        assert!(matches!(
            download_schema(&mut session_without_my, "mod-a", None).await,
            Err(ConnectionError::AbsentCapability { .. })
        ));
    }

    // exigence: RFC7895-2.1.2-MUST-1
    #[tokio::test]
    async fn read_library_fallback_modules_state() {
        use nos_yang::library::LibraryIdentifier;
        use std::collections::VecDeque;

        struct MockSessionFallback {
            caps: Capabilities,
            responses: VecDeque<Result<Vec<u8>, ConnectionError>>,
        }

        impl DeviceSession for MockSessionFallback {
            fn capabilities(&self) -> &Capabilities {
                &self.caps
            }
            fn is_usable(&self) -> bool {
                true
            }
            fn settings(&self) -> Option<&EffectiveSettings> {
                None
            }
            async fn read_config(
                &mut self,
                _source: IdDatastore,
                _filter: Option<&Filter>,
            ) -> Result<Vec<u8>, ConnectionError> {
                Ok(Vec::new())
            }
            async fn read_state(
                &mut self,
                _filter: Option<&Filter>,
            ) -> Result<Vec<u8>, ConnectionError> {
                self.responses.pop_front().unwrap_or(Ok(Vec::new()))
            }
            async fn obtain_schema(
                &mut self,
                _id: &str,
                _version: Option<&str>,
                _fmt: &str,
            ) -> Result<String, ConnectionError> {
                Ok("module m {}".to_owned())
            }
            async fn edit(
                &mut self,
                _target: IdDatastore,
                _config: &[u8],
                _options: &OptionsEdition,
            ) -> Result<(), ConnectionError> {
                Ok(())
            }
            async fn acquire_lock(&mut self, _target: IdDatastore) -> Result<(), ConnectionError> {
                Ok(())
            }
            async fn unlock(&mut self, _target: IdDatastore) -> Result<(), ConnectionError> {
                Ok(())
            }
            async fn validate(&mut self, _source: IdDatastore) -> Result<(), ConnectionError> {
                Ok(())
            }
            async fn validate_candidate(&mut self) -> Result<(), ConnectionError> {
                Ok(())
            }
            async fn abandon(&mut self) -> Result<(), ConnectionError> {
                Ok(())
            }
            async fn close(self) -> Result<(), ConnectionError> {
                Ok(())
            }
        }

        let caps = Capabilities {
            library: Some(LibraryIdentifier::Rfc8525 {
                revision: "2019-01-04".to_owned(),
                content_id: "id1".to_owned(),
            }),
            ..Default::default()
        };

        // 1st call (yang-library): RPC error
        // 2nd call (modules-state): success RFC 7895
        let xml_modules_state = concat!(
            "<data><modules-state xmlns=\"urn:ietf:params:xml:ns:yang:ietf-yang-library\">",
            "<module-set-id>ms1</module-set-id>",
            "<module>",
            "<name>mod-fallback</name>",
            "<revision>2024-01-01</revision>",
            "<namespace>urn:fb</namespace>",
            "<conformance-type>implement</conformance-type>",
            "</module>",
            "</modules-state></data>"
        );

        let mut session = MockSessionFallback {
            caps,
            responses: VecDeque::from([
                Err(ConnectionError::Rpc {
                    device: "pe1".to_owned(),
                    errors: vec![],
                }),
                Ok(xml_modules_state.as_bytes().to_vec()),
            ]),
        };

        let set = read_library(&mut session)
            .await
            .expect("modules-state fallback succeeded");
        assert!(set.entries().iter().any(|e| e.name == "mod-fallback"));
    }

    // exigence: BRIEF-TEST-3
    #[tokio::test]
    async fn cache_fill_module_cap() {
        let (dir_path, _nettoyeur) = create_temp_directory();
        let mut cache = CacheSchemas::new(dir_path).expect("cache");

        let mut entries = Vec::new();
        for i in 0..=(MODULE_CAP + 1) {
            entries.push(nos_yang::library::ModuleEntry {
                name: format!("mod-{i}"),
                revision: Some("2024-01-01".to_owned()),
                namespace: Some(format!("urn:mod-{i}")),
                conformance: nos_yang::library::Conformance::Implemented,
                features: Vec::new(),
                deviations: Vec::new(),
                sub_modules: Vec::new(),
                locations: Vec::new(),
            });
        }
        let set = ModuleSet::from_entries(entries).expect("valid set");

        let mut session = MockSession {
            caps: Capabilities {
                monitoring: true,
                ..Capabilities::default()
            },
            response_state: None,
            schema_response: None,
        };

        let res = cache.fill(&mut session, &set).await;
        assert!(
            matches!(res, Err(ConnectionError::DeniedOperation { .. })),
            "must refuse exceeding the maximum number of modules"
        );
    }

    // exigence: BRIEF-TEST-3
    #[tokio::test]
    async fn cache_fill_bytes_cap() {
        let (dir_path, _nettoyeur) = create_temp_directory();
        let mut cache = CacheSchemas::new(dir_path).expect("cache");

        let entry = nos_yang::library::ModuleEntry {
            name: "grand-mod".to_owned(),
            revision: Some("2024-01-01".to_owned()),
            namespace: Some("urn:grand".to_owned()),
            conformance: nos_yang::library::Conformance::Implemented,
            features: Vec::new(),
            deviations: Vec::new(),
            sub_modules: Vec::new(),
            locations: Vec::new(),
        };
        let set = ModuleSet::from_entries(vec![entry]).expect("valid set");

        let mut bulk_yang = "module grand-mod { yang-version 1.1; namespace \"urn:grand\"; prefix g; revision 2024-01-01; /* ".to_string();
        bulk_yang.push_str(&"x".repeat(BYTES_CAP + 1024));
        bulk_yang.push_str(" */ }");

        let mut session = MockSession {
            caps: Capabilities {
                monitoring: true,
                ..Capabilities::default()
            },
            response_state: None,
            schema_response: Some(Ok(bulk_yang)),
        };

        let res = cache.fill(&mut session, &set).await;
        assert!(
            matches!(res, Err(ConnectionError::MessageTooBig { limit }) if limit == BYTES_CAP),
            "must refuse exceeding the total module size"
        );
    }
}

#[cfg(test)]
mod review_tests {
    use super::*;

    #[test]
    fn schema_format_prefix_is_stripped() {
        let xml = b"<netconf-state xmlns=\"urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring\"><schemas><schema>\
            <identifier>m</identifier><version>2024-01-01</version>\
            <format xmlns:ncm=\"urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring\">ncm:yang</format>\
            <namespace>urn:m</namespace><location>NETCONF</location></schema></schemas></netconf-state>";
        let list = parse_xml_schemas(xml).expect("parsed");
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].format, "yang");
        assert!(list[0].is_yang());
    }

    #[test]
    fn schema_without_namespace_or_with_self_closing_optional_fields_is_accepted() {
        let xml_missing_ns = b"<netconf-state xmlns=\"urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring\"><schemas>\
            <schema><identifier>srl_nokia-submodule</identifier><version>2024-03-31</version>\
            <format>yang</format><location>NETCONF</location></schema>\
            <schema><identifier>srl_nokia-empty-tags</identifier><version/>\
            <format xmlns:ncm=\"urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring\">ncm:yang</format>\
            <namespace/><location/><location>NETCONF</location></schema>\
            </schemas></netconf-state>";
        let list = parse_xml_schemas(xml_missing_ns).expect("submodule schemas without namespace");
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].identifier, "srl_nokia-submodule");
        assert_eq!(list[0].version.as_deref(), Some("2024-03-31"));
        assert_eq!(list[0].format, "yang");
        assert_eq!(list[0].namespace, "");
        assert_eq!(list[0].locations, vec!["NETCONF".to_owned()]);

        assert_eq!(list[1].identifier, "srl_nokia-empty-tags");
        assert_eq!(list[1].version, None);
        assert_eq!(list[1].format, "yang");
        assert_eq!(list[1].namespace, "");
        assert_eq!(list[1].locations, vec!["NETCONF".to_owned()]);
    }

    #[test]
    fn schema_with_empty_identifier_or_format_is_rejected() {
        let empty_id_self_closing =
            b"<schemas><schema><identifier/><format>yang</format></schema></schemas>";
        assert!(matches!(
            parse_xml_schemas(empty_id_self_closing),
            Err(ConnectionError::XmlInvalid { .. })
        ));

        let empty_id_text =
            b"<schemas><schema><identifier>   </identifier><format>yang</format></schema></schemas>";
        assert!(matches!(
            parse_xml_schemas(empty_id_text),
            Err(ConnectionError::XmlInvalid { .. })
        ));

        let empty_format_self_closing =
            b"<schemas><schema><identifier>mod-a</identifier><format/></schema></schemas>";
        assert!(matches!(
            parse_xml_schemas(empty_format_self_closing),
            Err(ConnectionError::XmlInvalid { .. })
        ));

        let empty_schema_self_closing = b"<schemas><schema/></schemas>";
        assert!(matches!(
            parse_xml_schemas(empty_schema_self_closing),
            Err(ConnectionError::XmlInvalid { .. })
        ));
    }

    #[test]
    fn atomic_writes_of_the_same_file_use_distinct_temporary_names() {
        let dir = std::env::temp_dir().join(format!("nos-atomic-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("dir");
        let target = dir.join("module.yang");
        let handles: Vec<_> = (0..8)
            .map(|i| {
                let target = target.clone();
                std::thread::spawn(move || {
                    for _ in 0..20 {
                        write_file_atomic(&target, &format!("module m{i};")).expect("write");
                    }
                })
            })
            .collect();
        for handle in handles {
            handle.join().expect("thread");
        }
        let content = fs::read_to_string(&target).expect("read");
        assert!(content.starts_with("module m"), "{content}");
        let leftovers = fs::read_dir(&dir)
            .expect("dir")
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().starts_with(".tmp-"))
            .count();
        assert_eq!(leftovers, 0);
        let _ = fs::remove_dir_all(&dir);
    }
}
