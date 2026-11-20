//! Adapter package loading (`adapter.yaml`), catalog scanning, and settings validation.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

use serde_json::Value;

use crate::errors::AdapterError;

/// Maximum allowed size of `adapter.yaml` in bytes (64 KiB).
pub const MAX_MANIFEST_BYTES: usize = 64 * 1024;

/// Maximum combined size of YANG files inside an adapter package in bytes (16 MiB).
pub const MAX_PACKAGE_YANG_BYTES: usize = 16 * 1024 * 1024;

/// Protocol identifier every package must declare.
const PROTOCOL: &str = "nos.adapter.v1";

/// Built-in adapter kinds compiled directly into NOS (`runtime.type: builtin`).
///
/// ```
/// use nos_adapter::package::BuiltinKind;
///
/// assert_eq!(BuiltinKind::Cli.as_str(), "cli");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BuiltinKind {
    /// Declarative generic CLI adapter (SSH / Telnet).
    Cli,
    /// Declarative TL1 adapter (TCP / SSH).
    Tl1,
    /// Native RESTCONF adapter (RFC 8040).
    Restconf,
    /// Native gNMI adapter (gRPC over TLS, `JSON_IETF`).
    Gnmi,
}

impl BuiltinKind {
    /// Returns the manifest string for this built-in adapter kind (`cli`, `tl1`, `restconf`, `gnmi`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cli => "cli",
            Self::Tl1 => "tl1",
            Self::Restconf => "restconf",
            Self::Gnmi => "gnmi",
        }
    }
}

/// Runtime execution mode declared in `adapter.yaml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuntimeSpec {
    /// Isolated external process launched without a shell over a Unix domain socket.
    Process {
        /// Executable path relative to the package root.
        executable: PathBuf,
        /// Command-line arguments passed directly to the executable.
        args: Vec<String>,
        /// Literal environment variables (only `$PACKAGE_DIR` is expanded; never secrets).
        env: BTreeMap<String, String>,
    },
    /// Trusted in-process Rust adapter compiled with NOS (no process isolation).
    Builtin {
        /// Built-in adapter kind.
        kind: BuiltinKind,
    },
}

/// Expected setting type in `settings_schema`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingType {
    /// JSON string.
    String,
    /// JSON integer.
    Integer,
    /// JSON number.
    Number,
    /// JSON boolean.
    Boolean,
    /// JSON array.
    Array,
    /// JSON object.
    Object,
}

/// Schema rule for one setting key in `adapter.yaml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettingFieldSchema {
    /// Expected JSON type.
    pub kind: SettingType,
    /// Whether the setting key must be provided in the profile.
    pub required: bool,
}

/// Parsed `adapter.yaml` manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterManifest {
    /// Package name (`[a-z0-9_-]{1,64}`).
    pub name: String,
    /// Package semantic version.
    pub version: String,
    /// Protocol identifier (`nos.adapter.v1`).
    pub protocol: String,
    /// Process or built-in runtime configuration.
    pub runtime: RuntimeSpec,
    /// Relative path to the `yang/` directory.
    pub yang_dir: PathBuf,
    /// Relative path to `README.md`.
    pub readme: PathBuf,
    /// Optional schema of allowed profile `settings` keys.
    pub settings_schema: BTreeMap<String, SettingFieldSchema>,
}

/// Loaded and validated adapter package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterPackage {
    /// Canonical package root directory.
    pub root: PathBuf,
    /// Parsed manifest.
    pub manifest: AdapterManifest,
    /// Sorted paths of `.yang` files inside `yang_dir`.
    pub yang_modules: Vec<PathBuf>,
}

impl AdapterPackage {
    /// Loads and strictly validates an adapter package from `dir`.
    ///
    /// ```no_run
    /// use std::path::Path;
    /// use nos_adapter::package::AdapterPackage;
    ///
    /// let _ = AdapterPackage::load(Path::new("adapters/example"));
    /// ```
    pub fn load(dir: &Path) -> Result<Self, AdapterError> {
        let label = dir_label(dir);
        let root = fs::canonicalize(dir).map_err(|error| io_error(dir, &error))?;
        let text = read_manifest(&root, &label)?;
        let raw: RawManifest = yaml_serde::from_str(&text)
            .map_err(|error| invalid(&label, format!("adapter.yaml: {error}")))?;
        let manifest = build_manifest(raw, &root, &label)?;
        let yang_modules = list_yang_modules(&root, &manifest.yang_dir, &label)?;
        check_readme(&root, &manifest.readme, &label)?;
        if let RuntimeSpec::Process { executable, .. } = &manifest.runtime {
            check_executable(&root, executable, &label)?;
        }
        Ok(Self {
            root,
            manifest,
            yang_modules,
        })
    }
}

/// Scan failure recorded for an invalid package directory inside an adapter catalog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageScanError {
    /// Directory path that failed validation.
    pub path: PathBuf,
    /// Typed validation error.
    pub error: AdapterError,
}

/// Catalog of validated adapter packages discovered from a directory.
#[derive(Debug, Clone, Default)]
pub struct AdapterCatalog {
    packages: BTreeMap<String, AdapterPackage>,
}

impl AdapterCatalog {
    /// Creates an empty adapter catalog.
    ///
    /// ```
    /// use nos_adapter::package::AdapterCatalog;
    ///
    /// assert!(AdapterCatalog::new().names().is_empty());
    /// ```
    pub fn new() -> Self {
        Self::default()
    }

    /// Scans `dir` for adapter packages in sorted directory order, failing on duplicates or invalid packages.
    ///
    /// ```no_run
    /// use std::path::Path;
    /// use nos_adapter::package::AdapterCatalog;
    ///
    /// let _ = AdapterCatalog::scan(Path::new("adapters"));
    /// ```
    pub fn scan(dir: &Path) -> Result<Self, AdapterError> {
        let entries = fs::read_dir(dir).map_err(|error| io_error(dir, &error))?;
        let mut directories = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|error| io_error(dir, &error))?;
            let path = entry.path();
            let metadata = fs::metadata(&path).map_err(|error| io_error(&path, &error))?;
            if metadata.is_dir() {
                directories.push(path);
            }
        }
        directories.sort();

        let mut packages: BTreeMap<String, AdapterPackage> = BTreeMap::new();
        for path in directories {
            let label = dir_label(&path);
            let package = AdapterPackage::load(&path).map_err(|error| match error {
                AdapterError::PackageInvalid { .. } => error,
                other => invalid(&label, other.to_string()),
            })?;
            let name = package.manifest.name.clone();
            if let Some(previous) = packages.get(&name) {
                return Err(invalid(
                    &name,
                    format!(
                        "duplicate package name (found in `{}` and `{label}`)",
                        dir_label(&previous.root)
                    ),
                ));
            }
            packages.insert(name, package);
        }
        Ok(Self { packages })
    }

    /// Returns a loaded package by name.
    pub fn get(&self, name: &str) -> Option<&AdapterPackage> {
        self.packages.get(name)
    }

    /// Returns sorted package names in the catalog.
    pub fn names(&self) -> Vec<&str> {
        self.packages.keys().map(String::as_str).collect()
    }

    /// Iterates over packages sorted by name.
    pub fn packages(&self) -> impl Iterator<Item = &AdapterPackage> {
        self.packages.values()
    }
}

/// Validates profile `settings` JSON against a package's declared `settings_schema`.
///
/// ```no_run
/// use std::collections::BTreeMap;
/// use serde_json::json;
/// use nos_adapter::package::validate_settings;
///
/// let _ = validate_settings("example", &BTreeMap::new(), &json!({}));
/// ```
pub fn validate_settings(
    package: &str,
    schema: &BTreeMap<String, SettingFieldSchema>,
    settings: &Value,
) -> Result<(), AdapterError> {
    let bad = |field: &str, reason: &str| AdapterError::InvalidSettings {
        package: package.to_owned(),
        field: field.to_owned(),
        reason: reason.to_owned(),
    };
    let Some(object) = settings.as_object() else {
        return Err(bad("settings", "settings must be an object"));
    };
    for (key, value) in object {
        let Some(rule) = schema.get(key) else {
            return Err(bad(key, "unknown setting"));
        };
        let matches = match rule.kind {
            SettingType::String => value.is_string(),
            SettingType::Integer => value.is_i64() || value.is_u64(),
            SettingType::Number => value.is_number(),
            SettingType::Boolean => value.is_boolean(),
            SettingType::Array => value.is_array(),
            SettingType::Object => value.is_object(),
        };
        if !matches {
            return Err(bad(key, "value has the wrong type"));
        }
    }
    for (key, rule) in schema {
        if rule.required && !object.contains_key(key) {
            return Err(bad(key, "required setting is missing"));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Internals
// ---------------------------------------------------------------------------------------------

/// Environment variable names containing one of these words (any case) are refused.
const SECRET_WORDS: [&str; 4] = ["PASS", "SECRET", "TOKEN", "KEY"];

/// Environment variable names that a package may never set.
const RESERVED_ENV: [&str; 3] = ["LD_PRELOAD", "LD_LIBRARY_PATH", "PYTHONPATH"];

/// Longest accepted package name.
const MAX_NAME_LEN: usize = 64;

/// Longest accepted version text.
const MAX_VERSION_LEN: usize = 64;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawManifest {
    name: String,
    version: String,
    protocol: String,
    runtime: RawRuntime,
    yang_dir: String,
    #[serde(default)]
    readme: Option<String>,
    #[serde(default)]
    settings_schema: BTreeMap<String, RawSetting>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRuntime {
    #[serde(rename = "type")]
    kind_of_runtime: String,
    #[serde(default)]
    executable: Option<String>,
    #[serde(default)]
    args: Option<Vec<String>>,
    #[serde(default)]
    env: Option<BTreeMap<String, String>>,
    #[serde(default)]
    kind: Option<String>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSetting {
    #[serde(rename = "type")]
    setting_type: String,
    #[serde(default)]
    required: bool,
}

fn invalid(label: &str, reason: String) -> AdapterError {
    AdapterError::PackageInvalid {
        package: label.to_owned(),
        reason,
    }
}

fn io_error(path: &Path, error: &std::io::Error) -> AdapterError {
    AdapterError::Io {
        path: path.to_path_buf(),
        message: error.to_string(),
    }
}

/// Last path component, used to name a package directory in errors.
fn dir_label(dir: &Path) -> String {
    dir.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| dir.display().to_string())
}

/// Reads `adapter.yaml` (size checked before any analysis, file kept inside the package).
fn read_manifest(root: &Path, label: &str) -> Result<String, AdapterError> {
    let path = root.join("adapter.yaml");
    let canonical = fs::canonicalize(&path)
        .map_err(|_| invalid(label, "adapter.yaml: manifest file not found".to_owned()))?;
    if !canonical.starts_with(root) || !canonical.is_file() {
        return Err(invalid(
            label,
            "adapter.yaml: manifest must be a regular file inside the package".to_owned(),
        ));
    }
    let file = fs::File::open(&canonical).map_err(|error| io_error(&canonical, &error))?;
    let limit = u64::try_from(MAX_MANIFEST_BYTES).unwrap_or(u64::MAX);
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|error| io_error(&canonical, &error))?;
    if bytes.len() > MAX_MANIFEST_BYTES {
        return Err(AdapterError::LimitExceeded {
            limit: "adapter.yaml manifest bytes".to_owned(),
            value: bytes.len(),
            maximum: MAX_MANIFEST_BYTES,
        });
    }
    String::from_utf8(bytes).map_err(|_| {
        invalid(
            label,
            "adapter.yaml: manifest is not valid UTF-8".to_owned(),
        )
    })
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME_LEN
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// Checks a manifest path: relative, no `..`, no root. Returns it unchanged.
fn relative_path(key: &str, value: &str, label: &str) -> Result<PathBuf, AdapterError> {
    let path = PathBuf::from(value);
    let clean = !value.is_empty()
        && !value.contains('\0')
        && path.is_relative()
        && path
            .components()
            .all(|part| matches!(part, Component::Normal(_) | Component::CurDir));
    if clean {
        Ok(path)
    } else {
        Err(invalid(
            label,
            format!("{key}: must be a relative path that stays inside the package"),
        ))
    }
}

fn build_manifest(
    raw: RawManifest,
    root: &Path,
    label: &str,
) -> Result<AdapterManifest, AdapterError> {
    if !valid_name(&raw.name) {
        return Err(invalid(
            label,
            "name: must be 1 to 64 characters in [a-z0-9_-]".to_owned(),
        ));
    }
    if raw.version.is_empty()
        || raw.version.len() > MAX_VERSION_LEN
        || raw.version.chars().any(char::is_control)
    {
        return Err(invalid(
            label,
            "version: must be 1 to 64 printable characters".to_owned(),
        ));
    }
    if raw.protocol != PROTOCOL {
        return Err(invalid(
            label,
            format!("protocol: must be exactly `{PROTOCOL}`"),
        ));
    }
    let runtime = build_runtime(raw.runtime, root, label)?;
    let yang_dir = relative_path("yang_dir", &raw.yang_dir, label)?;
    let readme = relative_path(
        "readme",
        raw.readme.as_deref().unwrap_or("README.md"),
        label,
    )?;
    let mut settings_schema = BTreeMap::new();
    for (key, setting) in raw.settings_schema {
        let kind = match setting.setting_type.as_str() {
            "string" => SettingType::String,
            "integer" => SettingType::Integer,
            "number" => SettingType::Number,
            "boolean" => SettingType::Boolean,
            "array" => SettingType::Array,
            "object" => SettingType::Object,
            _ => {
                return Err(invalid(
                    label,
                    format!("settings_schema.{key}: unknown type"),
                ));
            }
        };
        settings_schema.insert(
            key,
            SettingFieldSchema {
                kind,
                required: setting.required,
            },
        );
    }
    Ok(AdapterManifest {
        name: raw.name,
        version: raw.version,
        protocol: raw.protocol,
        runtime,
        yang_dir,
        readme,
        settings_schema,
    })
}

fn build_runtime(raw: RawRuntime, root: &Path, label: &str) -> Result<RuntimeSpec, AdapterError> {
    match raw.kind_of_runtime.as_str() {
        "process" => {
            if raw.kind.is_some() {
                return Err(invalid(
                    label,
                    "runtime.kind: only allowed for builtin runtimes".to_owned(),
                ));
            }
            let Some(executable) = raw.executable else {
                return Err(invalid(
                    label,
                    "runtime.executable: required for a process runtime".to_owned(),
                ));
            };
            let executable = relative_path("runtime.executable", &executable, label)?;
            let mut env = BTreeMap::new();
            for (name, value) in raw.env.unwrap_or_default() {
                let value = expand_env_value(&name, &value, root, label)?;
                check_env_name(&name, label)?;
                env.insert(name, value);
            }
            Ok(RuntimeSpec::Process {
                executable,
                args: raw.args.unwrap_or_default(),
                env,
            })
        }
        "builtin" => {
            if raw.executable.is_some() {
                return Err(invalid(
                    label,
                    "runtime.executable: not allowed for a builtin runtime".to_owned(),
                ));
            }
            if raw.args.is_some() || raw.env.is_some() {
                return Err(invalid(
                    label,
                    "runtime.args / runtime.env: not allowed for a builtin runtime".to_owned(),
                ));
            }
            let kind = match raw.kind.as_deref() {
                Some("cli") => BuiltinKind::Cli,
                Some("tl1") => BuiltinKind::Tl1,
                Some("restconf") => BuiltinKind::Restconf,
                Some("gnmi") => BuiltinKind::Gnmi,
                _ => {
                    return Err(invalid(
                        label,
                        "runtime.kind: must be one of cli, tl1, restconf, gnmi".to_owned(),
                    ));
                }
            };
            Ok(RuntimeSpec::Builtin { kind })
        }
        _ => Err(invalid(
            label,
            "runtime.type: must be `process` or `builtin`".to_owned(),
        )),
    }
}

fn check_env_name(name: &str, label: &str) -> Result<(), AdapterError> {
    let mut chars = name.chars();
    let well_formed = chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_');
    let upper = name.to_ascii_uppercase();
    let forbidden = !well_formed
        || upper.starts_with("NOS_ADAPTER_")
        || RESERVED_ENV.contains(&upper.as_str())
        || SECRET_WORDS.iter().any(|word| upper.contains(word));
    if forbidden {
        return Err(invalid(
            label,
            format!("runtime.env.{name}: this variable name is not allowed"),
        ));
    }
    Ok(())
}

/// Expands `$PACKAGE_DIR` only; any other `$` reference refuses the package. Never echoes the value.
fn expand_env_value(
    name: &str,
    value: &str,
    root: &Path,
    label: &str,
) -> Result<String, AdapterError> {
    const VARIABLE: &str = "$PACKAGE_DIR";
    let refused = || {
        invalid(
            label,
            format!("runtime.env.{name}: only $PACKAGE_DIR may be referenced in a value"),
        )
    };
    if value.contains('\0') {
        return Err(refused());
    }
    let root_text = root.to_string_lossy();
    let mut out = String::with_capacity(value.len());
    let mut rest = value;
    while let Some(index) = rest.find('$') {
        out.push_str(&rest[..index]);
        let after = &rest[index..];
        let Some(tail) = after.strip_prefix(VARIABLE) else {
            return Err(refused());
        };
        if tail
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            return Err(refused());
        }
        out.push_str(&root_text);
        rest = tail;
    }
    out.push_str(rest);
    Ok(out)
}

/// Resolves `relative` under `root`; the result must exist and stay inside the package.
fn resolve_inside(root: &Path, relative: &Path) -> Option<PathBuf> {
    let canonical = fs::canonicalize(root.join(relative)).ok()?;
    canonical.starts_with(root).then_some(canonical)
}

fn check_executable(root: &Path, executable: &Path, label: &str) -> Result<(), AdapterError> {
    let refused = |why: &str| invalid(label, format!("runtime.executable: {why}"));
    let Some(path) = resolve_inside(root, executable) else {
        return Err(refused("not found inside the package"));
    };
    let metadata = fs::metadata(&path).map_err(|error| io_error(&path, &error))?;
    if !metadata.is_file() {
        return Err(refused("not a regular file"));
    }
    if metadata.permissions().mode() & 0o111 == 0 {
        return Err(refused("file is not executable"));
    }
    Ok(())
}

fn check_readme(root: &Path, readme: &Path, label: &str) -> Result<(), AdapterError> {
    match resolve_inside(root, readme) {
        Some(path) if path.is_file() => Ok(()),
        _ => Err(invalid(
            label,
            "readme: file not found inside the package".to_owned(),
        )),
    }
}

/// Lists the `.yang` files directly inside the model directory, sorted, within the size bound.
fn list_yang_modules(
    root: &Path,
    yang_dir: &Path,
    label: &str,
) -> Result<Vec<PathBuf>, AdapterError> {
    let Some(directory) = resolve_inside(root, yang_dir).filter(|path| path.is_dir()) else {
        return Err(invalid(
            label,
            "yang_dir: model directory not found inside the package".to_owned(),
        ));
    };
    let entries = fs::read_dir(&directory).map_err(|error| io_error(&directory, &error))?;
    let mut modules = Vec::new();
    let mut total: u64 = 0;
    for entry in entries {
        let entry = entry.map_err(|error| io_error(&directory, &error))?;
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("yang") {
            continue;
        }
        let Some(real) = resolve_inside(root, &path) else {
            return Err(invalid(
                label,
                "yang_dir: a model file leaves the package".to_owned(),
            ));
        };
        let metadata = fs::metadata(&real).map_err(|error| io_error(&real, &error))?;
        if !metadata.is_file() {
            continue;
        }
        total = total.saturating_add(metadata.len());
        if total > u64::try_from(MAX_PACKAGE_YANG_BYTES).unwrap_or(u64::MAX) {
            return Err(AdapterError::LimitExceeded {
                limit: "yang_dir model bytes".to_owned(),
                value: usize::try_from(total).unwrap_or(usize::MAX),
                maximum: MAX_PACKAGE_YANG_BYTES,
            });
        }
        modules.push(path);
    }
    if modules.is_empty() {
        return Err(invalid(label, "yang_dir: no .yang module found".to_owned()));
    }
    modules.sort();
    Ok(modules)
}
