//! Adapter package loading (`adapter.yaml`), catalog scanning, and settings validation.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::errors::AdapterError;

/// Maximum allowed size of `adapter.yaml` in bytes (64 KiB).
pub const MAX_MANIFEST_BYTES: usize = 64 * 1024;

/// Maximum combined size of YANG files inside an adapter package in bytes (16 MiB).
pub const MAX_PACKAGE_YANG_BYTES: usize = 16 * 1024 * 1024;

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
}

impl BuiltinKind {
    /// Returns the manifest string for this built-in adapter kind (`cli`, `tl1`, `restconf`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cli => "cli",
            Self::Tl1 => "tl1",
            Self::Restconf => "restconf",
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
    pub fn load(_dir: &Path) -> Result<Self, AdapterError> {
        Err(AdapterError::NotSupported {
            operation: "WP1102: AdapterPackage::load".to_owned(),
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
    pub fn scan(_dir: &Path) -> Result<Self, AdapterError> {
        Err(AdapterError::NotSupported {
            operation: "WP1102: AdapterCatalog::scan".to_owned(),
        })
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
    _package: &str,
    _schema: &BTreeMap<String, SettingFieldSchema>,
    _settings: &Value,
) -> Result<(), AdapterError> {
    Err(AdapterError::NotSupported {
        operation: "WP1102: validate_settings".to_owned(),
    })
}
