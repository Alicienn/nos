//! Reading of `package-meta-data.xml` NSO packages (WP601 contract, WP610 body).
//!
//! The metadata file describes a package: name, version, NSO
//! version bounds, required packages, Python virtual machine,
//! supported NEDs, components (`NSO-PKG-META-01` to `-08`, `NSO-PKG-COMPOSANT-01`, `-02`, `NSO-PKG-NEDID-04`, `NSO-PKG-VERSION-01`).
//! This module **reads and validates**; it loads nothing else
//! (loading, dependencies and archives are in [`crate::loader`]).
//!
//! # Reading rules
//!
//! - `ncs-package` root in the [`META_NAMESPACE`] namespace. Elements follow **the model
//!   order**; an element too early gives `OutOfOrderItem` (provisional behaviour,
//!   format selection defined by the project).
//! - Default values: `vm-name` = package
//!   name, `callpoint-model` = `threading`, `template-loading-mode` = `strict`.
//! - Hostile input (`BRIEF-TEST-7`): DOCTYPE, entity declaration and non-predefined
//!   entity refused; size limited to [`META_SIZE_MAX`], depth to [`META_MAX_DEPTH`]; never reads any
//!   file other than the one requested; no network access.
//! - Namespace prefixes (`ned-id` in `identityref`) are resolved by the `xmlns`
//!   in scope; an unknown prefix is a `MetaInvalid` with line and column.
//! - Dialect of the `supported-ned-id-match` expressions: a subset written by the project
//!   (`|` alternatives, `( )` groups, `[...]` classes, `*` `+` `?`
//!   quantifiers, `^` `$` anchors, `.`), with no dependency; the
//!   expression must match **all** of the identity written `space-de-names:name` (see
//!   [`MetaPackage::supported_ned_id`]). An expression outside the dialect is a `MetaInvalid` that names `supported-ned-id-match`.
//!
//! - **Dialect bounds for expressions**: length [`EXPRESSION_LENGTH_MAX`] (256 bytes),
//!   group depth [`EXPRESSION_MAX_DEPTH`] (16), at most [`EXPRESSIONS_MAX`] (64) expressions per
//!   package, and **linear** matching time (no backtracking): an
//!   expression or number out of bounds is a `MetaInvalid` that names `supported-ned-id-match`.
//! - **Names**: `vm-name` (1 to [`VM_NAME_LENGTH_MAX`] bytes), component name (1 to [`COMPONENT_NAME_LENGTH_MAX`]):
//!   alphabet `A-Z a-z 0-9 _ - .`; class name: Python identifiers separated by dots, at
//!   most [`CLASS_LENGTH_MAX`] bytes. Out of rule: `MetaInvalid` with the faulty element. No name
//!   contains `/`, `:`, a space or a control character.
//! - **Regular file only**: `read_package_directory` refuses a `package-meta-data.xml` that is a
//!   symbolic link, a named pipe, a device or a folder (`NonOrdinaryFile`),
//!   and reads it through `take(META_SIZE_MAX + 1)`: it never reads more than the
//!   bound, even if the file grows during the read.
//!
//! This module's functions never write to disk nor open a connection.
//!
//! ```no_run
//! use std::path::Path;
//! use nos_compat::meta_package::read_package_directory;
//!
//! # fn main() -> Result<(), nos_compat::errors::CompatError> {
//! let meta = read_package_directory(Path::new("/var/ncs/packages/my-package"))?;
//! println!("{} {}", meta.name, meta.version);
//! # Ok(()) }
//! ```

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs::{self, File};
use std::hash::{Hash, Hasher};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use crate::errors::CompatError;
use quick_xml::Reader;
use quick_xml::events::Event;

/// Maximum size of `package-meta-data.xml`: 1 MiB. Beyond that, `LimiteDepassee { limite:
/// "taille-meta" }`, without reading the rest of the file.
pub const META_SIZE_MAX: usize = 1_048_576;

/// Maximum nesting depth of elements: 64 levels. Beyond that, `LimiteDepassee { limite:
/// "profondeur-meta" }`.
pub const META_MAX_DEPTH: usize = 64;

/// Maximum length (in characters) of a package name: 128. This is a project bound: it is
/// a project bound (`BRIEF-TEST-7`), beyond which `InvalidPackageName`.
pub const PACKAGE_NAME_LENGTH_MAX: usize = 128;

/// Namespace of the root element `ncs-package`. This is an interoperability identifier (compatible packages
/// write it this way), subject to the same legal validation as the models `ncs`.
pub const META_NAMESPACE: &str = "http://tail-f.com/ns/ncs-packages";

/// Maximum length (bytes) of an expression of `supported-ned-id-match`: 256.
pub const EXPRESSION_LENGTH_MAX: usize = 256;

/// Maximum nesting depth of `( )` groups in an expression: 16.
pub const EXPRESSION_MAX_DEPTH: usize = 16;

/// Maximum count of `supported-ned-id-match` expressions per package: 64 (and of `supported-ned-id`: 1 024).
pub const EXPRESSIONS_MAX: usize = 64;

/// Maximum length (bytes) of a `vm-name`: 64. Alphabet: `A-Z a-z 0-9 _ - .`, first character
/// a letter or digit (the name serves as a socket file: never `/`).
pub const VM_NAME_LENGTH_MAX: usize = 64;

/// Maximum length (bytes) of a component name: 128. Alphabet: `A-Z a-z 0-9 _ - .`.
pub const COMPONENT_NAME_LENGTH_MAX: usize = 128;

/// Maximum length (bytes) of a Python class name (`python-class-name`): 256. Form:
/// Python identifiers (`[A-Za-z_][A-Za-z0-9_]*`) separated by dots, at least one.
pub const CLASS_LENGTH_MAX: usize = 256;

/// Version number: a sequence of numbers separated by dots (`6.1.21`, `1.0`, `5.3.2.1`).
///
/// `Ord` is **numeric field by field** and ignores trailing zeros: `6.10 > 6.9`, `1.0 = 1.0.0`,
/// `5.3.2.1 > 5.3.2`. `Eq` and `Hash` follow the same rule (two spellings of the same version are
/// equal); [`Version::text`] keeps the original spelling, for messages.
///
/// ```no_run
/// use nos_compat::meta_package::Version;
///
/// # fn main() -> Result<(), nos_compat::errors::CompatError> {
/// assert!(Version::parse("6.10")? > Version::parse("6.9")?);
/// assert_eq!(Version::parse("1.0")?, Version::parse("1.0.0")?);
/// # Ok(()) }
/// ```
#[derive(Debug, Clone)]
pub struct Version {
    /// Original spelling.
    text: String,
    /// Numbers without trailing zeros (`1.0.0` gives `[1]`).
    numbers: Vec<u64>,
}

impl Version {
    /// Parses a version: digits and dots only, at least one number, no empty field,
    /// each number fits in a `u64`, at most 32 fields (`NSO-PKG-STRUCTURE-05`).
    ///
    /// # Errors
    ///
    /// `InvalidVersion { version }` (`1..0`, `a.b`, `1.0-x`, empty text, number too large).
    ///
    /// ```no_run
    /// use nos_compat::meta_package::Version;
    ///
    /// # fn main() -> Result<(), nos_compat::errors::CompatError> {
    /// let v = Version::parse("6.1.21")?;
    /// assert_eq!(v.text(), "6.1.21");
    /// # Ok(()) }
    /// ```
    pub fn parse(text: &str) -> Result<Version, CompatError> {
        let invalid = || CompatError::InvalidVersion {
            version: text.chars().take(64).collect(),
        };
        if text.is_empty() || text.len() > 256 || text.split('.').count() > 32 {
            return Err(invalid());
        }
        let mut numbers = Vec::new();
        for field in text.split('.') {
            if field.is_empty() || !field.bytes().all(|b| b.is_ascii_digit()) {
                return Err(invalid());
            }
            numbers.push(field.parse::<u64>().map_err(|_| invalid())?);
        }
        while numbers.len() > 1 && numbers.last() == Some(&0) {
            numbers.pop();
        }
        Ok(Version {
            text: text.to_owned(),
            numbers,
        })
    }

    /// The original spelling, as read. Function written.
    ///
    /// ```no_run
    /// # fn example(v: &nos_compat::meta_package::Version) {
    /// println!("{}", v.text());
    /// # }
    /// ```
    pub fn text(&self) -> &str {
        &self.text
    }

    /// The numbers, **without** trailing zeros. Function written.
    ///
    /// ```no_run
    /// # fn example(v: &nos_compat::meta_package::Version) {
    /// let _premier = v.numbers().first();
    /// # }
    /// ```
    pub fn numbers(&self) -> &[u64] {
        &self.numbers
    }
}

impl fmt::Display for Version {
    /// The original form.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

impl PartialEq for Version {
    /// Numeric equality (`1.0 == 1.0.0`).
    fn eq(&self, other: &Version) -> bool {
        self.numbers == other.numbers
    }
}

impl Eq for Version {}

impl Hash for Version {
    /// Same rule as `Eq`.
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.numbers.hash(state);
    }
}

impl PartialOrd for Version {
    /// See [`Ord`].
    fn partial_cmp(&self, other: &Version) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Version {
    /// Lexicographic order of numbers without trailing zeros: a strict prefix is smaller
    /// (`5.3.2 < 5.3.2.1`).
    fn cmp(&self, other: &Version) -> Ordering {
        self.numbers.cmp(&other.numbers)
    }
}

/// Compares two versions written as text (`NSO-PKG-VERSION-01`).
///
/// # Errors
///
/// `InvalidVersion` if either one is malformed.
///
/// ```no_run
/// use std::cmp::Ordering;
/// use nos_compat::meta_package::compare_versions;
///
/// # fn main() -> Result<(), nos_compat::errors::CompatError> {
/// assert_eq!(compare_versions("6.10", "6.9")?, Ordering::Greater);
/// # Ok(()) }
/// ```
pub fn compare_versions(a: &str, b: &str) -> Result<Ordering, CompatError> {
    let a = Version::parse(a)?;
    let b = Version::parse(b)?;
    Ok(a.cmp(&b))
}

/// Checks the alphabet of a package name (`NSO-PKG-STRUCTURE-05`): non-empty, at most
/// [`PACKAGE_NAME_LENGTH_MAX`] characters. Names outside ASCII letters, digits, `.`, `_` and `-`
/// are accepted with a compatibility warning.
///
/// # Errors
///
/// `InvalidPackageName { name }`.
///
/// ```no_run
/// use nos_compat::meta_package::validate_package_name;
///
/// # fn main() -> Result<(), nos_compat::errors::CompatError> {
/// validate_package_name("a-b_c")?;
/// assert!(validate_package_name("x-1y").is_err());
/// # Ok(()) }
/// ```
pub fn validate_package_name(name: &str) -> Result<(), CompatError> {
    if name.is_empty()
        || name.len() > PACKAGE_NAME_LENGTH_MAX
        || matches!(name, "." | "..")
        || name.contains(['/', '\\', '\0'])
    {
        Err(CompatError::InvalidPackageName {
            name: name.to_owned(),
        })
    } else {
        if !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            tracing::warn!(package = %name, "package name contains characters outside the compatibility alphabet");
        }
        Ok(())
    }
}

/// Identity of a NED: namespace and name (`identityref`: `NSO-PKG-NEDID-04`). The prefix written
/// in the file is not kept: it is resolved to a namespace.
///
/// ```
/// use nos_compat::meta_package::NedIdentity;
///
/// let id = NedIdentity::new("urn:exemple:ned", "ned-reseau");
/// assert_eq!(id.to_string(), "urn:exemple:ned:ned-reseau");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NedIdentity {
    /// Namespace of the module that defines the identity.
    pub namespace: String,
    /// Name of the identity.
    pub name: String,
}

impl NedIdentity {
    /// Builds an identity, without checks. Function written.
    ///
    /// ```
    /// let id = nos_compat::meta_package::NedIdentity::new("urn:a", "b");
    /// assert_eq!(id.name, "b");
    /// ```
    pub fn new(namespace: &str, name: &str) -> NedIdentity {
        NedIdentity {
            namespace: namespace.to_owned(),
            name: name.to_owned(),
        }
    }
}

impl fmt::Display for NedIdentity {
    /// `space-de-names:name`: this is the text to which the expressions of
    /// `supported-ned-id-match` apply.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.namespace, self.name)
    }
}

/// Execution model of callbacks of a Python package (`callpoint-model`, `NSO-PKG-META-04`).
///
/// ```
/// use nos_compat::meta_package::CallbackModel;
///
/// assert_eq!(CallbackModel::default(), CallbackModel::Threading);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum CallbackModel {
    /// A single thread group for all callback points (default).
    #[default]
    Threading,
    /// One subprocess per callback point. **Read and accepted**, but the VM runs in `Threading`
    /// with a warning (decision to validate: `NSO-PYAPI-VM-05`).
    Multiprocessing,
}

/// Template loading mode (`template-loading-mode`, `NSO-PKG-META-05`).
///
/// ```
/// use nos_compat::meta_package::TemplateLoadingMode;
///
/// assert_eq!(TemplateLoadingMode::default(), TemplateLoadingMode::Strict);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum TemplateLoadingMode {
    /// Strict interpretation (default).
    #[default]
    Strict,
    /// Lenient interpretation (`relaxed` in the file): a NED namespace that is not loaded
    /// is not an error (`NSO-TEMPLATE-NAMESPACE-04` to `-07`).
    Releases,
}

/// `python-package` block: the package's Python virtual machine.
///
/// ```
/// use nos_compat::meta_package::{ConfigPython, CallbackModel};
///
/// let c = ConfigPython { vm_name: "my-package".to_owned(), callback_model: CallbackModel::Threading };
/// assert_eq!(c.vm_name, "my-package");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigPython {
    /// `vm-name`; default: the package name. Packages with the same VM name share the machine.
    pub vm_name: String,
    /// `callpoint-model`; default `Threading`.
    pub callback_model: CallbackModel,
}

/// The four kinds of NED (`NSO-PKG-COMPOSANT-02`). Only `Netconf` is supported.
///
/// ```
/// use nos_compat::meta_package::NedKind;
///
/// assert_ne!(NedKind::Netconf, NedKind::Cli);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NedKind {
    /// NED NETCONF (no Java code).
    Netconf,
    /// NED SNMP.
    Snmp,
    /// CLI NED (hand-written Java code).
    Cli,
    /// Generic NED (hand-written Java code).
    Generic,
}

/// Language of a `application` or `upgrade` component.
///
/// ```
/// use nos_compat::meta_package::ApplicationLanguage;
///
/// assert_ne!(ApplicationLanguage::Java, ApplicationLanguage::Python);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ApplicationLanguage {
    /// `java-class-name`: rejected by the loader (`UnsupportedComponent`).
    Java,
    /// `python-class-name`: executed in the Python VM.
    Python,
}

/// Component `ned`.
///
/// ```
/// use nos_compat::meta_package::{DefinitionNed, NedKind};
///
/// let n = DefinitionNed { kind: NedKind::Netconf, ned_id: None, provider: None, java_class: None };
/// assert_eq!(n.kind, NedKind::Netconf);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefinitionNed {
    /// The kind of NED.
    pub kind: NedKind,
    /// `ned-id`, resolved to (namespace, name); `None` if the element is absent.
    pub ned_id: Option<NedIdentity>,
    /// Name of the device vendor (`vendor`), if given.
    pub provider: Option<String>,
    /// Java class (CLI or generic NED), kept for the denial message.
    pub java_class: Option<String>,
}

/// `callback` component (Java callbacks: rejected by the loader, `NSO-PKG-COMPOSANT-03`).
///
/// ```
/// let c = nos_compat::meta_package::DefinitionCallback { classes_java: vec!["a.B".to_owned()] };
/// assert_eq!(c.classes_java.len(), 1);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefinitionCallback {
    /// Declared Java classes, in file order.
    pub classes_java: Vec<String>,
}

/// `application` component (`NSO-PKG-COMPOSANT-04`).
///
/// ```
/// use nos_compat::meta_package::{DefinitionApplication, ApplicationLanguage};
///
/// let a = DefinitionApplication {
///     language: ApplicationLanguage::Python,
///     class_name: "my_package.main.Main".to_owned(),
///     startup_phase: None,
/// };
/// assert_eq!(a.class_name, "my_package.main.Main");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefinitionApplication {
    /// Language of the class.
    pub language: ApplicationLanguage,
    /// Class name, in dotted notation for Python (`module.Classe`).
    pub class_name: String,
    /// Startup phase (`start-phase`), if given: `phase0`, `phase1`, `phase2`.
    pub startup_phase: Option<String>,
}

/// `upgrade` component (`NSO-PKG-COMPOSANT-05`): recognized at read time, **not executed in J6**.
///
/// ```
/// use nos_compat::meta_package::{DefinitionUpgrade, ApplicationLanguage};
///
/// let u = DefinitionUpgrade { language: ApplicationLanguage::Python, class_name: "x.Maj".to_owned() };
/// assert_eq!(u.language, ApplicationLanguage::Python);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefinitionUpgrade {
    /// Language of the class.
    pub language: ApplicationLanguage,
    /// Class name.
    pub class_name: String,
}

/// Type of a component: exactly one of four (`NSO-PKG-COMPOSANT-01`).
///
/// **Watch out for the name**: `loader::ComponentKind` (J3) is another type, with two values; it remains
/// for the minimal J3 loader.
///
/// ```
/// use nos_compat::meta_package::{DefinitionCallback, ComponentKind};
///
/// let g = ComponentKind::Callback(DefinitionCallback { classes_java: Vec::new() });
/// assert_eq!(g.label(), "callback-java");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ComponentKind {
    /// `ned`.
    Ned(DefinitionNed),
    /// `callback`.
    Callback(DefinitionCallback),
    /// `application`.
    Application(DefinitionApplication),
    /// `upgrade`.
    Upgrade(DefinitionUpgrade),
}

impl ComponentKind {
    /// Stable label of the kind, used in error messages and by `packages list_entries`:
    /// `ned-netconf`, `ned-snmp`, `ned-cli`, `ned-generic`, `callback-java`, `application-java`,
    /// `application-python`, `upgrade-java`, `upgrade-python`. Function written (pure table).
    ///
    /// ```
    /// use nos_compat::meta_package::{DefinitionNed, ComponentKind, NedKind};
    ///
    /// let g = ComponentKind::Ned(DefinitionNed {
    ///     kind: NedKind::Snmp, ned_id: None, provider: None, java_class: None,
    /// });
    /// assert_eq!(g.label(), "ned-snmp");
    /// ```
    pub fn label(&self) -> &'static str {
        match self {
            ComponentKind::Ned(n) => match n.kind {
                NedKind::Netconf => "ned-netconf",
                NedKind::Snmp => "ned-snmp",
                NedKind::Cli => "ned-cli",
                NedKind::Generic => "ned-generique",
            },
            ComponentKind::Callback(_) => "callback-java",
            ComponentKind::Application(a) => match a.language {
                ApplicationLanguage::Java => "application-java",
                ApplicationLanguage::Python => "application-python",
            },
            ComponentKind::Upgrade(u) => match u.language {
                ApplicationLanguage::Java => "upgrade-java",
                ApplicationLanguage::Python => "upgrade-python",
            },
        }
    }
}

/// A component of the package: name unique within the package, a single type.
///
/// ```
/// use nos_compat::meta_package::{Component, DefinitionCallback, ComponentKind};
///
/// let c = Component {
///     name: "main".to_owned(),
///     description: None,
///     kind: ComponentKind::Callback(DefinitionCallback { classes_java: Vec::new() }),
/// };
/// assert_eq!(c.name, "main");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Component {
    /// Name of the component (unique within the package).
    pub name: String,
    /// Description, if given.
    pub description: Option<String>,
    /// Type of the component and its data.
    pub kind: ComponentKind,
}

/// A `required-package` (`NSO-PKG-META-07`, `NSO-PKG-VERSION-02`).
///
/// ```
/// use nos_compat::meta_package::RequiredPackage;
///
/// let r = RequiredPackage { name: "outils".to_owned(), version_min: None, version_max: None };
/// assert!(r.version_min.is_none());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequiredPackage {
    /// Name of the required package.
    pub name: String,
    /// Minimum version (`min-version`), inclusive.
    pub version_min: Option<Version>,
    /// Maximum version (`max-version`), inclusive.
    pub version_max: Option<Version>,
}

/// Content of `package-meta-data.xml`, all fields of the model (`NSO-PKG-META-01`).
///
/// Lists keep **the file order**. Reading is pure: two reads of the same content
/// give equal values (`BRIEF-TEST-1`).
///
/// ```no_run
/// use nos_compat::meta_package::{MetaPackage, TemplateLoadingMode, Version};
///
/// # fn main() -> Result<(), nos_compat::errors::CompatError> {
/// let m = MetaPackage::new("my-package", Version::parse("1.0")?);
/// assert_eq!(m.mode_templates, TemplateLoadingMode::Strict);
/// # Ok(()) }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetaPackage {
    /// `name`.
    pub name: String,
    /// `package-version` (administrative: `NSO-PKG-META-03`).
    pub version: Version,
    /// `display-name`.
    pub display_name: Option<String>,
    /// `description`.
    pub description: Option<String>,
    /// `single-sign-on-url` (single authentication address).
    pub unique_authentication_address: Option<String>,
    /// `ncs-min-version`, one per major branch; **all** must be satisfied (provisional,
    /// question "several `ncs-min-version`", label `interop`).
    pub ncs_min_version: Vec<Version>,
    /// `ncs-max-version`.
    pub ncs_max_version: Vec<Version>,
    /// `python-package` block; `None` if absent (the package's `python/` directory decides the VM, not
    /// this block).
    pub python: Option<ConfigPython>,
    /// `directory`: declared directory of the package.
    pub directory: Option<String>,
    /// `templates`: names of the listed templates.
    pub templates: Vec<String>,
    /// `template-loading-mode`; default `Strict`.
    pub mode_templates: TemplateLoadingMode,
    /// `supported-ned-id`, resolved to (namespace, name).
    pub ned_id_supported: Vec<NedIdentity>,
    /// `supported-ned-id-match`: expressions **as written**, already checked in the dialect.
    pub ned_id_expressions: Vec<String>,
    /// `required-package`.
    pub required_packages: Vec<RequiredPackage>,
    /// `component`, in file order.
    pub components: Vec<Component>,
}

impl MetaPackage {
    /// Minimal metadata: name and version, all lists empty, no Python block, mode
    /// `Strict`. Function written (used for tests and fake packages).
    ///
    /// ```no_run
    /// # fn main() -> Result<(), nos_compat::errors::CompatError> {
    /// let m = nos_compat::meta_package::MetaPackage::new("p", nos_compat::meta_package::Version::parse("1")?);
    /// assert!(m.components.is_empty() && m.python.is_none());
    /// # Ok(()) }
    /// ```
    pub fn new(name: &str, version: Version) -> MetaPackage {
        MetaPackage {
            name: name.to_owned(),
            version,
            display_name: None,
            description: None,
            unique_authentication_address: None,
            ncs_min_version: Vec::new(),
            ncs_max_version: Vec::new(),
            python: None,
            directory: None,
            templates: Vec::new(),
            mode_templates: TemplateLoadingMode::default(),
            ned_id_supported: Vec::new(),
            ned_id_expressions: Vec::new(),
            required_packages: Vec::new(),
            components: Vec::new(),
        }
    }

    /// Does the package support this NED? True if the identity is listed in
    /// `supported-ned-id`, **or** if the text `space-de-names:name` matches **in full** one of
    /// the expressions of `supported-ned-id-match` (`NSO-PKG-META-06`, `NSO-PKG-NEDID-04`). Pure function,
    /// without panic; an expression that is not in the dialect matches nothing (it
    /// would already have been rejected at read time).
    ///
    /// ```no_run
    /// use nos_compat::meta_package::{NedIdentity, MetaPackage};
    ///
    /// # fn example(meta: &MetaPackage) {
    /// let id = NedIdentity::new("urn:exemple:ned", "ned-reseau");
    /// if meta.supported_ned_id(&id) {
    ///     println!("supported");
    /// }
    /// # }
    /// ```
    pub fn supported_ned_id(&self, id: &NedIdentity) -> bool {
        self.ned_id_supported.contains(id)
            || self
                .ned_id_expressions
                .iter()
                .any(|p| regex_min::corresponds(p, &id.to_string()))
    }
}

/// Name of a package archive, parsed (`NSO-PKG-STRUCTURE-04`, `NSO-PKG-VERSION-04`).
///
/// ```no_run
/// use nos_compat::meta_package::{CompressionArchive, ArchiveName};
///
/// # fn main() -> Result<(), nos_compat::errors::CompatError> {
/// let n = nos_compat::meta_package::parse_archive_name("my-package-1.2.tgz")?;
/// assert_eq!(n.compression, CompressionArchive::Gzip);
/// # let _: Option<ArchiveName> = None;
/// # Ok(()) }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveName {
    /// Compatibility version in the archive prefix `ncs-<version>-`, if the name has one.
    pub version_ncs: Option<Version>,
    /// Package name from the file name (**indicative**: the name that counts is that of the
    /// metadata; a difference gives a loader warning, not an error).
    pub name: String,
    /// Package version from the file name.
    pub version: Version,
    /// Compression from the extension.
    pub compression: CompressionArchive,
}

/// Compression of an archive from its extension.
///
/// ```
/// assert_ne!(
///     nos_compat::meta_package::CompressionArchive::NoneEntry,
///     nos_compat::meta_package::CompressionArchive::Gzip
/// );
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CompressionArchive {
    /// `.tar`.
    NoneEntry,
    /// `.tar.gz` or `.tgz`.
    Gzip,
}

/// Parses an archive **file name**: `ncs-<version-ncs>-<name>-<version>.tar.gz`,
/// `<name>-<version>.tar.gz`, and the extensions `.tar` and `.tgz`. The name may contain dashes
/// followed by letters; the version is the last "digits and dots" sequence after a dash. Pure
/// function, with no disk access.
///
/// # Errors
///
/// `InvalidArchive { file: <name>, reason }` for an unknown extension (`.zip`), a name without
/// a version or a malformed version; `InvalidPackageName` if the name part violates the alphabet of
/// [`validate_package_name`]. Never a panic.
///
/// ```no_run
/// use nos_compat::meta_package::parse_archive_name;
///
/// # fn main() -> Result<(), nos_compat::errors::CompatError> {
/// let n = parse_archive_name("ncs-1.0-my-package-1.2.tar.gz")?;
/// assert_eq!(n.name, "my-package");
/// # Ok(()) }
/// ```
pub fn parse_archive_name(name: &str) -> Result<ArchiveName, CompatError> {
    let invalid = || CompatError::InvalidArchive {
        file: PathBuf::from(name),
        reason: "invalid name or extension".to_owned(),
    };
    let (base, compression) = if let Some(x) = name.strip_suffix(".tar.gz") {
        (x, CompressionArchive::Gzip)
    } else if let Some(x) = name.strip_suffix(".tgz") {
        (x, CompressionArchive::Gzip)
    } else if let Some(x) = name.strip_suffix(".tar") {
        (x, CompressionArchive::NoneEntry)
    } else {
        return Err(invalid());
    };
    let Some(dash) = base.rfind('-') else {
        return Err(invalid());
    };
    let version_name = &base[dash + 1..];
    if version_name.len() > 256 {
        return Err(invalid());
    }
    let version = Version::parse(version_name).map_err(|_| invalid())?;
    let path_prefix = &base[..dash];
    let (version_ncs, package) = if let Some(rest) = path_prefix.strip_prefix("ncs-") {
        if let Some(pos) = rest.find('-') {
            let possible = &rest[..pos];
            if !possible.is_empty() && possible.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
                (
                    Some(Version::parse(possible).map_err(|_| invalid())?),
                    &rest[pos + 1..],
                )
            } else {
                (None, path_prefix)
            }
        } else {
            (None, path_prefix)
        }
    } else {
        (None, path_prefix)
    };
    validate_package_name(package)?;
    Ok(ArchiveName {
        version_ncs,
        name: package.to_owned(),
        version,
        compression,
    })
}

/// Reads metadata already in memory. `origin` is **not opened**: it only serves to name the
/// file in errors.
///
/// Steps: size (`LimitExceeded`) → XML stream → DOCTYPE, entities refused → root and namespace →
/// elements in model order (depth counted) → prefixes resolved → default values →
/// consistency checks (unique component names, one type per component, well-formed versions,
/// expressions in the dialect, valid package name).
///
/// # Errors
///
/// `LimitExceeded` (size, depth), `MetaInvalid` (malformed XML, encoding, DOCTYPE, unknown or missing element,
/// refused value, `vm-name`, component or class name outside the alphabet or the length limit,
/// expression outside the dialect or outside bounds), `OutOfOrderItem`, `InvalidPackageName`.
/// Never a panic, whatever the content.
///
/// ```no_run
/// use std::path::Path;
/// use nos_compat::meta_package::read_meta;
///
/// # fn main() -> Result<(), nos_compat::errors::CompatError> {
/// let xml = br#"<ncs-package xmlns="http://tail-f.com/ns/ncs-packages">
///   <name>my-package</name><package-version>1.0</package-version></ncs-package>"#;
/// let meta = read_meta(xml, Path::new("my-package/package-meta-data.xml"))?;
/// assert_eq!(meta.name, "my-package");
/// # Ok(()) }
/// ```
pub fn read_meta(xml: &[u8], origin: &Path) -> Result<MetaPackage, CompatError> {
    parser_meta(xml, origin)
}

/// Reads `package-meta-data.xml` at the root of a package directory. The metadata name is authoritative;
/// a different directory name is accepted. Opens **only** this file, never wholly before
/// having checked its size; does not follow a link that leaves the directory.
///
/// # Errors
///
/// `MissingPackage` (not a directory), `Io` (file missing or unreadable, which names the
/// directory), `NonOrdinaryFile` (link, named pipe, device), and those of [`read_meta`].
///
/// ```no_run
/// use std::path::Path;
/// use nos_compat::meta_package::read_package_directory;
///
/// # fn main() -> Result<(), nos_compat::errors::CompatError> {
/// let meta = read_package_directory(Path::new("/var/ncs/packages/my-package"))?;
/// println!("{}", meta.version);
/// # Ok(()) }
/// ```
pub fn read_package_directory(folder: &Path) -> Result<MetaPackage, CompatError> {
    let md = fs::metadata(folder).map_err(|_| CompatError::MissingPackage {
        folder: folder.to_owned(),
    })?;
    if !md.is_dir() {
        return Err(CompatError::MissingPackage {
            folder: folder.to_owned(),
        });
    }
    let file = folder.join("package-meta-data.xml");
    let sm = fs::symlink_metadata(&file).map_err(|e| CompatError::Io {
        path: file.clone(),
        message: e.to_string(),
    })?;
    if !sm.file_type().is_file() {
        return Err(CompatError::NonOrdinaryFile { file });
    }
    let opened = File::open(&file).map_err(|e| CompatError::Io {
        path: file.clone(),
        message: e.to_string(),
    })?;
    let om = opened.metadata().map_err(|e| CompatError::Io {
        path: file.clone(),
        message: e.to_string(),
    })?;
    if !om.is_file() {
        return Err(CompatError::NonOrdinaryFile { file });
    }
    let mut bytes = Vec::new();
    opened
        .take(META_SIZE_MAX as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| CompatError::Io {
            path: file.clone(),
            message: e.to_string(),
        })?;
    let meta = read_meta(&bytes, &file)?;
    Ok(meta)
}

#[derive(Debug)]
struct Node {
    name: String,
    space: String,
    text: String,
    children: Vec<Node>,
    ns: Rc<SpacesScope>,
    position: (u32, u32),
}

#[derive(Debug)]
struct SpacesScope {
    parent: Option<Rc<SpacesScope>>,
    declarations: HashMap<String, String>,
}

fn scope_space(scope: &SpacesScope, path_prefix: &str) -> Option<String> {
    scope.declarations.get(path_prefix).cloned().or_else(|| {
        scope
            .parent
            .as_deref()
            .and_then(|parent| scope_space(parent, path_prefix))
    })
}

fn meta_error(f: &Path, n: &str, pos: (u32, u32), reason: &str) -> CompatError {
    CompatError::MetaInvalid {
        file: f.to_owned(),
        line: Some(pos.0),
        column: Some(pos.1),
        element: Some(n.to_owned()),
        reason: reason.to_owned(),
    }
}

fn position(o: &[u8], p: usize) -> (u32, u32) {
    let p = p.min(o.len());
    let prior = &o[..p];
    let line = prior.iter().filter(|&&b| b == b'\n').count() as u32 + 1;
    let column = prior
        .iter()
        .rposition(|&b| b == b'\n')
        .map_or(p + 1, |x| p - x) as u32;
    (line, column)
}

fn parser_meta(xml: &[u8], origin: &Path) -> Result<MetaPackage, CompatError> {
    if xml.len() > META_SIZE_MAX {
        return Err(CompatError::LimitExceeded {
            file: origin.to_owned(),
            limit: "taille-meta".into(),
            maximum: META_SIZE_MAX as u64,
        });
    }
    if xml.is_empty()
        || std::str::from_utf8(xml).is_err()
        || xml.contains(&0)
        || xml.starts_with(&[0xff, 0xfe])
        || xml.starts_with(&[0xfe, 0xff])
    {
        return Err(meta_error(
            origin,
            "ncs-package",
            (1, 1),
            "invalid encoding or empty document",
        ));
    }
    let mut r = Reader::from_reader(xml);
    r.config_mut().trim_text(false);
    let mut stack: Vec<Node> = Vec::new();
    let mut root: Option<Node> = None;
    let mut depth = 0usize;
    loop {
        let pos = position(xml, r.buffer_position() as usize);
        let evnt = r.read_event().map_err(|_| {
            meta_error(
                origin,
                stack.last().map_or("ncs-package", |n| n.name.as_str()),
                pos,
                "malformed XML",
            )
        })?;
        let empty_event = matches!(&evnt, Event::Empty(_));
        match evnt {
            Event::Start(e) | Event::Empty(e) => {
                let empty = empty_event;
                depth += 1;
                if depth > META_MAX_DEPTH {
                    return Err(CompatError::LimitExceeded {
                        file: origin.to_owned(),
                        limit: "profondeur-meta".into(),
                        maximum: META_MAX_DEPTH as u64,
                    });
                }
                let qname = e.name().as_ref().to_owned();
                let (path_prefix, local) = qname
                    .split_once(':')
                    .map_or(("", qname.as_str()), |(p, l)| (p, l));
                let parent_ns = stack.last().map(|n| Rc::clone(&n.ns));
                let mut declarations = HashMap::new();
                for a in e.attributes().with_checks(true) {
                    let Ok(a) = a else {
                        return Err(meta_error(origin, local, pos, "malformed XML attribute"));
                    };
                    let key = a.key.as_ref().to_owned();
                    if key == "xmlns" || key.starts_with("xmlns:") {
                        let value = a
                            .normalized_value(quick_xml::XmlVersion::Implicit1_0)
                            .map_err(|_| meta_error(origin, local, pos, "invalid namespace"))?
                            .into_owned();
                        declarations.insert(
                            if key == "xmlns" {
                                "".to_owned()
                            } else {
                                key[6..].to_owned()
                            },
                            value,
                        );
                    }
                }
                let ns = Rc::new(SpacesScope {
                    parent: parent_ns,
                    declarations,
                });
                let space = scope_space(&ns, path_prefix).unwrap_or_default();
                let node = Node {
                    name: local.to_owned(),
                    space,
                    text: String::new(),
                    children: Vec::new(),
                    ns,
                    position: pos,
                };
                if empty {
                    if let Some(parent) = stack.last_mut() {
                        parent.children.push(node);
                    } else if root.replace(node).is_some() {
                        return Err(meta_error(origin, local, pos, "several XML roots"));
                    }
                    depth -= 1;
                } else {
                    stack.push(node);
                }
            }
            Event::Text(t) => {
                if let Some(n) = stack.last_mut() {
                    let dec = t.xml10_content();
                    let val = quick_xml::escape::unescape(&dec)
                        .map_err(|_| meta_error(origin, &n.name, pos, "unrecognized XML entity"))?;
                    n.text.push_str(&val);
                } else if !t.xml10_content().chars().all(char::is_whitespace) {
                    return Err(meta_error(
                        origin,
                        "ncs-package",
                        pos,
                        "text outside the root",
                    ));
                }
            }
            Event::CData(text) => {
                if let Some(n) = stack.last_mut() {
                    n.text.push_str(&text.xml10_content());
                } else {
                    return Err(meta_error(
                        origin,
                        "ncs-package",
                        pos,
                        "CDATA outside the root",
                    ));
                }
            }
            Event::GeneralRef(reference) => {
                let raw = reference.xml10_content();
                let value = if let Some(c) = reference.resolve_char_ref().map_err(|_| {
                    meta_error(
                        origin,
                        stack.last().map_or("ncs-package", |n| n.name.as_str()),
                        pos,
                        "invalid XML reference",
                    )
                })? {
                    c.to_string()
                } else if let Some(v) = quick_xml::escape::resolve_predefined_entity(&raw) {
                    v.to_owned()
                } else {
                    return Err(meta_error(
                        origin,
                        stack.last().map_or("ncs-package", |n| n.name.as_str()),
                        pos,
                        "non-predefined entity refused",
                    ));
                };
                if let Some(n) = stack.last_mut() {
                    n.text.push_str(&value);
                } else {
                    return Err(meta_error(
                        origin,
                        "ncs-package",
                        pos,
                        "reference outside the root",
                    ));
                }
            }
            Event::DocType(_) => {
                return Err(meta_error(origin, "ncs-package", pos, "DOCTYPE refused"));
            }
            Event::End(e) => {
                let name = e.name().as_ref().to_owned();
                let Some(n) = stack.pop() else {
                    return Err(meta_error(
                        origin,
                        &name,
                        pos,
                        "closing tag without opening tag",
                    ));
                };
                if n.name != name.rsplit(':').next().unwrap_or(&name) {
                    return Err(meta_error(origin, &n.name, pos, "inconsistent tags"));
                }
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(n);
                } else if root.replace(n).is_some() {
                    return Err(meta_error(origin, &name, pos, "several XML roots"));
                }
                depth -= 1;
            }
            Event::Eof => break,
            Event::Decl(_) | Event::Comment(_) | Event::PI(_) => {}
        }
    }
    if !stack.is_empty() {
        return Err(meta_error(
            origin,
            "ncs-package",
            (1, 1),
            "truncated document",
        ));
    }
    let root = root.ok_or_else(|| meta_error(origin, "ncs-package", (1, 1), "root missing"))?;
    if root.name != "ncs-package" || root.space != META_NAMESPACE {
        return Err(meta_error(
            origin,
            &root.name,
            root.position,
            "invalid root or namespace",
        ));
    }
    let order = [
        "name",
        "package-version",
        "display-name",
        "description",
        "ncs-min-version",
        "ncs-max-version",
        "single-sign-on-url",
        "python-package",
        "directory",
        "templates",
        "template-loading-mode",
        "supported-ned-id",
        "supported-ned-id-match",
        "required-package",
        "component",
    ];
    let mut last = 0usize;
    for n in &root.children {
        if n.space != META_NAMESPACE {
            return Err(meta_error(
                origin,
                &n.name,
                n.position,
                "invalid element namespace",
            ));
        }
        let Some(idx) = order.iter().position(|x| *x == n.name) else {
            return Err(meta_error(origin, &n.name, n.position, "unknown element"));
        };
        if idx < last {
            return Err(CompatError::OutOfOrderItem {
                file: origin.to_owned(),
                element: n.name.clone(),
                expected_after: order[last].to_owned(),
            });
        }
        last = idx;
    }
    verify_spaces_and_children(&root, origin)?;
    build_meta(root, origin)
}

fn verify_spaces_and_children(n: &Node, f: &Path) -> Result<(), CompatError> {
    const ELEMENTS: &[&str] = &[
        "ncs-package",
        "name",
        "package-version",
        "display-name",
        "description",
        "ncs-min-version",
        "ncs-max-version",
        "single-sign-on-url",
        "python-package",
        "vm-name",
        "callpoint-model",
        "directory",
        "templates",
        "template-loading-mode",
        "supported-ned-id",
        "supported-ned-id-match",
        "required-package",
        "min-version",
        "max-version",
        "component",
        "ned",
        "netconf",
        "snmp",
        "cli",
        "generic",
        "ned-id",
        "device",
        "vendor",
        "java-class-name",
        "python-class-name",
        "callback",
        "application",
        "upgrade",
        "start-phase",
        "management-protocol",
        "description",
    ];
    for c in &n.children {
        if c.space != META_NAMESPACE || !ELEMENTS.contains(&c.name.as_str()) {
            return Err(meta_error(
                f,
                &c.name,
                c.position,
                "unknown element or namespace",
            ));
        }
        verify_spaces_and_children(c, f)?;
    }
    Ok(())
}

fn content<'a>(n: &'a Node, name: &str, f: &Path) -> Result<&'a str, CompatError> {
    if !n.children.is_empty() {
        return Err(meta_error(f, name, n.position, "text element expected"));
    }
    Ok(n.text.trim())
}
fn child<'a>(n: &'a Node, name: &str) -> Option<&'a Node> {
    n.children.iter().find(|x| x.name == name)
}
fn child_text(n: &Node, name: &str, f: &Path) -> Result<Option<String>, CompatError> {
    child(n, name)
        .map(|x| content(x, name, f).map(str::to_owned))
        .transpose()
}
fn identity(n: &Node, f: &Path) -> Result<NedIdentity, CompatError> {
    let s = content(n, &n.name, f)?;
    let Some((p, name)) = s.split_once(':') else {
        return Err(meta_error(
            f,
            &n.name,
            n.position,
            "identity without prefix",
        ));
    };
    if p.is_empty() || name.is_empty() || name.contains(':') {
        return Err(meta_error(f, &n.name, n.position, "invalid identity"));
    }
    let Some(ns) = scope_space(&n.ns, p) else {
        return Err(meta_error(f, &n.name, n.position, "unknown prefix"));
    };
    Ok(NedIdentity::new(&ns, name))
}
fn class_valid(s: &str) -> bool {
    s.len() <= CLASS_LENGTH_MAX
        && !s.is_empty()
        && s.split('.').all(|x| {
            let mut b = x.bytes();
            b.next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == b'_')
                && b.all(|c| c.is_ascii_alphanumeric() || c == b'_')
        })
}
fn simple_name(s: &str, max: usize) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && !s.contains("..")
}

fn build_meta(root: Node, f: &Path) -> Result<MetaPackage, CompatError> {
    let n = child(&root, "name")
        .ok_or_else(|| meta_error(f, "name", root.position, "required field missing"))?;
    let name = content(n, "name", f)?.to_owned();
    validate_package_name(&name)?;
    let v = child(&root, "package-version").ok_or_else(|| {
        meta_error(
            f,
            "package-version",
            root.position,
            "required field missing",
        )
    })?;
    let version = Version::parse(content(v, "package-version", f)?)
        .map_err(|_| meta_error(f, "package-version", v.position, "invalid version"))?;
    let mut m = MetaPackage::new(&name, version);
    for x in &root.children {
        match x.name.as_str() {
            "display-name" => m.display_name = Some(content(x, &x.name, f)?.to_owned()),
            "description" => m.description = Some(content(x, &x.name, f)?.to_owned()),
            "single-sign-on-url" => {
                m.unique_authentication_address = Some(content(x, &x.name, f)?.to_owned())
            }
            "directory" => m.directory = Some(content(x, &x.name, f)?.to_owned()),
            "ncs-min-version" => m.ncs_min_version.push(
                Version::parse(content(x, &x.name, f)?)
                    .map_err(|_| meta_error(f, &x.name, x.position, "invalid version"))?,
            ),
            "ncs-max-version" => m.ncs_max_version.push(
                Version::parse(content(x, &x.name, f)?)
                    .map_err(|_| meta_error(f, &x.name, x.position, "invalid version"))?,
            ),
            "templates" => m.templates.push(content(x, &x.name, f)?.to_owned()),
            "template-loading-mode" => {
                m.mode_templates = match content(x, &x.name, f)? {
                    "strict" => TemplateLoadingMode::Strict,
                    "relaxed" => TemplateLoadingMode::Releases,
                    _ => return Err(meta_error(f, &x.name, x.position, "unknown mode")),
                }
            }
            "supported-ned-id" => {
                if m.ned_id_supported.len() >= 1024 {
                    return Err(meta_error(f, &x.name, x.position, "too many identities"));
                }
                m.ned_id_supported.push(identity(x, f)?);
            }
            "supported-ned-id-match" => {
                let p = content(x, &x.name, f)?;
                if m.ned_id_expressions.len() >= EXPRESSIONS_MAX || !regex_min::valid(p) {
                    return Err(meta_error(
                        f,
                        &x.name,
                        x.position,
                        "invalid expression or out of bounds",
                    ));
                }
                m.ned_id_expressions.push(p.to_owned());
            }
            "python-package" => {
                let vm = child_text(x, "vm-name", f)?.unwrap_or_else(|| name.clone());
                if !simple_name(&vm, VM_NAME_LENGTH_MAX) {
                    return Err(meta_error(
                        f,
                        "vm-name",
                        child(x, "vm-name").map_or(x.position, |y| y.position),
                        "invalid VM name",
                    ));
                }
                let model = match child_text(x, "callpoint-model", f)?
                    .as_deref()
                    .unwrap_or("threading")
                {
                    "threading" => CallbackModel::Threading,
                    "multiprocessing" => CallbackModel::Multiprocessing,
                    _ => {
                        return Err(meta_error(
                            f,
                            "callpoint-model",
                            x.position,
                            "unknown model",
                        ));
                    }
                };
                m.python = Some(ConfigPython {
                    vm_name: vm,
                    callback_model: model,
                });
            }
            "required-package" => {
                let nn = child(x, "name")
                    .ok_or_else(|| meta_error(f, "name", x.position, "required name missing"))?;
                let pn = content(nn, "name", f)?.to_owned();
                validate_package_name(&pn)?;
                let parse = |key: &str| -> Result<Option<Version>, CompatError> {
                    child_text(x, key, f)?
                        .map(|s| {
                            Version::parse(&s).map_err(|_| {
                                meta_error(
                                    f,
                                    key,
                                    child(x, key).map_or(x.position, |y| y.position),
                                    "invalid version",
                                )
                            })
                        })
                        .transpose()
                };
                m.required_packages.push(RequiredPackage {
                    name: pn,
                    version_min: parse("min-version")?,
                    version_max: parse("max-version")?,
                });
            }
            "component" => m.components.push(component(x, f)?),
            _ => {}
        }
    }
    let mut names = HashSet::new();
    for c in &m.components {
        if !names.insert(&c.name) {
            return Err(meta_error(
                f,
                &c.name,
                root.position,
                "duplicate component name",
            ));
        }
    }
    Ok(m)
}

fn component(n: &Node, f: &Path) -> Result<Component, CompatError> {
    let nn = child(n, "name")
        .ok_or_else(|| meta_error(f, "name", n.position, "component name missing"))?;
    let name = content(nn, "name", f)?.to_owned();
    if !simple_name(&name, COMPONENT_NAME_LENGTH_MAX) {
        return Err(meta_error(f, "name", nn.position, "invalid component name"));
    }
    let types = ["ned", "callback", "application", "upgrade"]
        .iter()
        .filter_map(|x| child(n, x).map(|v| (*x, v)))
        .collect::<Vec<_>>();
    if types.len() != 1 {
        return Err(meta_error(
            f,
            "component",
            n.position,
            "a component must have exactly one type",
        ));
    }
    let description = child_text(n, "description", f)?;
    let (t, b) = types[0];
    let kind = match t {
        "callback" => ComponentKind::Callback(DefinitionCallback {
            classes_java: b
                .children
                .iter()
                .filter(|x| x.name == "java-class-name")
                .map(|x| content(x, &x.name, f).map(str::to_owned))
                .collect::<Result<_, _>>()?,
        }),
        "application" | "upgrade" => {
            let (lang, class_name) = if let Some(x) = child(b, "python-class-name") {
                let c = content(x, &x.name, f)?;
                if !class_valid(c) {
                    return Err(meta_error(f, &x.name, x.position, "invalid class"));
                }
                (ApplicationLanguage::Python, c.to_owned())
            } else if let Some(x) = child(b, "java-class-name") {
                (
                    ApplicationLanguage::Java,
                    content(x, &x.name, f)?.to_owned(),
                )
            } else {
                return Err(meta_error(f, t, b.position, "class missing"));
            };
            if t == "application" {
                ComponentKind::Application(DefinitionApplication {
                    language: lang,
                    class_name,
                    startup_phase: child_text(b, "start-phase", f)?,
                })
            } else {
                ComponentKind::Upgrade(DefinitionUpgrade {
                    language: lang,
                    class_name,
                })
            }
        }
        _ => {
            let (key, kind) = if child(b, "netconf").is_some() {
                ("netconf", NedKind::Netconf)
            } else if child(b, "snmp").is_some() {
                ("snmp", NedKind::Snmp)
            } else if child(b, "cli").is_some() {
                ("cli", NedKind::Cli)
            } else if child(b, "generic").is_some() {
                ("generic", NedKind::Generic)
            } else {
                return Err(meta_error(f, "ned", b.position, "NED type missing"));
            };
            let def =
                child(b, key).ok_or_else(|| meta_error(f, "ned", b.position, "type missing"))?;
            let device = child(b, "device");
            let id = child(def, "ned-id").map(|x| identity(x, f)).transpose()?;
            let vendor = device
                .and_then(|d| child(d, "vendor"))
                .map(|x| content(x, &x.name, f).map(str::to_owned))
                .transpose()?;
            let jc = child(def, "java-class-name")
                .map(|x| content(x, &x.name, f).map(str::to_owned))
                .transpose()?;
            ComponentKind::Ned(DefinitionNed {
                kind,
                ned_id: id,
                provider: vendor,
                java_class: jc,
            })
        }
    };
    Ok(Component {
        name,
        description,
        kind,
    })
}

mod regex_min {
    #[derive(Clone)]
    enum Expr {
        Atom(Atom),
        Seq(Vec<Expr>),
        Alt(Vec<Expr>),
        Repeat(Box<Expr>, u8),
    }
    #[derive(Clone)]
    enum Atom {
        Literal(u8),
        Any,
        Digit,
        Word,
        Space,
        Class(Vec<(u8, u8)>),
    }
    struct Parser {
        b: Vec<u8>,
        i: usize,
        depth: usize,
    }
    impl Parser {
        fn parse(p: &str) -> Option<Expr> {
            let mut x = Self {
                b: p.as_bytes().to_vec(),
                i: 0,
                depth: 0,
            };
            let e = x.alt()?;
            if x.i == x.b.len() { Some(e) } else { None }
        }
        fn alt(&mut self) -> Option<Expr> {
            let mut v = vec![self.seq()?];
            while self.peek() == Some(b'|') {
                self.i += 1;
                v.push(self.seq()?);
            }
            if v.len() == 1 {
                v.pop()
            } else {
                Some(Expr::Alt(v))
            }
        }
        fn seq(&mut self) -> Option<Expr> {
            let mut v = Vec::new();
            while self.i < self.b.len() && !matches!(self.peek(), Some(b')' | b'|')) {
                let mut e = self.atom()?;
                if let Some(q @ (b'*' | b'+' | b'?')) = self.peek() {
                    self.i += 1;
                    if matches!(self.peek(), Some(b'*' | b'+' | b'?')) {
                        return None;
                    }
                    e = Expr::Repeat(Box::new(e), q);
                }
                v.push(e);
            }
            if v.is_empty() {
                None
            } else if v.len() == 1 {
                v.pop()
            } else {
                Some(Expr::Seq(v))
            }
        }
        fn atom(&mut self) -> Option<Expr> {
            let c = self.take()?;
            let a = match c {
                b'(' => {
                    self.depth += 1;
                    if self.depth > super::EXPRESSION_MAX_DEPTH {
                        return None;
                    }
                    let e = self.alt()?;
                    if self.take()? != b')' {
                        return None;
                    }
                    self.depth -= 1;
                    return Some(e);
                }
                b')' | b'|' | b'*' | b'+' | b'?' => return None,
                b'.' => Atom::Any,
                b'[' => {
                    let mut ranges = Vec::new();
                    while self.peek() != Some(b']') {
                        let first = self.take()?;
                        let (lo, hi) =
                            if self.peek() == Some(b'-') && self.b.get(self.i + 1) != Some(&b']') {
                                self.i += 1;
                                (first, self.take()?)
                            } else {
                                (first, first)
                            };
                        if lo > hi {
                            return None;
                        }
                        ranges.push((lo, hi));
                        if ranges.len() > 128 {
                            return None;
                        }
                    }
                    self.i += 1;
                    if ranges.is_empty() {
                        return None;
                    }
                    Atom::Class(ranges)
                }
                b'\\' => match self.take()? {
                    b'd' => Atom::Digit,
                    b'w' => Atom::Word,
                    b's' => Atom::Space,
                    c => Atom::Literal(c),
                },
                c => Atom::Literal(c),
            };
            Some(Expr::Atom(a))
        }
        fn peek(&self) -> Option<u8> {
            self.b.get(self.i).copied()
        }
        fn take(&mut self) -> Option<u8> {
            let x = self.peek()?;
            self.i += 1;
            Some(x)
        }
    }
    pub(super) fn valid(p: &str) -> bool {
        if p.is_empty() || p.len() > super::EXPRESSION_LENGTH_MAX {
            return false;
        }
        let b = p.as_bytes();
        let mut a = 0;
        let mut z = b.len();
        if b.first() == Some(&b'^') {
            a = 1;
        }
        if z > a && b[z - 1] == b'$' {
            z -= 1;
        }
        let core = &p[a..z];
        Parser::parse(core).is_some()
    }
    pub(super) fn corresponds(p: &str, s: &str) -> bool {
        if !valid(p) || s.len() > 4096 {
            return false;
        }
        let b = p.as_bytes();
        let anchor_g = b.first() == Some(&b'^');
        let anchor_d = b.last() == Some(&b'$');
        let a = usize::from(anchor_g);
        let z = b.len() - usize::from(anchor_d);
        let Some(ast) = Parser::parse(&p[a..z]) else {
            return false;
        };
        let mut starts = std::iter::once(0);
        let input = s.as_bytes();
        starts.any(|start| {
            let ends = eval(&ast, &[start], input);
            let _ = (anchor_g, anchor_d);
            ends.contains(&input.len())
        })
    }
    fn eval(e: &Expr, positions: &[usize], input: &[u8]) -> Vec<usize> {
        match e {
            Expr::Atom(a) => positions
                .iter()
                .filter_map(|&i| input.get(i).filter(|&&c| matches(a, c)).map(|_| i + 1))
                .collect(),
            Expr::Seq(v) => {
                let mut p = positions.to_vec();
                for e in v {
                    p = eval(e, &p, input);
                    if p.is_empty() {
                        break;
                    }
                }
                p
            }
            Expr::Alt(v) => {
                let mut out = Vec::new();
                for e in v {
                    out.extend(eval(e, positions, input));
                }
                out.sort_unstable();
                out.dedup();
                out
            }
            Expr::Repeat(e, q) => {
                let mut seen = vec![false; input.len() + 1];
                let mut queue = std::collections::VecDeque::new();
                if *q != b'+' {
                    for &p in positions {
                        if p <= input.len() {
                            seen[p] = true;
                            queue.push_back(p);
                        }
                    }
                } else {
                    for p in eval(e, positions, input) {
                        if p <= input.len() && !seen[p] {
                            seen[p] = true;
                            queue.push_back(p);
                        }
                    }
                }
                if *q == b'?' {
                    for p in eval(e, positions, input) {
                        if p <= input.len() {
                            seen[p] = true;
                        }
                    }
                } else {
                    while let Some(p) = queue.pop_front() {
                        for x in eval(e, &[p], input) {
                            if x != p && !seen[x] {
                                seen[x] = true;
                                queue.push_back(x);
                            }
                        }
                    }
                }
                seen.into_iter()
                    .enumerate()
                    .filter_map(|(i, yes)| yes.then_some(i))
                    .collect()
            }
        }
    }
    fn matches(a: &Atom, c: u8) -> bool {
        match a {
            Atom::Literal(x) => *x == c,
            Atom::Any => true,
            Atom::Digit => c.is_ascii_digit(),
            Atom::Word => c.is_ascii_alphanumeric() || c == b'_',
            Atom::Space => c.is_ascii_whitespace(),
            Atom::Class(r) => r.iter().any(|(a, b)| *a <= c && c <= *b),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_and_nfa_cover_bounds() {
        assert_eq!(
            Version::parse("1.0.0").map(|v| v.numbers().to_vec()),
            Ok(vec![1])
        );
        assert!(Version::parse("1..0").is_err());
        assert!(regex_min::valid("^urn:(a|b)+\\d*$"));
        assert!(!regex_min::valid("[]"));
        assert!(regex_min::corresponds("^urn:(a|b)+\\d*$", "urn:abba12"));
        assert!(!regex_min::corresponds("urn:(a|b)+\\d*$", "xurn:abba12"));
        assert!(regex_min::corresponds("\\w+\\s\\d", "abc 7"));
        assert!(!regex_min::corresponds("\\w+\\s\\d", "abc x"));
        assert!(regex_min::valid(&"a".repeat(EXPRESSION_LENGTH_MAX)));
        assert!(!regex_min::valid(&"a".repeat(EXPRESSION_LENGTH_MAX + 1)));
    }

    #[test]
    fn qname_keeps_scope_and_model_is_ordered() {
        let xml = format!(
            r#"<ncs-package xmlns="{META_NAMESPACE}" xmlns:p="urn:test"><name>my-package</name><package-version>1</package-version><supported-ned-id>p:router</supported-ned-id></ncs-package>"#
        );
        let meta = read_meta(xml.as_bytes(), Path::new("unknown.xml"));
        assert!(meta.is_ok());
        let order = format!(
            r#"<ncs-package xmlns="{META_NAMESPACE}"><name>my-package</name><package-version>1</package-version><description>x</description><display-name>y</display-name></ncs-package>"#
        );
        assert!(matches!(
            read_meta(order.as_bytes(), Path::new("unknown.xml")),
            Err(CompatError::OutOfOrderItem { .. })
        ));
    }

    #[test]
    fn reading_meta_at_maximum_size() {
        let mut xml = format!(
            r#"<ncs-package xmlns="{META_NAMESPACE}"><name>my-package</name><package-version>1</package-version></ncs-package>"#
        )
        .into_bytes();
        xml.resize(META_SIZE_MAX, b' ');
        let start = std::time::Instant::now();
        let outcome = read_meta(&xml, Path::new("measure/package-meta-data.xml"));
        println!("reading meta 1 MiB: {:?}", start.elapsed());
        assert!(outcome.is_ok());
    }

    #[test]
    fn validate_package_name_rejects_dot_dotdot_and_separators() {
        for forbidden in ["", ".", "..", "a/b", "a\\b", "a\0b"] {
            assert!(
                validate_package_name(forbidden).is_err(),
                "expected rejection for {forbidden:?}"
            );
        }
        assert!(parse_archive_name(".-1.0.tar").is_err());
        assert!(parse_archive_name("..-1.0.tar").is_err());
        assert!(validate_package_name("valid-pkg_1.0").is_ok());
    }
}
