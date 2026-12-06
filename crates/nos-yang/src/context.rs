//! YANG context: building, compiling and querying modules (contract of WP101).
//!
//! The builder only **memorizes** requests; `compile()` loads everything into libyang
//! (see `binding.rs`, the only file allowed to call C code) then copies the schema into
//! a Rust data arena. No type of `yang3` appears in a public signature.
//!
//! # Overview
//!
//! 1. [`ContextBuilder`] gathers modules (text, file, search path),
//!    features to enable, then `compile()` produces a [`YangContext`].
//! 2. [`YangContext`] is **immutable**, `Send + Sync`, and is shared by `Arc<YangContext>`.
//! 3. Nodes are read by [`YangContext::node`], [`YangContext::roots`] or
//!    [`YangContext::node_by_id`] (see [`crate::schema`]).
//!
//! # Construction rules
//!
//! - The builder calls need no particular order: the result of
//!   `compile()` depends only on the **set** of modules, search paths and
//!   features requested, never on the call order (except to say
//!   which error is returned first: the first in call order).
//! - A module added by `add_module_text`, `add_file` or `load_module` is **implemented**. A
//!   module that is only *imported* is `implemented == false`, unless compilation
//!   forces libyang to implement it (target of `augment` or `deviation`,
//!   reference of `leafref`, `when`, `must`): `InfoModule::implemented` states the **final** state.
//! - `import` and `include` are resolved first among modules added by `ajouter_*`, then in the
//!   search paths, in the given order. The process's current directory is **never**
//!   searched, and the directory of an added file is not added automatically.
//! - File naming rule of a search path (RFC 7950
//!   §5.2): see [`crate::library::ModuleDirectory`], which applies the same rules.
//! - An `import` with `revision-date` requires exactly that revision; if absent, it is an
//!   [`YangError::ModuleMissing`] error. Without `revision-date`, the context takes the **most recent** revision
//!   available (project choice; the RFC leaves this point undefined).
//! - YANG 1.0 (RFC 6020) and 1.1 (RFC 7950) modules load in the same context.
//! - Internal libyang modules (embedded IETF types, `ietf-yang-metadata`...) are listed
//!   by [`YangContext::modules`] only if they are imported by another listed module.
//!
//! # Duplicates, submodules and formats
//!
//! - The same (name, revision) added twice with a **byte-for-byte identical**
//!   text is a single module (idempotent); with two **different** texts:
//!   `Compilation { module, chemin: None, message }` (the message cites `name@revision`, regardless
//!   of how the two texts arrived. A module added both by `ajouter_*` and as a plain
//!   import is implemented. A submodule text follows the same duplicate rules.
//! - A **submodule** text passed alone to `ajouter_*` or `load_module` is
//!   not a module: `Compilation`. A module that `include` a submodule whose
//!   `belongs-to` designates another module (RFC 7950 §7.2.2): `Compilation`.
//! - A YIN text containing a `<!DOCTYPE` declaration is refused
//!   (`Syntax`); no entity is ever expanded. A malformed YIN text
//!   is a `Syntax`, with `line: None` if the position is not known.
//! - `Syntax.line` is `Some(n)` (n >= 1) for any parse error of a YANG text that
//!   the parser locates (example: an extra `}` at line 3 gives
//!   `Some(3)`); it is `None` for an empty text or an unlocated error.
//!
//! # Where an error is returned
//!
//! Syntax, absent import, compilation, revision conflict and unknown
//! feature are returned by the method that introduces the module **or** by
//! `compile()`. The tests chain both. The first error in call order wins. `search_path`
//! cannot fail (it returns `Self`): a nonexistent or unreadable directory is
//! reported by [`YangError::Io`] at the latest by `compile()`, even if it is not used.

use std::collections::HashMap;
use std::fmt;
use std::io::Read as _;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::binding::{self, Link};
use crate::errors::YangError;
use crate::library::ModuleSet;
use crate::schema::{CanonicalValue, LeafType, NodeSchema, Schema, is_identifier};

/// Maximum size of a module text: 256 MiB (configurable at the package loader).
pub(crate) const MODULE_SIZE_MAX: usize = 256 * 1024 * 1024;
/// Maximum length of a module, feature or deviation name.
pub(crate) const NAME_MAX_LENGTH: usize = 255;

/// Writing format of a module.
///
/// ```
/// use nos_yang::context::FormatSource;
/// assert_ne!(FormatSource::Yang, FormatSource::Yin);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FormatSource {
    /// YANG syntax (`.yang` extension).
    Yang,
    /// YIN XML syntax (`.yin` extension).
    Yin,
}

/// YANG language version of a module (stated `yang-version`).
///
/// ```
/// use nos_yang::context::VersionYang;
/// assert!(VersionYang::V1_0 < VersionYang::V1_1);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum VersionYang {
    /// YANG 1.0 (RFC 6020). It is the value of a module without `yang-version`.
    V1_0,
    /// YANG 1.1 (RFC 7950).
    V1_1,
}

/// Fingerprint of a module set: 32 opaque bytes.
///
/// # Computation (stable, written to disk by M3)
///
/// `SHA-256` (FIPS 180-4) of the following UTF-8 text, where each line ends with `\n`:
///
/// ```text
/// nos-yang-empreinte-v1
/// module <name> <revision or -> <implemente or import>
/// feature <feature>        (one line per active feature, sorted)
/// deviation <deviation module> (one line per deviation module, sorted)
/// ```
///
/// The `module` blocks are sorted by name, then by revision (absent = empty string,
/// before all others), in UTF-8 byte order. The `feature` lines precede the `deviation` lines.
/// Neither the namespace, nor the prefix, nor the submodules, nor the load order
/// enter the computation: two contexts (or a context and a [`ModuleSet`]) describing the
/// same set have the same fingerprint. Any different feature, deviation,
/// revision or "implemented" state gives a different fingerprint.
///
/// ```
/// use nos_yang::context::SchemaFingerprint;
/// let e = SchemaFingerprint::from_bytes([0xAB; 32]);
/// assert_eq!(e.to_string(), "ab".repeat(32));
/// assert_eq!(e.bytes(), [0xAB; 32]);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SchemaFingerprint([u8; 32]);

impl SchemaFingerprint {
    /// Rebuilds a fingerprint read from disk.
    ///
    /// ```
    /// use nos_yang::context::SchemaFingerprint;
    /// let e = SchemaFingerprint::from_bytes([1; 32]);
    /// assert_eq!(e.bytes()[0], 1);
    /// ```
    pub fn from_bytes(bytes: [u8; 32]) -> SchemaFingerprint {
        SchemaFingerprint(bytes)
    }

    /// The 32 bytes of the fingerprint.
    ///
    /// ```
    /// use nos_yang::context::SchemaFingerprint;
    /// assert_eq!(SchemaFingerprint::from_bytes([7; 32]).bytes(), [7; 32]);
    /// ```
    pub fn bytes(&self) -> [u8; 32] {
        self.0
    }
}

impl fmt::Display for SchemaFingerprint {
    /// 64 hexadecimal characters, **lowercase**.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for o in self.0 {
            write!(f, "{o:02x}")?;
        }
        Ok(())
    }
}

/// Storable identity of a schema node: its **rank** in the canonical order of the schema.
///
/// `Copy`, `Eq`, `Hash`, `Ord`, `'static`. The rank is the position (starting from 0) of
/// the node in the depth-first, pre-order traversal of the **implemented**
/// modules: modules sorted by (name, revision); for each module, its
/// top-level nodes (data, `Choice` and `Case` included, then `rpc`, then `notification`, each
/// in definition order); under each node, `NodeSchema::children` in its order. This order
/// depends neither on the loading order nor on the process.
///
/// # Validity
///
/// - Two contexts with the **same fingerprint** ([`YangContext::fingerprint`]) have the same ranks:
///   an identifier produced by one designates the **same node** in the other
///   ([`YangContext::node_by_id`] makes this so). This assumes that modules with the same (name,
///   revision) have the same text, the assumption behind the fingerprint.
/// - An identifier whose rank does not exist in the context (context
///   with a different fingerprint, or smaller) gives `None`. For two
///   contexts with different fingerprints, the result is not guaranteed:
///   M2 compares the fingerprints before using an identifier (`SchemaDifferent`).
/// - The rank is not a storage format: M3 writes schema paths, never ranks.
///
/// The order `Ord` is the rank order.
///
/// ```no_run
/// use std::collections::BTreeSet;
/// use nos_yang::context::SchemaNodeId;
/// # fn example(ctx: &nos_yang::context::YangContext) -> Result<(), nos_yang::errors::YangError> {
/// let mut set: BTreeSet<SchemaNodeId> = BTreeSet::new();
/// set.insert(ctx.node("/ex-reseau:reseau")?.id());
/// assert!(set.iter().next().is_some());
/// # Ok(()) }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SchemaNodeId {
    rank: u32,
}

impl SchemaNodeId {
    /// Builds an identifier from a rank.
    pub(crate) fn new(rank: u32) -> SchemaNodeId {
        SchemaNodeId { rank }
    }

    /// Rank of the node in the canonical order of the schema.
    ///
    /// ```no_run
    /// # fn example(n: nos_yang::schema::NodeSchema<'_>) {
    /// let _rang: u32 = n.id().rank();
    /// # }
    /// ```
    pub fn rank(&self) -> u32 {
        self.rank
    }
}

/// YANG identity (`identity`), designated by the module that defines it and its name.
///
/// The order `Ord` is by module, then by name. `Display` gives `module:name`.
///
/// ```
/// use nos_yang::context::Identity;
/// let i = Identity::new_value("ex-types", "ethernet");
/// assert_eq!(i.to_string(), "ex-types:ethernet");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Identity {
    /// Name of the module that defines the identity (submodule included: the parent module).
    pub module: String,
    /// Name of the identity.
    pub name: String,
}

impl Identity {
    /// Builds an identity.
    ///
    /// ```
    /// use nos_yang::context::Identity;
    /// let i = Identity::new_value("m", "n");
    /// assert_eq!((i.module.as_str(), i.name.as_str()), ("m", "n"));
    /// ```
    pub fn new_value(module: &str, name: &str) -> Identity {
        Identity {
            module: module.to_owned(),
            name: name.to_owned(),
        }
    }
}

impl fmt::Display for Identity {
    /// `module:name`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.module, self.name)
    }
}

/// Description of a module of the compiled context.
///
/// All lists are **sorted** (byte order) and free of duplicates.
///
/// ```
/// use nos_yang::context::YangContext;
/// # fn example(ctx: &YangContext) {
/// for m in ctx.modules() {
///     println!("{} {:?} implemented={}", m.name, m.revision, m.implemented);
/// }
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InfoModule {
    /// Name of the module.
    pub name: String,
    /// Most recent revision declared by the module (`AAAA-MM-JJ`), `None` with no statement `revision`.
    pub revision: Option<String>,
    /// XML namespace.
    pub namespace: String,
    /// Prefix declared by the module.
    pub path_prefix: String,
    /// YANG language version.
    pub version: VersionYang,
    /// `true` if the module is implemented (its data exists),
    /// `false` if it is only imported (RFC 7950 §5.6.5).
    pub implemented: bool,
    /// Active features. Always empty for a non-implemented module.
    pub active_features: Vec<String>,
    /// Names of the **deviation** modules applied to this module. Empty for a non-implemented module.
    pub deviations: Vec<String>,
    /// Included submodules: `(name, revision)`.
    pub sub_modules: Vec<(String, Option<String>)>,
}

/// Builds a [`YangContext`].
///
/// The constructor is consumed on each call ("builder" style, by value). See the module
/// documentation for the resolution and error-rendering rules.
///
/// ```no_run
/// use std::path::Path;
/// use nos_yang::context::ContextBuilder;
/// # fn main() -> Result<(), nos_yang::errors::YangError> {
/// let ctx = ContextBuilder::new()
///     .search_path(Path::new("/modeles"))
///     .load_module("ex-reseau", None)?
///     .activate_features("ex-option", &["encryption"])
///     .compile()?;
/// assert!(ctx.module("ex-reseau").is_some());
/// # Ok(()) }
/// ```
#[derive(Debug, Default)]
pub struct ContextBuilder {
    /// Search directories, in the order of the calls.
    paths: Vec<PathBuf>,
    /// Texts available for `import` / `include` (no duplicates).
    texts: Vec<ModuleText>,
    /// Modules to implement, in the order of the calls.
    requests: Vec<Request>,
    /// Requested features, per module.
    functions: Vec<(String, Functions)>,
}

/// Text of a module or submodule made available to libyang.
#[derive(Debug, Clone)]
pub(crate) struct ModuleText {
    pub name: String,
    pub revision: Option<String>,
    pub text: String,
    pub format: FormatSource,
}

/// A module to implement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Request {
    pub name: String,
    pub revision: Option<String>,
    /// True for `load_module(name, None)`: "the most recent revision", with no conflict
    /// possible with a specific revision requested elsewhere (libyang decides).
    pub wildcard: bool,
}

/// Requested features for a module.
#[derive(Debug, Clone, Default)]
pub(crate) struct Functions {
    pub all_of_them: bool,
    pub names: Vec<String>,
}

impl ContextBuilder {
    pub(crate) fn paths(&self) -> &[PathBuf] {
        &self.paths
    }

    pub(crate) fn texts(&self) -> &[ModuleText] {
        &self.texts
    }

    pub(crate) fn requests(&self) -> &[Request] {
        &self.requests
    }

    pub(crate) fn functions(&self) -> &[(String, Functions)] {
        &self.functions
    }

    fn functions_of(&mut self, module: &str) -> &mut Functions {
        let position = match self.functions.iter().position(|(m, _)| m == module) {
            Some(p) => p,
            None => {
                self.functions
                    .push((module.to_owned(), Functions::default()));
                self.functions.len() - 1
            }
        };
        &mut self.functions[position].1
    }

    /// Adds a text (module or submodule); `implemented` also requests its implementation.
    fn add_text(
        mut self,
        text: &str,
        format: FormatSource,
        implemented: bool,
    ) -> Result<ContextBuilder, YangError> {
        verify_module_text(text)?;
        let (analysis, sub_module) = parse_internal(text, format)?;
        if sub_module && implemented {
            return Err(YangError::Compilation {
                module: analysis.name,
                path: None,
                message: "this text is that of a sub-module: it cannot be loaded as a module (RFC 7950 §7.2)".to_owned(),
            });
        }
        let existing = self
            .texts
            .iter()
            .find(|t| t.name == analysis.name && t.revision == analysis.revision);
        match existing {
            Some(t) if t.text != text => {
                return Err(YangError::Compilation {
                    module: analysis.name.clone(),
                    path: None,
                    message: format!(
                        "two different texts for {}",
                        revision_name(&analysis.name, analysis.revision.as_deref())
                    ),
                });
            }
            Some(_) => {}
            None => self.texts.push(ModuleText {
                name: analysis.name.clone(),
                revision: analysis.revision.clone(),
                text: text.to_owned(),
                format,
            }),
        }
        if implemented {
            let request = Request {
                name: analysis.name,
                revision: analysis.revision,
                wildcard: false,
            };
            if !self.requests.contains(&request) {
                self.requests.push(request);
            }
        }
        Ok(self)
    }

    /// Each search directory exists and is readable.
    fn verify_paths(&self) -> Result<(), YangError> {
        for path in &self.paths {
            let io = |e: std::io::Error| YangError::Io {
                path: path.clone(),
                message: e.to_string(),
            };
            let meta = std::fs::metadata(path).map_err(io)?;
            if !meta.is_dir() {
                return Err(YangError::Io {
                    path: path.clone(),
                    message: "this is not a directory".to_owned(),
                });
            }
            std::fs::read_dir(path).map_err(io)?;
        }
        Ok(())
    }

    /// Two different revisions to implement for the same module.
    fn verify_revisions(&self) -> Result<(), YangError> {
        for (i, d) in self.requests.iter().enumerate() {
            let first = self.requests.iter().position(|a| a.name == d.name);
            if first != Some(i) {
                continue;
            }
            let mut revisions: Vec<String> = Vec::new();
            for other in self
                .requests
                .iter()
                .filter(|a| a.name == d.name && !a.wildcard)
            {
                let r = other
                    .revision
                    .clone()
                    .unwrap_or_else(|| "sans-revision".to_owned());
                if !revisions.contains(&r) {
                    revisions.push(r);
                }
            }
            if revisions.len() > 1 {
                revisions.sort();
                return Err(YangError::RevisionConflict {
                    name: d.name.clone(),
                    revisions,
                });
            }
        }
        Ok(())
    }
}

/// `name@revision` or `name`.
pub(crate) fn revision_name(name: &str, revision: Option<&str>) -> String {
    match revision {
        Some(r) => format!("{name}@{r}"),
        None => name.to_owned(),
    }
}

/// Acceptable module identifier: a YANG identifier of at most 255 bytes.
pub(crate) fn identifier_valid(name: &str) -> bool {
    name.len() <= NAME_MAX_LENGTH && is_identifier(name)
}

/// Revision `AAAA-MM-JJ`.
pub(crate) fn revision_valid(revision: &str) -> bool {
    let b = revision.as_bytes();
    b.len() == 10
        && b.iter().enumerate().all(|(i, c)| match i {
            4 | 7 => *c == b'-',
            _ => c.is_ascii_digit(),
        })
}

/// Module name when the text does not allow reading it.
const UNKNOWN: &str = "(unknown)";

/// Checks done before any call to libyang: size, characters forbidden in XML 1.0 (including NUL).
fn verify_module_text(text: &str) -> Result<(), YangError> {
    if text.len() > MODULE_SIZE_MAX {
        return Err(YangError::Syntax {
            module: UNKNOWN.to_owned(),
            line: None,
            message: format!("the text exceeds the maximum size of {MODULE_SIZE_MAX} bytes"),
        });
    }
    if let Some((i, c)) = text
        .char_indices()
        .find(|&(_, c)| !crate::schema::character_xml_valid(c))
    {
        let line = text[..i].matches('\n').count() as u32 + 1;
        return Err(YangError::Syntax {
            module: UNKNOWN.to_owned(),
            line: Some(line),
            message: format!("character not allowed in XML 1.0 (U+{:04X})", u32::from(c)),
        });
    }
    Ok(())
}

/// Reads a module file: format from the extension, UTF-8.
fn read_module_file(path: &Path) -> Result<(String, FormatSource), YangError> {
    let io = |e: std::io::Error| YangError::Io {
        path: path.to_path_buf(),
        message: e.to_string(),
    };
    let module = path
        .file_stem()
        .map_or_else(|| UNKNOWN.to_owned(), |s| s.to_string_lossy().into_owned());
    let syntax = |message: String| YangError::Syntax {
        module: module.clone(),
        line: None,
        message,
    };
    let extension = path
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase());
    let format = match extension.as_deref() {
        Some("yang") => FormatSource::Yang,
        Some("yin") => FormatSource::Yin,
        _ => {
            return Err(syntax(
                "unknown file extension (expected .yang or .yin)".to_owned(),
            ));
        }
    };
    let meta = std::fs::metadata(path).map_err(io)?;
    if meta.len() > MODULE_SIZE_MAX as u64 {
        return Err(syntax(format!(
            "the file exceeds the maximum size of {MODULE_SIZE_MAX} bytes"
        )));
    }
    let file = std::fs::File::open(path).map_err(io)?;
    let mut bytes = Vec::new();
    file.take(MODULE_SIZE_MAX as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(io)?;
    if bytes.len() > MODULE_SIZE_MAX {
        return Err(syntax(format!(
            "the file exceeds the maximum size of {MODULE_SIZE_MAX} bytes"
        )));
    }
    let text =
        String::from_utf8(bytes).map_err(|_| syntax("the file content is not UTF-8".to_owned()))?;
    Ok((text, format))
}

impl ContextBuilder {
    /// Empty constructor: no module, no search path.
    ///
    /// ```no_run
    /// use nos_yang::context::ContextBuilder;
    /// let _c = ContextBuilder::new();
    /// ```
    pub fn new() -> ContextBuilder {
        ContextBuilder::default()
    }

    /// Adds a search directory (after the previous ones). Reads nothing.
    ///
    /// The path is kept as is; if it does not exist or is not readable,
    /// `YangError::Io { path }` (with this exact path) is returned at the latest by `compile()`.
    ///
    /// ```no_run
    /// use std::path::Path;
    /// use nos_yang::context::ContextBuilder;
    /// let _c = ContextBuilder::new().search_path(Path::new("/modeles"));
    /// ```
    pub fn search_path(mut self, path: &Path) -> ContextBuilder {
        self.paths.push(path.to_path_buf());
        self
    }

    /// Adds and **implements** a module given by its text.
    ///
    /// The name and revision come from the text. An empty text, or one that is not YANG/YIN, returns
    /// `Syntax` (never a panic), with `line` according to the module rule; a YIN text with
    /// `<!DOCTYPE` returns `Syntax`. Maximum text size: 256 MiB (`256 * 1024 * 1024` bytes);
    /// beyond that, `Syntax`. The text is refused if it
    /// contains a character forbidden in XML 1.0 (including NUL): `Syntax`.
    ///
    /// ```no_run
    /// use nos_yang::context::{ContextBuilder, FormatSource};
    /// # fn main() -> Result<(), nos_yang::errors::YangError> {
    /// let text = "module ex-court { namespace \"urn:example:short\"; prefix c; }";
    /// let _c = ContextBuilder::new().add_module_text(text, FormatSource::Yang)?;
    /// # Ok(()) }
    /// ```
    pub fn add_module_text(
        self,
        text: &str,
        format: FormatSource,
    ) -> Result<ContextBuilder, YangError> {
        self.add_text(text, format, true)
    }

    /// Adds and **implements** a module read from a file.
    ///
    /// The format comes from the extension: `.yang` or `.yin` (case-insensitive).
    /// Unreadable file: `Io { path }` (the given path). Other extension: `Syntax` (module
    /// = file name without extension). Non-UTF-8 content: `Syntax`.
    ///
    /// ```no_run
    /// use std::path::Path;
    /// use nos_yang::context::ContextBuilder;
    /// # fn main() -> Result<(), nos_yang::errors::YangError> {
    /// let _c = ContextBuilder::new()
    ///     .add_file(Path::new("/modeles/ex-types@2024-01-10.yang"))?;
    /// # Ok(()) }
    /// ```
    pub fn add_file(self, path: &Path) -> Result<ContextBuilder, YangError> {
        let (text, format) = read_module_file(path)?;
        self.add_text(&text, format, true)
    }

    /// Loads and **implements** a module from the search paths.
    ///
    /// `revision: Some(r)` requires exactly `r`. `None` takes the most recent revision
    /// available. Module absent from the paths: `ModuleMissing { name, revision }` (returned by this
    /// call). Its `import` are resolved as described in the module documentation.
    ///
    /// ```no_run
    /// use nos_yang::context::ContextBuilder;
    /// # fn main() -> Result<(), nos_yang::errors::YangError> {
    /// let _c = ContextBuilder::new()
    ///     .search_path(std::path::Path::new("/modeles"))
    ///     .load_module("ex-types", Some("2024-01-10"))?;
    /// # Ok(()) }
    /// ```
    pub fn load_module(
        mut self,
        name: &str,
        revision: Option<&str>,
    ) -> Result<ContextBuilder, YangError> {
        let revision = revision.filter(|r| !r.is_empty());
        if !identifier_valid(name) || revision.is_some_and(|r| !revision_valid(r)) {
            return Err(YangError::ModuleMissing {
                name: name.to_owned(),
                revision: revision.map(str::to_owned),
            });
        }
        let request = Request {
            name: name.to_owned(),
            revision: revision.map(str::to_owned),
            wildcard: revision.is_none(),
        };
        if !self.requests.contains(&request) {
            self.requests.push(request);
        }
        Ok(self)
    }

    /// Requests activation of features of a module (cumulative, no duplicates).
    ///
    /// An empty list does nothing. Nothing is checked here: for `compile()`, a name absent from the module
    /// returns `UnknownFeature { module, name }`; a module absent from the context returns
    /// `ModuleMissing { name: module, revision: None }`; a non-implemented module returns
    /// `Compilation`. Without a call, **no** feature is active (RFC 7950 §7.20.1).
    ///
    /// ```no_run
    /// use nos_yang::context::ContextBuilder;
    /// let _c = ContextBuilder::new().activate_features("ex-option", &["encryption"]);
    /// ```
    pub fn activate_features(mut self, module: &str, features: &[&str]) -> ContextBuilder {
        let f = self.functions_of(module);
        for name in features {
            if !f.names.iter().any(|n| n == name) {
                f.names.push((*name).to_owned());
            }
        }
        self
    }

    /// Requests activation of **all** features of the module (overrides
    /// `activate_features`).
    ///
    /// ```no_run
    /// use nos_yang::context::ContextBuilder;
    /// let _c = ContextBuilder::new().all_features("ex-option");
    /// ```
    pub fn all_features(mut self, module: &str) -> ContextBuilder {
        self.functions_of(module).all_of_them = true;
        self
    }

    /// Compiles the set and returns the context immutable.
    ///
    /// Possible errors: all those of [`YangError`] that concern modules. Modules are processed in the order
    /// they were added; the first error is returned. Two implemented revisions of the same module: `RevisionConflict`
    /// (RFC 7950 §5.6.5). A deviation whose target does not exist, or that would make the model invalid: `Compilation`
    /// (RFC 7950 §7.20.3).
    ///
    /// ```no_run
    /// use nos_yang::context::ContextBuilder;
    /// # fn main() -> Result<(), nos_yang::errors::YangError> {
    /// let ctx = ContextBuilder::new()
    ///     .search_path(std::path::Path::new("/modeles"))
    ///     .load_module("ex-reseau", None)?
    ///     .compile()?;
    /// assert!(ctx.module("ex-reseau").is_some());
    /// # Ok(()) }
    /// ```
    pub fn compile(self) -> Result<YangContext, YangError> {
        self.verify_paths()?;
        self.verify_revisions()?;
        let compile = binding::compile(&self)?;
        Ok(YangContext::assemble(compile))
    }
}

/// Compiled YANG context: immutable, `Send + Sync`, shared by `Arc<YangContext>`.
///
/// All methods are deterministic: same modules, same results, in the same order.
///
/// ```no_run
/// use std::sync::Arc;
/// use nos_yang::context::ContextBuilder;
/// # fn main() -> Result<(), nos_yang::errors::YangError> {
/// let ctx = Arc::new(ContextBuilder::new().load_module("ex-reseau", None)?.compile()?);
/// let ctx2 = Arc::clone(&ctx);
/// std::thread::spawn(move || ctx2.modules().len());
/// # Ok(()) }
/// ```
pub struct YangContext {
    /// Listed modules, sorted by name then revision.
    modules: Vec<InfoModule>,
    /// Name to the module retained by `module()`.
    by_name: HashMap<String, usize>,
    /// Namespace to the retained module.
    by_space: HashMap<String, usize>,
    /// Fingerprint, computed at compile time.
    fingerprint: SchemaFingerprint,
    /// Schema copied out of libyang.
    schema: Schema,
    /// libyang context (kept for pattern checking).
    binding: Link,
}

impl fmt::Debug for YangContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContexteYang")
            .field("modules", &self.modules.len())
            .field("noeuds", &self.schema.nodes.len())
            .field("empreinte", &self.fingerprint)
            .finish()
    }
}

impl YangContext {
    /// Assembles the context from the result of the binding.
    fn assemble(compile: binding::Compile) -> YangContext {
        let binding::Compile {
            modules,
            schema,
            binding,
        } = compile;
        let lines: Vec<ModuleFingerprint<'_>> = modules
            .iter()
            .map(|m| ModuleFingerprint {
                name: &m.name,
                revision: m.revision.as_deref(),
                implemented: m.implemented,
                features: &m.active_features,
                deviations: &m.deviations,
            })
            .collect();
        let fingerprint = compute_fingerprint(&lines);
        let by_name = choose(&modules, |m| m.name.as_str());
        let by_space = choose(&modules, |m| m.namespace.as_str());
        YangContext {
            modules,
            by_name,
            by_space,
            fingerprint,
            schema,
            binding,
        }
    }

    pub(crate) fn schema(&self) -> &Schema {
        &self.schema
    }

    pub(crate) fn binding(&self) -> &Link {
        &self.binding
    }
}

/// For each key, the implemented module, otherwise the most recent (`modules` is sorted).
fn choose<'a>(
    modules: &'a [InfoModule],
    key: impl Fn(&'a InfoModule) -> &'a str,
) -> HashMap<String, usize> {
    let mut choice: HashMap<String, usize> = HashMap::new();
    for (i, m) in modules.iter().enumerate() {
        let k = key(m).to_owned();
        match choice.get(&k) {
            Some(&j) if modules[j].implemented && !m.implemented => {}
            _ => {
                choice.insert(k, i);
            }
        }
    }
    choice
}

impl YangContext {
    /// All listed modules, sorted by name then revision (absent before the others).
    ///
    /// ```no_run
    /// # fn example(ctx: &nos_yang::context::YangContext) {
    /// let names: Vec<String> = ctx.modules().into_iter().map(|m| m.name).collect();
    /// # let _ = names; }
    /// ```
    pub fn modules(&self) -> Vec<InfoModule> {
        self.modules.clone()
    }

    /// The same modules as [`YangContext::modules`], **by reference** (no copy),
    /// for repeated use per element. Constant time.
    ///
    /// ```no_run
    /// # fn example(ctx: &nos_yang::context::YangContext) {
    /// let n = ctx.modules_ref().len();
    /// # let _ = n; }
    /// ```
    pub fn modules_ref(&self) -> &[InfoModule] {
        &self.modules
    }

    /// As [`YangContext::module`], by reference; constant or logarithmic time.
    ///
    /// ```no_run
    /// # fn example(ctx: &nos_yang::context::YangContext) {
    /// let _m = ctx.module_ref("ex-reseau");
    /// # }
    /// ```
    pub fn module_ref(&self, name: &str) -> Option<&InfoModule> {
        self.by_name.get(name).map(|&i| &self.modules[i])
    }

    /// The module of this name: its **implemented** revision if it exists, otherwise the most recent.
    ///
    /// ```no_run
    /// # fn example(ctx: &nos_yang::context::YangContext) {
    /// let _m = ctx.module("ex-reseau");
    /// # }
    /// ```
    pub fn module(&self, name: &str) -> Option<InfoModule> {
        self.module_ref(name).cloned()
    }

    /// Prints an implemented module from its compiled schema as YANG text.
    ///
    /// This is available for modules supplied by libyang or the system YANG library whose
    /// original source text was not retained by the loader.
    pub fn module_yang(&self, name: &str) -> Result<String, YangError> {
        self.binding.print_module_yang(name)
    }

    /// The module of an XML namespace (same selection rule as [`YangContext::module`]).
    ///
    /// ```no_run
    /// # fn example(ctx: &nos_yang::context::YangContext) {
    /// let _m = ctx.module_by_namespace("urn:ex:reseau");
    /// # }
    /// ```
    pub fn module_by_namespace(&self, namespace: &str) -> Option<InfoModule> {
        self.by_space
            .get(namespace)
            .map(|&i| self.modules[i].clone())
    }

    /// Node designated by a text schema path.
    ///
    /// # Path format
    ///
    /// `/module:node/node/other-module:node`.
    ///
    /// - It starts with `/`. Each step is a YANG identifier (`[A-Za-z_][A-Za-z0-9_.-]*`),
    ///   optionally preceded by `module:` (name of the **module**, never the prefix).
    /// - The first step **always** carries the module name. A following step carries it only if the module
    ///   changes from the previous step; a redundant prefix (equal to the module of the previous step) is
    ///   tolerated on input, never produced by `schema_path`.
    /// - `choice` and `case` never appear in the path (we go from `interface` to `vlan`
    ///   without naming the choice). `input` and `output` of a `rpc` or of a `action` are real steps.
    /// - Refused (`InvalidSchemaPath`, with a reason): empty string, `/` alone, relative
    ///   path, empty step (`//`, `/` final), first step without module,
    ///   malformed identifier, space, predicate (`[`), `*`, `.`, `..`.
    ///
    /// A well-formed path that designates nothing (unknown module,
    /// node absent or removed by a deviation, node of an inactive
    /// feature, missing prefix after a module change) returns `NodeMissing { path }`.
    ///
    /// Complexity: constant or logarithmic time (index built at compile time).
    ///
    /// ```no_run
    /// # fn main() -> Result<(), nos_yang::errors::YangError> {
    /// # let ctx = nos_yang::context::ContextBuilder::new().compile()?;
    /// let mtu = ctx.node("/ex-reseau:reseau/interface/mtu")?;
    /// let cost = ctx.node("/ex-reseau:reseau/interface/ex-augment:cout")?;
    /// # let _ = (mtu, cost); Ok(()) }
    /// ```
    pub fn node(&self, schema_path: &str) -> Result<NodeSchema<'_>, YangError> {
        let idx = self.schema.resolve(schema_path)?;
        Ok(NodeSchema::new(self, idx))
    }

    /// Node of an identifier (see [`SchemaNodeId`] for validity). An identifier
    /// produced by a context with the **same fingerprint** returns the
    /// same node; a non-existent rank returns `None`. Constant time.
    ///
    /// ```no_run
    /// # fn main() -> Result<(), nos_yang::errors::YangError> {
    /// # let ctx = nos_yang::context::ContextBuilder::new().compile()?;
    /// let n = ctx.node("/ex-reseau:reseau")?;
    /// assert_eq!(ctx.node_by_id(n.id()), Some(n));
    /// # Ok(()) }
    /// ```
    pub fn node_by_id(&self, id: SchemaNodeId) -> Option<NodeSchema<'_>> {
        if (id.rank() as usize) < self.schema.nodes.len() {
            Some(NodeSchema::new(self, id.rank()))
        } else {
            None
        }
    }

    /// Top-level data nodes of the **implemented** modules.
    ///
    /// Neither `rpc` nor `notification`. A top-level `choice` is traversed: its data
    /// nodes are roots, never the `choice` nor its `case`. Sort: module
    /// name, then definition order in the compiled schema.
    ///
    /// ```no_run
    /// # fn example(ctx: &nos_yang::context::YangContext) {
    /// for r in ctx.roots() { println!("{}", r.schema_path()); }
    /// # }
    /// ```
    pub fn roots(&self) -> Vec<NodeSchema<'_>> {
        self.schema
            .roots
            .iter()
            .map(|&r| NodeSchema::new(self, r))
            .collect()
    }

    /// The top-level `rpc` of the **implemented** modules (same order as
    /// [`YangContext::roots`]: module name, then definition order).
    ///
    /// ```no_run
    /// # fn example(ctx: &nos_yang::context::YangContext) {
    /// for r in ctx.rpcs() { println!("{}:{}", r.module(), r.name()); }
    /// # }
    /// ```
    pub fn rpcs(&self) -> Vec<NodeSchema<'_>> {
        self.schema
            .rpcs
            .iter()
            .map(|&r| NodeSchema::new(self, r))
            .collect()
    }

    /// The identity `module:name` (name of the module that defines it), or `None` if it does not exist.
    ///
    /// ```no_run
    /// # fn example(ctx: &nos_yang::context::YangContext) {
    /// let _i = ctx.identity("ex-types", "ethernet");
    /// # }
    /// ```
    pub fn identity(&self, module: &str, name: &str) -> Option<Identity> {
        let id = Identity::new_value(module, name);
        if self.schema.identity_exists(&id) {
            Some(id)
        } else {
            None
        }
    }

    /// Identities derived from `base`, directly or not: transitive closure, sorted (order of
    /// [`Identity`]), without duplicates, **without the base itself**. Empty for an unknown identity.
    ///
    /// ```no_run
    /// # fn example(ctx: &nos_yang::context::YangContext) {
    /// use nos_yang::context::Identity;
    /// let derived_all = ctx.identities_derived(&Identity::new_value("ex-types", "type-interface"));
    /// # let _ = derived_all; }
    /// ```
    pub fn identities_derived(&self, base: &Identity) -> Vec<Identity> {
        self.schema.derived_all(base)
    }

    /// Fingerprint of the module set (see [`SchemaFingerprint`] for the computation). Computed at compile
    /// time; constant time.
    ///
    /// Exact invariant: `ctx.library().fingerprint() == ctx.fingerprint()` (always). The internal libyang modules that are imported are listed, and
    /// therefore counted; their revision depends on the version of libyang embedded, which is therefore
    /// frozen with the version of `yang3`.
    ///
    /// ```no_run
    /// # fn example(ctx: &nos_yang::context::YangContext) {
    /// println!("{}", ctx.fingerprint());
    /// # }
    /// ```
    pub fn fingerprint(&self) -> SchemaFingerprint {
        self.fingerprint
    }
}

// ---------------------------------------------------------------------------------------------
// Helpers shared with `library.rs` (WP111), restricted to `pub(crate)`. `parse_module`
// and its types are, for their part, documented public APIs (M6 consumers).
// ---------------------------------------------------------------------------------------------

/// One line of the fingerprint computation.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ModuleFingerprint<'a> {
    /// Module name.
    pub name: &'a str,
    /// Revision, if known.
    pub revision: Option<&'a str>,
    /// `true` if implemented.
    pub implemented: bool,
    /// Active features (any order).
    pub features: &'a [String],
    /// Deviation modules (any order).
    pub deviations: &'a [String],
}

/// Computes the fingerprint of modules in any order. **Precondition**: names,
/// revisions, features and deviations are already validated (YANG identifiers, revision
/// `AAAA-MM-JJ`, no space or line break); `Some("")` is normalized to `None` **beforehand** (by
/// the constructors of `ModuleSet` and by `YangContext`). The function validates nothing. Computation: sorts a copy, builds the text
/// described in [`SchemaFingerprint`] then hashes it with SHA-256. Shared by
/// [`YangContext::fingerprint`] and `ModuleSet::fingerprint` to guarantee their equality.
pub(crate) fn compute_fingerprint(modules: &[ModuleFingerprint<'_>]) -> SchemaFingerprint {
    let mut sort: Vec<&ModuleFingerprint<'_>> = modules.iter().collect();
    sort.sort_by(|a, b| {
        (a.name, a.revision.unwrap_or_default()).cmp(&(b.name, b.revision.unwrap_or_default()))
    });
    let mut text = String::from("nos-yang-empreinte-v1\n");
    for m in sort {
        let revision = m.revision.filter(|r| !r.is_empty()).unwrap_or("-");
        let state = if m.implemented {
            "implemente"
        } else {
            "import"
        };
        text.push_str(&format!("module {} {revision} {state}\n", m.name));
        let mut features: Vec<&String> = m.features.iter().collect();
        features.sort();
        for f in features {
            text.push_str(&format!("feature {f}\n"));
        }
        let mut deviations: Vec<&String> = m.deviations.iter().collect();
        deviations.sort();
        for d in deviations {
            text.push_str(&format!("deviation {d}\n"));
        }
    }
    SchemaFingerprint(Sha256::digest(text.as_bytes()).into())
}

/// Nature of a dependency of a module.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DependencyKind {
    /// `import` statement.
    Import,
    /// `include` statement.
    Inclusion,
}

/// Dependency (`import` or `include`) read from the text of a module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleDependency {
    /// Name of the targeted module or submodule.
    pub name: String,
    /// Requested `revision-date`, if present.
    pub revision: Option<String>,
    /// Import or include.
    pub kind: DependencyKind,
}

/// Module header read without compiling it: public API for M6 (downloading the dependencies of a
/// module, WP104 / WP105 / WP120).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleAnalysis {
    /// Name of the module or submodule.
    pub name: String,
    /// Most recent declared revision.
    pub revision: Option<String>,
    /// `import` and `include`, in text order.
    pub dependencies: Vec<ModuleDependency>,
}

/// Reads the name, revision and dependencies of a YANG or YIN text
/// **without** compiling it (without resolving any import). Used for `from_set`
/// (dependency closure), for `ModuleDirectory` (checking the revision of a file without a
/// revision in its name) and for M6 (`CacheSchemas::fill` downloads, after the entries of a
/// set, the modules that their `import` / `include` designate outside the set: see [`ContextBuilder::from_set`]).
///
/// Comments and strings are respected; `ModuleAnalysis::dependencies` follows text order, without
/// exact duplicates. Errors: `Syntax` (including YIN with `<!DOCTYPE`). A submodule
/// is parsed like a module (its name is that of the submodule).
///
/// ```no_run
/// use nos_yang::context::{parse_module, FormatSource};
/// # fn main() -> Result<(), nos_yang::errors::YangError> {
/// let a = parse_module("module m { namespace \"urn:m\"; prefix m; }", FormatSource::Yang)?;
/// assert_eq!(a.name, "m");
/// # Ok(()) }
/// ```
pub fn parse_module(text: &str, format: FormatSource) -> Result<ModuleAnalysis, YangError> {
    parse_internal(text, format).map(|(analysis, _)| analysis)
}

impl ContextBuilder {
    /// Makes a module available to `import`/`include` **without implementing it** (reserved for
    /// `from_set`). Name and revision come from the text. Same errors as `add_module_text`.
    pub(crate) fn add_import_text(
        self,
        text: &str,
        format: FormatSource,
    ) -> Result<ContextBuilder, YangError> {
        self.add_text(text, format, false)
    }
}

/// Only used to check at compile time that the context and the nodes can be shared between threads.
/// WP110 keeps this check.
const fn requires_send_sync<T: Send + Sync>() {}
const _: () = requires_send_sync::<YangContext>();
const _: () = requires_send_sync::<NodeSchema<'static>>();
const _: () = requires_send_sync::<ModuleSet>();
const _: () = requires_send_sync::<InfoModule>();
const _: () = requires_send_sync::<LeafType<'static>>();
const _: () = requires_send_sync::<CanonicalValue>();

// ---------------------------------------------------------------------------------------------
// Header analysis (without compilation): YANG by a small lexer, YIN by `quick-xml`.
// ---------------------------------------------------------------------------------------------

/// Maximum nesting depth accepted by header analysis.
const MAX_DEPTH: usize = 512;

/// Line number (starting from 1) of a byte offset.
fn line_of(text: &str, offset: usize) -> u32 {
    let end = offset.min(text.len());
    let n = text.as_bytes()[..end]
        .iter()
        .filter(|&&b| b == b'\n')
        .count();
    u32::try_from(n + 1).unwrap_or(u32::MAX)
}

/// A YANG statement kept by the analysis (deep levels are discarded).
struct Statement {
    keyword: String,
    argument: Option<String>,
    children: Vec<Statement>,
}

/// YANG token.
#[derive(Debug, PartialEq, Eq)]
enum Token {
    /// String (the boolean is `true` if it was in quotes).
    Word(String, bool),
    OpeningBrace,
    ClosingBrace,
    Semicolon,
}

/// YANG lexer (RFC 7950 §6.1).
struct Lexer<'a> {
    text: &'a str,
    pos: usize,
    /// Last offset whose line ends have been counted, and the line number found.
    count_pos: usize,
    count_line: u32,
}

impl<'a> Lexer<'a> {
    fn remains(&self) -> &'a str {
        &self.text[self.pos..]
    }

    /// Line number (starting from 1) of the current position. The offset never goes back: the counting
    /// is incremental (linear time over the whole text).
    fn line(&mut self) -> u32 {
        let n = self.text.as_bytes()[self.count_pos..self.pos]
            .iter()
            .filter(|&&b| b == b'\n')
            .count();
        self.count_pos = self.pos;
        self.count_line = self
            .count_line
            .saturating_add(u32::try_from(n).unwrap_or(u32::MAX));
        self.count_line
    }

    /// Skips spaces and comments. Returns an error if a comment is not closed.
    fn skip_blanks(&mut self) -> Result<(), (u32, String)> {
        loop {
            let remains = self.remains();
            let trimmed = remains.trim_start_matches([' ', '\t', '\r', '\n']);
            self.pos += remains.len() - trimmed.len();
            if trimmed.starts_with("//") {
                match trimmed.find('\n') {
                    Some(end) => self.pos += end + 1,
                    None => self.pos = self.text.len(),
                }
            } else if let Some(after) = trimmed.strip_prefix("/*") {
                match after.find("*/") {
                    Some(end) => self.pos += end + 4,
                    None => {
                        return Err((self.line(), "unclosed comment".to_owned()));
                    }
                }
            } else {
                return Ok(());
            }
        }
    }

    /// Next token with the line where it starts; `None` at the end of the text.
    fn next(&mut self) -> Result<Option<(Token, u32)>, (u32, String)> {
        self.skip_blanks()?;
        let line = self.line();
        let remains = self.remains();
        let Some(c) = remains.chars().next() else {
            return Ok(None);
        };
        let token = match c {
            '{' => {
                self.pos += 1;
                Token::OpeningBrace
            }
            '}' => {
                self.pos += 1;
                Token::ClosingBrace
            }
            ';' => {
                self.pos += 1;
                Token::Semicolon
            }
            '\'' => {
                let Some(end) = remains[1..].find('\'') else {
                    return Err((line, "unclosed single-quoted string".to_owned()));
                };
                self.pos += end + 2;
                Token::Word(remains[1..=end].to_owned(), true)
            }
            '"' => {
                let mut value = String::new();
                let mut it = remains[1..].char_indices();
                let mut end = None;
                while let Some((i, cur_path)) = it.next() {
                    match cur_path {
                        '"' => {
                            end = Some(i);
                            break;
                        }
                        '\\' => match it.next() {
                            Some((_, 'n')) => value.push('\n'),
                            Some((_, 't')) => value.push('\t'),
                            Some((_, '"')) => value.push('"'),
                            Some((_, '\\')) => value.push('\\'),
                            Some((_, other)) => {
                                value.push('\\');
                                value.push(other);
                            }
                            None => break,
                        },
                        other => value.push(other),
                    }
                }
                let Some(end) = end else {
                    return Err((line, "unclosed double-quoted string".to_owned()));
                };
                self.pos += end + 2;
                Token::Word(value, true)
            }
            _ => {
                let mut end = 0;
                for (i, cur_path) in remains.char_indices() {
                    let comment_start =
                        remains[i..].starts_with("//") || remains[i..].starts_with("/*");
                    if matches!(cur_path, ' ' | '\t' | '\r' | '\n' | ';' | '{' | '}')
                        || comment_start
                    {
                        break;
                    }
                    end = i + cur_path.len_utf8();
                }
                // `"a"+"b"` (RFC 7950 §6.1.3): the `+` of a concatenation is a token of its own
                // even when it touches the next quoted string.
                if remains.starts_with('+') && remains[1..].starts_with(['"', '\'']) {
                    end = 1;
                }
                self.pos += end;
                Token::Word(remains[..end].to_owned(), false)
            }
        };
        Ok(Some((token, line)))
    }
}

/// YANG statement parser.
struct YangParser<'a> {
    lexer: Lexer<'a>,
    /// Token read in advance.
    taken: Option<(Token, u32)>,
    /// Module name, as soon as it is read.
    name: Option<String>,
}

type LineError = (Option<u32>, String);

impl YangParser<'_> {
    fn next(&mut self) -> Result<Option<(Token, u32)>, LineError> {
        match self.taken.take() {
            Some(j) => Ok(Some(j)),
            None => self.lexer.next().map_err(|(l, m)| (Some(l), m)),
        }
    }

    fn look(&mut self) -> Result<Option<&(Token, u32)>, LineError> {
        if self.taken.is_none() {
            self.taken = self.lexer.next().map_err(|(l, m)| (Some(l), m))?;
        }
        Ok(self.taken.as_ref())
    }

    fn statement(&mut self, depth: usize) -> Result<Statement, LineError> {
        if depth > MAX_DEPTH {
            return Err((Some(self.lexer.line()), "nesting too deep".to_owned()));
        }
        let (keyword, line) = match self.next()? {
            Some((Token::Word(m, _), l)) => (m, l),
            Some((_, l)) => return Err((Some(l), "keyword expected".to_owned())),
            None => return Err((None, "statement expected at end of text".to_owned())),
        };
        // Optional argument, with concatenation by "+".
        let mut argument: Option<String> = None;
        if let Some((Token::Word(..), _)) = self.look()? {
            if let Some((Token::Word(a, _), _)) = self.next()? {
                argument = Some(a);
            }
            loop {
                let more = matches!(self.look()?, Some((Token::Word(p, false), _)) if p == "+");
                if !more {
                    break;
                }
                self.next()?;
                match self.next()? {
                    Some((Token::Word(sequence, _), _)) => {
                        argument.get_or_insert_with(String::new).push_str(&sequence);
                    }
                    Some((_, l)) => {
                        return Err((Some(l), "string expected after « + »".to_owned()));
                    }
                    None => return Err((None, "string expected after « + »".to_owned())),
                }
            }
        }
        if depth == 0 && self.name.is_none() {
            self.name = argument.clone();
        }
        let mut children = Vec::new();
        match self.next()? {
            Some((Token::Semicolon, _)) => {}
            Some((Token::OpeningBrace, _)) => loop {
                match self.look()? {
                    Some((Token::ClosingBrace, _)) => {
                        self.next()?;
                        break;
                    }
                    Some(_) => {
                        let child = self.statement(depth + 1)?;
                        if depth <= 1 {
                            children.push(child);
                        }
                    }
                    None => {
                        return Err((
                            Some(line),
                            format!("unclosed brace for statement « {keyword} »"),
                        ));
                    }
                }
            },
            Some((_, l)) => {
                return Err((
                    Some(l),
                    format!("« ; » or « {{ » expected after « {keyword} »"),
                ));
            }
            None => {
                return Err((
                    None,
                    format!("unexpected end of text in statement « {keyword} »"),
                ));
            }
        }
        Ok(Statement {
            keyword,
            argument,
            children,
        })
    }
}

fn syntax(module: Option<&str>, line: Option<u32>, message: String) -> YangError {
    YangError::Syntax {
        module: module.unwrap_or(UNKNOWN).to_owned(),
        line,
        message,
    }
}

/// Most recent date among `AAAA-MM-JJ` revisions.
fn more_recent_entry(revisions: impl Iterator<Item = String>) -> Option<String> {
    revisions.max()
}

fn parse_yang(text: &str) -> Result<(ModuleAnalysis, bool), YangError> {
    let mut parser = YangParser {
        lexer: Lexer {
            text,
            pos: 0,
            count_pos: 0,
            count_line: 1,
        },
        taken: None,
        name: None,
    };
    if parser
        .look()
        .map_err(|(l, m)| syntax(None, l, m))?
        .is_none()
    {
        return Err(syntax(None, None, "empty text".to_owned()));
    }
    let root = parser
        .statement(0)
        .map_err(|(l, m)| syntax(parser.name.as_deref(), l, m))?;
    let known_name = parser.name.clone();
    // Nothing may follow the root statement.
    if let Some((_, l)) = parser
        .next()
        .map_err(|(l, m)| syntax(known_name.as_deref(), l, m))?
    {
        return Err(syntax(
            known_name.as_deref(),
            Some(l),
            "unexpected content after the end of the module".to_owned(),
        ));
    }
    let sub_module = match root.keyword.as_str() {
        "module" => false,
        "submodule" => true,
        other => {
            return Err(syntax(
                known_name.as_deref(),
                Some(1),
                format!("« module » or « submodule » expected, « {other} » found"),
            ));
        }
    };
    let Some(name) = root.argument.clone() else {
        return Err(syntax(None, Some(1), "module name missing".to_owned()));
    };
    if !identifier_valid(&name) {
        return Err(syntax(
            Some(&name),
            Some(1),
            "invalid module name".to_owned(),
        ));
    }
    let revision = more_recent_entry(
        root.children
            .iter()
            .filter(|e| e.keyword == "revision")
            .filter_map(|e| e.argument.clone()),
    );
    if let Some(r) = &revision
        && !revision_valid(r)
    {
        return Err(syntax(
            Some(&name),
            None,
            format!("invalid revision « {r} »"),
        ));
    }
    let mut dependencies: Vec<ModuleDependency> = Vec::new();
    for e in &root.children {
        let kind = match e.keyword.as_str() {
            "import" => DependencyKind::Import,
            "include" => DependencyKind::Inclusion,
            _ => continue,
        };
        let Some(target) = e.argument.clone() else {
            return Err(syntax(
                Some(&name),
                None,
                format!("« {} » without a module name", e.keyword),
            ));
        };
        let revision = e
            .children
            .iter()
            .find(|x| x.keyword == "revision-date")
            .and_then(|x| x.argument.clone());
        let dep_item = ModuleDependency {
            name: target,
            revision,
            kind,
        };
        if !dependencies.contains(&dep_item) {
            dependencies.push(dep_item);
        }
    }
    Ok((
        ModuleAnalysis {
            name,
            revision,
            dependencies,
        },
        sub_module,
    ))
}

fn value_attribute(
    e: &quick_xml::events::BytesStart<'_>,
    attribute: &str,
) -> Result<Option<String>, String> {
    for a in e.attributes() {
        let a = a.map_err(|x| x.to_string())?;
        if a.key.local_name().as_ref() == attribute {
            return Ok(Some(a.value.to_string()));
        }
    }
    Ok(None)
}

fn parse_yin(text: &str) -> Result<(ModuleAnalysis, bool), YangError> {
    use quick_xml::Reader;
    use quick_xml::events::Event;

    let mut reader = Reader::from_str(text);
    let mut stack: Vec<String> = Vec::new();
    let mut name: Option<String> = None;
    let mut sub_module = false;
    let mut revisions: Vec<String> = Vec::new();
    let mut dependencies: Vec<ModuleDependency> = Vec::new();
    let mut pending_dependency: Option<ModuleDependency> = None;
    loop {
        let event = reader.read_event();
        let position = usize::try_from(reader.error_position()).unwrap_or(usize::MAX);
        let line = Some(line_of(text, position));
        let (start, empty) = match event {
            Err(e) => return Err(syntax(name.as_deref(), line, e.to_string())),
            Ok(Event::Eof) => break,
            Ok(Event::DocType(_)) => {
                return Err(syntax(
                    name.as_deref(),
                    line,
                    "<!DOCTYPE declaration refused (no entity is expanded)".to_owned(),
                ));
            }
            Ok(Event::End(_)) => {
                stack.pop();
                if stack.len() == 1
                    && let Some(dep_item) = pending_dependency.take()
                    && !dependencies.contains(&dep_item)
                {
                    dependencies.push(dep_item);
                }
                continue;
            }
            Ok(Event::Start(e)) => (e, false),
            Ok(Event::Empty(e)) => (e, true),
            Ok(_) => continue,
        };
        let element = start.local_name().as_ref().to_owned();
        let attribute =
            |a: &str| value_attribute(&start, a).map_err(|m| syntax(name.as_deref(), line, m));
        match stack.len() {
            0 => {
                sub_module = match element.as_str() {
                    "module" => false,
                    "submodule" => true,
                    other => {
                        return Err(syntax(
                            None,
                            line,
                            format!("unexpected root element « {other} »"),
                        ));
                    }
                };
                name = attribute("name")?;
            }
            1 => match element.as_str() {
                "revision" => {
                    if let Some(d) = attribute("date")? {
                        revisions.push(d);
                    }
                }
                "import" | "include" => {
                    let kind = if element == "import" {
                        DependencyKind::Import
                    } else {
                        DependencyKind::Inclusion
                    };
                    if let Some(target) = attribute("module")? {
                        let dep_item = ModuleDependency {
                            name: target,
                            revision: None,
                            kind,
                        };
                        if empty {
                            if !dependencies.contains(&dep_item) {
                                dependencies.push(dep_item);
                            }
                        } else {
                            pending_dependency = Some(dep_item);
                        }
                    }
                }
                _ => {}
            },
            2 if element == "revision-date" => {
                if let (Some(d), Some(dep)) = (attribute("date")?, pending_dependency.as_mut()) {
                    dep.revision = Some(d);
                }
            }
            _ => {}
        }
        if !empty {
            stack.push(element);
        }
    }
    if !stack.is_empty() {
        return Err(syntax(
            name.as_deref(),
            Some(line_of(text, text.len())),
            "XML document not finished".to_owned(),
        ));
    }
    let Some(name) = name else {
        return Err(syntax(
            None,
            None,
            "root element module or submodule missing".to_owned(),
        ));
    };
    if !identifier_valid(&name) {
        return Err(syntax(Some(&name), None, "invalid module name".to_owned()));
    }
    let revision = more_recent_entry(revisions.into_iter());
    Ok((
        ModuleAnalysis {
            name,
            revision,
            dependencies,
        },
        sub_module,
    ))
}

/// Header analysis that also says whether the text is that of a submodule.
pub(crate) fn parse_internal(
    text: &str,
    format: FormatSource,
) -> Result<(ModuleAnalysis, bool), YangError> {
    if text.trim().is_empty() {
        return Err(syntax(None, None, "empty text".to_owned()));
    }
    match format {
        FormatSource::Yang => parse_yang(text),
        FormatSource::Yin => parse_yin(text),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prints_compiled_libyang_modules_as_yang() {
        let context = ContextBuilder::new()
            .add_module_text(
                "module test-inet-import { namespace \"urn:test:inet\"; prefix t; import ietf-inet-types { prefix inet; } leaf address { type inet:ip-address; } }",
                FormatSource::Yang,
            )
            .and_then(ContextBuilder::compile)
            .expect("module importing ietf-inet-types compiles");
        let ietf = context
            .module_yang("ietf-inet-types")
            .expect("compiled IETF source is printable");
        assert!(ietf.contains("module ietf-inet-types"), "{ietf}");
        let package = context
            .module_yang("test-inet-import")
            .expect("compiled package source is printable");
        assert!(package.contains("import ietf-inet-types"), "{package}");
    }

    fn yang(text: &str) -> Result<(ModuleAnalysis, bool), YangError> {
        parse_internal(text, FormatSource::Yang)
    }

    #[test]
    fn fingerprint_without_module() {
        assert_eq!(
            compute_fingerprint(&[]).to_string(),
            "5d39eb8d52a500ad5ddf9cd0cb0a0e24d0065a3126743c9e4cea47e21e91e038"
        );
    }

    #[test]
    fn fingerprint_contract_vector() {
        let functions = vec!["option-a".to_owned()];
        let deviations = vec!["ex-biblio-dev".to_owned()];
        let empty: Vec<String> = Vec::new();
        let a = ModuleFingerprint {
            name: "ex-biblio",
            revision: Some("2024-04-01"),
            implemented: true,
            features: &functions,
            deviations: &deviations,
        };
        let b = ModuleFingerprint {
            name: "ex-biblio-types",
            revision: Some("2024-01-01"),
            implemented: false,
            features: &empty,
            deviations: &empty,
        };
        let expected = "d93567a414d89dd6f2e15a6896a58bf3cacae23b750a55633b50f108bdf3be6e";
        assert_eq!(compute_fingerprint(&[a, b]).to_string(), expected);
        // The order of the entries does not matter.
        assert_eq!(compute_fingerprint(&[b, a]).to_string(), expected);
    }

    #[test]
    fn fingerprint_sensitive_to_each_field() {
        let empty: Vec<String> = Vec::new();
        let one = vec!["x".to_owned()];
        let base = ModuleFingerprint {
            name: "m",
            revision: Some("2024-01-01"),
            implemented: true,
            features: &empty,
            deviations: &empty,
        };
        let e0 = compute_fingerprint(&[base]);
        let variants = [
            ModuleFingerprint { name: "n", ..base },
            ModuleFingerprint {
                revision: Some("2024-01-02"),
                ..base
            },
            ModuleFingerprint {
                revision: None,
                ..base
            },
            ModuleFingerprint {
                implemented: false,
                ..base
            },
            ModuleFingerprint {
                features: &one,
                ..base
            },
            ModuleFingerprint {
                deviations: &one,
                ..base
            },
        ];
        let mut views = vec![e0];
        for v in variants {
            let e = compute_fingerprint(&[v]);
            assert!(!views.contains(&e));
            views.push(e);
        }
        // `Some("")` equals `None`.
        let without = ModuleFingerprint {
            revision: None,
            ..base
        };
        let empty_rev = ModuleFingerprint {
            revision: Some(""),
            ..base
        };
        assert_eq!(
            compute_fingerprint(&[without]),
            compute_fingerprint(&[empty_rev])
        );
        // Features are sorted.
        let ab = vec!["a".to_owned(), "b".to_owned()];
        let ba = vec!["b".to_owned(), "a".to_owned()];
        assert_eq!(
            compute_fingerprint(&[ModuleFingerprint {
                features: &ab,
                ..base
            }]),
            compute_fingerprint(&[ModuleFingerprint {
                features: &ba,
                ..base
            }])
        );
    }

    #[test]
    fn parse_yang_simple() {
        let (a, sub) = yang(
            "module m { // comment\n  namespace \"urn:m\"; prefix m;\n  import t { prefix t; revision-date 2024-01-10; }\n  import u { prefix u; }\n  include s;\n  /* block */ revision 2023-01-01; revision 2024-02-03 { description \"x\"; }\n  container c { leaf f { type string; } }\n}\n",
        )
        .unwrap();
        assert!(!sub);
        assert_eq!(a.name, "m");
        assert_eq!(a.revision.as_deref(), Some("2024-02-03"));
        assert_eq!(
            a.dependencies,
            [
                ModuleDependency {
                    name: "t".to_owned(),
                    revision: Some("2024-01-10".to_owned()),
                    kind: DependencyKind::Import
                },
                ModuleDependency {
                    name: "u".to_owned(),
                    revision: None,
                    kind: DependencyKind::Import
                },
                ModuleDependency {
                    name: "s".to_owned(),
                    revision: None,
                    kind: DependencyKind::Inclusion
                },
            ]
        );
    }

    #[test]
    fn parse_yang_strings_and_comments() {
        let (a, _) = yang(
            "module \"m\" + \"x\" { namespace 'urn:m'; prefix m; description \"import fake { prefix f; } // not a comment\"; revision \"2024-\" + \"01-01\"; }",
        )
        .unwrap();
        assert_eq!(a.name, "mx");
        assert_eq!(a.revision.as_deref(), Some("2024-01-01"));
        assert!(a.dependencies.is_empty());
        let (b, sub) = yang("submodule s { belongs-to m { prefix m; } }").unwrap();
        assert!(sub);
        assert_eq!(b.name, "s");
        assert_eq!(b.revision, None);
    }

    #[test]
    fn parse_yang_exact_duplicates() {
        let (a, _) =
            yang("module m { import t { prefix a; } import t { prefix b; } include s; }").unwrap();
        assert_eq!(a.dependencies.len(), 2);
    }

    #[test]
    fn parse_yang_localized_errors() {
        let line = |t: &str| match yang(t) {
            Err(YangError::Syntax { line, .. }) => line,
            other => panic!("Syntax expected: {other:?}"),
        };
        assert_eq!(line(""), None);
        assert_eq!(line("  \n // only a comment\n"), None);
        assert_eq!(
            line("module m {\n  namespace \"urn:m\";\n  prefix m;\n}\n}\n"),
            Some(5)
        );
        assert_eq!(line("module m {\n  prefix m;\n"), Some(1));
        assert_eq!(line("module m {\n  prefix \"m;\n}\n"), Some(2));
        assert_eq!(line("module m {\n  /* open\n}\n"), Some(2));
        assert_eq!(line("module m {\n  prefix 'm;\n}\n"), Some(2));
        assert_eq!(line("container c { }\n"), Some(1));
        assert_eq!(line("module m { } module n { }"), Some(1));
        assert_eq!(line("module { }"), Some(1));
        assert_eq!(line("module 1m { }"), Some(1));
        assert_eq!(line("module m { revision 2024-1-1; }"), None);
        assert_eq!(line("module m {\n prefix a +;\n}"), Some(2));
        assert_eq!(
            line(&format!(
                "module m {}{}",
                "{ a ".repeat(600),
                "}".repeat(600)
            )),
            Some(1)
        );
        assert_eq!(line("module m { import ; }"), None);
    }

    #[test]
    fn parse_yang_name_in_error() {
        match yang("module ex-cassee {\n  prefix c;\n  bad bad bad }\n") {
            Err(YangError::Syntax { module, .. }) => assert_eq!(module, "ex-cassee"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn parse_yin_case() {
        let text = "<?xml version=\"1.0\"?>\n<module name=\"m\" xmlns=\"urn:ietf:params:xml:ns:yang:yin:1\">\n <namespace uri=\"urn:m\"/>\n <prefix value=\"m\"/>\n <import module=\"t\"><prefix value=\"t\"/><revision-date date=\"2024-01-10\"/></import>\n <include module=\"s\"/>\n <revision date=\"2023-01-01\"/><revision date=\"2024-02-03\"><description><text>x</text></description></revision>\n</module>\n";
        let (a, sub) = parse_internal(text, FormatSource::Yin).unwrap();
        assert!(!sub);
        assert_eq!(a.name, "m");
        assert_eq!(a.revision.as_deref(), Some("2024-02-03"));
        assert_eq!(
            a.dependencies,
            [
                ModuleDependency {
                    name: "t".to_owned(),
                    revision: Some("2024-01-10".to_owned()),
                    kind: DependencyKind::Import
                },
                ModuleDependency {
                    name: "s".to_owned(),
                    revision: None,
                    kind: DependencyKind::Inclusion
                },
            ]
        );
        let (b, sub) = parse_internal(
            "<submodule name=\"s\" xmlns=\"urn:ietf:params:xml:ns:yang:yin:1\"/>",
            FormatSource::Yin,
        )
        .unwrap();
        assert!(sub);
        assert_eq!(b.name, "s");
    }

    #[test]
    fn parse_yin_errors() {
        for bad in [
            "",
            "<module name=\"x\"",
            "<module name=\"x\"><prefix value=\"x\"/>",
            "<!DOCTYPE module [<!ENTITY a \"b\">]><module name=\"x\"/>",
            "<autre name=\"x\"/>",
            "<module/>",
            "<module name=\"1x\"/>",
            "not xml",
        ] {
            assert!(
                matches!(
                    parse_internal(bad, FormatSource::Yin),
                    Err(YangError::Syntax { .. })
                ),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn line_number() {
        assert_eq!(line_of("a\nb\nc", 0), 1);
        assert_eq!(line_of("a\nb\nc", 2), 2);
        assert_eq!(line_of("a\nb\nc", 4), 3);
        assert_eq!(line_of("a\nb\nc", 100), 3);
    }

    #[test]
    fn builder_validates_texts() {
        let text = "module m { namespace \"urn:m\"; prefix m; revision 2024-01-01; }";
        let c = ContextBuilder::new()
            .add_module_text(text, FormatSource::Yang)
            .unwrap();
        assert_eq!(c.texts().len(), 1);
        assert_eq!(
            c.requests(),
            [Request {
                name: "m".to_owned(),
                revision: Some("2024-01-01".to_owned()),
                wildcard: false
            }]
        );
        // Same text: idempotent.
        let c = c.add_module_text(text, FormatSource::Yang).unwrap();
        assert_eq!(c.texts().len(), 1);
        assert_eq!(c.requests().len(), 1);
        // Different text for the same name@revision.
        let other = format!("{text} // variant");
        match c.add_module_text(&other, FormatSource::Yang) {
            Err(YangError::Compilation {
                module, message, ..
            }) => {
                assert_eq!(module, "m");
                assert!(message.contains("m@2024-01-01"));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn builder_rejects_null_size_and_sub_module() {
        let r = ContextBuilder::new().add_module_text("module a\0b { }", FormatSource::Yang);
        assert!(matches!(r, Err(YangError::Syntax { .. })));
        let huge = " ".repeat(MODULE_SIZE_MAX + 1);
        let r = ContextBuilder::new().add_module_text(&huge, FormatSource::Yang);
        assert!(matches!(r, Err(YangError::Syntax { line: None, .. })));
        let sub = "submodule s { belongs-to m { prefix m; } }";
        let r = ContextBuilder::new().add_module_text(sub, FormatSource::Yang);
        assert!(matches!(r, Err(YangError::Compilation { .. })));
        // But a submodule can be made available to a `include`.
        let c = ContextBuilder::new()
            .add_import_text(sub, FormatSource::Yang)
            .unwrap();
        assert_eq!(c.texts().len(), 1);
        assert!(c.requests().is_empty());
    }

    #[test]
    fn load_module_validates_arguments() {
        let c = ContextBuilder::new()
            .load_module("m", Some("2024-01-01"))
            .unwrap()
            .load_module("m", Some("2024-01-01"))
            .unwrap()
            .load_module("n", Some(""))
            .unwrap();
        assert_eq!(c.requests().len(), 2);
        assert_eq!(c.requests()[1].revision, None);
        for (name, rev) in [
            ("1m", None),
            ("m n", None),
            ("m", Some("2024-1-1")),
            ("", None),
        ] {
            assert!(
                matches!(
                    ContextBuilder::new().load_module(name, rev),
                    Err(YangError::ModuleMissing { .. })
                ),
                "{name:?} {rev:?}"
            );
        }
        let long = "a".repeat(NAME_MAX_LENGTH + 1);
        assert!(ContextBuilder::new().load_module(&long, None).is_err());
        assert!(
            ContextBuilder::new()
                .load_module(&"a".repeat(NAME_MAX_LENGTH), None)
                .is_ok()
        );
    }

    #[test]
    fn cumulative_features() {
        let c = ContextBuilder::new()
            .activate_features("m", &["a", "b"])
            .activate_features("m", &["b", "c"])
            .activate_features("n", &[])
            .all_features("n");
        assert_eq!(c.functions().len(), 2);
        assert_eq!(c.functions()[0].0, "m");
        assert_eq!(c.functions()[0].1.names, ["a", "b", "c"]);
        assert!(!c.functions()[0].1.all_of_them);
        assert!(c.functions()[1].1.all_of_them);
    }

    #[test]
    fn revisions_in_conflict() {
        let m =
            |rev: &str| format!("module m {{ namespace \"urn:m\"; prefix m; revision {rev}; }}");
        let c = ContextBuilder::new()
            .add_module_text(&m("2024-02-01"), FormatSource::Yang)
            .unwrap()
            .add_module_text(&m("2023-01-01"), FormatSource::Yang)
            .unwrap();
        assert_eq!(
            c.verify_revisions(),
            Err(YangError::RevisionConflict {
                name: "m".to_owned(),
                revisions: vec!["2023-01-01".to_owned(), "2024-02-01".to_owned()],
            })
        );
        let c = ContextBuilder::new()
            .add_module_text(&m("2024-02-01"), FormatSource::Yang)
            .unwrap()
            .add_import_text(&m("2023-01-01"), FormatSource::Yang)
            .unwrap();
        assert_eq!(c.verify_revisions(), Ok(()));
    }

    #[test]
    fn search_paths_verified() {
        let c = ContextBuilder::new().search_path(Path::new("/path/that/does/not/exist"));
        match c.verify_paths() {
            Err(YangError::Io { path, message }) => {
                assert_eq!(path, Path::new("/path/that/does/not/exist"));
                assert!(!message.is_empty());
            }
            other => panic!("{other:?}"),
        }
        let c = ContextBuilder::new().search_path(&std::env::temp_dir());
        assert_eq!(c.verify_paths(), Ok(()));
        let file = ContextBuilder::new().search_path(Path::new(file!()));
        assert!(file.verify_paths().is_err());
    }

    #[test]
    fn module_files() {
        assert!(matches!(
            read_module_file(Path::new("/x/y/absent.yang")),
            Err(YangError::Io { .. })
        ));
        assert!(matches!(
            read_module_file(Path::new("/x/y/other.txt")),
            Err(YangError::Syntax { .. })
        ));
        assert!(matches!(
            read_module_file(Path::new("/x/y/no-extension")),
            Err(YangError::Syntax { .. })
        ));
    }

    #[test]
    fn identifiers_and_revisions() {
        assert!(identifier_valid("ex-types"));
        assert!(!identifier_valid("ex types"));
        assert!(!identifier_valid(""));
        assert!(revision_valid("2024-01-10"));
        assert!(!revision_valid("2024-1-10"));
        assert!(!revision_valid("2024/01/10"));
        assert!(!revision_valid("20240110aa"));
        assert!(!revision_valid(""));
        assert_eq!(revision_name("m", Some("2024-01-01")), "m@2024-01-01");
        assert_eq!(revision_name("m", None), "m");
    }

    #[test]
    fn exact_maximum_text_size() {
        let at_most = " ".repeat(MODULE_SIZE_MAX);
        assert_eq!(MODULE_SIZE_MAX, 256 * 1024 * 1024);
        assert!(verify_module_text(&at_most).is_ok());
        let too_much = " ".repeat(MODULE_SIZE_MAX + 1);
        assert!(matches!(
            verify_module_text(&too_much),
            Err(YangError::Syntax { line: None, .. })
        ));
        match verify_module_text("a\nb\0c") {
            Err(YangError::Syntax { line, .. }) => assert_eq!(line, Some(2)),
            other => panic!("{other:?}"),
        }
        match verify_module_text("a\nb\nc\0") {
            Err(YangError::Syntax { line, .. }) => assert_eq!(line, Some(3)),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn exact_maximum_file_size() {
        let folder = std::env::temp_dir().join(format!("nos-yang-wp110-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let file = folder.join("gros.yang");
        let header = "module gros { namespace \"urn:g\"; prefix g; }";
        let mut exact = header.to_owned();
        exact.push_str(&" ".repeat(MODULE_SIZE_MAX - header.len()));
        std::fs::write(&file, &exact).unwrap();
        assert!(read_module_file(&file).is_ok());
        exact.push(' ');
        std::fs::write(&file, &exact).unwrap();
        assert!(matches!(
            read_module_file(&file),
            Err(YangError::Syntax { .. })
        ));
        std::fs::write(&file, [0xFF, 0xFE]).unwrap();
        assert!(matches!(
            read_module_file(&file),
            Err(YangError::Syntax { .. })
        ));
        let _ = std::fs::remove_dir_all(&folder);
    }

    #[test]
    fn comments_glued_to_statements() {
        let (a, _) =
            yang("/*a*/module m {\n/* c */ import t { prefix t; }//end\ninclude s;\n}").unwrap();
        let names: Vec<&str> = a.dependencies.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(names, ["t", "s"]);
        match yang("module m {\n/* c */ prefix 'x;\n}") {
            Err(YangError::Syntax { line, .. }) => assert_eq!(line, Some(2)),
            other => panic!("{other:?}"),
        }
        match yang("/* a */ /* b */\n// c\n\nbad bad bad }") {
            Err(YangError::Syntax { line, .. }) => assert!(line.is_some()),
            other => panic!("{other:?}"),
        }
    }

    fn info(name: &str, revision: Option<&str>, implemented: bool) -> InfoModule {
        InfoModule {
            name: name.to_owned(),
            revision: revision.map(str::to_owned),
            namespace: format!("urn:{name}"),
            path_prefix: "p".to_owned(),
            version: VersionYang::V1_0,
            implemented,
            active_features: Vec::new(),
            deviations: Vec::new(),
            sub_modules: Vec::new(),
        }
    }

    #[test]
    fn module_choice_implemented_else_latest() {
        let modules = vec![
            info("a", Some("2023-01-01"), true),
            info("a", Some("2024-01-01"), false),
            info("b", Some("2023-01-01"), false),
            info("b", Some("2024-01-01"), false),
            info("c", Some("2023-01-01"), false),
            info("c", Some("2024-01-01"), true),
            info("d", None, false),
            info("d", Some("2020-01-01"), false),
        ];
        let choice = choose(&modules, |m| m.name.as_str());
        assert_eq!(choice["a"], 0, "the implemented one, even older");
        assert_eq!(choice["b"], 3, "the most recent");
        assert_eq!(choice["c"], 5);
        assert_eq!(choice["d"], 7);
        assert_eq!(choice.len(), 4);
    }

    #[test]
    fn accessors_of_modules_and_debug() {
        let ctx = ContextBuilder::new()
            .add_module_text(
                "module q { namespace \"urn:q\"; prefix q; revision 2024-01-01; leaf f { type string; } }",
                FormatSource::Yang,
            )
            .unwrap()
            .compile()
            .unwrap();
        assert_eq!(ctx.modules_ref(), ctx.modules().as_slice());
        assert_eq!(ctx.modules_ref().len(), 1);
        assert_eq!(ctx.module_ref("q"), ctx.modules().first());
        assert!(ctx.module_ref("absent").is_none());
        assert_eq!(
            ctx.module_by_namespace("urn:q").map(|m| m.name),
            Some("q".to_owned())
        );
        assert_eq!(ctx.module_by_namespace("urn:autre"), None);
        let text = format!("{ctx:?}");
        assert!(text.contains("ContexteYang"));
        assert!(text.contains("noeuds"));
        assert_eq!(ctx.identity("q", "x"), None);
    }

    #[test]
    fn identity_and_fingerprint_public() {
        let id = SchemaNodeId::new(5);
        assert_eq!(id.rank(), 5);
        assert!(SchemaNodeId::new(1) < SchemaNodeId::new(2));
        let e = SchemaFingerprint::from_bytes([0xAB; 32]);
        assert_eq!(e.to_string(), "ab".repeat(32));
        assert_eq!(e.bytes(), [0xAB; 32]);
        assert_eq!(Identity::new_value("m", "n").to_string(), "m:n");
    }

    #[test]
    fn parse_yin_deduplicates_after_revision_date() {
        let yin = r#"<module name="m" xmlns="urn:ietf:params:xml:ns:yang:yin:1">
            <namespace uri="urn:m"/>
            <prefix value="m"/>
            <import module="t"><prefix value="t1"/></import>
            <import module="t"><prefix value="t2"/><revision-date date="2024-01-10"/></import>
            <import module="t"><prefix value="t3"/><revision-date date="2024-01-10"/></import>
        </module>"#;
        let Ok(analysis) = parse_module(yin, FormatSource::Yin) else {
            panic!("parse_module YIN should succeed");
        };
        assert_eq!(
            analysis.dependencies,
            vec![
                ModuleDependency {
                    name: "t".to_owned(),
                    revision: None,
                    kind: DependencyKind::Import,
                },
                ModuleDependency {
                    name: "t".to_owned(),
                    revision: Some("2024-01-10".to_owned()),
                    kind: DependencyKind::Import,
                },
            ]
        );
    }
}
