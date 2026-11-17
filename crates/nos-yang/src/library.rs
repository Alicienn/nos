//! YANG library (RFC 8525 and RFC 7895), module sets and module sources (WP101 contract).
//!
//! This module links what a device **announces** (YANG library, modules of the
//! `<hello>`) and the compiled context used to read and write its configuration.
//!
//! # The module set
//!
//! A [`ModuleSet`] is a list of [`ModuleEntry`] **sorted** by name, then by revision
//! (absent revision before the others) and **without duplicates**. Invariants, guaranteed by all
//! constructors:
//!
//! - two entries never have the same (name, revision);
//! - at most one `Implemented` revision per name (RFC 7950 §5.6.5): otherwise `RevisionConflict`;
//! - an entry `ImportOnly` has neither feature nor deviation (RFC 8525 §3);
//! - the lists of an entry are sorted and without duplicates;
//! - **validation** at construction (`InvalidLibrary` otherwise): name, features,
//!   deviations and submodules are YANG identifiers (`[A-Za-z_][A-Za-z0-9_.-]*`, 255 bytes
//!   at most); a revision is `AAAA-MM-JJ`; `Some("")` is **normalized to `None`** (absent revision);
//!   a namespace is neither empty nor made of spaces. These rules guarantee that the
//!   text hashed for the fingerprint is unambiguous.
//!
//! Limits (checked before any processing): a YANG library XML document of 64 MiB at most;
//! 100,000 entries at most; a capability of `<hello>` of 4096 bytes at most, 100,000 capabilities.
//!
//! # Reading a YANG library
//!
//! See [`ModuleSet::from_library_xml`]. The reader refuses any declaration
//! `<!DOCTYPE` (no entity is expanded) and never panics on a received document.

use std::collections::{HashSet, VecDeque};
use std::path::PathBuf;

use crate::context::{
    ContextBuilder, YangContext, ModuleDependency, SchemaFingerprint, FormatSource,
    DependencyKind, ModuleFingerprint, MODULE_SIZE_MAX, parse_module, compute_fingerprint,
    identifier_valid, revision_valid,
};
use crate::errors::YangError;

/// Namespace of `ietf-yang-library` (the same for RFC 8525 and RFC 7895).
const LIBRARY_SPACE: &str = "urn:ietf:params:xml:ns:yang:ietf-yang-library";
/// Namespace of `ietf-datastores`.
const DATASTORES_SPACE: &str = "urn:ietf:params:xml:ns:yang:ietf-datastores";
/// Maximum size of a YANG library XML document: 64 MiB.
const XML_MAX_SIZE: usize = 64 * 1024 * 1024;
/// Maximum number of entries in a set.
const ENTRIES_MAX: usize = 100_000;
/// Maximum length of a capability of the `<hello>`.
const CAPABILITY_MAX: usize = 4096;
/// Maximum number of capabilities of the `<hello>`.
const CAPABILITIES_MAX: usize = 100_000;
/// Maximum nesting depth of a YANG library XML document.
const XML_MAX_DEPTH: usize = 64;
/// Maximum number of elements of a YANG library XML document.
const NODES_XML_MAX: usize = 2_000_000;
/// `yang-library` capability of RFC 7895.
const CAPABILITY_YL_10: &str = "urn:ietf:params:netconf:capability:yang-library:1.0";
/// `yang-library` capability of RFC 8525.
const CAPABILITY_YL_11: &str = "urn:ietf:params:netconf:capability:yang-library:1.1";
/// Modules bundled with libyang: a `import` of one of them does not need text.
const INTERNAL_MODULES: [&str; 7] = [
    "ietf-yang-metadata",
    "yang",
    "ietf-inet-types",
    "ietf-yang-types",
    "ietf-datastores",
    "ietf-yang-schema-mount",
    "ietf-yang-structure-ext",
];

/// `InvalidLibrary` error with the given reason.
fn invalid(reason: impl Into<String>) -> YangError {
    YangError::InvalidLibrary {
        reason: reason.into(),
    }
}

/// Start of a received value, for error messages (never the whole text).
fn extracted(value: &str) -> String {
    value.chars().take(64).collect()
}

/// Role of a module for the server (RFC 8525 `module` / `import-only-module`, RFC 7895
/// `conformance-type`).
///
/// ```
/// use nos_yang::library::Conformance;
/// assert_ne!(Conformance::Implemented, Conformance::ImportOnly);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Conformance {
    /// The server implements the module (`implement`).
    Implemented,
    /// The module is only imported (`import`, `import-only-module`): types, groupings...
    ImportOnly,
}

/// Format of a YANG library read or produced.
///
/// ```
/// use nos_yang::library::LibraryFormat;
/// assert_ne!(LibraryFormat::Rfc8525, LibraryFormat::Rfc7895);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LibraryFormat {
    /// `ietf-yang-library` of RFC 8525 (`yang-library`, `content-id`).
    Rfc8525,
    /// Old RFC 7895 library (`modules-state`, `module-set-id`), used by SR OS.
    Rfc7895,
}

/// A module of a set.
///
/// ```
/// use nos_yang::library::{Conformance, ModuleEntry};
/// let e = ModuleEntry::new_value("ex-biblio", Some("2024-04-01"), Conformance::Implemented);
/// assert!(e.features.is_empty());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleEntry {
    /// Module name.
    pub name: String,
    /// Revision (`AAAA-MM-JJ`); `None` if the announcement gives none (YANG library: empty string).
    pub revision: Option<String>,
    /// XML namespace; `None` when the source does not give it (modules of the `<hello>`: it is then
    /// the capability URI that gives it, see `from_capabilities`).
    pub namespace: Option<String>,
    /// Implemented or only imported.
    pub conformance: Conformance,
    /// Active features, sorted. Empty for `ImportOnly`.
    pub features: Vec<String>,
    /// Names of the deviation modules, sorted. Empty for `ImportOnly`.
    pub deviations: Vec<String>,
    /// `(name, révision)` submodules, sorted.
    pub sub_modules: Vec<(String, Option<String>)>,
    /// Locations where the text can be obtained (`location` of RFC 8525, `schema` of
    /// RFC 7895), sorted.
    pub locations: Vec<String>,
}

impl ModuleEntry {
    /// Entry without feature, deviation, submodule or location, and without namespace.
    ///
    /// ```
    /// use nos_yang::library::{Conformance, ModuleEntry};
    /// let e = ModuleEntry::new_value("m", None, Conformance::ImportOnly);
    /// assert_eq!(e.revision, None);
    /// ```
    pub fn new_value(name: &str, revision: Option<&str>, conformance: Conformance) -> ModuleEntry {
        ModuleEntry {
            name: name.to_owned(),
            revision: revision.map(str::to_owned),
            namespace: None,
            conformance,
            features: Vec::new(),
            deviations: Vec::new(),
            sub_modules: Vec::new(),
            locations: Vec::new(),
        }
    }
}

/// Module set of a device (or of a context), with the announced content identifier.
///
/// `PartialEq` compares **everything**: entries, identifier and format.
///
/// ```no_run
/// use nos_yang::library::ModuleSet;
/// # fn main() -> Result<(), nos_yang::errors::YangError> {
/// # let xml: Vec<u8> = Vec::new();
/// let set = ModuleSet::from_library_xml(&xml, "ietf-datastores:running")?;
/// for e in set.entries() { println!("{} {:?}", e.name, e.conformance); }
/// # Ok(()) }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ModuleSet {
    entries: Vec<ModuleEntry>,
    identifier_content: Option<String>,
    format_source: Option<LibraryFormat>,
}

impl ModuleSet {
    /// Builds a set from entries in any order: sorts, normalizes the lists of each entry
    /// (sorted, no duplicates) and checks the module invariants. `format_source` and `identifier_content` of the returned
    /// set equal `None`.
    ///
    /// Validation and normalization: see the module documentation (`Some("")` becomes `None`).
    ///
    /// Errors: `RevisionConflict` (two implemented revisions of a name), `InvalidLibrary`
    /// (same (name, revision) twice, or `ImportOnly` with features or deviations, or invalid identifier,
    /// revision or namespace, or empty name).
    ///
    /// ```no_run
    /// use nos_yang::library::{Conformance, ModuleEntry, ModuleSet};
    /// # fn main() -> Result<(), nos_yang::errors::YangError> {
    /// let set = ModuleSet::from_entries(vec![
    ///     ModuleEntry::new_value("b", Some("2024-01-01"), Conformance::Implemented),
    ///     ModuleEntry::new_value("a", None, Conformance::ImportOnly),
    /// ])?;
    /// assert_eq!(set.entries()[0].name, "a");
    /// # Ok(()) }
    /// ```
    pub fn from_entries(entries: Vec<ModuleEntry>) -> Result<ModuleSet, YangError> {
        Ok(ModuleSet {
            entries: build_entries(entries, false)?,
            identifier_content: None,
            format_source: None,
        })
    }

    /// The entries, sorted by name then revision.
    ///
    /// ```no_run
    /// # fn exemple(set: &nos_yang::library::ModuleSet) { let _n = set.entries().len(); }
    /// ```
    pub fn entries(&self) -> &[ModuleEntry] {
        &self.entries
    }

    /// `content-id` (RFC 8525) or `module-set-id` (RFC 7895) **as announced** by the source.
    /// `None` for a set coming from `from_capabilities` or `from_entries`.
    ///
    /// ```no_run
    /// # fn exemple(set: &nos_yang::library::ModuleSet) { let _id = set.identifier_content(); }
    /// ```
    pub fn identifier_content(&self) -> Option<&str> {
        self.identifier_content.as_deref()
    }

    /// Format of the YANG library the set comes from; `None` outside `from_library_xml` and
    /// `YangContext::library`.
    ///
    /// ```no_run
    /// # fn exemple(set: &nos_yang::library::ModuleSet) { let _f = set.format_source(); }
    /// ```
    pub fn format_source(&self) -> Option<LibraryFormat> {
        self.format_source
    }

    /// Reads a YANG library in XML format.
    ///
    /// # Input
    ///
    /// - `xml`: UTF-8. The root element is `rpc-reply` (its child `data` is read), `data`,
    ///   `yang-library` or `modules-state`. `yang-library` and `modules-state` are in the
    ///   namespace `urn:ietf:params:xml:ns:yang:ietf-yang-library` (the same for both RFC), otherwise
    ///   `InvalidLibrary`. If both trees are present, **RFC 8525 wins**.
    /// - `datastore`: identity `module:name` (`ietf-datastores:running`). It chooses the
    ///   RFC 8525 schema to use (list `datastore` -> `schema` -> union of its `module-set`). It is
    ///   **ignored** for RFC 7895. In the XML, the datastore name is an identityref: the prefix
    ///   is resolved by the `xmlns` in scope; the namespace `ietf-datastores` gives the module
    ///   `ietf-datastores`, an unknown prefix is taken as is as a module name.
    ///
    /// # Output
    ///
    /// A set whose `format_source()` is `Some(Rfc8525)` or `Some(Rfc7895)`, `identifier_content()`
    /// equal to `content-id` / `module-set-id` (`None` if `content-id` is absent: lenient reading).
    ///
    /// RFC 7895: a `import` module that carries `feature` or `deviation` is read **without**
    /// them (cautious choice: they have no effect on a non-implemented module and a
    /// external target may announce them); a `tracing` event of level `warn` reports it.
    /// RFC 8525: `module` gives `Implemented`, `import-only-module` gives `ImportOnly`,
    /// `location` gives `locations`. RFC 7895: `conformance-type` `implement` / `import`,
    /// `deviation` (name, revision) gives `deviations` (names), `schema` gives `locations`. An
    /// empty revision is `None`. A module present in several `module-set` of the schema is
    /// merged (same rules as `complete_with`).
    ///
    /// # Errors
    ///
    /// All as `InvalidLibrary` whose reason names the faulty element: malformed XML,
    /// `<!DOCTYPE`, invalid UTF-8, wrong namespace, unknown root, no YANG library,
    /// `namespace` / `name` / `conformance-type` / `module-set-id` missing (the reason cites the field
    /// **and** the module), undeclared datastore (the reason cites the datastore), unknown schema or
    /// `module-set`. Two implemented revisions of the same module:
    /// `RevisionConflict { name, revisions }`.
    ///
    /// The order of the document's elements has no influence on the result.
    ///
    /// ```no_run
    /// use nos_yang::library::ModuleSet;
    /// # fn main() -> Result<(), nos_yang::errors::YangError> {
    /// let xml = std::fs::read("yang-library.xml").map_err(|e| nos_yang::errors::YangError::Io {
    ///     path: "yang-library.xml".into(),
    ///     message: e.to_string(),
    /// })?;
    /// let set = ModuleSet::from_library_xml(&xml, "ietf-datastores:running")?;
    /// assert!(set.identifier_content().is_some());
    /// # Ok(()) }
    /// ```
    pub fn from_library_xml(
        xml: &[u8],
        datastore: &str,
    ) -> Result<ModuleSet, YangError> {
        if xml.len() > XML_MAX_SIZE {
            return Err(invalid(format!(
                "le document XML dépasse la taille maximale de {XML_MAX_SIZE} octets"
            )));
        }
        let text = std::str::from_utf8(xml)
            .map_err(|_| invalid("le document XML n'est pas de l'UTF-8"))?;
        let document = Document::parse(text)?;
        let (rfc8525, rfc7895) = document.libraries()?;
        match (rfc8525, rfc7895) {
            (Some(yl), _) => read_rfc8525(&document, yl, datastore),
            (None, Some(ms)) => read_rfc7895(&document, ms),
            (None, None) => Err(invalid(
                "aucune YANG library (yang-library ou modules-state) dans le document",
            )),
        }
    }

    /// Builds a set from the capabilities of the `<hello>` (RFC 6020 §5.6.4, RFC 7950 §5.6.4).
    ///
    /// - A capability containing a `module=` parameter is a module: `<space de names>?module=<name>&revision=<date>&features=<f1,f2>&deviations=<d1,d2>`. The
    ///   values are decoded from percent-encoding (UTF-8); `+` remains a `+`
    ///   (not a space); the capabilities are strings **already decoded from
    ///   the XML**: `&amp;` is not decoded a second time (the separator is the
    ///   only `&`). The namespace (part before `?`) becomes `namespace`; empty, it
    ///   is an error. `revision` empty or absent gives `None`; `features=` / `deviations=` empty
    ///   give no value; unknown parameters are ignored.
    /// - Any capability **without** `module=` is ignored (including `yang-library`, see
    ///   [`LibraryIdentifier::from_capabilities`]).
    /// - All announced modules are `Implemented` (the `<hello>` does not
    ///   distinguish imported modules). `format_source()` and `identifier_content()` equal `None`.
    ///
    /// Errors `InvalidLibrary`: empty namespace, `module=` empty, parameter repeated within the same
    /// URI, malformed or non-UTF-8 percent-encoding. Two capabilities of the same
    /// (name, revision) are merged; two different revisions of a module give `RevisionConflict`.
    ///
    /// ```no_run
    /// use nos_yang::library::ModuleSet;
    /// # fn main() -> Result<(), nos_yang::errors::YangError> {
    /// let caps = vec![
    ///     "urn:ietf:params:netconf:base:1.1".to_owned(),
    ///     "urn:ex:biblio?module=ex-biblio-v10&revision=2023-05-05&features=f1,f2".to_owned(),
    /// ];
    /// let set = ModuleSet::from_capabilities(&caps)?;
    /// assert_eq!(set.entries().len(), 1);
    /// # Ok(()) }
    /// ```
    pub fn from_capabilities(capabilities: &[String]) -> Result<ModuleSet, YangError> {
        verify_capabilities(capabilities)?;
        let mut entries = Vec::new();
        for capability in capabilities {
            if let Some(entry) = capacity_entry(capability)? {
                entries.push(entry);
            }
        }
        Ok(ModuleSet {
            entries: build_entries(entries, true)?,
            identifier_content: None,
            format_source: None,
        })
    }

    /// Adds to `self` the entries of `other` (union).
    ///
    /// - Same (name, revision): merged into a single entry. `Implemented` wins
    ///   over `ImportOnly`; features, deviations, submodules and locations are
    ///   combined (sorted, without duplicates); two different `Some`
    ///   namespaces are an error `InvalidLibrary`; `Some` wins over `None`.
    /// - Different revisions of the same name: all kept, unless both are `Implemented`:
    ///   `RevisionConflict { name, revisions }` (revisions sorted).
    /// - `identifier_content` and `format_source` of `self` are **kept** as they are: they
    ///   say what the device announced, not the content of the set (use `fingerprint`).
    ///
    /// On error `self` is **unchanged**.
    ///
    /// ```no_run
    /// # fn main() -> Result<(), nos_yang::errors::YangError> {
    /// # let (mut a, b) = (nos_yang::library::ModuleSet::default(), nos_yang::library::ModuleSet::default());
    /// a.complete_with(&b)?;
    /// # Ok(()) }
    /// ```
    pub fn complete_with(&mut self, other: &ModuleSet) -> Result<(), YangError> {
        let mut all_of_them = self.entries.clone();
        all_of_them.extend(other.entries.iter().cloned());
        self.entries = build_entries(all_of_them, true)?;
        Ok(())
    }

    /// Replaces the feature list of the entry (name, revision): M6 API
    /// (settings of a device profile). `revision: None` designates the entry `Implemented` with
    /// this name, otherwise the only entry with this name; several
    /// candidates: `InvalidLibrary` (ambiguous). The list is validated, sorted,
    /// without duplicates. `identifier_content` and `format_source` of the set are **kept**.
    ///
    /// Errors: entry missing `ModuleMissing { name, revision }`; non-empty list
    /// for an entry `ImportOnly` or invalid feature name
    /// `InvalidLibrary`. On error the set is unchanged.
    ///
    /// ```no_run
    /// # fn main() -> Result<(), nos_yang::errors::YangError> {
    /// # let mut set = nos_yang::library::ModuleSet::default();
    /// set.define_features("ex-biblio", None, &["option-a", "option-b"])?;
    /// # Ok(()) }
    /// ```
    pub fn define_features(
        &mut self,
        name: &str,
        revision: Option<&str>,
        features: &[&str],
    ) -> Result<(), YangError> {
        let revision = revision.filter(|r| !r.is_empty());
        let position = self.entry_position(name, revision)?;
        let mut list: Vec<String> = Vec::with_capacity(features.len());
        for f in features {
            validate_identifier("fonctionnalité", f)?;
            list.push((*f).to_owned());
        }
        let list = sorted_without_duplicate(list);
        let entry = &mut self.entries[position];
        if entry.conformance == Conformance::ImportOnly && !list.is_empty() {
            return Err(invalid(format!(
                "le module {name} n'est qu'importé : il ne peut pas avoir de fonctionnalité (RFC 8525 §3)"
            )));
        }
        entry.features = list;
        Ok(())
    }

    /// Position of the entry designated by `define_features`.
    fn entry_position(&self, name: &str, revision: Option<&str>) -> Result<usize, YangError> {
        let missing = || YangError::ModuleMissing {
            name: name.to_owned(),
            revision: revision.map(str::to_owned),
        };
        if let Some(r) = revision {
            return self
                .entries
                .iter()
                .position(|e| e.name == name && e.revision.as_deref() == Some(r))
                .ok_or_else(missing);
        }
        let candidates: Vec<usize> = self
            .entries
            .iter()
            .enumerate()
            .filter(|(_, e)| e.name == name)
            .map(|(i, _)| i)
            .collect();
        let implemented_entry = candidates
            .iter()
            .copied()
            .find(|&i| self.entries[i].conformance == Conformance::Implemented);
        match (implemented_entry, candidates.as_slice()) {
            (Some(i), _) => Ok(i),
            (None, [sole]) => Ok(*sole),
            (None, []) => Err(missing()),
            (None, _) => Err(invalid(format!(
                "plusieurs révisions du module {name}, aucune n'est implémentée : précisez la révision"
            ))),
        }
    }

    /// Keeps only the entries for which `f` returns `true` (order kept). Does not check that the
    /// removed modules are still referenced (deviations, imports): `from_set`
    /// handles that.
    ///
    /// ```no_run
    /// # fn exemple(set: &mut nos_yang::library::ModuleSet) {
    /// set.retain(|e| !e.name.ends_with("-dev"));
    /// # }
    /// ```
    pub fn retain(&mut self, f: impl Fn(&ModuleEntry) -> bool) {
        self.entries.retain(f);
    }

    /// Fingerprint of the set: **same computation** as `YangContext::fingerprint`
    /// (see [`SchemaFingerprint`]). `set.fingerprint() == ctx.library().fingerprint()` for the context `ctx` built from this
    /// set **under the conditions** of `ContextBuilder::from_set` (“closed” set).
    ///
    /// ```no_run
    /// # fn exemple(set: &nos_yang::library::ModuleSet) { println!("{}", set.fingerprint()); }
    /// ```
    pub fn fingerprint(&self) -> SchemaFingerprint {
        let lines: Vec<ModuleFingerprint<'_>> = self
            .entries
            .iter()
            .map(|e| ModuleFingerprint {
                name: &e.name,
                revision: e.revision.as_deref(),
                implemented: e.conformance == Conformance::Implemented,
                features: &e.features,
                deviations: &e.deviations,
            })
            .collect();
        compute_fingerprint(&lines)
    }
}

/// YANG library identifier announced by capability `yang-library` of the `<hello>`
/// (RFC 7950 §5.6.4).
///
/// ```
/// use nos_yang::library::LibraryIdentifier;
/// let id = LibraryIdentifier::Rfc7895 {
///     revision: "2016-06-21".to_owned(),
///     module_set_id: "m-042".to_owned(),
/// };
/// assert_eq!(id.identifier(), "m-042");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum LibraryIdentifier {
    /// Capability `urn:ietf:params:netconf:capability:yang-library:1.0?revision=…&module-set-id=…`.
    Rfc7895 {
        /// Parameter `revision` (mandatory).
        revision: String,
        /// Parameter `module-set-id` (mandatory).
        module_set_id: String,
    },
    /// Capability `urn:ietf:params:netconf:capability:yang-library:1.1?revision=…&content-id=…`.
    Rfc8525 {
        /// Parameter `revision` (mandatory).
        revision: String,
        /// Parameter `content-id` (mandatory).
        content_id: String,
    },
}

impl LibraryIdentifier {
    /// The value that changes when the content changes: `module_set_id` or `content_id`.
    ///
    /// ```
    /// use nos_yang::library::LibraryIdentifier;
    /// let id = LibraryIdentifier::Rfc8525 { revision: "2019-01-04".into(), content_id: "c-001".into() };
    /// assert_eq!(id.identifier(), "c-001");
    /// ```
    pub fn identifier(&self) -> &str {
        match self {
            LibraryIdentifier::Rfc7895 { module_set_id, .. } => module_set_id,
            LibraryIdentifier::Rfc8525 { content_id, .. } => content_id,
        }
    }

    /// Looks up capability `yang-library` among the capabilities of the `<hello>`.
    ///
    /// - `…:yang-library:1.1?…` gives `Rfc8525`; `…:yang-library:1.0?…` gives `Rfc7895`. If both are announced,
    ///   `Rfc8525` wins. Another version (`:2.0`) is ignored. If 1.1 is
    ///   **invalid** (missing parameter), it is an error even if
    ///   1.0 is valid: no silent fallback.
    /// - No `yang-library` capability: `Ok(None)`.
    /// - Mandatory parameter missing or empty (`revision`, `module-set-id` in 1.0; `revision`,
    ///   `content-id` in 1.1): `InvalidLibrary` whose reason **names the parameter**
    ///   (RFC 7950 §5.6.4). Values decoded from percent-encoding.
    ///
    /// ```no_run
    /// use nos_yang::library::LibraryIdentifier;
    /// # fn main() -> Result<(), nos_yang::errors::YangError> {
    /// let caps = vec![
    ///     "urn:ietf:params:netconf:capability:yang-library:1.0?revision=2016-06-21&module-set-id=m-042".to_owned(),
    /// ];
    /// let id = LibraryIdentifier::from_capabilities(&caps)?;
    /// assert_eq!(id.map(|i| i.identifier().to_owned()), Some("m-042".to_owned()));
    /// # Ok(()) }
    /// ```
    pub fn from_capabilities(
        capabilities: &[String],
    ) -> Result<Option<LibraryIdentifier>, YangError> {
        verify_capabilities(capabilities)?;
        if let Some(parameters) = parameters_capacity(capabilities, CAPABILITY_YL_11) {
            let revision = parameter_mandatory(&parameters, "revision", CAPABILITY_YL_11)?;
            let content_id = parameter_mandatory(&parameters, "content-id", CAPABILITY_YL_11)?;
            return Ok(Some(LibraryIdentifier::Rfc8525 {
                revision,
                content_id,
            }));
        }
        if let Some(parameters) = parameters_capacity(capabilities, CAPABILITY_YL_10) {
            let revision = parameter_mandatory(&parameters, "revision", CAPABILITY_YL_10)?;
            let module_set_id =
                parameter_mandatory(&parameters, "module-set-id", CAPABILITY_YL_10)?;
            return Ok(Some(LibraryIdentifier::Rfc7895 {
                revision,
                module_set_id,
            }));
        }
        Ok(None)
    }
}

/// Module text source: directory, cache `get-schema` of M6 (WP104), in-memory table...
///
/// `Ok(None)` means "module not found" (it is not a source error); `Err` is
/// reserved for failures (`Io`, `Syntax` for unreadable text).
///
/// ```
/// use nos_yang::library::SourceModules;
/// use nos_yang::context::FormatSource;
/// use nos_yang::errors::YangError;
///
/// struct Empty;
/// impl SourceModules for Empty {
///     fn module_text(&self, _name: &str, _revision: Option<&str>)
///         -> Result<Option<(String, FormatSource)>, YangError> { Ok(None) }
/// }
/// ```
pub trait SourceModules: Send + Sync {
    /// Text of module `name` at the requested revision (`None`: the
    /// most recent one the source knows) and its format.
    ///
    /// ```no_run
    /// # fn exemple(source: &dyn nos_yang::library::SourceModules) -> Result<(), nos_yang::errors::YangError> {
    /// let _t = source.module_text("ex-biblio", Some("2024-04-01"))?;
    /// # Ok(()) }
    /// ```
    fn module_text(
        &self,
        name: &str,
        revision: Option<&str>,
    ) -> Result<Option<(String, FormatSource)>, YangError>;
}

/// Module source that reads a directory (non-recursive).
///
/// # Search for `module_text(name, revision)`
///
/// 1. A `name` that is not a YANG identifier, or a `revision` that is not `AAAA-MM-JJ`,
///    gives `Ok(None)` without touching the disk (no directory traversal possible).
/// 2. `revision: Some(r)`: `name@r.yang`, then `name@r.yin`, then `name.yang`, then `name.yin`. A file without a
///    revision in its name is only accepted if its most recent
///    revision (read by a `parse_module` without compilation) is `r`.
/// 3. `revision: None`: among the `name@*.yang` / `name@*.yin`, the largest revision (lexicographic
///    order; YANG before YIN at equal revision); otherwise `name.yang`, then `name.yin`.
/// 4. A YIN text with `<!DOCTYPE`: `Err(Syntax)`. Nothing found: `Ok(None)`. Unreadable directory or unreadable file: `Err(Io { path })`.
///    Non-UTF-8 content: `Err(Syntax)`.
///
/// ```no_run
/// use std::path::PathBuf;
/// use nos_yang::library::{ModuleDirectory, SourceModules};
/// # fn main() -> Result<(), nos_yang::errors::YangError> {
/// let src = ModuleDirectory::new(PathBuf::from("/modeles"));
/// let _t = src.module_text("ex-biblio-v10", Some("2023-05-05"))?;
/// # Ok(()) }
/// ```
#[derive(Debug, Clone)]
pub struct ModuleDirectory {
    directory: PathBuf,
}

impl ModuleDirectory {
    /// Creates the source; reads nothing (errors come from the lookups).
    ///
    /// ```
    /// use std::path::PathBuf;
    /// use nos_yang::library::ModuleDirectory;
    /// let _r = ModuleDirectory::new(PathBuf::from("/modeles"));
    /// ```
    pub fn new(directory: PathBuf) -> ModuleDirectory {
        ModuleDirectory { directory }
    }
}

impl SourceModules for ModuleDirectory {
    fn module_text(
        &self,
        name: &str,
        revision: Option<&str>,
    ) -> Result<Option<(String, FormatSource)>, YangError> {
        if !identifier_valid(name) || revision.is_some_and(|r| !revision_valid(r)) {
            return Ok(None);
        }
        self.verify_directory()?;
        match revision {
            Some(r) => self.find_revision(name, r),
            None => self.find_last(name),
        }
    }
}

// Methods that touch the YANG library: placed here (and
// not in `context.rs`) so that WP110 and WP111 have disjoint `owns`.

impl ContextBuilder {
    /// Prepares a builder from a module set.
    ///
    /// 1. For **each entry** of the set, in order,
    ///    `source.module_text(name, revision)` is called **once**; `Ok(None)` gives `ModuleMissing { name, revision }`. An
    ///    error from the source is returned as is.
    /// 2. The `Implemented` entries are added as implemented modules, with
    ///    **exactly** their features (no others); the `ImportOnly` are made
    ///    available to the `import` without being implemented.
    /// 3. Dependency closure: for each `import` / `include` of the obtained texts that
    ///    the set does not provide (submodules, imports absent from the set),
    ///    the source is queried once per distinct (name, revision) pair,
    ///    recursively; a `import` without `revision-date` is satisfied by any already provided
    ///    revision of the same name (the most recent). Not found: `ModuleMissing`. These
    ///    extra modules are not implemented (submodules excepted, which follow
    ///    their module). **Exception**: a `import` (not a `include`) of an internal
    ///    libyang module (`INTERNAL_MODULES`: `ietf-yang-metadata`, `yang`, `ietf-inet-types`, `ietf-yang-types`, `ietf-datastores`, `ietf-yang-schema-mount`, `ietf-yang-structure-ext`) that
    ///    the set does not provide and that the source does not know (`Ok(None)`) is
    ///    not an error: libyang provides it itself. A text returned by the
    ///    source must carry the requested name and, if the `import` or the entry
    ///    gives a revision, that revision: otherwise `InvalidLibrary`.
    /// 4. Each deviation module cited by an entry must be a `Implemented` entry
    ///    of the set; otherwise `InvalidLibrary` naming the module and its deviation.
    ///
    /// No feature or deviation is guessed. Syntax or compilation errors
    /// of the texts are returned by `compile()` (see [`ContextBuilder`]). An entry `ImportOnly` that
    /// nobody imports (directly or through closure) is ignored with a
    /// `tracing` `warn` event: the context does not list it.
    ///
    /// # Network and `CacheSchemas::fill` (M6)
    ///
    /// The source is **synchronous** and `from_set` never accesses the network.
    /// Rule for M6: `CacheSchemas::fill` downloads the texts of the retained entries
    /// **then** the closure of their dependencies, reading each text with
    /// [`parse_module`] and downloading what its `import` / `include` designate outside the
    /// set; a text absent from the cache gives `Ok(None)` so `ModuleMissing` here.
    ///
    /// # When `set.fingerprint() == ctx.fingerprint()`
    ///
    /// The context compiled from `set` has the same fingerprint as `set` if and only
    /// if the set is **closed**: (1) each `import` / `include` of the modules is satisfied,
    /// with the revision the context will choose, by an entry of the set (modules
    /// obtained only through the source closure, outside the set, are added to the
    /// context and change the fingerprint); (2) the conformance of each entry is
    /// the final state: no entry `ImportOnly` that libyang must implement (target of `augment`
    /// or `deviation`, reference `leafref` / `when` / `must`); (3) every `ImportOnly` entry is imported;
    /// (4) the features and deviations of each entry are exactly those the context
    /// will read; (5) the internal libyang modules imported are in the set with
    /// their revision. Otherwise, the exact relation is `ctx.library()` = the **observed**
    /// set of the context (always true: `ctx.library().fingerprint() == ctx.fingerprint()`).
    ///
    /// ```no_run
    /// use std::path::PathBuf;
    /// use nos_yang::library::{ModuleSet, ModuleDirectory};
    /// use nos_yang::context::ContextBuilder;
    /// # fn main() -> Result<(), nos_yang::errors::YangError> {
    /// # let set = ModuleSet::default();
    /// let source = ModuleDirectory::new(PathBuf::from("/modeles"));
    /// let ctx = ContextBuilder::from_set(&set, &source)?.compile()?;
    /// assert_eq!(ctx.fingerprint(), set.fingerprint());
    /// # Ok(()) }
    /// ```
    pub fn from_set(
        set: &ModuleSet,
        source: &dyn SourceModules,
    ) -> Result<ContextBuilder, YangError> {
        verify_deviations(set)?;
        let mut supplied = read_set_entries(set, source)?;
        close_dependencies(&mut supplied, source)?;
        assemble_builder(supplied)
    }
}

impl YangContext {
    /// Module set described by this context,
    /// from [`YangContext::modules`]: one entry per listed module,
    /// `namespace: Some(..)`, active features, deviations,
    /// submodules, `locations` empty, `identifier_content() == Some(fingerprint en hexadécimal)` and `format_source() == Some(Rfc8525)`.
    ///
    /// ```no_run
    /// # fn exemple(ctx: &nos_yang::context::YangContext) {
    /// let set = ctx.library();
    /// assert_eq!(set.fingerprint(), ctx.fingerprint());
    /// # }
    /// ```
    pub fn library(&self) -> ModuleSet {
        let mut entries: Vec<ModuleEntry> = self
            .modules_ref()
            .iter()
            .map(|m| ModuleEntry {
                name: m.name.clone(),
                revision: m.revision.clone(),
                namespace: Some(m.namespace.clone()),
                conformance: if m.implemented {
                    Conformance::Implemented
                } else {
                    Conformance::ImportOnly
                },
                features: sorted_without_duplicate(m.active_features.clone()),
                deviations: sorted_without_duplicate(m.deviations.clone()),
                sub_modules: sorted_without_duplicate(m.sub_modules.clone()),
                locations: Vec::new(),
            })
            .collect();
        entries.sort_by(|a, b| (&a.name, &a.revision).cmp(&(&b.name, &b.revision)));
        ModuleSet {
            entries,
            identifier_content: Some(self.fingerprint().to_string()),
            format_source: Some(LibraryFormat::Rfc8525),
        }
    }

    /// `<yang-library>` document (RFC 8525) of the context, without XML declaration
    /// or whitespace between the elements, deterministic:
    ///
    /// ```text
    /// <yang-library xmlns="urn:ietf:params:xml:ns:yang:ietf-yang-library">
    ///   <module-set><name>nos</name>
    ///     <module><name/><revision/><namespace/><submodule><name/><revision/></submodule>*
    ///             <feature/>* <deviation/>*</module>*      (modules implémentés)
    ///     <import-only-module><name/><revision/><namespace/><submodule/>*</import-only-module>*
    ///                                                  (revision toujours présente, vide si absente)
    ///   </module-set>
    ///   <schema><name>nos</name><module-set>nos</module-set></schema>
    ///   <datastore><name xmlns:ds="urn:ietf:params:xml:ns:yang:ietf-datastores">ds:running</name>
    ///              <schema>nos</schema></datastore>
    ///   <content-id>empreinte en hexadécimal minuscule</content-id>
    /// </yang-library>
    /// ```
    ///
    /// Modules sorted by name then revision, features, deviations
    /// and submodules sorted; `revision` omitted if absent for a `module`;
    /// for a `import-only-module`, the absent revision is written as an **empty**
    /// `<revision/>` (RFC 8525 key); on re-reading, an empty `<revision/>` gives `None`;
    /// texts are escaped (`&`, `<`, `>`, `"`). A single
    /// datastore, `running`, is declared. Read back by [`ModuleSet::from_library_xml`] with `ietf-datastores:running`,
    /// it gives back a set equal to [`YangContext::library`].
    ///
    /// ```no_run
    /// # fn exemple(ctx: &nos_yang::contexte::ContexteYang) {
    /// let xml = ctx.bibliotheque_xml();
    /// assert!(xml.starts_with("<yang-library"));
    /// # }
    /// ```
    pub fn xml_library(&self) -> String {
        let set = self.library();
        let mut xml =
            format!("<yang-library xmlns=\"{LIBRARY_SPACE}\"><module-set><name>nos</name>");
        for conformance in [Conformance::Implemented, Conformance::ImportOnly] {
            for e in set.entries().iter().filter(|e| e.conformance == conformance) {
                write_module(&mut xml, e);
            }
        }
        xml.push_str(&format!(
            "</module-set><schema><name>nos</name><module-set>nos</module-set></schema>\
             <datastore><name xmlns:ds=\"{DATASTORES_SPACE}\">ds:running</name>\
             <schema>nos</schema></datastore><content-id>{}</content-id></yang-library>",
            escape(&self.fingerprint().to_string())
        ));
        xml
    }
}

// ---------------------------------------------------------------------------------------------
// Validation, normalization and merging of entries
// ---------------------------------------------------------------------------------------------

/// Sorts and removes duplicates.
fn sorted_without_duplicate<T: Ord>(mut values: Vec<T>) -> Vec<T> {
    values.sort();
    values.dedup();
    values
}

/// A YANG identifier of at most 255 bytes, otherwise `InvalidLibrary`.
fn validate_identifier(kind: &str, value: &str) -> Result<(), YangError> {
    if identifier_valid(value) {
        Ok(())
    } else {
        Err(invalid(format!(
            "{kind} « {} » : ce n'est pas un identifiant YANG valide",
            extracted(value)
        )))
    }
}

/// `Some("")` and `None` give `None`; otherwise the revision must be `AAAA-MM-JJ`.
fn normalize_revision(
    module: &str,
    revision: Option<String>,
) -> Result<Option<String>, YangError> {
    match revision {
        None => Ok(None),
        Some(r) if r.is_empty() => Ok(None),
        Some(r) if revision_valid(&r) => Ok(Some(r)),
        Some(r) => Err(invalid(format!(
            "module {module} : la révision « {} » n'est pas de la forme AAAA-MM-JJ",
            extracted(&r)
        ))),
    }
}

/// Validates an entry and sorts its lists.
fn normalize_entry(mut e: ModuleEntry) -> Result<ModuleEntry, YangError> {
    validate_identifier("nom de module", &e.name)?;
    e.revision = normalize_revision(&e.name, e.revision.take())?;
    if e.namespace
        .as_deref()
        .is_some_and(|ns| ns.trim().is_empty())
    {
        return Err(invalid(format!(
            "module {} : l'espace de noms (namespace) est vide",
            e.name
        )));
    }
    for f in &e.features {
        validate_identifier("fonctionnalité", f)?;
    }
    for d in &e.deviations {
        validate_identifier("module de déviation", d)?;
    }
    let mut sub_modules = Vec::with_capacity(e.sub_modules.len());
    for (name, revision) in std::mem::take(&mut e.sub_modules) {
        validate_identifier("sous-module", &name)?;
        let revision = normalize_revision(&name, revision)?;
        sub_modules.push((name, revision));
    }
    e.sub_modules = sorted_without_duplicate(sub_modules);
    e.features = sorted_without_duplicate(e.features);
    e.deviations = sorted_without_duplicate(e.deviations);
    e.locations = sorted_without_duplicate(e.locations);
    Ok(e)
}

/// Adds to `a` the content of `b`, two entries with the same (name, revision).
fn merge_two(a: &mut ModuleEntry, b: ModuleEntry) -> Result<(), YangError> {
    match (&a.namespace, &b.namespace) {
        (Some(x), Some(y)) if x != y => {
            return Err(invalid(format!(
                "module {} : deux espaces de noms (namespace) différents, {} et {}",
                a.name,
                extracted(x),
                extracted(y)
            )));
        }
        (None, Some(_)) => a.namespace = b.namespace,
        _ => {}
    }
    if b.conformance == Conformance::Implemented {
        a.conformance = Conformance::Implemented;
    }
    a.features =
        sorted_without_duplicate([&a.features[..], &b.features[..]].concat());
    a.deviations = sorted_without_duplicate([&a.deviations[..], &b.deviations[..]].concat());
    a.sub_modules = sorted_without_duplicate([&a.sub_modules[..], &b.sub_modules[..]].concat());
    a.locations = sorted_without_duplicate([&a.locations[..], &b.locations[..]].concat());
    Ok(())
}

/// Merges adjacent entries with the same (name, revision); `entries` is sorted.
fn merge_into(entries: Vec<ModuleEntry>) -> Result<Vec<ModuleEntry>, YangError> {
    let mut output: Vec<ModuleEntry> = Vec::with_capacity(entries.len());
    for e in entries {
        match output.last_mut() {
            Some(latest) if latest.name == e.name && latest.revision == e.revision => {
                merge_two(latest, e)?;
            }
            _ => output.push(e),
        }
    }
    Ok(output)
}

/// Invariants of a sorted set without duplicates: no feature or deviation
/// on an imported module, a single implemented revision per name.
fn verify_set(entries: &[ModuleEntry]) -> Result<(), YangError> {
    for e in entries {
        if e.conformance == Conformance::ImportOnly
            && !(e.features.is_empty() && e.deviations.is_empty())
        {
            return Err(invalid(format!(
                "module {} : un module importé seulement n'a ni fonctionnalité ni déviation (RFC 8525 §3)",
                e.name
            )));
        }
    }
    let mut start = 0;
    while start < entries.len() {
        let name = &entries[start].name;
        let end = entries[start..]
            .iter()
            .position(|e| e.name != *name)
            .map_or(entries.len(), |p| start + p);
        let mut revisions: Vec<String> = entries[start..end]
            .iter()
            .filter(|e| e.conformance == Conformance::Implemented)
            .map(|e| {
                e.revision
                    .clone()
                    .unwrap_or_else(|| "sans-revision".to_owned())
            })
            .collect();
        if revisions.len() > 1 {
            revisions.sort();
            return Err(YangError::RevisionConflict {
                name: name.clone(),
                revisions,
            });
        }
        start = end;
    }
    Ok(())
}

/// Normalizes, sorts and checks the entries. `merge` merges the entries
/// with the same (name, revision); otherwise a duplicate is an error.
fn build_entries(
    entries: Vec<ModuleEntry>,
    merge: bool,
) -> Result<Vec<ModuleEntry>, YangError> {
    if entries.len() > ENTRIES_MAX {
        return Err(invalid(format!(
            "plus de {ENTRIES_MAX} modules dans la YANG library"
        )));
    }
    let mut entries = entries
        .into_iter()
        .map(normalize_entry)
        .collect::<Result<Vec<_>, _>>()?;
    entries.sort_by(|a, b| (&a.name, &a.revision).cmp(&(&b.name, &b.revision)));
    let entries = if merge {
        merge_into(entries)?
    } else {
        if let Some(d) = entries
            .windows(2)
            .find(|p| p[0].name == p[1].name && p[0].revision == p[1].revision)
        {
            return Err(invalid(format!(
                "le module {} apparaît deux fois à la même révision",
                d[0].name
            )));
        }
        entries
    };
    verify_set(&entries)?;
    Ok(entries)
}

// ---------------------------------------------------------------------------------------------
// <hello> capabilities
// ---------------------------------------------------------------------------------------------

/// Parameters of a capability: pairs (key, raw value).
type Parameters<'a> = Vec<(&'a str, &'a str)>;

/// Limits on received capabilities.
fn verify_capabilities(capabilities: &[String]) -> Result<(), YangError> {
    if capabilities.len() > CAPABILITIES_MAX {
        return Err(invalid(format!(
            "plus de {CAPABILITIES_MAX} capacités dans le hello"
        )));
    }
    if let Some(c) = capabilities.iter().find(|c| c.len() > CAPABILITY_MAX) {
        return Err(invalid(format!(
            "capacité de plus de {CAPABILITY_MAX} octets : {}…",
            extracted(c)
        )));
    }
    Ok(())
}

/// Splits a capability into base (before `?`) and parameters
/// (separated by `&`, value after the first `=`). Nothing is decoded.
fn separate_capability(capability: &str) -> (&str, Parameters<'_>) {
    let (base, request) = capability.split_once('?').unwrap_or((capability, ""));
    let parameters = request
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| p.split_once('=').unwrap_or((p, "")))
        .collect();
    (base, parameters)
}

/// Raw value of a parameter; repeated, it is an error.
fn parameter_unique<'a>(
    parameters: &[(&'a str, &'a str)],
    key: &str,
) -> Result<Option<&'a str>, YangError> {
    let mut values = parameters
        .iter()
        .filter(|(k, _)| *k == key)
        .map(|(_, v)| *v);
    let first_one = values.next();
    if values.next().is_some() {
        return Err(invalid(format!(
            "le paramètre « {key} » est répété dans une même capacité"
        )));
    }
    Ok(first_one)
}

/// Hexadecimal digit.
fn hex_digit_value(byte: Option<&u8>) -> Option<u8> {
    let value = char::from(*byte?).to_digit(16)?;
    u8::try_from(value).ok()
}

/// Decodes `%XX` (UTF-8 bytes); `+` remains `+`.
fn decode_percentage(value: &str) -> Result<String, YangError> {
    let bytes = value.as_bytes();
    let mut output: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            match (
                hex_digit_value(bytes.get(i + 1)),
                hex_digit_value(bytes.get(i + 2)),
            ) {
                (Some(high), Some(low)) => output.push(high * 16 + low),
                _ => {
                    return Err(invalid(format!(
                        "pourcentage mal formé dans « {} »",
                        extracted(value)
                    )));
                }
            }
            i += 3;
        } else {
            output.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(output).map_err(|_| {
        invalid(format!(
            "« {} » décodé n'est pas de l'UTF-8",
            extracted(value)
        ))
    })
}

/// Decoded value of an optional parameter.
fn parameter_decode(parameters: &[(&str, &str)], key: &str) -> Result<Option<String>, YangError> {
    parameter_unique(parameters, key)?
        .map(decode_percentage)
        .transpose()
}

/// Comma-separated list (each element decoded, empty elements ignored).
fn parameter_list(parameters: &[(&str, &str)], key: &str) -> Result<Vec<String>, YangError> {
    match parameter_unique(parameters, key)? {
        None => Ok(Vec::new()),
        Some(value) => value
            .split(',')
            .filter(|v| !v.is_empty())
            .map(decode_percentage)
            .collect(),
    }
}

/// Non-empty mandatory parameter of capability `yang-library`.
fn parameter_mandatory(
    parameters: &[(&str, &str)],
    key: &str,
    capability: &str,
) -> Result<String, YangError> {
    match parameter_decode(parameters, key)? {
        Some(value) if !value.is_empty() => Ok(value),
        _ => Err(invalid(format!(
            "capacité {capability} : le paramètre obligatoire « {key} » est absent ou vide (RFC 7950 §5.6.4)"
        ))),
    }
}

/// Parameters of the first capability whose base is `base`.
fn parameters_capacity<'a>(capabilities: &'a [String], base: &str) -> Option<Parameters<'a>> {
    capabilities.iter().find_map(|c| {
        let (b, parameters) = separate_capability(c);
        (b == base).then_some(parameters)
    })
}

/// Module announced by a capability, `None` if it has no `module=` parameter.
fn capacity_entry(capability: &str) -> Result<Option<ModuleEntry>, YangError> {
    let (base, parameters) = separate_capability(capability);
    if !parameters.iter().any(|(k, _)| *k == "module") {
        return Ok(None);
    }
    let name = parameter_decode(&parameters, "module")?.unwrap_or_default();
    if name.is_empty() {
        return Err(invalid(format!(
            "capacité {} : le paramètre module est vide",
            extracted(capability)
        )));
    }
    if base.is_empty() {
        return Err(invalid(format!(
            "capacité {} : l'espace de noms (namespace) est vide",
            extracted(capability)
        )));
    }
    let mut entry = ModuleEntry::new_value(&name, None, Conformance::Implemented);
    entry.revision = parameter_decode(&parameters, "revision")?;
    entry.namespace = Some(base.to_owned());
    entry.features = parameter_list(&parameters, "features")?;
    entry.deviations = parameter_list(&parameters, "deviations")?;
    Ok(Some(entry))
}

// ---------------------------------------------------------------------------------------------
// XML reading of a YANG library
// ---------------------------------------------------------------------------------------------

/// Element of an XML document (arena: `parent` and `children` are indices).
struct Node {
    parent: Option<usize>,
    local: String,
    space: Option<String>,
    /// `xmlns` declarations of the element: (prefix, URI); empty prefix for `xmlns=`.
    declarations: Vec<(String, String)>,
    text: String,
    children: Vec<usize>,
}

/// XML document reduced to what reading a YANG library uses. The root is index 0.
struct Document {
    nodes: Vec<Node>,
}

impl Document {
    /// Reads a document: refuses `<!DOCTYPE`, expands only the five
    /// predefined entities and character references, checks the
    /// namespace prefixes, the depth and the element count.
    fn parse(text: &str) -> Result<Document, YangError> {
        use quick_xml::Reader;
        use quick_xml::events::Event;

        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        let mut reader = Reader::from_str(text);
        let mut document = Document { nodes: Vec::new() };
        let mut stack: Vec<usize> = Vec::new();
        let mut root_closed = false;
        loop {
            let event = reader
                .read_event()
                .map_err(|e| invalid(format!("XML mal formé : {e}")))?;
            match event {
                Event::Eof => break,
                Event::DocType(_) => {
                    return Err(invalid(
                        "déclaration <!DOCTYPE refusée (aucune entité n'est développée)",
                    ));
                }
                Event::Start(e) => {
                    let index = document.open(&e, &stack, root_closed)?;
                    stack.push(index);
                }
                Event::Empty(e) => {
                    document.open(&e, &stack, root_closed)?;
                    root_closed |= stack.is_empty();
                }
                Event::End(_) => {
                    stack.pop();
                    root_closed |= stack.is_empty();
                }
                Event::Text(t) => document.add_text(&stack, &t.xml10_content())?,
                Event::CData(c) => document.add_text(&stack, &c)?,
                Event::GeneralRef(r) => {
                    let character = match &*r {
                        "lt" => '<',
                        "gt" => '>',
                        "amp" => '&',
                        "quot" => '"',
                        "apos" => '\'',
                        other => match r.resolve_char_ref() {
                            Ok(Some(c)) => c,
                            _ => {
                                return Err(invalid(format!(
                                    "entité « {} » non définie",
                                    extracted(other)
                                )));
                            }
                        },
                    };
                    let mut buffer = [0u8; 4];
                    document.add_text(&stack, character.encode_utf8(&mut buffer))?;
                }
                _ => {}
            }
        }
        if !stack.is_empty() {
            return Err(invalid(
                "document XML tronqué : un élément n'est pas fermé",
            ));
        }
        if document.nodes.is_empty() {
            return Err(invalid("document XML vide : aucun élément"));
        }
        Ok(document)
    }

    /// Creates the element and attaches it to its parent.
    fn open(
        &mut self,
        e: &quick_xml::events::BytesStart<'_>,
        stack: &[usize],
        root_closed: bool,
    ) -> Result<usize, YangError> {
        if stack.is_empty() && root_closed {
            return Err(invalid("le document a plusieurs éléments racine"));
        }
        if stack.len() >= XML_MAX_DEPTH {
            return Err(invalid(format!(
                "imbrication de plus de {XML_MAX_DEPTH} niveaux"
            )));
        }
        if self.nodes.len() >= NODES_XML_MAX {
            return Err(invalid(format!(
                "plus de {NODES_XML_MAX} éléments dans le document"
            )));
        }
        let name: String = e.name().as_ref().to_owned();
        let mut declarations = Vec::new();
        for attribute in e.attributes() {
            let attribute = attribute.map_err(|x| invalid(format!("XML mal formé : {x}")))?;
            let key: &str = attribute.key.as_ref();
            let path_prefix = if key == "xmlns" {
                Some(String::new())
            } else {
                key.strip_prefix("xmlns:").map(str::to_owned)
            };
            if let Some(path_prefix) = path_prefix {
                let value = attribute
                    .normalized_value(quick_xml::XmlVersion::Implicit1_0)
                    .map_err(|x| invalid(format!("XML mal formé : {x}")))?;
                declarations.push((path_prefix, value.into_owned()));
            }
        }
        let (path_prefix, local) = name.split_once(':').unwrap_or(("", name.as_str()));
        let index = self.nodes.len();
        self.nodes.push(Node {
            parent: stack.last().copied(),
            local: local.to_owned(),
            space: None,
            declarations,
            text: String::new(),
            children: Vec::new(),
        });
        let space = match self.resolve(index, path_prefix) {
            Some(uri) if !uri.is_empty() => Some(uri.to_owned()),
            Some(_) => None,
            None if path_prefix.is_empty() => None,
            None => {
                return Err(invalid(format!(
                    "préfixe d'espace de noms (namespace) « {} » non déclaré",
                    extracted(path_prefix)
                )));
            }
        };
        self.nodes[index].space = space;
        if let Some(&parent) = stack.last() {
            self.nodes[parent].children.push(index);
        }
        Ok(index)
    }

    /// Adds text to the open element; outside the root, only whitespace is allowed.
    fn add_text(&mut self, stack: &[usize], text: &str) -> Result<(), YangError> {
        match stack.last() {
            Some(&index) => self.nodes[index].text.push_str(text),
            None if text.trim().is_empty() => {}
            None => return Err(invalid("du texte se trouve hors de l'élément racine")),
        }
        Ok(())
    }

    /// URI of the prefix (empty: default namespace) as seen from element `index`.
    fn resolve(&self, index: usize, path_prefix: &str) -> Option<&str> {
        let mut current = Some(index);
        while let Some(i) = current {
            let node = &self.nodes[i];
            if let Some((_, uri)) = node.declarations.iter().find(|(p, _)| p == path_prefix) {
                return Some(uri);
            }
            current = node.parent;
        }
        None
    }

    /// Children of `index` named `name` in the YANG
    /// library namespace, in document order.
    fn children<'a>(&'a self, index: usize, name: &'a str) -> impl Iterator<Item = usize> + 'a {
        self.nodes[index]
            .children
            .iter()
            .copied()
            .filter(move |&c| {
                let child = &self.nodes[c];
                child.local == name && child.space.as_deref() == Some(LIBRARY_SPACE)
            })
    }

    /// First child named `name`.
    fn first(&self, index: usize, name: &str) -> Option<usize> {
        self.children(index, name).next()
    }

    /// Text of the element, without whitespace on either side.
    fn text_of(&self, index: usize) -> &str {
        self.nodes[index].text.trim()
    }

    /// Text of the first child named `name`.
    fn value(&self, index: usize, name: &str) -> Option<&str> {
        self.first(index, name).map(|c| self.text_of(c))
    }

    /// Non-empty text of the first child named `name`.
    fn value_not_empty(&self, index: usize, name: &str) -> Option<&str> {
        self.value(index, name).filter(|v| !v.is_empty())
    }

    /// Non-empty texts of all children named `name`.
    fn values(&self, index: usize, name: &str) -> Vec<String> {
        self.children(index, name)
            .map(|c| self.text_of(c))
            .filter(|v| !v.is_empty())
            .map(str::to_owned)
            .collect()
    }

    /// Identity `module:name` of an identityref: the prefix is resolved by
    /// the `xmlns` in scope; the namespace of `ietf-datastores` gives the module
    /// `ietf-datastores`; an unknown prefix is taken as is as the module name.
    fn identity(&self, index: usize) -> (String, String) {
        let text = self.text_of(index);
        let (path_prefix, name) = text.split_once(':').unwrap_or(("", text));
        let module = match self.resolve(index, path_prefix) {
            Some(DATASTORES_SPACE) => "ietf-datastores".to_owned(),
            _ => path_prefix.to_owned(),
        };
        (module, name.to_owned())
    }

    /// The `yang-library` (RFC 8525) and `modules-state` (RFC 7895)
    /// elements of the document, whose root is `rpc-reply`
    /// (we read its child `data`), `data`, `yang-library` or `modules-state`.
    fn libraries(&self) -> Result<(Option<usize>, Option<usize>), YangError> {
        let root = &self.nodes[0];
        let candidates: Vec<usize> = match root.local.as_str() {
            "rpc-reply" => {
                let data = root
                    .children
                    .iter()
                    .copied()
                    .find(|&c| self.nodes[c].local == "data")
                    .ok_or_else(|| invalid("l'élément rpc-reply n'a pas d'enfant data"))?;
                self.nodes[data].children.clone()
            }
            "data" => root.children.clone(),
            "yang-library" | "modules-state" => vec![0],
            other => {
                return Err(invalid(format!(
                    "élément racine « {} » inattendu (rpc-reply, data, yang-library ou modules-state attendu)",
                    extracted(other)
                )));
            }
        };
        let mut rfc8525 = None;
        let mut rfc7895 = None;
        for index in candidates {
            let node = &self.nodes[index];
            let target = match node.local.as_str() {
                "yang-library" => &mut rfc8525,
                "modules-state" => &mut rfc7895,
                _ => continue,
            };
            if node.space.as_deref() != Some(LIBRARY_SPACE) {
                return Err(invalid(format!(
                    "l'élément {} n'est pas dans l'espace de noms (namespace) {LIBRARY_SPACE}",
                    node.local
                )));
            }
            target.get_or_insert(index);
        }
        Ok((rfc8525, rfc7895))
    }
}

/// Submodules of a module: (name, revision).
fn read_sub_modules(
    document: &Document,
    module: usize,
    module_name: &str,
) -> Result<Vec<(String, Option<String>)>, YangError> {
    document
        .children(module, "submodule")
        .map(|s| {
            let name = document.value_not_empty(s, "name").ok_or_else(|| {
                invalid(format!(
                    "élément « name » absent d'un sous-module du module {module_name}"
                ))
            })?;
            let revision = document.value_not_empty(s, "revision").map(str::to_owned);
            Ok((name.to_owned(), revision))
        })
        .collect()
}

/// Name and namespace of a module of the YANG library, both mandatory.
fn name_and_space(document: &Document, module: usize) -> Result<(&str, &str), YangError> {
    let name = document
        .value_not_empty(module, "name")
        .ok_or_else(|| invalid("élément « name » absent d'un module de la YANG library"))?;
    let space = document
        .value_not_empty(module, "namespace")
        .ok_or_else(|| {
            invalid(format!(
                "élément « namespace » absent pour le module {}",
                extracted(name)
            ))
        })?;
    Ok((name, space))
}

/// A `module` or `import-only-module` of RFC 8525.
fn read_module_rfc8525(
    document: &Document,
    module: usize,
    conformance: Conformance,
) -> Result<ModuleEntry, YangError> {
    let (name, space) = name_and_space(document, module)?;
    let mut entry = ModuleEntry::new_value(name, document.value(module, "revision"), conformance);
    entry.namespace = Some(space.to_owned());
    entry.sub_modules = read_sub_modules(document, module, name)?;
    entry.locations = document.values(module, "location");
    if conformance == Conformance::Implemented {
        entry.features = document.values(module, "feature");
        entry.deviations = document.values(module, "deviation");
    }
    Ok(entry)
}

/// A `module` of RFC 7895 (`modules-state`).
fn read_module_rfc7895(document: &Document, module: usize) -> Result<ModuleEntry, YangError> {
    let (name, space) = name_and_space(document, module)?;
    let conformance = match document.value_not_empty(module, "conformance-type") {
        Some("implement") => Conformance::Implemented,
        Some("import") => Conformance::ImportOnly,
        Some(other) => {
            return Err(invalid(format!(
                "conformance-type « {} » inconnu pour le module {name}",
                extracted(other)
            )));
        }
        None => {
            return Err(invalid(format!(
                "élément « conformance-type » absent pour le module {name}"
            )));
        }
    };
    let mut entry = ModuleEntry::new_value(name, document.value(module, "revision"), conformance);
    entry.namespace = Some(space.to_owned());
    entry.sub_modules = read_sub_modules(document, module, name)?;
    entry.locations = document.values(module, "schema");
    let features = document.values(module, "feature");
    let mut deviations = Vec::new();
    for d in document.children(module, "deviation") {
        let deviation = document.value_not_empty(d, "name").ok_or_else(|| {
            invalid(format!(
                "élément « name » absent d'une deviation du module {name}"
            ))
        })?;
        deviations.push(deviation.to_owned());
    }
    if conformance == Conformance::Implemented {
        entry.features = features;
        entry.deviations = deviations;
    } else if !(features.is_empty() && deviations.is_empty()) {
        tracing::warn!(
            module = %name,
            "module importé seulement : fonctionnalités et déviations annoncées ignorées"
        );
    }
    Ok(entry)
}

/// Reads `modules-state` (RFC 7895). The datastore plays no part.
fn read_rfc7895(document: &Document, state: usize) -> Result<ModuleSet, YangError> {
    let identifier = document
        .value_not_empty(state, "module-set-id")
        .ok_or_else(|| invalid("élément « module-set-id » absent de modules-state"))?
        .to_owned();
    let mut entries = Vec::new();
    for module in document.children(state, "module") {
        entries.push(read_module_rfc7895(document, module)?);
    }
    Ok(ModuleSet {
        entries: build_entries(entries, true)?,
        identifier_content: Some(identifier),
        format_source: Some(LibraryFormat::Rfc7895),
    })
}

/// Modules of a `module-set` of RFC 8525.
fn read_module_set(document: &Document, set: usize) -> Result<Vec<ModuleEntry>, YangError> {
    let mut entries = Vec::new();
    for module in document.children(set, "module") {
        entries.push(read_module_rfc8525(
            document,
            module,
            Conformance::Implemented,
        )?);
    }
    for module in document.children(set, "import-only-module") {
        entries.push(read_module_rfc8525(
            document,
            module,
            Conformance::ImportOnly,
        )?);
    }
    Ok(entries)
}

/// Reads `yang-library` (RFC 8525) for the given datastore:
/// lists `datastore`, then `schema`, then the union of its `module-set`.
fn read_rfc8525(
    document: &Document,
    library: usize,
    datastore: &str,
) -> Result<ModuleSet, YangError> {
    let target = datastore
        .split_once(':')
        .filter(|(m, n)| !m.is_empty() && !n.is_empty())
        .map(|(m, n)| (m.to_owned(), n.to_owned()))
        .ok_or_else(|| {
            invalid(format!(
                "datastore « {} » : la forme attendue est module:nom, par exemple ietf-datastores:running",
                extracted(datastore)
            ))
        })?;
    let declare = document
        .children(library, "datastore")
        .find(|&d| {
            document
                .first(d, "name")
                .is_some_and(|n| document.identity(n) == target)
        })
        .ok_or_else(|| {
            invalid(format!(
                "le datastore {} n'est pas déclaré dans la YANG library",
                extracted(datastore)
            ))
        })?;
    let schema_name = document.value_not_empty(declare, "schema").ok_or_else(|| {
        invalid(format!(
            "élément « schema » absent du datastore {}",
            extracted(datastore)
        ))
    })?;
    let schema = document
        .children(library, "schema")
        .find(|&s| document.value(s, "name") == Some(schema_name))
        .ok_or_else(|| {
            invalid(format!(
                "schéma « {} » inconnu (référencé par le datastore {})",
                extracted(schema_name),
                extracted(datastore)
            ))
        })?;
    let mut entries = Vec::new();
    for reference in document.children(schema, "module-set") {
        let set_name = document.text_of(reference);
        let set = document
            .children(library, "module-set")
            .find(|&m| document.value(m, "name") == Some(set_name))
            .ok_or_else(|| {
                invalid(format!(
                    "module-set « {} » inconnu (référencé par le schéma {})",
                    extracted(set_name),
                    extracted(schema_name)
                ))
            })?;
        entries.extend(read_module_set(document, set)?);
    }
    Ok(ModuleSet {
        entries: build_entries(entries, true)?,
        identifier_content: document
            .value_not_empty(library, "content-id")
            .map(str::to_owned),
        format_source: Some(LibraryFormat::Rfc8525),
    })
}

// ---------------------------------------------------------------------------------------------
// XML writing (RFC 8525)
// ---------------------------------------------------------------------------------------------

/// Escapes `&`, `<`, `>` and `"`.
fn escape(text: &str) -> String {
    let mut output = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => output.push_str("&amp;"),
            '<' => output.push_str("&lt;"),
            '>' => output.push_str("&gt;"),
            '"' => output.push_str("&quot;"),
            other => output.push(other),
        }
    }
    output
}

/// Writes a `module` or a `import-only-module`.
fn write_module(xml: &mut String, e: &ModuleEntry) {
    let implemented = e.conformance == Conformance::Implemented;
    let tag = if implemented {
        "module"
    } else {
        "import-only-module"
    };
    xml.push_str(&format!("<{tag}><name>{}</name>", escape(&e.name)));
    match (&e.revision, implemented) {
        (Some(r), _) => xml.push_str(&format!("<revision>{}</revision>", escape(r))),
        (None, false) => xml.push_str("<revision/>"),
        (None, true) => {}
    }
    xml.push_str(&format!(
        "<namespace>{}</namespace>",
        escape(e.namespace.as_deref().unwrap_or_default())
    ));
    for (name, revision) in &e.sub_modules {
        xml.push_str(&format!("<submodule><name>{}</name>", escape(name)));
        if let Some(r) = revision {
            xml.push_str(&format!("<revision>{}</revision>", escape(r)));
        }
        xml.push_str("</submodule>");
    }
    if implemented {
        for f in &e.features {
            xml.push_str(&format!("<feature>{}</feature>", escape(f)));
        }
        for d in &e.deviations {
            xml.push_str(&format!("<deviation>{}</deviation>", escape(d)));
        }
    }
    xml.push_str(&format!("</{tag}>"));
}

// ---------------------------------------------------------------------------------------------
// Module directory
// ---------------------------------------------------------------------------------------------

impl ModuleDirectory {
    /// The directory exists and is a directory.
    fn verify_directory(&self) -> Result<(), YangError> {
        let meta = std::fs::metadata(&self.directory).map_err(|e| YangError::Io {
            path: self.directory.clone(),
            message: e.to_string(),
        })?;
        if meta.is_dir() {
            Ok(())
        } else {
            Err(YangError::Io {
                path: self.directory.clone(),
                message: "ce n'est pas un répertoire".to_owned(),
            })
        }
    }

    /// Text of file `file` in the directory; `Ok(None)` if it does not exist. A
    /// YIN text is read once by the header parsing (refusal of `<!DOCTYPE`).
    fn read_file(
        &self,
        file: &str,
        module: &str,
        format: FormatSource,
    ) -> Result<Option<String>, YangError> {
        let path = self.directory.join(file);
        let io = |e: std::io::Error| YangError::Io {
            path: path.clone(),
            message: e.to_string(),
        };
        let syntax = |message: String| YangError::Syntax {
            module: module.to_owned(),
            line: None,
            message,
        };
        let meta = match std::fs::metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(io(e)),
        };
        if usize::try_from(meta.len()).map_or(true, |n| n > MODULE_SIZE_MAX) {
            return Err(syntax(format!(
                "le fichier dépasse la taille maximale de {MODULE_SIZE_MAX} octets"
            )));
        }
        let bytes = match std::fs::read(&path) {
            Ok(o) => o,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(io(e)),
        };
        let text = String::from_utf8(bytes)
            .map_err(|_| syntax("le contenu du fichier n'est pas de l'UTF-8".to_owned()))?;
        if format == FormatSource::Yin {
            parse_module(&text, format)?;
        }
        Ok(Some(text))
    }

    /// `name@r.yang`, `name@r.yin`, then `name.yang` and `name.yin` if their
    /// most recent revision is `r`.
    fn find_revision(
        &self,
        name: &str,
        revision: &str,
    ) -> Result<Option<(String, FormatSource)>, YangError> {
        const FORMATS: [(&str, FormatSource); 2] =
            [("yang", FormatSource::Yang), ("yin", FormatSource::Yin)];
        for (extension, format) in FORMATS {
            if let Some(t) =
                self.read_file(&format!("{name}@{revision}.{extension}"), name, format)?
            {
                return Ok(Some((t, format)));
            }
        }
        for (extension, format) in FORMATS {
            if let Some(t) = self.read_file(&format!("{name}.{extension}"), name, format)?
                && parse_module(&t, format)?.revision.as_deref() == Some(revision)
            {
                return Ok(Some((t, format)));
            }
        }
        Ok(None)
    }

    /// The largest revision among the `name@*.yang` and `name@*.yin` (YANG before
    /// YIN at equal revision), otherwise `name.yang`, then `name.yin`.
    fn find_last(&self, name: &str) -> Result<Option<(String, FormatSource)>, YangError> {
        let io = |e: std::io::Error| YangError::Io {
            path: self.directory.clone(),
            message: e.to_string(),
        };
        let path_prefix = format!("{name}@");
        // (revision, file, format)
        let mut candidates: Vec<(String, String, FormatSource)> = Vec::new();
        for entry in std::fs::read_dir(&self.directory).map_err(io)? {
            let entry = entry.map_err(io)?;
            let Some(file) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let Some(remains) = file.strip_prefix(&path_prefix) else {
                continue;
            };
            let (revision, format) = if let Some(r) = remains.strip_suffix(".yang") {
                (r, FormatSource::Yang)
            } else if let Some(r) = remains.strip_suffix(".yin") {
                (r, FormatSource::Yin)
            } else {
                continue;
            };
            if revision_valid(revision) {
                candidates.push((revision.to_owned(), file.clone(), format));
            }
        }
        // Descending revision; at equal revision, YANG before YIN.
        candidates.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then((a.2 == FormatSource::Yin).cmp(&(b.2 == FormatSource::Yin)))
        });
        for (_, file, format) in candidates {
            if let Some(t) = self.read_file(&file, name, format)? {
                return Ok(Some((t, format)));
            }
        }
        for (extension, format) in [("yang", FormatSource::Yang), ("yin", FormatSource::Yin)] {
            if let Some(t) = self.read_file(&format!("{name}.{extension}"), name, format)? {
                return Ok(Some((t, format)));
            }
        }
        Ok(None)
    }
}

// ---------------------------------------------------------------------------------------------
// Building a context from a set
// ---------------------------------------------------------------------------------------------

/// A module text made available to the builder.
struct Provided {
    name: String,
    revision: Option<String>,
    text: String,
    format: FormatSource,
    dependencies: Vec<ModuleDependency>,
    /// Submodules announced by the set entry the text comes from.
    sub_modules: Vec<(String, Option<String>)>,
    /// Features to enable (entry `Implemented` of the set).
    features: Vec<String>,
    /// Comes from an entry of the set (and not from the dependency closure).
    set: bool,
    implemented: bool,
    /// Reached from an implemented module.
    used: bool,
    processed: bool,
}

/// Each module cited in a deviation is a `Implemented` entry of the set.
fn verify_deviations(set: &ModuleSet) -> Result<(), YangError> {
    for e in set.entries() {
        for d in &e.deviations {
            let present = set
                .entries()
                .iter()
                .any(|a| a.name == *d && a.conformance == Conformance::Implemented);
            if !present {
                return Err(invalid(format!(
                    "le module {} cite la déviation {d}, qui n'est pas un module implémenté du jeu",
                    e.name
                )));
            }
        }
    }
    Ok(())
}

/// One request to the source per set entry.
fn read_set_entries(
    set: &ModuleSet,
    source: &dyn SourceModules,
) -> Result<Vec<Provided>, YangError> {
    let mut supplied = Vec::with_capacity(set.entries().len());
    for e in set.entries() {
        let (text, format) = source
            .module_text(&e.name, e.revision.as_deref())?
            .ok_or_else(|| YangError::ModuleMissing {
                name: e.name.clone(),
                revision: e.revision.clone(),
            })?;
        let analysis = parse_module(&text, format)?;
        if analysis.name != e.name {
            return Err(invalid(format!(
                "la source a rendu le texte du module {} à la place de {}",
                analysis.name, e.name
            )));
        }
        if e.revision.is_some() && analysis.revision != e.revision {
            return Err(invalid(format!(
                "la source a rendu le module {} à une autre révision que {}",
                e.name,
                e.revision.as_deref().unwrap_or_default()
            )));
        }
        let implemented = e.conformance == Conformance::Implemented;
        supplied.push(Provided {
            name: e.name.clone(),
            revision: e.revision.clone(),
            text,
            format,
            dependencies: analysis.dependencies,
            sub_modules: e.sub_modules.clone(),
            features: e.features.clone(),
            set: true,
            implemented,
            used: implemented,
            processed: false,
        });
    }
    Ok(supplied)
}

/// Text already provided for (name, revision). Without
/// revision: the implemented module, otherwise the most recent.
fn find_provided(supplied: &[Provided], name: &str, revision: Option<&str>) -> Option<usize> {
    match revision {
        Some(r) => supplied
            .iter()
            .position(|f| f.name == name && f.revision.as_deref() == Some(r)),
        None => supplied
            .iter()
            .enumerate()
            .filter(|(_, f)| f.name == name)
            .max_by_key(|(_, f)| (f.implemented, f.revision.clone()))
            .map(|(i, _)| i),
    }
}

/// Adds the modules that `import` / `include` designate outside the set, querying the
/// source once per (name, revision) pair, and marks the reached entries.
fn close_dependencies(
    supplied: &mut Vec<Provided>,
    source: &dyn SourceModules,
) -> Result<(), YangError> {
    let mut requests: HashSet<(String, Option<String>)> = HashSet::new();
    let mut file: VecDeque<usize> = (0..supplied.len())
        .filter(|&i| supplied[i].implemented)
        .collect();
    while let Some(i) = file.pop_front() {
        if supplied[i].processed {
            continue;
        }
        supplied[i].processed = true;
        let dependencies = supplied[i].dependencies.clone();
        let sub_modules = supplied[i].sub_modules.clone();
        for dependency in dependencies {
            let revision = match (&dependency.revision, dependency.kind) {
                (None, DependencyKind::Inclusion) => sub_modules
                    .iter()
                    .find(|(n, _)| *n == dependency.name)
                    .and_then(|(_, r)| r.clone()),
                (r, _) => r.clone(),
            };
            let found = match find_provided(supplied, &dependency.name, revision.as_deref()) {
                Some(j) => Some(j),
                None if requests.insert((dependency.name.clone(), revision.clone())) => {
                    request_dependency(supplied, source, &dependency, revision, &sub_modules)?
                }
                None => None,
            };
            if let Some(j) = found {
                supplied[j].used = true;
                file.push_back(j);
            }
        }
    }
    Ok(())
}

/// Queries the source for a dependency absent from the set and adds its text.
fn request_dependency(
    supplied: &mut Vec<Provided>,
    source: &dyn SourceModules,
    dependency: &ModuleDependency,
    revision: Option<String>,
    sub_modules: &[(String, Option<String>)],
) -> Result<Option<usize>, YangError> {
    let Some((text, format)) = source.module_text(&dependency.name, revision.as_deref())? else {
        if dependency.kind == DependencyKind::Import
            && INTERNAL_MODULES.contains(&dependency.name.as_str())
        {
            return Ok(None);
        }
        return Err(YangError::ModuleMissing {
            name: dependency.name.clone(),
            revision,
        });
    };
    let analysis = parse_module(&text, format)?;
    if analysis.name != dependency.name {
        return Err(invalid(format!(
            "la source a rendu le texte du module {} à la place de {}",
            analysis.name, dependency.name
        )));
    }
    if revision.is_some() && analysis.revision != revision {
        return Err(invalid(format!(
            "la source a rendu le module {} à une autre révision que {}",
            dependency.name,
            revision.as_deref().unwrap_or_default()
        )));
    }
    if let Some(existing) = find_provided(supplied, &analysis.name, analysis.revision.as_deref()) {
        return Ok(Some(existing));
    }
    supplied.push(Provided {
        name: analysis.name,
        revision: analysis.revision,
        text,
        format,
        dependencies: analysis.dependencies,
        sub_modules: sub_modules.to_vec(),
        features: Vec::new(),
        set: false,
        implemented: false,
        used: true,
        processed: false,
    });
    Ok(Some(supplied.len() - 1))
}

/// Fills the builder: implemented modules (with exactly
/// their features), modules made available to the `import`.
fn assemble_builder(supplied: Vec<Provided>) -> Result<ContextBuilder, YangError> {
    let mut builder = ContextBuilder::new();
    for f in supplied {
        if f.set && !f.used {
            tracing::warn!(
                module = %f.name,
                "module importé seulement que personne n'importe : ignoré"
            );
            continue;
        }
        if f.implemented {
            builder = builder.add_module_text(&f.text, f.format)?;
            if !f.features.is_empty() {
                let names: Vec<&str> = f.features.iter().map(String::as_str).collect();
                builder = builder.activate_features(&f.name, &names);
            }
        } else {
            builder = builder.add_import_text(&f.text, f.format)?;
        }
    }
    Ok(builder)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn module(name: &str, revision: Option<&str>, conformance: Conformance) -> ModuleEntry {
        ModuleEntry::new_value(name, revision, conformance)
    }

    // exigence: RFC6020-5.6.4-MUST-1
    #[test]
    fn separate_capability_split_base_and_parameters() {
        let (base, params) = separate_capability("urn:x?module=a&&revision=&features");
        assert_eq!(base, "urn:x");
        assert_eq!(
            params,
            vec![("module", "a"), ("revision", ""), ("features", "")]
        );
        let (base, params) = separate_capability("urn:sans-requete");
        assert_eq!(base, "urn:sans-requete");
        assert!(params.is_empty());
    }

    // exigence: RFC6020-5.6.4-MUST-1
    #[test]
    fn percentage_decode_and_more_literal() {
        assert_eq!(decode_percentage("a%2Bb+c").unwrap(), "a+b+c");
        assert_eq!(decode_percentage("%C3%A9").unwrap(), "é");
        assert_eq!(decode_percentage("").unwrap(), "");
        for bad in ["%", "%a", "%zz", "a%2", "%FF"] {
            assert!(
                matches!(
                    decode_percentage(bad),
                    Err(YangError::InvalidLibrary { .. })
                ),
                "{bad}"
            );
        }
    }

    // exigence: RFC6020-5.6.4-MUST-1
    #[test]
    fn parameter_repeated_refused_unknown_ignored() {
        let params = vec![("module", "a"), ("module", "b"), ("x", "1"), ("x", "2")];
        assert!(parameter_unique(&params, "module").is_err());
        assert_eq!(parameter_unique(&params, "absent").unwrap(), None);
        let e = capacity_entry("urn:x?module=a&x=1&x=2").unwrap();
        assert_eq!(e.map(|e| e.name), Some("a".to_owned()));
    }

    // exigence: RFC6020-5.6.4-MUST-1
    #[test]
    fn empty_list_commas_and_separator_not_decoded() {
        let params = vec![("features", "a,,b%2Dc,"), ("deviations", "")];
        assert_eq!(
            parameter_list(&params, "features").unwrap(),
            vec!["a".to_owned(), "b-c".to_owned()]
        );
        assert!(parameter_list(&params, "deviations").unwrap().is_empty());
        assert!(parameter_list(&params, "absent").unwrap().is_empty());
        let (_, p) = separate_capability("urn:x?module=a%26b");
        assert_eq!(p, vec![("module", "a%26b")]);
        assert_eq!(decode_percentage("a%26b").unwrap(), "a&b");
    }

    // exigence: RFC7950-5.6.4-MUST-3
    #[test]
    fn capabilities_limits() {
        let too_much = vec!["x".to_owned(); CAPABILITIES_MAX + 1];
        assert!(verify_capabilities(&too_much).is_err());
        assert!(verify_capabilities(&[format!("u:{}", "a".repeat(CAPABILITY_MAX))]).is_err());
        assert!(verify_capabilities(&[format!("u:{}", "a".repeat(CAPABILITY_MAX - 2))]).is_ok());
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn merge_gathers_and_sorts() {
        let a = module("m", Some("2024-01-01"), Conformance::ImportOnly);
        let mut b = module("m", Some("2024-01-01"), Conformance::Implemented);
        b.namespace = Some("urn:m".to_owned());
        b.features = vec!["z".to_owned(), "a".to_owned()];
        let v = build_entries(vec![b, a], true).unwrap();
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].conformance, Conformance::Implemented);
        assert_eq!(v[0].namespace.as_deref(), Some("urn:m"));
        assert_eq!(v[0].features, vec!["a".to_owned(), "z".to_owned()]);
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn merge_rejects_two_namespaces() {
        let mut a = module("m", None, Conformance::Implemented);
        a.namespace = Some("urn:a".to_owned());
        let mut b = module("m", None, Conformance::Implemented);
        b.namespace = Some("urn:b".to_owned());
        match build_entries(vec![a, b], true) {
            Err(YangError::InvalidLibrary { reason }) => {
                assert!(reason.contains("namespace"), "{reason}");
            }
            other => panic!("{other:?}"),
        }
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn revision_absent_sorted_before_others() {
        let v = build_entries(
            vec![
                module("m", Some("2024-01-01"), Conformance::ImportOnly),
                module("m", None, Conformance::ImportOnly),
                module("a", Some("2025-01-01"), Conformance::ImportOnly),
            ],
            false,
        )
        .unwrap();
        let order: Vec<(&str, Option<&str>)> = v
            .iter()
            .map(|e| (e.name.as_str(), e.revision.as_deref()))
            .collect();
        assert_eq!(
            order,
            vec![
                ("a", Some("2025-01-01")),
                ("m", None),
                ("m", Some("2024-01-01"))
            ]
        );
    }

    // exigence: RFC7950-5.6.5-MUST-1
    #[test]
    fn conflict_without_revision_is_named() {
        let e = build_entries(
            vec![
                module("m", None, Conformance::Implemented),
                module("m", Some("2024-01-01"), Conformance::Implemented),
            ],
            false,
        )
        .unwrap_err();
        assert_eq!(
            e,
            YangError::RevisionConflict {
                name: "m".to_owned(),
                revisions: vec!["2024-01-01".to_owned(), "sans-revision".to_owned()],
            }
        );
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn detection_of_root() {
        let yl = "xmlns=\"urn:ietf:params:xml:ns:yang:ietf-yang-library\"";
        let ok = format!("<modules-state {yl}><module-set-id>x</module-set-id></modules-state>");
        let d = Document::parse(&ok).unwrap();
        assert_eq!(d.libraries().unwrap(), (None, Some(0)));
        let data = format!("<data><yang-library {yl}/><autre/></data>");
        let d = Document::parse(&data).unwrap();
        assert_eq!(d.libraries().unwrap(), (Some(1), None));
        let reply = format!("<rpc-reply><ok/><data><x/><yang-library {yl}/></data></rpc-reply>");
        let d = Document::parse(&reply).unwrap();
        assert!(matches!(d.libraries().unwrap(), (Some(_), None)));
        let without_data = Document::parse("<rpc-reply><ok/></rpc-reply>").unwrap();
        assert!(without_data.libraries().is_err());
        let other = Document::parse("<autre/>").unwrap();
        assert!(other.libraries().is_err());
        let empty = Document::parse("<data><x/></data>").unwrap();
        assert_eq!(empty.libraries().unwrap(), (None, None));
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn xml_entities_and_prefixes() {
        let d =
            Document::parse("<r xmlns:p=\"urn:p\"><p:a>x&amp;y&#65;<![CDATA[<z>]]></p:a></r>")
                .unwrap();
        assert_eq!(d.nodes[1].text, "x&yA<z>");
        assert_eq!(d.nodes[1].space.as_deref(), Some("urn:p"));
        for bad in [
            "<r><p:a/></r>",
            "<r>&inconnue;</r>",
            "<r/><s/>",
            "texte<r/>",
            "<r><a></r>",
            "",
        ] {
            assert!(
                matches!(
                    Document::parse(bad),
                    Err(YangError::InvalidLibrary { .. })
                ),
                "{bad}"
            );
        }
        let deep = "<a>".repeat(XML_MAX_DEPTH + 1);
        assert!(Document::parse(&deep).is_err());
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn identity_of_datastore() {
        let d = Document::parse(
            "<r xmlns:ds=\"urn:ietf:params:xml:ns:yang:ietf-datastores\"><a>ds:running</a><b>ietf-datastores:running</b><c>x</c></r>",
        )
        .unwrap();
        let expected = ("ietf-datastores".to_owned(), "running".to_owned());
        assert_eq!(d.identity(1), expected);
        assert_eq!(d.identity(2), expected);
        assert_eq!(d.identity(3), (String::new(), "x".to_owned()));
    }

    // exigence: RFC8525-3-MUST-1
    #[test]
    fn xml_escaping() {
        assert_eq!(escape("a&b<c>\"d"), "a&amp;b&lt;c&gt;&quot;d");
        let mut e = module("m", None, Conformance::ImportOnly);
        e.namespace = Some("urn:a&b".to_owned());
        let mut xml = String::new();
        write_module(&mut xml, &e);
        assert_eq!(
            xml,
            "<import-only-module><name>m</name><revision/><namespace>urn:a&amp;b</namespace></import-only-module>"
        );
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn find_provided_prefers_implemented() {
        let f = |name: &str, rev: Option<&str>, implemented: bool| Provided {
            name: name.to_owned(),
            revision: rev.map(str::to_owned),
            text: String::new(),
            format: FormatSource::Yang,
            dependencies: Vec::new(),
            sub_modules: Vec::new(),
            features: Vec::new(),
            set: true,
            implemented,
            used: false,
            processed: false,
        };
        let v = vec![
            f("m", Some("2024-01-01"), true),
            f("m", Some("2025-01-01"), false),
            f("n", None, false),
        ];
        assert_eq!(find_provided(&v, "m", None), Some(0));
        assert_eq!(find_provided(&v, "m", Some("2025-01-01")), Some(1));
        assert_eq!(find_provided(&v, "m", Some("2000-01-01")), None);
        assert_eq!(find_provided(&v, "n", None), Some(2));
        assert_eq!(find_provided(&v, "z", None), None);
    }
    /// In-memory source: one text per name (the requested revision is ignored), calls recorded.
    struct Memory {
        texts: Vec<(&'static str, &'static str)>,
        calls: std::sync::Mutex<Vec<(String, Option<String>)>>,
    }

    impl Memory {
        fn new_value(texts: Vec<(&'static str, &'static str)>) -> Memory {
            Memory {
                texts,
                calls: std::sync::Mutex::new(Vec::new()),
            }
        }

        fn calls(&self) -> Vec<(String, Option<String>)> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl SourceModules for Memory {
        fn module_text(
            &self,
            name: &str,
            revision: Option<&str>,
        ) -> Result<Option<(String, FormatSource)>, YangError> {
            self.calls
                .lock()
                .unwrap()
                .push((name.to_owned(), revision.map(str::to_owned)));
            Ok(self
                .texts
                .iter()
                .find(|(n, _)| *n == name)
                .map(|(_, t)| ((*t).to_owned(), FormatSource::Yang)))
        }
    }

    const MOD_A: &str = "module a { namespace \"urn:a\"; prefix a; revision 2024-01-01;         import b { prefix b; } import c { prefix c; revision-date 2023-01-01; } }";
    const MOD_B: &str =
        "module b { namespace \"urn:b\"; prefix b; include bsub; revision 2023-06-06; }";
    const MOD_BSUB: &str = "submodule bsub { belongs-to b { prefix b; } revision 2023-06-06; }";
    const MOD_C: &str = "module c { namespace \"urn:c\"; prefix c; revision 2023-01-01; }";

    fn set_a() -> ModuleSet {
        ModuleSet::from_entries(vec![module(
            "a",
            Some("2024-01-01"),
            Conformance::Implemented,
        )])
        .unwrap()
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn from_set_closes_dependencies_once_each() {
        let source = Memory::new_value(vec![
            ("a", MOD_A),
            ("b", MOD_B),
            ("bsub", MOD_BSUB),
            ("c", MOD_C),
        ]);
        let builder = ContextBuilder::from_set(&set_a(), &source).unwrap();
        let mut requests = source.calls();
        requests.sort();
        assert_eq!(
            requests,
            vec![
                ("a".to_owned(), Some("2024-01-01".to_owned())),
                ("b".to_owned(), None),
                ("bsub".to_owned(), None),
                ("c".to_owned(), Some("2023-01-01".to_owned())),
            ]
        );
        let mut names: Vec<&str> = builder
            .texts()
            .iter()
            .map(|t| t.name.as_str())
            .collect();
        names.sort_unstable();
        assert_eq!(names, vec!["a", "b", "bsub", "c"]);
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn from_set_import_missing_outside_set() {
        let source = Memory::new_value(vec![("a", MOD_A), ("c", MOD_C)]);
        let e = ContextBuilder::from_set(&set_a(), &source).unwrap_err();
        assert_eq!(
            e,
            YangError::ModuleMissing {
                name: "b".to_owned(),
                revision: None,
            }
        );
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn from_set_fallback_to_internal_module() {
        let text = "module a { namespace \"urn:a\"; prefix a; revision 2024-01-01;             import ietf-inet-types { prefix inet; } }";
        let source = Memory::new_value(vec![("a", text)]);
        let builder = ContextBuilder::from_set(&set_a(), &source).unwrap();
        assert!(
            source
                .calls()
                .contains(&("ietf-inet-types".to_owned(), None)),
            "la source est interrogée avant le repli"
        );
        assert_eq!(builder.texts().len(), 1);
        // A `include` of an internal name is not entitled to fallback.
        let text = "module a { namespace \"urn:a\"; prefix a; revision 2024-01-01;             include yang; }";
        let source = Memory::new_value(vec![("a", text)]);
        let e = ContextBuilder::from_set(&set_a(), &source).unwrap_err();
        assert!(matches!(e, YangError::ModuleMissing { .. }), "{e:?}");
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn from_set_refuses_other_name_or_revision() {
        let other_name = Memory::new_value(vec![("a", MOD_C)]);
        let e = ContextBuilder::from_set(&set_a(), &other_name).unwrap_err();
        assert!(
            matches!(&e, YangError::InvalidLibrary { reason } if reason.contains('c')),
            "{e:?}"
        );
        let text = "module a { namespace \"urn:a\"; prefix a; revision 2024-02-02; }";
        let other_revision = Memory::new_value(vec![("a", text)]);
        let e = ContextBuilder::from_set(&set_a(), &other_revision).unwrap_err();
        assert!(
            matches!(&e, YangError::InvalidLibrary { reason } if reason.contains("2024-01-01")),
            "{e:?}"
        );
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn from_set_refuses_dependency_wrong_revision_or_name() {
        let c_recent = "module c { namespace \"urn:c\"; prefix c; revision 2024-05-05; }";
        let source = Memory::new_value(vec![
            ("a", MOD_A),
            ("b", MOD_B),
            ("bsub", MOD_BSUB),
            ("c", c_recent),
        ]);
        let e = ContextBuilder::from_set(&set_a(), &source).unwrap_err();
        assert!(
            matches!(&e, YangError::InvalidLibrary { reason } if reason.contains("2023-01-01")),
            "{e:?}"
        );
        let source = Memory::new_value(vec![("a", MOD_A), ("b", MOD_C), ("c", MOD_C)]);
        let e = ContextBuilder::from_set(&set_a(), &source).unwrap_err();
        assert!(
            matches!(e, YangError::InvalidLibrary { .. }),
            "{e:?}"
        );
    }
}
