//! Typed errors of `nos-yang` (final for J1).
//!
//! All fallible functions of module M1 return a [`YangError`]. The messages say
//! which module, which path and why (brief, "Rust"). A libyang error
//! is never converted into `panic!`: it becomes one of the variants below.
//!
//! The variants carry public fields so that callers (and tests) can compare them exactly; the
//! enumeration is deliberately not `#[non_exhaustive]`: any variant added later (WP301) is a contract change
//! reviewed by a human.
//!
//! ```
//! use nos_yang::errors::YangError;
//!
//! let e = YangError::ModuleMissing {
//!     name: "ex-types".to_owned(),
//!     revision: Some("2024-01-10".to_owned()),
//! };
//! assert_eq!(e.to_string(), "module YANG introuvable : ex-types@2024-01-10");
//! ```

use std::path::PathBuf;

use thiserror::Error;

/// Written `@revision` when a revision is known, nothing otherwise (message formatting helper).
fn revision_suffix(revision: &Option<String>) -> String {
    match revision {
        Some(r) => format!("@{r}"),
        None => String::new(),
    }
}

/// Written ` (line N)` when the line is known, nothing otherwise.
fn line_suffix(line: &Option<u32>) -> String {
    match line {
        Some(n) => format!(" (ligne {n})"),
        None => String::new(),
    }
}

/// Written ` at path X` when a path is known, nothing otherwise.
fn path_suffix(path: &Option<String>) -> String {
    match path {
        Some(c) => format!(" au chemin {c}"),
        None => String::new(),
    }
}

/// Error from module M1 (`nos-yang`).
///
/// Each variant says **which module**, **which path** and **why**. `Clone`, `PartialEq` and
/// `Eq` let tests compare exact values.
///
/// # Where an error is rendered
///
/// When building a context, an error caused by a module (syntax, missing import,
/// compilation, conflicting revision, unknown feature) is rendered **either** by the
/// method that introduces the module (`ajouter_*`, `load_module`), **or** by `compile()`. The variant
/// and its fields do not depend on where it is raised. See the documentation of
/// [`crate::context::ContextBuilder`].
///
/// ```
/// use nos_yang::errors::YangError;
///
/// let e = YangError::UnknownFeature {
///     module: "ex-option".to_owned(),
///     name: "inexistante".to_owned(),
/// };
/// assert!(e.to_string().contains("ex-option"));
/// assert!(e.to_string().contains("inexistante"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum YangError {
    /// A module (or submodule) that is requested, imported or included does not exist in the
    /// available sources. A revision explicitly requested (`revision-date` of a `import`, or
    /// `load_module(name, Some(rev))`) that does not exist is also an error of this kind
    /// (RFC 7950 §5.1, §7.1.5): the context never falls back to another revision.
    #[error("module YANG introuvable : {name}{}", revision_suffix(.revision))]
    ModuleMissing {
        /// Name of the module or submodule.
        name: String,
        /// Requested revision (`AAAA-MM-JJ`), or `None` if none was requested.
        revision: Option<String>,
    },

    /// The text of a module is not syntactically valid YANG (or YIN).
    #[error("erreur de syntaxe dans le module {module}{} : {message}", line_suffix(.line))]
    Syntax {
        /// Name of the faulty module; if the name could not be read, the file name without extension,
        /// or `"<text>"` for text provided directly.
        module: String,
        /// Line number (starting at 1) when libyang reports it.
        line: Option<u32>,
        /// Explanation, never empty.
        message: String,
    },

    /// The module is syntactically correct but does not compile (missing target of `augment` or
    /// `deviation`, invalid type, unresolved reference...).
    #[error("erreur de compilation du module {module}{} : {message}", path_suffix(.path))]
    Compilation {
        /// Name of the faulty module.
        module: String,
        /// Schema path of the node in question, when libyang provides it.
        path: Option<String>,
        /// Explanation, never empty.
        message: String,
    },

    /// Two revisions of the same module are requested as **implemented** modules
    /// (RFC 7950 §5.6.5: a server implements only one).
    #[error("plusieurs révisions implémentées du module {name} : {}", .revisions.join(", "))]
    RevisionConflict {
        /// Name of the module.
        name: String,
        /// The conflicting revisions, sorted in ascending lexicographic order.
        /// A module without a `revision` statement is represented by the string `"without-revision"`.
        revisions: Vec<String>,
    },

    /// A feature to enable is not defined by the module (RFC 7950 §7.20.1).
    #[error("fonctionnalité inconnue {name} dans le module {module}")]
    UnknownFeature {
        /// Name of the module.
        module: String,
        /// Name of the requested feature.
        name: String,
    },

    /// A text schema path is malformed (not absolute, empty, first step without a module,
    /// forbidden character...). Says nothing about whether the node exists.
    #[error("chemin de schéma invalide « {path} » : {reason}")]
    InvalidSchemaPath {
        /// The path received, as is.
        path: String,
        /// Why it is rejected.
        reason: String,
    },

    /// A well-formed schema path does not designate any node in the context (unknown module,
    /// absent node, node removed by a deviation, node of a feature that is not enabled...).
    #[error("nœud de schéma introuvable : {path}")]
    NodeMissing {
        /// The path received, as is.
        path: String,
    },

    /// A text value does not respect the type of the node (RFC 7950 §9).
    #[error("valeur « {value} » invalide pour {path} : {reason}")]
    InvalidValue {
        /// Schema path of the node (`NodeSchema::schema_path`).
        path: String,
        /// The value received, as is.
        value: String,
        /// The rule violated, never empty (range, length, pattern, enumeration member...).
        reason: String,
    },

    /// A YANG library document or capability list is invalid (RFC 8525, RFC 7895,
    /// RFC 7950 §5.6.4): malformed XML, `DOCTYPE`, wrong namespace, missing mandatory field,
    /// unknown datastore or schema, missing capability parameter...
    #[error("YANG library invalide : {reason}")]
    InvalidLibrary {
        /// What is wrong; names the element, parameter, module or datastore involved.
        reason: String,
    },

    /// A file or directory cannot be read.
    #[error("erreur d'entrée-sortie sur {} : {message}", .path.display())]
    Io {
        /// The path as the caller gave it (never canonicalized or rewritten).
        path: PathBuf,
        /// System error message.
        message: String,
    },

    /// Internal libyang error that fits no other category. To
    /// be avoided: any error that can be classified must be.
    #[error("erreur libyang : {message}")]
    Libyang {
        /// libyang message.
        message: String,
    },

    /// A YANG extension instance is invalid (RFC 7950 §6.3.1, §7.19): the extension is not
    /// defined, or its argument does not match its definition. Rendered by `compile()`, like
    /// the other module errors (variant added by WP301).
    #[error(
        "extension {extension} invalide dans le module {module}{} : {reason}",
        line_suffix(.line)
    )]
    InvalidExtension {
        /// Module (or submodule) in whose text the extension is written.
        module: String,
        /// The extension as written in the text: `préfixed:name`.
        extension: String,
        /// Why the instance is rejected.
        reason: ExtensionReason,
        /// Line number (starting at 1) of the instance, when libyang provides it.
        line: Option<u32>,
    },
}

/// Reason why an extension instance is rejected ([`YangError::InvalidExtension`]).
///
/// ```
/// use nos_yang::errors::ExtensionReason;
///
/// assert_eq!(ExtensionReason::NotDefined.to_string(), "extension non définie");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExtensionReason {
    /// The prefix leads to no imported module (nor to the module itself), or the designated module does not
    /// declare an `extension` of this name (RFC 7950 §6.3.1).
    NotDefined,
    /// The definition declares an `argument`, the instance does not give one.
    MissingArgument,
    /// The definition does not declare an `argument`, the instance gives one.
    UnexpectedArgument,
}

impl std::fmt::Display for ExtensionReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            ExtensionReason::NotDefined => "extension non définie",
            ExtensionReason::MissingArgument => "argument manquant",
            ExtensionReason::UnexpectedArgument => "argument inattendu",
        })
    }
}
