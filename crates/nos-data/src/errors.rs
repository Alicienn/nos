//! Typed errors of `nos-data` (contract of WP102).
//!
//! [`DataError`] is the sole error type for data operations. Each variant
//! knows which NETCONF `error-tag` (RFC 6241 annex A) and which `error-app-tag` (RFC 7950 §15)
//! it produces: M6 and M7 use them to build a `<rpc-error>` without a mapping table on
//! their side.
//!
//! # Tag table
//!
//! | Variant | `error-tag` | `error-app-tag` |
//! |---|---|---|
//! | `SyntaxPath` | `invalid-value` | — |
//! | `UnknownPath` | `unknown-element` | — |
//! | `UnknownNamespace` | `unknown-namespace` | — |
//! | `MissingKeys` | `missing-element` | — |
//! | `InvalidPredicate` | `bad-element` | — |
//! | `InvalidValue` | `invalid-value` | `label_app` (always `None` in J1) |
//! | `IncompatibleKind` | `bad-element` | — |
//! | `ImmutableKey` | `invalid-value` | — |
//! | `MultipleCases` | `bad-element` | — |
//! | `DuplicatedItem` | `bad-element` | — |
//! | `NodeNotConfig` | `bad-element` | — |
//! | `ExistingData` | `data-exists` | — |
//! | `MissingData` | `data-missing` | — |
//! | `InstanceMissing` | `bad-attribute` | `missing-instance` |
//! | `UnknownAttribute` | `unknown-attribute` | — |
//! | `MissingAttribute` | `missing-attribute` | — |
//! | `InvalidAttribute` | `bad-attribute` | — |
//! | `XmlMalformed` | `malformed-message` | — |
//! | `ForbiddenDoctype` | `malformed-message` | — |
//! | `ExcessiveDepth` | `malformed-message` | — |
//! | `JsonMalformed` | `malformed-message` | — |
//! | `DuplicateJsonMember` | `malformed-message` | — |
//! | `ExcessiveSize` | `too-big` | — |
//! | `Conflict` | `operation-failed` | — |
//! | `SchemaDifferent` | `operation-failed` | — |
//! | `InvalidCapability` | `invalid-value` | — |
//! | `Validation` | that of the first error of the report (`operation-failed` if the report is empty) | that of the first error |
//! | `Schema(YangError::InvalidValue)` | `invalid-value` | — |
//! | `Schema(YangError::NodeMissing)` | `unknown-element` | — |
//! | `Schema(other)` | `operation-failed` | — |
//!
//! For [`ValidationKind`]: `MissingMandatory` `missing-element`; `MissingMandatoryChoice`
//! `data-missing` with `missing-choice` (RFC 7950 §15.6); `NodeNotConfig` `bad-element`;
//! `NodeUnknown` `unknown-element`; `InvalidValue` `invalid-value`; `MissingKey`
//! `missing-element`.
//!
//! Additions from J2 (WP201, body to be written by WP211) for [`ValidationKind`]:
//!
//! | Kind | `error-tag` | `error-app-tag` default | RFC 7950 |
//! |---|---|---|---|
//! | `MustViolation` | `operation-failed` | `must-violation` (or the model's, see `final_application_label`) | §15.4 |
//! | `WhenFalse` | `operation-failed` | — | §7.21.5 (no standardized error) |
//! | `InstanceRequired` | `data-missing` | `instance-required` | §15.5 |
//! | `NonUniqueValue` | `operation-failed` | `data-not-unique` | §15.1 |
//! | `TooFewElements` | `operation-failed` | `too-few-elements` | §15.3 |
//! | `TooManyElements` | `operation-failed` | `too-many-elements` | §15.2 |
//! | `InvalidExpression` | `operation-failed` | — | §6.4 |
//! | `SchemaDifferent` | `operation-failed` | — | (RFC 6241 annex A) |
//!
//! [`XPathError`] (error of the evaluator of [`crate::xpath`]) has no NETCONF tag: it never
//! goes out as is to a client; validation converts it into `InvalidExpression`.

use std::fmt;

use nos_yang::context::SchemaFingerprint;
use nos_yang::errors::YangError;
use thiserror::Error;

use crate::path::DataPath;

/// Kind of an error found by validation (see [`crate::validation`]).
///
/// The `Ord` order is that of the declaration of the variants, then of the fields.
///
/// ```
/// use nos_data::errors::ValidationKind;
///
/// let g = ValidationKind::MissingMandatoryChoice { name: "mode".to_owned() };
/// assert_eq!(g.netconf_label(), "data-missing");
/// assert_eq!(g.application_label(), Some("missing-choice"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ValidationKind {
    /// A `mandatory true` leaf is missing (RFC 7950 §7.6.5). `path` of the error: that of the node
    /// under which the leaf should be (empty path for a top-level leaf).
    MissingMandatory {
        /// Name of the missing leaf.
        name: String,
    },
    /// A `choice` `mandatory true` has no case present (RFC 7950 §7.9.4, §15.6). `path` of
    /// the error: that of the node under which the choice is.
    MissingMandatoryChoice {
        /// Name of the choice.
        name: String,
    },
    /// A `config false` node is present while its scope is `Config`.
    NodeNotConfig,
    /// The node does not exist in the schema (revalidation in another context).
    NodeUnknown,
    /// The value is no longer valid for the node's type (revalidation in another context).
    InvalidValue {
        /// Value in canonical form of the old context.
        value: String,
        /// The rule violated (that of `YangError::InvalidValue`).
        reason: String,
    },
    /// A list entry does not have all its keys (revalidation: a key was added to the
    /// model). `path` of the error: that of the entry.
    MissingKey {
        /// Name of the missing key.
        name: String,
    },
    /// A `must` of the model is false (RFC 7950 §7.5.3, §15.4). `path` of the error: the node that
    /// carries the `must`. The `message` of the [`ValidationError`] is the `error-message` of the model
    /// if it exists, otherwise a default message.
    MustViolation {
        /// Text of the expression of the `must`, as written in the model.
        expression: String,
        /// `error-message` of the model, if it exists.
        model_message: Option<String>,
        /// `error-app-tag` of the model, if it exists (it replaces `must-violation`).
        app_model_label: Option<String>,
    },
    /// A node is present while its `when` is false (RFC 7950 §7.21.5, §8.1). `path` of
    /// the error: the node present.
    WhenFalse {
        /// Text of the expression of the `when`.
        expression: String,
    },
    /// A `leafref` (or a `instance-identifier`) with `require-instance true` designates an
    /// absent instance (RFC 7950 §9.9, §15.5). `path` of the error: the leaf.
    InstanceRequired {
        /// Value of the leaf, in canonical form.
        value: String,
    },
    /// Two list entries have the same values for a `unique` clause (RFC 7950 §7.8.3,
    /// §15.1). `path` of the error: the entry latest in document order.
    ///
    /// Format of the `message` of the [`ValidationError`] (fixed, tests may compare it):
    /// `unicité violée : les entrées {other_entry} and {path} ont les mêmes values purpose {leaves}`,
    /// where `{leaves}` is the list of the paths of the clause's leaves **relative to the entry**
    /// (as written in the model, for example `serial` or `a/b`), separated by `, `. The message
    /// therefore cites both entries.
    NonUniqueValue {
        /// Path of the first entry of the group, in document order.
        other_entry: DataPath,
        /// Paths (absolute, normalized) of the clause's leaves for the faulty entry, in
        /// the order of the model clause (`error-info` of RFC 7950 §15.1: the leaves involved).
        leaves: Vec<DataPath>,
    },
    /// A list or leaf-list has fewer entries than `min-elements` (RFC 7950 §7.7.5,
    /// §15.3). `path` of the error: that of the node under which the list should be.
    TooFewElements {
        /// Name of the list or leaf-list.
        name: String,
        /// Value of `min-elements`.
        minimum: u32,
        /// Number of entries found.
        found: u32,
    },
    /// A list or leaf-list has more entries than `max-elements` (RFC 7950 §7.7.6, §15.2).
    /// `path` of the error: that of the node under which the list is.
    TooManyElements {
        /// Name of the list or leaf-list.
        name: String,
        /// Value of `max-elements`.
        maximum: u32,
        /// Number of entries found.
        found: u32,
    },
    /// An XPath expression of the model (`must`, `when`, `path`) is invalid or cannot be
    /// evaluated: model error, not data error (`XPathError` converted to text, or
    /// circular dependency between `when`, RFC 7950 §7.21.5). `path` of the error: the node
    /// concerned.
    InvalidExpression {
        /// Cause, never empty.
        reason: String,
    },
    /// The tree and the diff do not come from the same set of models (`validate_modifications`).
    /// `path` of the error: the root.
    SchemaDifferent {
        /// Fingerprint of the tree's schema (first argument).
        expected: SchemaFingerprint,
        /// Fingerprint of the diff's schema.
        found: SchemaFingerprint,
    },
}

impl ValidationKind {
    /// Value of `error-tag` (RFC 6241 annex A) for this kind.
    ///
    /// ```
    /// use nos_data::errors::ValidationKind;
    ///
    /// assert_eq!(ValidationKind::NodeNotConfig.netconf_label(), "bad-element");
    /// assert_eq!(ValidationKind::NodeUnknown.netconf_label(), "unknown-element");
    /// ```
    pub fn netconf_label(&self) -> &'static str {
        match self {
            ValidationKind::MissingMandatory { .. } | ValidationKind::MissingKey { .. } => {
                "missing-element"
            }
            ValidationKind::MissingMandatoryChoice { .. } => "data-missing",
            ValidationKind::InstanceRequired { .. } => "data-missing",
            ValidationKind::NodeNotConfig => "bad-element",
            ValidationKind::NodeUnknown => "unknown-element",
            ValidationKind::InvalidValue { .. } => "invalid-value",
            ValidationKind::MustViolation { .. }
            | ValidationKind::WhenFalse { .. }
            | ValidationKind::NonUniqueValue { .. }
            | ValidationKind::TooFewElements { .. }
            | ValidationKind::TooManyElements { .. }
            | ValidationKind::InvalidExpression { .. }
            | ValidationKind::SchemaDifferent { .. } => "operation-failed",
        }
    }

    /// Value of `error-app-tag` (RFC 7950 §15), if the kind has one.
    ///
    /// **Warning**: this method returns the default tag of the kind (`&'static str`) and
    /// **ignores** the `error-app-tag` of the model of a `must`: to build a response, use
    /// [`ValidationKind::final_application_label`] (`RFC7950-15.4-MUST-1`).
    ///
    /// ```
    /// use nos_data::errors::ValidationKind;
    ///
    /// assert_eq!(ValidationKind::NodeUnknown.application_label(), None);
    /// ```
    pub fn application_label(&self) -> Option<&'static str> {
        match self {
            ValidationKind::MissingMandatoryChoice { .. } => Some("missing-choice"),
            ValidationKind::MustViolation { .. } => Some("must-violation"),
            ValidationKind::InstanceRequired { .. } => Some("instance-required"),
            ValidationKind::NonUniqueValue { .. } => Some("data-not-unique"),
            ValidationKind::TooFewElements { .. } => Some("too-few-elements"),
            ValidationKind::TooManyElements { .. } => Some("too-many-elements"),
            _ => None,
        }
    }

    /// Final `error-app-tag`: that of the model for a `must` that has one (`app_model_label`),
    /// otherwise that of [`ValidationKind::application_label`]. Exists because the latter returns
    /// a `&'static str` (J1 signature, unchanged) and cannot carry model text.
    ///
    /// ```no_run
    /// use nos_data::errors::ValidationKind;
    ///
    /// let g = ValidationKind::MustViolation {
    ///     expression: "../mtu > 0".to_owned(),
    ///     model_message: None,
    ///     app_model_label: Some("mtu-trop-petit".to_owned()),
    /// };
    /// assert_eq!(g.final_application_label(), Some("mtu-trop-petit"));
    /// ```
    pub fn final_application_label(&self) -> Option<&str> {
        if let ValidationKind::MustViolation {
            app_model_label: Some(tag),
            ..
        } = self
        {
            Some(tag)
        } else {
            self.application_label()
        }
    }
}

/// A validation error: where, what, and a readable message.
///
/// `message` is a sentence that names the path, the value if any, and the cause; its exact text
/// is not fixed (the tests do not compare it). The order `Ord` compares `path`, then `kind`,
/// then `message`.
///
/// ```
/// use nos_data::path::DataPath;
/// use nos_data::errors::{ValidationError, ValidationKind};
///
/// let e = ValidationError {
///     path: DataPath::root(),
///     kind: ValidationKind::MissingMandatory { name: "nom".to_owned() },
///     message: "feuille obligatoire absente".to_owned(),
/// };
/// assert_eq!(e.netconf_label(), "missing-element");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ValidationError {
    /// Path of the node at issue (see each [`ValidationKind`]).
    pub path: DataPath,
    /// What is wrong.
    pub kind: ValidationKind,
    /// Readable sentence, never empty.
    pub message: String,
}

impl ValidationError {
    /// The `error-tag` of this error (the one for its kind).
    ///
    /// ```
    /// use nos_data::path::DataPath;
    /// use nos_data::errors::{ValidationError, ValidationKind};
    ///
    /// let e = ValidationError {
    ///     path: DataPath::root(),
    ///     kind: ValidationKind::NodeUnknown,
    ///     message: "inconnu".to_owned(),
    /// };
    /// assert_eq!(e.netconf_label(), "unknown-element");
    /// ```
    pub fn netconf_label(&self) -> &'static str {
        self.kind.netconf_label()
    }

    /// The `error-app-tag` of this error (the one for its kind).
    ///
    /// **Warning**: ignores the `error-app-tag` of the model of a `must`; to build a response,
    /// use [`ValidationError::final_application_label`] (`RFC7950-15.4-MUST-1`).
    ///
    /// ```
    /// use nos_data::path::DataPath;
    /// use nos_data::errors::{ValidationError, ValidationKind};
    ///
    /// let e = ValidationError {
    ///     path: DataPath::root(),
    ///     kind: ValidationKind::NodeUnknown,
    ///     message: "inconnu".to_owned(),
    /// };
    /// assert_eq!(e.application_label(), None);
    /// ```
    pub fn application_label(&self) -> Option<&'static str> {
        self.kind.application_label()
    }

    /// The final `error-app-tag` of this error: the model's one if it exists (`must` with
    /// `error-app-tag`), otherwise that of [`ValidationError::application_label`]. It is this
    /// method that M6 and M8 call to build a `<rpc-error>` (RFC 7950 §15.4,
    /// `RFC7950-15.4-MUST-1`).
    ///
    /// ```no_run
    /// # fn exemple(e: &nos_data::errors::ValidationError) {
    /// let _tag: Option<&str> = e.final_application_label();
    /// # }
    /// ```
    pub fn final_application_label(&self) -> Option<&str> {
        self.kind.final_application_label()
    }
}

/// Complete result of a validation: **all** errors, not just the first.
///
/// Invariants guaranteed by `validate` and `revalidate_in`: the report returned in `Err` is never
/// empty; `errors` is sorted (order `Ord` of [`ValidationError`]) and free of exact duplicates.
///
/// ```
/// use nos_data::errors::ValidationReport;
///
/// let r = ValidationReport { errors: Vec::new() };
/// assert!(r.is_empty());
/// assert!(r.first_one().is_none());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ValidationReport {
    /// The errors, sorted.
    pub errors: Vec<ValidationError>,
}

impl ValidationReport {
    /// `true` if there are no errors.
    ///
    /// ```
    /// use nos_data::errors::ValidationReport;
    ///
    /// assert!(ValidationReport { errors: Vec::new() }.is_empty());
    /// ```
    pub fn is_empty(&self) -> bool {
        self.errors.is_empty()
    }

    /// The first error (in sorted order), if there is one.
    ///
    /// ```
    /// use nos_data::errors::ValidationReport;
    ///
    /// assert!(ValidationReport { errors: Vec::new() }.first_one().is_none());
    /// ```
    pub fn first_one(&self) -> Option<&ValidationError> {
        self.errors.first()
    }
}

impl fmt::Display for ValidationReport {
    /// One line per error: `<path> : <message>`, separated by `\n`. Empty report:
    /// `validation without error`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.errors.is_empty() {
            return write!(f, "validation sans erreur");
        }
        for (i, e) in self.errors.iter().enumerate() {
            if i > 0 {
                writeln!(f)?;
            }
            write!(f, "{} : {}", e.path, e.message)?;
        }
        Ok(())
    }
}

impl std::error::Error for ValidationReport {}

/// Limit of [`crate::xpath::XPathLimits`] that was exceeded.
///
/// ```
/// use nos_data::errors::XPathLimit;
///
/// assert_ne!(XPathLimit::Depth, XPathLimit::Steps);
/// assert_eq!(XPathLimit::Steps.to_string(), "nombre maximal d'étapes d'évaluation");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Error)]
pub enum XPathLimit {
    /// `depth`.
    #[error("profondeur d'imbrication maximale")]
    Depth,
    /// `steps`.
    #[error("nombre maximal d'étapes d'évaluation")]
    Steps,
    /// `set_size`.
    #[error("taille maximale d'un ensemble de nœuds")]
    SetSize,
    /// `text_length`.
    #[error("longueur maximale du texte")]
    TextLength,
}

/// Error from parsing or evaluating an XPath expression (see [`crate::xpath`], which gives
/// the table of "function → errors").
///
/// ```
/// use nos_data::errors::XPathError;
///
/// let e = XPathError::UnknownPrefix { path_prefix: "x".to_owned() };
/// assert_eq!(e.to_string(), "préfixe XPath inconnu : « x »");
///
/// let l = XPathError::LimitExceeded { limit: nos_data::errors::XPathLimit::Depth };
/// assert_eq!(l.to_string(), "limite XPath dépassée : profondeur d'imbrication maximale");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum XPathError {
    /// The expression is malformed.
    #[error("expression XPath mal formée à l'octet {position} : {reason}")]
    Syntax {
        /// UTF-8 byte offset of the first faulty character (length of the text if
        /// the expression ends too early).
        position: usize,
        /// Explanation, never empty.
        reason: String,
    },
    /// A prefix is not in the table (RFC 7950 §6.4) or its module is not in the schema.
    #[error("préfixe XPath inconnu : « {path_prefix} »")]
    UnknownPrefix {
        /// The faulty prefix.
        path_prefix: String,
    },
    /// Call to a function that does not exist (neither built-in, nor from RFC 7950 §10, nor added).
    #[error("fonction XPath inconnue : « {name} »")]
    UnknownFunction {
        /// Name of the function.
        name: String,
    },
    /// A variable `$name` is not defined.
    #[error("variable XPath absente : « ${name} »")]
    AbsentVariable {
        /// Name of the variable, without the `$`.
        name: String,
    },
    /// Wrong type or wrong number of arguments, or node set expected.
    #[error("erreur de type XPath : {reason}")]
    Type {
        /// Explanation, never empty.
        reason: String,
    },
    /// A limit of [`crate::xpath::XPathLimits`] is exceeded.
    #[error("limite XPath dépassée : {limit}")]
    LimitExceeded {
        /// The limit that was exceeded.
        limit: XPathLimit,
    },
    /// The context node (or a node of a set) is not in the tree.
    #[error("nœud XPath absent de l'arbre : {path}")]
    NodeUnknown {
        /// Path of the node.
        path: DataPath,
    },
}

/// Error from an operation of `nos-data`.
///
/// `Debug + Clone + PartialEq + Eq`, not `#[non_exhaustive]`. The messages (`Display`) state the
/// path, the value and the cause. The variants below are **final** for J1; the table
/// of labels is in the module documentation.
///
/// ```
/// use nos_data::errors::DataError;
///
/// let e = DataError::ForbiddenDoctype;
/// assert_eq!(e.netconf_label(), "malformed-message");
/// assert_eq!(e.application_label(), None);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DataError {
    /// A text path is malformed.
    #[error("chemin « {text} » mal formé à l'octet {position} : {reason}")]
    SyntaxPath {
        /// The text received, as is.
        text: String,
        /// UTF-8 byte offset (starting at 0) of the first faulty character; equal to the
        /// length of the text if the path ends too early.
        position: usize,
        /// Explanation, never empty.
        reason: String,
    },

    /// A well-formed path designates a node absent from the schema (unknown name or module, node of a
    /// `choice` misplaced...).
    #[error("nœud inconnu dans le schéma : {path}")]
    UnknownPath {
        /// The faulty path (up to and including the unknown step).
        path: DataPath,
    },

    /// An XML namespace matches no implemented module.
    #[error("espace de noms inconnu : « {space} »")]
    UnknownNamespace {
        /// In XML: the URI received, empty string for an element without namespace. In JSON: the name of the
        /// module received as prefix of the member (RFC 7951 §4), empty string for a top-level member
        /// without prefix.
        space: String,
    },

    /// A list entry lacks some of its keys (RFC 7950 §9.13, §7.8.6, §8.3.1).
    #[error("clés manquantes pour {path} : {}", .keys.join(", "))]
    MissingKeys {
        /// Path of the entry (or of the list if the predicate is missing altogether).
        path: DataPath,
        /// Names of the missing keys, in the order of `key` (`"."` for a leaf-list).
        keys: Vec<String>,
    },

    /// A predicate does not suit the node (unknown key name, repeated key, predicate on a
    /// container or a leaf, `[.='v']` on a list, keys on a leaf-list...).
    #[error("prédicat invalide sur {path} : {reason}")]
    InvalidPredicate {
        /// Path of the faulty step.
        path: DataPath,
        /// Explanation, never empty.
        reason: String,
    },

    /// A value does not respect the type of the leaf (RFC 7950 §8.1, §8.3.1).
    ///
    /// The path is that of the instance when it is known; for `DataValue::from_lexical` it
    /// is that of the schema node, without predicate.
    #[error("valeur « {value} » invalide pour {path} : {reason}")]
    InvalidValue {
        /// Path of the leaf.
        path: DataPath,
        /// The value received, as is (text).
        value: String,
        /// The rule violated, never empty.
        reason: String,
        /// `error-app-tag` associated with the violated constraint. **Always `None` in J1**: M1 does not expose
        /// the `error-app-tag` of the statements `range`, `length` and `pattern`.
        label_app: Option<String>,
    },

    /// The node does not have the kind expected by the operation (value on a container, container without
    /// value, list without key, `anydata`, `rpc`...).
    #[error("genre de nœud incompatible pour {path} : {reason}")]
    IncompatibleKind {
        /// Path of the node.
        path: DataPath,
        /// Explanation, never empty.
        reason: String,
    },

    /// Attempt to change or delete only the key of a list entry (RFC 7950 §7.8.2).
    #[error("la clé {path} ne peut être ni modifiée ni supprimée seule")]
    ImmutableKey {
        /// Path of the key leaf.
        path: DataPath,
    },

    /// Nodes from several cases of the same `choice` are present (RFC 7950 §8.1, §8.3.1).
    #[error("plusieurs cas du même choix présents sous {path}")]
    MultipleCases {
        /// Path of the parent node of the choice.
        path: DataPath,
    },

    /// The same node appears twice (leaf, container, list entry or leaf-list
    /// entry).
    #[error("élément dupliqué : {path}")]
    DuplicatedItem {
        /// Path of the second occurrence.
        path: DataPath,
    },

    /// A `config false` node is present although only configuration is allowed.
    #[error("le nœud {path} n'est pas de la configuration")]
    NodeNotConfig {
        /// Path of the node.
        path: DataPath,
    },

    /// `create` on a node that exists (RFC 6241 §7.2, RFC 7950 §7.6.7, §8.3.2).
    #[error("les données existent déjà : {path}")]
    ExistingData {
        /// Path of the node.
        path: DataPath,
    },

    /// `delete` (or absent level with the default operation `none`) on a node that is absent.
    #[error("données absentes : {path}")]
    MissingData {
        /// Path of the node.
        path: DataPath,
    },

    /// `insert="before"` or `"after"` targets an entry that does not exist (RFC 7950 §15.7).
    #[error("l'entrée de référence {reference} n'existe pas sous {path}")]
    InstanceMissing {
        /// Path of the entry to place.
        path: DataPath,
        /// Text of the reference predicate, for example `[id='2']` or `[.='v']`.
        reference: String,
    },

    /// An attribute is not allowed here (for example `insert` outside a list `ordered-by user`,
    /// RFC 7950 §8.3.1).
    #[error("attribut « {attribute} » inconnu ou interdit sur {path}")]
    UnknownAttribute {
        /// Path of the element.
        path: DataPath,
        /// Name of the attribute (`operation`, `insert`, `key`, `value`, `default`...).
        attribute: String,
    },

    /// A mandatory attribute is missing (`key` or `value` with `insert="before"` / `"after"`).
    #[error("attribut « {attribute} » manquant sur {path}")]
    MissingAttribute {
        /// Path of the element.
        path: DataPath,
        /// Name of the missing attribute.
        attribute: String,
    },

    /// The value of an attribute is invalid (unknown operation, unknown `insert`, `key` that does not
    /// suit the keys of the list, RFC 7950 §8.3.1).
    #[error("valeur « {value} » invalide pour l'attribut « {attribute} » sur {path}")]
    InvalidAttribute {
        /// Path of the element.
        path: DataPath,
        /// Name of the attribute.
        attribute: String,
        /// The value received.
        value: String,
    },

    /// The XML is malformed or is not UTF-8 (RFC 6241 §3).
    #[error("XML mal formé (ligne {line}, colonne {column}) : {reason}")]
    XmlMalformed {
        /// Line (starting at 1); `0` if the position is unknown.
        line: u32,
        /// Column in characters (starting at 1); `0` if the position is unknown.
        column: u32,
        /// Explanation, never empty.
        reason: String,
    },

    /// The document contains `<!DOCTYPE` (RFC 6241 §3.2).
    #[error("déclaration de type de document interdite")]
    ForbiddenDoctype,

    /// The nesting of elements exceeds `DecodingOptions::max_depth`.
    #[error("profondeur d'imbrication supérieure à {limit}")]
    ExcessiveDepth {
        /// The limit applied.
        limit: usize,
    },

    /// The JSON is malformed or is not UTF-8 (RFC 7951 §5, RFC 7493). Added in J4 (WP401).
    #[error("JSON mal formé (ligne {line}, colonne {column}) : {reason}")]
    JsonMalformed {
        /// Line (starting at 1); `0` if the position is unknown.
        line: u32,
        /// Column in characters (starting at 1); `0` if the position is unknown.
        column: u32,
        /// Explanation, never empty.
        reason: String,
    },

    /// A single JSON object contains the same member name twice (I-JSON, RFC 7493 §2.3).
    /// Added in J4 (WP401).
    #[error("membre JSON en double « {name} » sous {path}")]
    DuplicateJsonMember {
        /// Path of the node whose object contains the duplicate (root for the top level).
        path: DataPath,
        /// The member name as written (with its module prefix, if any).
        name: String,
    },

    /// The text received exceeds the maximum permitted size. Added in J4 (WP401).
    #[error("texte supérieur à {limit} octets")]
    ExcessiveSize {
        /// The limit applied, in bytes.
        limit: usize,
    },

    /// The state of the tree does not match what the diff or the operation expects (`prior` value
    /// different, node to create already present, node to delete absent or different...).
    #[error("conflit sur {path} : {reason}")]
    Conflict {
        /// Path of the conflicting node.
        path: DataPath,
        /// Explanation, never empty.
        reason: String,
    },

    /// Two objects do not come from the same set of models (different fingerprints).
    #[error("schémas différents : attendu {expected}, trouvé {found}")]
    SchemaDifferent {
        /// Fingerprint of the schema of the main object (first argument).
        expected: SchemaFingerprint,
        /// Fingerprint of the schema of the other object.
        found: SchemaFingerprint,
    },

    /// Validation failed; the report contains all the errors.
    #[error("validation échouée : {0}")]
    Validation(ValidationReport),

    /// Error coming from the contract of M1 (other than `InvalidValue`, converted into
    /// [`DataError::InvalidValue`]).
    #[error("erreur de schéma : {0}")]
    Schema(YangError),

    /// A capability URI `with-defaults` is malformed (RFC 6243 §4.3). Added WP102 to the
    /// specification list (see the contract proposal).
    #[error("capacité with-defaults invalide « {uri} » : {reason}")]
    InvalidCapability {
        /// The URI received, as is.
        uri: String,
        /// Explanation, never empty.
        reason: String,
    },
}

impl DataError {
    /// Value of `error-tag` (RFC 6241 Appendix A): see the module's table.
    ///
    /// ```
    /// use nos_data::errors::DataError;
    ///
    /// let e = DataError::XmlMalformed { line: 1, column: 3, reason: "balise non fermée".to_owned() };
    /// assert_eq!(e.netconf_label(), "malformed-message");
    /// ```
    pub fn netconf_label(&self) -> &'static str {
        match self {
            DataError::SyntaxPath { .. }
            | DataError::InvalidValue { .. }
            | DataError::ImmutableKey { .. }
            | DataError::InvalidCapability { .. } => "invalid-value",
            DataError::UnknownPath { .. } => "unknown-element",
            DataError::UnknownNamespace { .. } => "unknown-namespace",
            DataError::MissingKeys { .. } => "missing-element",
            DataError::InvalidPredicate { .. }
            | DataError::IncompatibleKind { .. }
            | DataError::MultipleCases { .. }
            | DataError::DuplicatedItem { .. }
            | DataError::NodeNotConfig { .. } => "bad-element",
            DataError::ExistingData { .. } => "data-exists",
            DataError::MissingData { .. } => "data-missing",
            DataError::InstanceMissing { .. } | DataError::InvalidAttribute { .. } => {
                "bad-attribute"
            }
            DataError::UnknownAttribute { .. } => "unknown-attribute",
            DataError::MissingAttribute { .. } => "missing-attribute",
            DataError::XmlMalformed { .. }
            | DataError::ForbiddenDoctype
            | DataError::ExcessiveDepth { .. }
            | DataError::JsonMalformed { .. }
            | DataError::DuplicateJsonMember { .. } => "malformed-message",
            DataError::ExcessiveSize { .. } => "too-big",
            DataError::Conflict { .. } | DataError::SchemaDifferent { .. } => {
                "operation-failed"
            }
            DataError::Validation(report) => match report.first_one() {
                Some(e) => e.netconf_label(),
                None => "operation-failed",
            },
            DataError::Schema(YangError::InvalidValue { .. }) => "invalid-value",
            DataError::Schema(YangError::NodeMissing { .. }) => "unknown-element",
            DataError::Schema(_) => "operation-failed",
        }
    }

    /// Value of `error-app-tag` (RFC 7950 §15): `missing-instance` for `InstanceMissing`,
    /// `label_app` for `InvalidValue`, that of the first error for `Validation`, otherwise
    /// `None`.
    ///
    /// ```
    /// use nos_data::path::DataPath;
    /// use nos_data::errors::DataError;
    ///
    /// let e = DataError::InstanceMissing {
    ///     path: DataPath::root(),
    ///     reference: "[id='2']".to_owned(),
    /// };
    /// assert_eq!(e.application_label(), Some("missing-instance"));
    /// ```
    pub fn application_label(&self) -> Option<&str> {
        match self {
            DataError::InstanceMissing { .. } => Some("missing-instance"),
            DataError::InvalidValue { label_app, .. } => label_app.as_deref(),
            DataError::Validation(report) => report
                .first_one()
                .and_then(|e| e.final_application_label()),
            _ => None,
        }
    }

    /// Path of the node at issue, for the variants that have one (`None` for `SyntaxPath`,
    /// `UnknownNamespace`, `XmlMalformed`, `ForbiddenDoctype`, `ExcessiveDepth`,
    /// `JsonMalformed`, `ExcessiveSize`, `SchemaDifferent`, `Validation`, `Schema`, `InvalidCapability`).
    ///
    /// ```
    /// use nos_data::path::DataPath;
    /// use nos_data::errors::DataError;
    ///
    /// let e = DataError::MissingData { path: DataPath::root() };
    /// assert!(e.path().is_some());
    /// assert!(DataError::ForbiddenDoctype.path().is_none());
    /// ```
    pub fn path(&self) -> Option<&DataPath> {
        match self {
            DataError::UnknownPath { path }
            | DataError::MissingKeys { path, .. }
            | DataError::InvalidPredicate { path, .. }
            | DataError::InvalidValue { path, .. }
            | DataError::IncompatibleKind { path, .. }
            | DataError::ImmutableKey { path }
            | DataError::MultipleCases { path }
            | DataError::DuplicatedItem { path }
            | DataError::NodeNotConfig { path }
            | DataError::ExistingData { path }
            | DataError::MissingData { path }
            | DataError::InstanceMissing { path, .. }
            | DataError::UnknownAttribute { path, .. }
            | DataError::MissingAttribute { path, .. }
            | DataError::InvalidAttribute { path, .. }
            | DataError::DuplicateJsonMember { path, .. }
            | DataError::Conflict { path, .. } => Some(path),
            DataError::SyntaxPath { .. }
            | DataError::UnknownNamespace { .. }
            | DataError::XmlMalformed { .. }
            | DataError::ForbiddenDoctype
            | DataError::ExcessiveDepth { .. }
            | DataError::JsonMalformed { .. }
            | DataError::ExcessiveSize { .. }
            | DataError::SchemaDifferent { .. }
            | DataError::Validation(_)
            | DataError::Schema(_)
            | DataError::InvalidCapability { .. } => None,
        }
    }
}

// Compile-time assertions: these types can be sent from one thread to another.
const _: fn() = || {
    fn sendable<T: Send + Sync>() {}
    sendable::<XPathError>();
    sendable::<XPathLimit>();
    sendable::<ValidationError>();
    sendable::<ValidationReport>();
};
