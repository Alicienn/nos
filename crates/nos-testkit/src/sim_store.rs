//! Simulated configuration store: XML tree, selector, lightweight
//! schema, RPC errors, subtree filter and two-datastore store.
//!
//! This module depends on no product crate: `nos-testkit` is an independent
//! oracle. It implements the contract of WP014 (WP015 for this
//! module). The XML parser is written here: it is strict (no DTD,
//! RFC 6241 §3.2) and depends only on the standard library.
//!
//! # Expected root elements (fixed convention)
//!
//! | Where | Root element | Content |
//! |---|---|---|
//! | `SimulatedStore::new` (`config_initial`), `SimulatedStore::read`, `snapshot`, `SimulatorHandle::config` / `replace_config`, `ConfigGenerator::generate`, `config/<device>.xml` files | `<data>` (NETCONF base namespace) | the top-level nodes of the configuration |
//! | `SimulatedStore::edit`, `CopySource::Config`, `plan/<device>.xml` files | `<config>` | same |
//!
//! A root with another name is an error (`bad-element` on
//! the RPC side, `Configuration` at startup). Paths (`Selector`,
//! `LightPath`, `Difference.path`) **never** name the root: `/interfaces/interface[name='e1']/mtu`.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use serde::Deserialize;
use thiserror::Error;

/// NETCONF base namespace: `urn:ietf:params:xml:ns:netconf:base:1.0` (RFC 6241 §3.1).
///
/// The elements `<rpc>`, `<rpc-reply>`, `<rpc-error>`, `<data>`, `<config>`, `<ok>` produced
/// by `nos-testkit` carry this namespace.
pub const NS_NETCONF_BASE: &str = "urn:ietf:params:xml:ns:netconf:base:1.0";

/// XML attribute of a [`NodeXml`], with its namespace resolved to a URI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlAttribute {
    /// Namespace URI of the attribute (`None` if the attribute has none).
    pub namespace_names: Option<String>,
    /// Local name of the attribute.
    pub name: String,
    /// Value of the attribute, already stripped of XML escapes.
    pub value: String,
}

/// XML element: the tree unit handled by every `nos-testkit`.
///
/// Prefixes are resolved to URIs at parse time: two documents that
/// use different prefixes for the same namespace give the same tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeXml {
    /// Namespace URI of the element (`None` if the element has none).
    pub namespace_names: Option<String>,
    /// Local name of the element.
    pub name: String,
    /// Attributes, in document order (excluding `xmlns` declarations).
    pub attributes: Vec<XmlAttribute>,
    /// Child elements, in document order.
    pub children: Vec<NodeXml>,
    /// Text of the element (`None` if it has no text).
    pub text: Option<String>,
}

impl NodeXml {
    /// Creates an empty element.
    ///
    /// Inputs: the namespace URI (or `None`) and the local name. Output: the element,
    /// with no attribute, no child, no text.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::NodeXml;
    /// let n = NodeXml::element(Some("urn:exemple"), "interface");
    /// assert_eq!(n.name, "interface");
    /// ```
    pub fn element(namespace_names: Option<&str>, name: &str) -> NodeXml {
        NodeXml {
            namespace_names: namespace_names.map(str::to_string),
            name: name.to_string(),
            attributes: Vec::new(),
            children: Vec::new(),
            text: None,
        }
    }

    /// Sets the element's text (chainable builder).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::NodeXml;
    /// let n = NodeXml::element(None, "name").with_text("eth0");
    /// assert_eq!(n.text.as_deref(), Some("eth0"));
    /// ```
    pub fn with_text(mut self, text: &str) -> NodeXml {
        self.text = if text.is_empty() {
            None
        } else {
            Some(text.to_string())
        };
        self
    }

    /// Appends a child (chainable builder).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::NodeXml;
    /// let n = NodeXml::element(None, "a").with_child(NodeXml::element(None, "b"));
    /// assert_eq!(n.children.len(), 1);
    /// ```
    pub fn with_child(mut self, child: NodeXml) -> NodeXml {
        self.children.push(child);
        self
    }

    /// Appends an attribute (chainable builder).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::NodeXml;
    /// let n = NodeXml::element(None, "rpc").with_attribute(None, "message-id", "101");
    /// assert_eq!(n.attributes.len(), 1);
    /// ```
    pub fn with_attribute(
        mut self,
        namespace_names: Option<&str>,
        name: &str,
        value: &str,
    ) -> NodeXml {
        self.attributes.push(XmlAttribute {
            namespace_names: namespace_names.map(str::to_string),
            name: name.to_string(),
            value: value.to_string(),
        });
        self
    }

    /// Parses an XML document (RFC 6241 §3.2: no document type declaration).
    ///
    /// Input: the document text. Output: the root element, with prefixes resolved to URIs.
    ///
    /// Rules:
    /// - the `<?xml ...?>` declaration is accepted and ignored; comments and
    ///   processing instructions are ignored; CDATA sections become text;
    /// - a leaf's text is kept **as is** (spaces included);
    ///   text nodes made only of whitespace are **removed**
    ///   (indentation); `text` is `None` when nothing remains;
    /// - mixed content: non-blank texts are concatenated into `text`, in order.
    ///
    /// # Errors
    ///
    /// [`XmlError::Empty`] (no element), [`XmlError::MultipleRoots`] (several root
    /// elements), [`XmlError::ForbiddenDtd`] (`<!DOCTYPE` declaration), [`XmlError::UnknownPrefix`]
    /// and [`XmlError::Syntax`] (malformed XML).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::NodeXml;
    /// let root = NodeXml::parse("<a xmlns=\"urn:x\"><b>1</b></a>");
    /// assert!(root.is_ok());
    /// ```
    pub fn parse(text: &str) -> Result<NodeXml, XmlError> {
        Parser::new(text).document()
    }

    /// Serializes the tree on one line, deterministically (same inputs, same bytes).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::NodeXml;
    /// let text = NodeXml::element(None, "a").serialize();
    /// assert!(text.contains("<a"));
    /// ```
    pub fn serialize(&self) -> String {
        Writer::new(false, None).document(self)
    }

    /// Serializes on one line, writing the elements of the given namespace
    /// with a prefix (for example `nc:rpc-reply`). Reserved for the NETCONF processor.
    pub(crate) fn serialize_with_prefix(&self, path_prefix: &str, namespace_names: &str) -> String {
        Writer::new(
            false,
            Some((path_prefix.to_string(), namespace_names.to_string())),
        )
        .document(self)
    }

    /// Serializes the tree with one element per line.
    ///
    /// The number of lines in this output is the "configuration
    /// line" unit of the testbed (see `ConfigGenerator` and `SimulatedStore::line_count`).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::NodeXml;
    /// let n = NodeXml::element(None, "a").with_child(NodeXml::element(None, "b"));
    /// assert_eq!(n.serialize_indented().lines().count(), 3);
    /// ```
    pub fn serialize_indented(&self) -> String {
        Writer::new(true, None).document(self)
    }

    /// First direct child carrying this namespace and this local name.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::NodeXml;
    /// let n = NodeXml::element(None, "a").with_child(NodeXml::element(None, "b"));
    /// assert!(n.child(None, "b").is_some());
    /// ```
    pub fn child(&self, namespace_names: Option<&str>, name: &str) -> Option<&NodeXml> {
        self.children
            .iter()
            .find(|e| e.name == name && e.namespace_names.as_deref() == namespace_names)
    }

    /// All direct children carrying this namespace and this local name, in order.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::NodeXml;
    /// let n = NodeXml::element(None, "a");
    /// assert!(n.named_children(None, "b").is_empty());
    /// ```
    pub fn named_children(&self, namespace_names: Option<&str>, name: &str) -> Vec<&NodeXml> {
        self.children
            .iter()
            .filter(|e| e.name == name && e.namespace_names.as_deref() == namespace_names)
            .collect()
    }
}

/// Parse error of an XML document or of a `<rpc-error>`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum XmlError {
    /// Malformed XML.
    #[error("malformed XML at line {line}, column {column} : {message}")]
    Syntax {
        /// Line (starting at 1).
        line: usize,
        /// Column (starting at 1).
        column: usize,
        /// Error description.
        message: String,
    },
    /// The document contains no element.
    #[error("empty XML document")]
    Empty,
    /// The document contains more than one root element.
    #[error("multiple root elements")]
    MultipleRoots,
    /// The document declares a document type (RFC 6241 §3.2).
    #[error("document type declaration not allowed")]
    ForbiddenDtd,
    /// A prefix is not bound to any namespace.
    #[error("unknown prefix : {path_prefix}")]
    UnknownPrefix {
        /// The unresolved prefix.
        path_prefix: String,
    },
    /// The XML is well formed but an expected field is missing or has a value not allowed
    /// (for example a `<rpc-error>` without `error-tag`).
    #[error("invalid field « {field} » : {reason}")]
    InvalidField {
        /// Field name (`error-tag`, `error-type`...).
        field: String,
        /// Why it is rejected.
        reason: String,
    },
}

/// One step of a [`Selector`]: a local name and an optional equality predicate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectorStep {
    /// Local name of the targeted element.
    pub name: String,
    /// `[child='value']` predicate: local name of the child and value of its text.
    pub predicate: Option<(String, String)>,
}

/// Very simple path selector, with syntax `/a/b[c='v']/d`.
///
/// Local names only (no prefix), equality predicate on a child. It is used for the `ignore` rules
/// of the comparison and for scenario captures. The path **does not name
/// the root**: the first step designates a child of the given root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Selector {
    /// The steps, from the root's children down to the target.
    pub steps: Vec<SelectorStep>,
}

impl Selector {
    /// Parses a selector.
    ///
    /// # Errors
    ///
    /// [`XmlError::Syntax`] if the text does not follow the syntax `/a/b[c='v']/d`.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::Selector;
    /// let s = Selector::parse("/interfaces/interface[name='eth0']/mtu");
    /// assert!(s.is_ok());
    /// ```
    pub fn parse(text: &str) -> Result<Selector, XmlError> {
        let error = |column: usize, message: &str| XmlError::Syntax {
            line: 1,
            column,
            message: message.to_string(),
        };
        if !text.starts_with('/') {
            return Err(error(1, "the path must start with « / »"));
        }
        let c: Vec<char> = text.chars().collect();
        let at = |i: usize| c.get(i).copied();
        let mut steps = Vec::new();
        let mut i = 1;
        loop {
            let start = i;
            while at(i).is_some_and(|x| {
                !matches!(x, '/' | '[' | ']' | '\'' | '"' | '=') && !x.is_whitespace()
            }) {
                i += 1;
            }
            if i == start {
                return Err(error(i + 1, "empty or invalid step name"));
            }
            let name: String = c[start..i].iter().collect();
            let mut predicate = None;
            if at(i) == Some('[') {
                i += 1;
                let key_start = i;
                while at(i).is_some_and(|x| x != '=' && x != ']') {
                    i += 1;
                }
                if at(i) != Some('=') || i == key_start {
                    return Err(error(i + 1, "predicate « [child='value'] » expected"));
                }
                let key: String = c[key_start..i].iter().collect();
                i += 1;
                if at(i) != Some('\'') {
                    return Err(error(i + 1, "quoted value expected"));
                }
                i += 1;
                let value_start = i;
                while at(i).is_some_and(|x| x != '\'') {
                    i += 1;
                }
                if at(i).is_none() {
                    return Err(error(i + 1, "missing closing quote"));
                }
                let value: String = c[value_start..i].iter().collect();
                i += 1;
                if at(i) != Some(']') {
                    return Err(error(i + 1, "« ] » expected"));
                }
                i += 1;
                predicate = Some((key, value));
            }
            steps.push(SelectorStep { name, predicate });
            match at(i) {
                None => break,
                Some('/') => i += 1,
                Some(_) => return Err(error(i + 1, "unexpected character")),
            }
        }
        Ok(Selector { steps })
    }

    /// Returns the nodes designated by the selector, in document order.
    ///
    /// The first step is compared with the **children** of `root` (the root itself, for
    /// example `<data>`, is not named in the path).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{NodeXml, Selector};
    /// # fn f() -> Result<(), Box<dyn std::error::Error>> {
    /// let tree = NodeXml::parse("<data><a><b>1</b></a></data>")?;
    /// let found_all = Selector::parse("/a/b")?.select(&tree);
    /// assert_eq!(found_all.len(), 1);
    /// # Ok(())
    /// # }
    /// ```
    pub fn select<'a>(&self, root: &'a NodeXml) -> Vec<&'a NodeXml> {
        let mut current_items: Vec<&'a NodeXml> = vec![root];
        for step in &self.steps {
            let mut next_items = Vec::new();
            for parent in current_items {
                for child in &parent.children {
                    let predicate_ok = step.predicate.as_ref().is_none_or(|(key, value)| {
                        child
                            .children
                            .iter()
                            .any(|c| c.name == *key && c.text.as_deref() == Some(value.as_str()))
                    });
                    if child.name == step.name && predicate_ok {
                        next_items.push(child);
                    }
                }
            }
            current_items = next_items;
        }
        current_items
    }
}

/// Lightweight schema path: sequence of `(space de names, name local)`.
///
/// Textual form: `/{urn:exemple}a/{urn:exemple}b`. As for the selector, the
/// root (`<data>`) is not named.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LightPath {
    /// The segments, from the root's children down to the target.
    pub segments: Vec<(Option<String>, String)>,
}

impl LightPath {
    /// Parses the textual form of a path.
    ///
    /// # Errors
    ///
    /// [`SchemaError::Path`] if the text is malformed.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::LightPath;
    /// let c = LightPath::parse("/{urn:exemple}interfaces/{urn:exemple}interface");
    /// assert!(c.is_ok());
    /// ```
    pub fn parse(text: &str) -> Result<LightPath, SchemaError> {
        let error = |reason: &str| SchemaError::Path {
            path: text.to_string(),
            reason: reason.to_string(),
        };
        let Some(mut remains) = text.strip_prefix('/') else {
            return Err(error("the path must start with « / »"));
        };
        let mut segments = Vec::new();
        loop {
            let (space, after) = match remains.strip_prefix('{') {
                Some(r) => {
                    let Some(end) = r.find('}') else {
                        return Err(error("« } » missing after the namespace"));
                    };
                    let uri = &r[..end];
                    if uri.is_empty() {
                        return Err(error("empty namespace"));
                    }
                    (Some(uri.to_string()), &r[end + 1..])
                }
                None => (None, remains),
            };
            let name_end = after.find('/').unwrap_or(after.len());
            let name = &after[..name_end];
            if name.is_empty() || name.contains(['{', '}']) {
                return Err(error("empty or invalid local name"));
            }
            segments.push((space, name.to_string()));
            if name_end >= after.len() {
                break;
            }
            remains = &after[name_end + 1..];
        }
        Ok(LightPath { segments })
    }
}

/// A list of the lightweight schema and the keys that identify its entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListDefinition {
    /// Path of the list.
    pub path: LightPath,
    /// Local names of the children that form the key, in order.
    pub keys: Vec<String>,
}

/// Lightweight schema: without YANG, states which entries are lists
/// and by which keys they are identified (merge, replace, delete).
///
/// YAML format: keys `lists` (elements `path`, `keys`) and `leaf_lists`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LightSchema {
    /// Keyed lists.
    pub lists: Vec<ListDefinition>,
    /// Leaf-lists (`leaf-list`), whose entries are identified by their text.
    pub leaf_lists: Vec<LightPath>,
}

impl LightSchema {
    /// Schema without any list.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::LightSchema;
    /// assert!(LightSchema::empty().lists.is_empty());
    /// ```
    pub fn empty() -> LightSchema {
        LightSchema::default()
    }

    /// Reads a lightweight schema in YAML format.
    ///
    /// # Errors
    ///
    /// [`SchemaError::Yaml`] (invalid YAML) or [`SchemaError::Path`] (malformed path).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::LightSchema;
    /// let text = "listes:\n  - chemin: /{urn:x}a/{urn:x}b\n    cles: [name]\n";
    /// assert!(LightSchema::from_yaml(text).is_ok());
    /// ```
    pub fn from_yaml(text: &str) -> Result<LightSchema, SchemaError> {
        let raw: SchemaYaml = yaml_serde::from_str(text).map_err(|e| SchemaError::Yaml {
            message: e.to_string(),
        })?;
        let mut schema = LightSchema::empty();
        for list in raw.lists {
            schema.lists.push(ListDefinition {
                path: LightPath::parse(&list.path)?,
                keys: list.keys,
            });
        }
        for path in raw.leaf_lists {
            schema.leaf_lists.push(LightPath::parse(&path)?);
        }
        Ok(schema)
    }

    /// Keys of the list located at this path, or `None` if it is not a keyed list.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{LightPath, LightSchema};
    /// # fn f() -> Result<(), Box<dyn std::error::Error>> {
    /// let path = LightPath::parse("/{urn:x}a")?;
    /// assert!(LightSchema::empty().keys_of(&path).is_none());
    /// # Ok(())
    /// # }
    /// ```
    pub fn keys_of(&self, path: &LightPath) -> Option<&[String]> {
        self.lists
            .iter()
            .find(|l| l.path == *path)
            .map(|l| l.keys.as_slice())
    }

    /// Indicates whether the path designates a leaf-list.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{LightPath, LightSchema};
    /// # fn f() -> Result<(), Box<dyn std::error::Error>> {
    /// let path = LightPath::parse("/{urn:x}a")?;
    /// assert!(!LightSchema::empty().is_leaf_list(&path));
    /// # Ok(())
    /// # }
    /// ```
    pub fn is_leaf_list(&self, path: &LightPath) -> bool {
        self.leaf_lists.contains(path)
    }
}

/// Read error of a lightweight schema.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SchemaError {
    /// The YAML is invalid.
    #[error("lightweight schema : invalid YAML : {message}")]
    Yaml {
        /// Message from the YAML parser.
        message: String,
    },
    /// A path is malformed.
    #[error("lightweight schema : invalid path « {path} » : {reason}")]
    Path {
        /// The faulty path, as written.
        path: String,
        /// Why it is rejected.
        reason: String,
    },
}

/// Field `error-type` of an `<rpc-error>` (RFC 6241 §4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorType {
    /// Transport layer (`transport`).
    Transport,
    /// RPC layer (`rpc`).
    Rpc,
    /// Protocol layer (`protocol`).
    Protocol,
    /// Application layer (`application`).
    Application,
}

/// Field `error-severity` of an `<rpc-error>` (RFC 6241 §4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Severity {
    /// Error (`error`).
    Error,
    /// Warning (`warning`).
    Warning,
}

/// Field `error-tag` of an `<rpc-error>`: the codes from annex A of RFC 6241.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TagError {
    /// `in-use`.
    InUse,
    /// `invalid-value`.
    InvalidValue,
    /// `too-big`.
    TooBig,
    /// `missing-attribute`.
    MissingAttribute,
    /// `bad-attribute`.
    BadAttribute,
    /// `unknown-attribute`.
    UnknownAttribute,
    /// `missing-element`.
    MissingElement,
    /// `bad-element`.
    BadElement,
    /// `unknown-element`.
    UnknownElement,
    /// `unknown-namespace`.
    UnknownNamespace,
    /// `access-denied`.
    AccessDenied,
    /// `lock-denied`.
    LockDenied,
    /// `resource-denied`.
    ResourceDenied,
    /// `rollback-failed`.
    RollbackFailed,
    /// `data-exists`.
    DataExists,
    /// `data-missing`.
    DataMissing,
    /// `operation-not-supported`.
    OperationNotSupported,
    /// `operation-failed`.
    OperationFailed,
    /// `partial-operation`.
    PartialOperation,
    /// `malformed-message`.
    MalformedMessage,
}

impl TagError {
    /// Text of the code as it appears in `<error-tag>` (for example `data-exists`).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::TagError;
    /// assert_eq!(TagError::DataExists.as_text(), "data-exists");
    /// ```
    pub fn as_text(&self) -> &'static str {
        match self {
            TagError::InUse => "in-use",
            TagError::InvalidValue => "invalid-value",
            TagError::TooBig => "too-big",
            TagError::MissingAttribute => "missing-attribute",
            TagError::BadAttribute => "bad-attribute",
            TagError::UnknownAttribute => "unknown-attribute",
            TagError::MissingElement => "missing-element",
            TagError::BadElement => "bad-element",
            TagError::UnknownElement => "unknown-element",
            TagError::UnknownNamespace => "unknown-namespace",
            TagError::AccessDenied => "access-denied",
            TagError::LockDenied => "lock-denied",
            TagError::ResourceDenied => "resource-denied",
            TagError::RollbackFailed => "rollback-failed",
            TagError::DataExists => "data-exists",
            TagError::DataMissing => "data-missing",
            TagError::OperationNotSupported => "operation-not-supported",
            TagError::OperationFailed => "operation-failed",
            TagError::PartialOperation => "partial-operation",
            TagError::MalformedMessage => "malformed-message",
        }
    }

    /// Code matching a text of an `<error-tag>`, or `None` if the text is unknown.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::TagError;
    /// assert_eq!(TagError::from_text("in-use"), Some(TagError::InUse));
    /// ```
    pub fn from_text(text: &str) -> Option<TagError> {
        ALL_TAGS.iter().copied().find(|t| t.as_text() == text)
    }
}

/// All the codes of annex A, for the reverse lookup.
const ALL_TAGS: [TagError; 20] = [
    TagError::InUse,
    TagError::InvalidValue,
    TagError::TooBig,
    TagError::MissingAttribute,
    TagError::BadAttribute,
    TagError::UnknownAttribute,
    TagError::MissingElement,
    TagError::BadElement,
    TagError::UnknownElement,
    TagError::UnknownNamespace,
    TagError::AccessDenied,
    TagError::LockDenied,
    TagError::ResourceDenied,
    TagError::RollbackFailed,
    TagError::DataExists,
    TagError::DataMissing,
    TagError::OperationNotSupported,
    TagError::OperationFailed,
    TagError::PartialOperation,
    TagError::MalformedMessage,
];

/// An `<rpc-error>` (RFC 6241 §4.3).
///
/// Implements `Display` and `std::error::Error` (usable with `?` in tests).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpcError {
    /// `error-type`.
    pub error_type: ErrorType,
    /// `error-tag`.
    pub tag: TagError,
    /// `error-severity`.
    pub severity: Severity,
    /// `error-app-tag`.
    pub app_tag: Option<String>,
    /// `error-path`.
    pub path: Option<String>,
    /// `error-message`.
    pub message: Option<String>,
    /// Elements of `error-info` (for example `session-id` for `lock-denied`).
    pub info: Vec<NodeXml>,
}

impl fmt::Display for RpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "rpc-error {} (type {}) : {}",
            self.tag.as_text(),
            type_text(self.error_type),
            self.message.as_deref().unwrap_or("no message")
        )
    }
}

fn type_text(error_type: ErrorType) -> &'static str {
    match error_type {
        ErrorType::Transport => "transport",
        ErrorType::Rpc => "rpc",
        ErrorType::Protocol => "protocol",
        ErrorType::Application => "application",
    }
}

impl std::error::Error for RpcError {}

impl RpcError {
    /// Builds the element `<rpc-error>` (NETCONF base namespace).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{RpcError, Severity, TagError, ErrorType};
    /// let e = RpcError {
    ///     error_type: ErrorType::Protocol,
    ///     tag: TagError::DataExists,
    ///     severity: Severity::Error,
    ///     app_tag: None,
    ///     path: None,
    ///     message: None,
    ///     info: vec![],
    /// };
    /// assert_eq!(e.to_xml().name, "rpc-error");
    /// ```
    pub fn to_xml(&self) -> NodeXml {
        let field =
            |name: &str, text: &str| NodeXml::element(Some(NS_NETCONF_BASE), name).with_text(text);
        let mut root = NodeXml::element(Some(NS_NETCONF_BASE), "rpc-error")
            .with_child(field("error-type", type_text(self.error_type)))
            .with_child(field("error-tag", self.tag.as_text()))
            .with_child(field(
                "error-severity",
                match self.severity {
                    Severity::Error => "error",
                    Severity::Warning => "warning",
                },
            ));
        if let Some(app_tag) = &self.app_tag {
            root = root.with_child(field("error-app-tag", app_tag));
        }
        if let Some(path) = &self.path {
            root = root.with_child(field("error-path", path));
        }
        if let Some(message) = &self.message {
            root = root.with_child(field("error-message", message));
        }
        if !self.info.is_empty() {
            let mut info = NodeXml::element(Some(NS_NETCONF_BASE), "error-info");
            info.children = self.info.clone();
            root = root.with_child(info);
        }
        root
    }

    /// Reads an element `<rpc-error>`.
    ///
    /// # Errors
    ///
    /// [`XmlError::InvalidField`] if a mandatory field (`error-type`, `error-tag`,
    /// `error-severity`) is missing or has an unknown value.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{RpcError, NodeXml};
    /// let node = NodeXml::element(None, "rpc-error");
    /// assert!(RpcError::from_xml(&node).is_err());
    /// ```
    pub fn from_xml(node: &NodeXml) -> Result<RpcError, XmlError> {
        let child = |name: &str| node.children.iter().find(|e| e.name == name);
        let text = |name: &str| child(name).and_then(|e| e.text.as_deref()).map(str::trim);
        let invalid = |field: &str, reason: String| XmlError::InvalidField {
            field: field.to_string(),
            reason,
        };
        let error_type = match text("error-type") {
            Some("transport") => ErrorType::Transport,
            Some("rpc") => ErrorType::Rpc,
            Some("protocol") => ErrorType::Protocol,
            Some("application") => ErrorType::Application,
            Some(other) => {
                return Err(invalid("error-type", format!("unknown value « {other} »")));
            }
            None => return Err(invalid("error-type", "field missing".to_string())),
        };
        let tag = match text("error-tag") {
            Some(t) => TagError::from_text(t)
                .ok_or_else(|| invalid("error-tag", format!("unknown value « {t} »")))?,
            None => return Err(invalid("error-tag", "field missing".to_string())),
        };
        let severity = match text("error-severity") {
            Some("error") => Severity::Error,
            Some("warning") => Severity::Warning,
            Some(other) => {
                return Err(invalid(
                    "error-severity",
                    format!("unknown value « {other} »"),
                ));
            }
            None => return Err(invalid("error-severity", "field missing".to_string())),
        };
        let raw = |name: &str| child(name).and_then(|e| e.text.clone());
        Ok(RpcError {
            error_type,
            tag,
            severity,
            app_tag: raw("error-app-tag"),
            path: raw("error-path"),
            message: raw("error-message"),
            info: child("error-info")
                .map(|e| e.children.clone())
                .unwrap_or_default(),
        })
    }
}

/// Subtree filter (RFC 6241 §6), parsed from the content of `<filter type="subtree">`.
#[derive(Debug, Clone)]
pub struct SubtreeFilter {
    nodes: Vec<NodeXml>,
}

impl SubtreeFilter {
    /// Parses the content of a subtree filter.
    ///
    /// Input: element `<filter>` (its children form the filter).
    ///
    /// # Errors
    ///
    /// An [`RpcError`] (`bad-element`, `unknown-namespace`...) if the filter is invalid.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{SubtreeFilter, NodeXml};
    /// let filter = NodeXml::element(None, "filter").with_attribute(None, "type", "subtree");
    /// assert!(SubtreeFilter::parse(&filter).is_ok());
    /// ```
    pub fn parse(filter: &NodeXml) -> Result<SubtreeFilter, RpcError> {
        let filter_type = filter
            .attributes
            .iter()
            .find(|a| a.namespace_names.is_none() && a.name == "type")
            .map(|a| a.value.as_str());
        if let Some(other) = filter_type.filter(|t| *t != "subtree") {
            return Err(protocol_error(
                TagError::OperationNotSupported,
                &format!("unsupported filter type : {other}"),
            ));
        }
        Ok(SubtreeFilter {
            nodes: filter.children.clone(),
        })
    }

    /// Applies the filter to data (element `<data>`) and returns a `<data>` that
    /// contains only the retained subtree.
    ///
    /// Rules of RFC 6241 §6: namespace selection, attribute selection, container nodes,
    /// selection and content-match nodes. An empty filter retains nothing (an
    /// empty `<data/>`).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{SubtreeFilter, NodeXml};
    /// let data = NodeXml::element(None, "data");
    /// if let Ok(filter) = SubtreeFilter::parse(&NodeXml::element(None, "filter")) {
    ///     let _retenu = filter.apply(&data);
    /// }
    /// ```
    pub fn apply(&self, data: &NodeXml) -> NodeXml {
        let mut pairs = Vec::new();
        for (i, child) in data.children.iter().enumerate() {
            for node in &self.nodes {
                if let Some(r) = evaluate(node, child) {
                    pairs.push((i, r));
                }
            }
        }
        materialize(data, &partial_since(pairs))
    }

    /// Rejects any selected top-level element absent from a datastore, as strict NETCONF agents do.
    pub fn validate_known_roots(&self, data: &NodeXml) -> Result<(), RpcError> {
        self.validate_known_roots_with_namespace_errors(data, &[])
    }

    /// Refuses configured roots with `unknown-namespace`, then refuses every other root that is
    /// absent from the datastore with `unknown-element`.
    pub fn validate_known_roots_with_namespace_errors(
        &self,
        data: &NodeXml,
        unknown_namespaces: &[(String, String)],
    ) -> Result<(), RpcError> {
        for requested in &self.nodes {
            if unknown_namespaces.iter().any(|(name, namespace)| {
                requested.name == *name
                    && requested.namespace_names.as_deref() == Some(namespace.as_str())
            }) {
                return Err(protocol_error(
                    TagError::UnknownNamespace,
                    &format!("unknown namespace for element: {}", requested.name),
                ));
            }
            let known = data.children.iter().any(|candidate| {
                candidate.name == requested.name
                    && candidate.namespace_names == requested.namespace_names
            });
            if !known {
                return Err(protocol_error(
                    TagError::UnknownElement,
                    &format!("unknown element: {}", requested.name),
                ));
            }
        }
        Ok(())
    }
}

/// Known NETCONF datastore of the simulator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Datastore {
    /// `running`.
    Running,
    /// `candidate` (capability `:candidate`).
    Candidate,
}

/// Default operation of `<edit-config>` (RFC 6241 §7.2, `default-operation`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OperationDefault {
    /// `merge` (default value).
    #[default]
    Merge,
    /// `replace`.
    Replace,
    /// `none`.
    NoneEntry,
}

/// Error option of `<edit-config>` (RFC 6241 §7.2, `error-option`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ErrorOption {
    /// `stop-on-error` (default value).
    #[default]
    StopOnError,
    /// `continue-on-error`.
    ContinueOnError,
    /// `rollback-on-error`.
    RollbackOnError,
}

/// Value of attribute `operation` of an element of `<config>` (RFC 6241 §7.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationEdition {
    /// `merge`.
    Merge,
    /// `replace`.
    Replace,
    /// `create`.
    Create,
    /// `delete`.
    Delete,
    /// `remove`.
    Remove,
}

impl OperationEdition {
    /// Text of the value of attribute `operation` (`merge`, `replace`, `create`,
    /// `delete`, `remove`).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::OperationEdition;
    /// assert_eq!(OperationEdition::Remove.as_text(), "remove");
    /// ```
    pub fn as_text(&self) -> &'static str {
        match self {
            OperationEdition::Merge => "merge",
            OperationEdition::Replace => "replace",
            OperationEdition::Create => "create",
            OperationEdition::Delete => "delete",
            OperationEdition::Remove => "remove",
        }
    }
}

/// Source of `<copy-config>` (RFC 6241 §7.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CopySource {
    /// A datastore.
    Datastore(Datastore),
    /// An inline configuration: the element `<config>` (see the table at the top of the module).
    Config(NodeXml),
}

/// Confirmed commit pending in a [`SimulatedStore`] (J2, WP203, `RFC6241-8.4.1`).
///
/// ```
/// use std::time::Duration;
/// use nos_testkit::sim_store::SimulatedConfirmation;
///
/// let c = SimulatedConfirmation { session: 1, persist: None, deadline: Duration::from_secs(600) };
/// assert!(c.persist.is_none());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimulatedConfirmation {
    /// Session that started the confirmed commit.
    pub session: u32,
    /// Token `persist` (`None`: the confirmation must come from the same session, and ending that
    /// session reverts to the previous state, `RFC6241-8.4.1-MUST-4`).
    pub persist: Option<String>,
    /// Deadline on the simulator clock (time elapsed since its start).
    pub deadline: std::time::Duration,
}

/// Configuration store of the simulator: `running`, optional `candidate`, locks.
///
/// All methods act on behalf of a session (identifier `session`), for locks and writes
/// (RFC 6241 §7.5 and §7.6).
///
/// **Datastore absent** (`Candidate` when the store was created
/// without `candidate`): all methods that return a [`RpcError`] respond the
/// same way, `operation-not-supported` (type `protocol`). Methods that cannot fail
/// (`snapshot`, `line_count`) then return an empty `<data/>` and 0.
#[derive(Debug)]
pub struct SimulatedStore {
    schema: LightSchema,
    running: Arc<NodeXml>,
    candidate: Option<Arc<NodeXml>>,
    lock_running: Option<u32>,
    lock_candidate: Option<u32>,
    confirmation: Option<SimulatedConfirmation>,
    before_confirmation: Option<Arc<NodeXml>>,
}

impl SimulatedStore {
    /// Creates a store.
    ///
    /// Inputs: the lightweight schema, the initial configuration (element `<data>`, **shared**
    /// by `Arc`: it is copied only on the first modification of a datastore, which
    /// lets a fleet share a single configuration) and the presence of
    /// `candidate`.
    ///
    /// # Errors
    ///
    /// An [`RpcError`] `bad-element` (type `protocol`) if the root of `config_initial`
    /// is not `<data>`.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{SimulatedStore, LightSchema};
    /// let _m = SimulatedStore::new(LightSchema::empty(), None, true).is_ok();
    /// ```
    pub fn new(
        schema: LightSchema,
        config_initial: Option<Arc<NodeXml>>,
        with_candidate: bool,
    ) -> Result<SimulatedStore, RpcError> {
        let running = match config_initial {
            Some(config) if config.name != "data" => {
                return Err(protocol_error(
                    TagError::BadElement,
                    &format!(
                        "the initial configuration must have <data> as root, not <{}>",
                        config.name
                    ),
                ));
            }
            Some(config) => config,
            None => Arc::new(data_empties()),
        };
        Ok(SimulatedStore {
            schema,
            candidate: with_candidate.then(|| Arc::clone(&running)),
            running,
            lock_running: None,
            lock_candidate: None,
            confirmation: None,
            before_confirmation: None,
        })
    }

    /// Reads a datastore (`<get-config>`), with an optional filter.
    ///
    /// Output: the element `<data>`.
    ///
    /// # Errors
    ///
    /// An [`RpcError`] `operation-not-supported` if the datastore is absent.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{Datastore, SimulatedStore, LightSchema};
    /// let Ok(m) = SimulatedStore::new(LightSchema::empty(), None, false) else { return };
    /// assert!(m.read(Datastore::Running, None).is_ok());
    /// ```
    pub fn read(&self, ds: Datastore, filter: Option<&SubtreeFilter>) -> Result<NodeXml, RpcError> {
        let data = self.data(ds).ok_or_else(ds_absent)?;
        Ok(match filter {
            Some(f) => f.apply(data),
            None => (**data).clone(),
        })
    }

    /// Applies an `<edit-config>` (RFC 6241 §7.2); `config` is the element `<config>`.
    ///
    /// The default operation applies to each element without attribute `operation`
    /// (attribute in the NETCONF base namespace); list elements are
    /// identified by the keys of the lightweight schema. `create` on existing data
    /// gives `data-exists`; `delete` on absent data gives `data-missing`; `remove` on
    /// absent data succeeds. A write while another session holds the lock
    /// gives `in-use`. A root that is not `<config>` gives `bad-element`.
    ///
    /// Error options: `StopOnError` stops at the first error and **keeps** the
    /// changes already made; `ContinueOnError` applies the rest and returns all
    /// errors; `RollbackOnError` modifies nothing as soon as an error occurs.
    ///
    /// # Errors
    ///
    /// The (non-empty) list of [`RpcError`] encountered; `operation-not-supported` if the
    /// datastore is absent.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{
    ///     Datastore, SimulatedStore, NodeXml, OperationDefault, ErrorOption, LightSchema,
    /// };
    /// let Ok(mut m) = SimulatedStore::new(LightSchema::empty(), None, false) else { return };
    /// let config = NodeXml::element(None, "config");
    /// let r = m.edit(
    ///     1,
    ///     Datastore::Running,
    ///     &config,
    ///     OperationDefault::Merge,
    ///     ErrorOption::StopOnError,
    /// );
    /// assert!(r.is_ok());
    /// ```
    pub fn edit(
        &mut self,
        session: u32,
        ds: Datastore,
        config: &NodeXml,
        default_value: OperationDefault,
        option: ErrorOption,
    ) -> Result<(), Vec<RpcError>> {
        if self.data(ds).is_none() {
            return Err(vec![ds_absent()]);
        }
        if config.name != "config" {
            return Err(vec![protocol_error(
                TagError::BadElement,
                &format!("the root must be <config>, not <{}>", config.name),
            )]);
        }
        self.verify_write(ds, session).map_err(|e| vec![e])?;
        let Some(current) = self.data(ds) else {
            return Err(vec![ds_absent()]);
        };
        let mut copy: NodeXml = (**current).clone();
        if default_value == OperationDefault::Replace {
            copy.children.clear();
            copy.text = None;
        }
        let mut engine = Engine {
            schema: &self.schema,
            option,
            errors: Vec::new(),
            stopping: false,
            text_path: Vec::new(),
        };
        let operation = match default_value {
            OperationDefault::Merge => EffectiveOp::Merge,
            OperationDefault::Replace => EffectiveOp::Replace,
            OperationDefault::NoneEntry => EffectiveOp::NoneEntry,
        };
        engine.apply_list(
            &mut copy.children,
            &config.children,
            &mut Vec::new(),
            operation,
        );
        let errors = engine.errors;
        if (errors.is_empty() || option != ErrorOption::RollbackOnError)
            && let Some(target) = self.data_mut(ds)
            && **target != copy
        {
            *target = Arc::new(copy);
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }

    /// Applies a `<copy-config>` (RFC 6241 §7.3).
    ///
    /// With `CopySource::Config`, the element is a `<config>`.
    ///
    /// # Errors
    ///
    /// `invalid-value` if the source and target are the same datastore; `in-use` if
    /// a lock held by another session blocks it; `operation-not-supported` if a datastore
    /// is absent.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{Datastore, SimulatedStore, LightSchema, CopySource};
    /// let Ok(mut m) = SimulatedStore::new(LightSchema::empty(), None, true) else { return };
    /// let r = m.do_copy(1, Datastore::Running, CopySource::Datastore(Datastore::Candidate));
    /// assert!(r.is_ok());
    /// ```
    pub fn do_copy(
        &mut self,
        session: u32,
        target: Datastore,
        source: CopySource,
    ) -> Result<(), RpcError> {
        if self.data(target).is_none() {
            return Err(ds_absent());
        }
        let new_items = match source {
            CopySource::Datastore(origin) => {
                let data = self.data(origin).ok_or_else(ds_absent)?;
                if origin == target {
                    return Err(protocol_error(
                        TagError::InvalidValue,
                        "the source and target of <copy-config> are the same datastore",
                    ));
                }
                Arc::clone(data)
            }
            CopySource::Config(config) => {
                if config.name != "config" {
                    return Err(protocol_error(
                        TagError::BadElement,
                        &format!("the root must be <config>, not <{}>", config.name),
                    ));
                }
                let mut data = data_empties();
                data.children = config.children.iter().map(clean).collect();
                Arc::new(data)
            }
        };
        self.verify_write(target, session)?;
        if let Some(location) = self.data_mut(target) {
            *location = new_items;
        }
        Ok(())
    }

    /// Applies a `<delete-config>` (RFC 6241 §7.4).
    ///
    /// # Errors
    ///
    /// An [`RpcError`] if the datastore is `running` (`operation-not-supported`) or
    /// locked by another session (`in-use`).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{Datastore, SimulatedStore, LightSchema};
    /// let Ok(mut m) = SimulatedStore::new(LightSchema::empty(), None, true) else { return };
    /// assert!(m.delete(1, Datastore::Running).is_err());
    /// ```
    pub fn delete(&mut self, session: u32, ds: Datastore) -> Result<(), RpcError> {
        if self.data(ds).is_none() {
            return Err(ds_absent());
        }
        if ds == Datastore::Running {
            return Err(protocol_error(
                TagError::OperationNotSupported,
                "the running datastore cannot be deleted",
            ));
        }
        self.verify_write(ds, session)?;
        if let Some(location) = self.data_mut(ds) {
            *location = Arc::new(data_empties());
        }
        Ok(())
    }

    /// Validates `candidate` in `running` (`<commit>`, RFC 6241 §8.3.4.1).
    ///
    /// # Errors
    ///
    /// `operation-not-supported` without `candidate`; `in-use` if `running` is locked
    /// by another session.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{SimulatedStore, LightSchema};
    /// let Ok(mut m) = SimulatedStore::new(LightSchema::empty(), None, true) else { return };
    /// assert!(m.validate_candidate_datastore(1).is_ok());
    /// ```
    pub fn validate_candidate_datastore(&mut self, session: u32) -> Result<(), RpcError> {
        let Some(candidate) = self.candidate.clone() else {
            return Err(ds_absent());
        };
        self.verify_write(Datastore::Running, session)?;
        self.verify_write(Datastore::Candidate, session)?;
        self.validate_data(&candidate)?;
        self.running = candidate;
        Ok(())
    }

    /// Resets `candidate` to the state of `running` (`<discard-changes>`, RFC 6241 §8.3.4.2).
    ///
    /// Without `candidate`, does nothing.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{SimulatedStore, LightSchema};
    /// let Ok(mut m) = SimulatedStore::new(LightSchema::empty(), None, true) else { return };
    /// m.abandon_candidate(1);
    /// ```
    pub fn abandon_candidate(&mut self, _session: u32) {
        if self.candidate.is_some() {
            self.candidate = Some(Arc::clone(&self.running));
        }
    }

    /// Indicates whether the store has a `candidate` datastore.
    ///
    /// Used by the NETCONF processor to announce (or not) `:candidate`.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{SimulatedStore, LightSchema};
    /// let Ok(m) = SimulatedStore::new(LightSchema::empty(), None, true) else { return };
    /// assert!(m.owns_candidate());
    /// ```
    pub fn owns_candidate(&self) -> bool {
        self.candidate.is_some()
    }

    /// Indicates whether `candidate` differs from `running` (always `false` without `candidate`).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{SimulatedStore, LightSchema};
    /// let Ok(m) = SimulatedStore::new(LightSchema::empty(), None, true) else { return };
    /// assert!(!m.candidate_modified());
    /// ```
    pub fn candidate_modified(&self) -> bool {
        self.candidate
            .as_ref()
            .is_some_and(|c| !Arc::ptr_eq(c, &self.running) && **c != *self.running)
    }

    /// Takes the lock of a datastore (`<lock>`, RFC 6241 §7.5).
    ///
    /// # Errors
    ///
    /// - `lock-denied`, with the session identifier of the holder in `info` (element
    ///   `session-id`), if the lock is already held;
    /// - `operation-failed` if the target is `candidate` and contains uncommitted changes
    ///   (RFC 6241 §7.5, second denial condition);
    /// - `operation-not-supported` if the datastore is absent.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{Datastore, SimulatedStore, LightSchema};
    /// let Ok(mut m) = SimulatedStore::new(LightSchema::empty(), None, false) else { return };
    /// assert!(m.acquire_lock(Datastore::Running, 1).is_ok());
    /// ```
    pub fn acquire_lock(&mut self, ds: Datastore, session: u32) -> Result<(), RpcError> {
        if self.data(ds).is_none() {
            return Err(ds_absent());
        }
        if let Some(holder) = self.lock_holder(ds) {
            let mut error = protocol_error(
                TagError::LockDenied,
                &format!("lock already held by session {holder}"),
            );
            error.info.push(
                NodeXml::element(Some(NS_NETCONF_BASE), "session-id")
                    .with_text(&holder.to_string()),
            );
            return Err(error);
        }
        if ds == Datastore::Candidate && self.candidate_modified() {
            return Err(protocol_error(
                TagError::OperationFailed,
                "candidate contains unvalidated changes",
            ));
        }
        *self.lock_mutable(ds) = Some(session);
        Ok(())
    }

    /// Releases the lock of a datastore (`<unlock>`, RFC 6241 §7.6).
    ///
    /// Releasing the lock of `candidate` **discards** its changes (RFC 6241 §8.3.5.2).
    ///
    /// # Errors
    ///
    /// An [`RpcError`] if the session does not hold this lock (`operation-failed`);
    /// `operation-not-supported` if the datastore is absent.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{Datastore, SimulatedStore, LightSchema};
    /// let Ok(mut m) = SimulatedStore::new(LightSchema::empty(), None, false) else { return };
    /// assert!(m.unlock(Datastore::Running, 1).is_err());
    /// ```
    pub fn unlock(&mut self, ds: Datastore, session: u32) -> Result<(), RpcError> {
        if self.data(ds).is_none() {
            return Err(ds_absent());
        }
        if self.lock_holder(ds) != Some(session) {
            return Err(protocol_error(
                TagError::OperationFailed,
                "the session does not hold the lock on this datastore",
            ));
        }
        *self.lock_mutable(ds) = None;
        if ds == Datastore::Candidate {
            self.abandon_candidate(session);
        }
        Ok(())
    }

    /// Session holding the lock of the datastore, if any (`None` also when absent).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{Datastore, SimulatedStore, LightSchema};
    /// let Ok(m) = SimulatedStore::new(LightSchema::empty(), None, false) else { return };
    /// assert_eq!(m.lock_holder(Datastore::Running), None);
    /// ```
    pub fn lock_holder(&self, ds: Datastore) -> Option<u32> {
        match ds {
            Datastore::Running => self.lock_running,
            Datastore::Candidate if self.candidate.is_some() => self.lock_candidate,
            Datastore::Candidate => None,
        }
    }

    /// End of session: releases its locks and discards the changes of `candidate`
    /// if this session held the lock of `candidate`.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{SimulatedStore, LightSchema};
    /// let Ok(mut m) = SimulatedStore::new(LightSchema::empty(), None, true) else { return };
    /// m.release_session(1);
    /// ```
    pub fn release_session(&mut self, session: u32) {
        if self.lock_running == Some(session) {
            self.lock_running = None;
        }
        if self.lock_candidate == Some(session) {
            self.lock_candidate = None;
            self.abandon_candidate(session);
        }
    }

    /// Complete copy of a datastore (element `<data>`), without filter. Absent datastore:
    /// empty `<data/>`.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{Datastore, SimulatedStore, LightSchema};
    /// let Ok(m) = SimulatedStore::new(LightSchema::empty(), None, false) else { return };
    /// let _donnees = m.snapshot(Datastore::Running);
    /// ```
    pub fn snapshot(&self, ds: Datastore) -> NodeXml {
        self.data(ds).map_or_else(data_empties, |d| (**d).clone())
    }

    /// Number of lines of `serialize_indented` in the datastore (see
    /// [`NodeXml::serialize_indented`]). Absent datastore: 0.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{Datastore, SimulatedStore, LightSchema};
    /// let Ok(m) = SimulatedStore::new(LightSchema::empty(), None, false) else { return };
    /// let _n = m.line_count(Datastore::Running);
    /// ```
    pub fn line_count(&self, ds: Datastore) -> usize {
        self.data(ds).map_or(0, |d| count_lines(d))
    }

    /// Replaces the content of a datastore. False (no effect) if the datastore is absent or
    /// if the root is not `<data>`.
    pub(crate) fn replace_data(&mut self, ds: Datastore, data: NodeXml) -> bool {
        if data.name != "data" {
            return false;
        }
        match self.data_mut(ds) {
            Some(location) => {
                *location = Arc::new(data);
                true
            }
            None => false,
        }
    }

    fn data(&self, ds: Datastore) -> Option<&Arc<NodeXml>> {
        match ds {
            Datastore::Running => Some(&self.running),
            Datastore::Candidate => self.candidate.as_ref(),
        }
    }

    fn data_mut(&mut self, ds: Datastore) -> Option<&mut Arc<NodeXml>> {
        match ds {
            Datastore::Running => Some(&mut self.running),
            Datastore::Candidate => self.candidate.as_mut(),
        }
    }

    fn lock_mutable(&mut self, ds: Datastore) -> &mut Option<u32> {
        match ds {
            Datastore::Running => &mut self.lock_running,
            Datastore::Candidate => &mut self.lock_candidate,
        }
    }

    /// Refuses the write (`in-use`) if another session holds the lock of the datastore.
    fn verify_write(&self, ds: Datastore, session: u32) -> Result<(), RpcError> {
        match self.lock_holder(ds) {
            Some(holder) if holder != session => Err(protocol_error(
                TagError::InUse,
                &format!("datastore locked by session {holder}"),
            )),
            _ => Ok(()),
        }
    }

    fn validate_data(&self, data: &NodeXml) -> Result<(), RpcError> {
        if data.name != "data" {
            return Err(protocol_error(
                TagError::BadElement,
                "the configuration root must be <data>",
            ));
        }
        fn browse(
            schema: &LightSchema,
            node: &NodeXml,
            path: &mut Vec<(Option<String>, String)>,
        ) -> Result<(), RpcError> {
            path.push((node.namespace_names.clone(), node.name.clone()));
            let light_path = LightPath {
                segments: path.clone(),
            };
            if let Some(keys) = schema.keys_of(&light_path) {
                for key in keys {
                    if !node
                        .children
                        .iter()
                        .any(|e| e.name == *key && e.text.is_some())
                    {
                        return Err(protocol_error(
                            TagError::MissingElement,
                            &format!("key « {key} » missing from entry <{}>", node.name),
                        ));
                    }
                }
            }
            for child in &node.children {
                browse(schema, child, path)?;
            }
            path.pop();
            Ok(())
        }
        let mut path = Vec::new();
        for child in &data.children {
            browse(&self.schema, child, &mut path)?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Errors and internal utilities
// ---------------------------------------------------------------------------

/// Error `protocol` with severity `error`.
pub(crate) fn protocol_error(tag: TagError, message: &str) -> RpcError {
    RpcError {
        error_type: ErrorType::Protocol,
        tag,
        severity: Severity::Error,
        app_tag: None,
        path: None,
        message: Some(message.to_string()),
        info: Vec::new(),
    }
}

fn application_error(tag: TagError, message: &str, path: Option<String>) -> RpcError {
    RpcError {
        error_type: ErrorType::Application,
        tag,
        severity: Severity::Error,
        app_tag: None,
        path,
        message: Some(message.to_string()),
        info: Vec::new(),
    }
}

/// Error for an absent datastore.
fn ds_absent() -> RpcError {
    protocol_error(
        TagError::OperationNotSupported,
        "datastore not available on this device",
    )
}

/// Empty element `<data/>`, in the base namespace.
fn data_empties() -> NodeXml {
    NodeXml::element(Some(NS_NETCONF_BASE), "data")
}

/// Number of lines of `serialize_indented`, without building the text.
fn count_lines(node: &NodeXml) -> usize {
    if node.children.is_empty() {
        1
    } else {
        2 + node.children.iter().map(count_lines).sum::<usize>()
    }
}

/// Copy of a tree without the `operation` attributes of the base namespace.
fn clean(node: &NodeXml) -> NodeXml {
    let mut copy = node.clone();
    remove_operations(&mut copy);
    copy
}

fn remove_operations(node: &mut NodeXml) {
    node.attributes.retain(|a| !is_operation_attribute(a));
    for child in &mut node.children {
        remove_operations(child);
    }
}

fn is_operation_attribute(a: &XmlAttribute) -> bool {
    a.name == "operation" && a.namespace_names.as_deref() == Some(NS_NETCONF_BASE)
}

// ---------------------------------------------------------------------------
// Engine of `edit-config`
// ---------------------------------------------------------------------------

/// Effective operation of an element (explicit, inherited or default).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EffectiveOp {
    Merge,
    Replace,
    Create,
    Delete,
    Remove,
    NoneEntry,
}

/// What identifies an entry among its siblings.
enum Identity {
    /// Container or leaf: the first sibling with the same name.
    Unique,
    /// List entry: key values (local name, text).
    Keys(Vec<(String, Option<String>)>),
    /// Leaf-list entry: its text.
    DataValue(Option<String>),
}

struct Engine<'a> {
    schema: &'a LightSchema,
    option: ErrorOption,
    errors: Vec<RpcError>,
    stopping: bool,
    text_path: Vec<String>,
}

impl Engine<'_> {
    fn signal(&mut self, error: RpcError) {
        self.errors.push(error);
        if self.option != ErrorOption::ContinueOnError {
            self.stopping = true;
        }
    }

    fn running_path(&self) -> String {
        format!("/{}", self.text_path.join("/"))
    }

    fn apply_list(
        &mut self,
        target: &mut Vec<NodeXml>,
        elements: &[NodeXml],
        path: &mut Vec<(Option<String>, String)>,
        inherited: EffectiveOp,
    ) {
        for element in elements {
            if self.stopping {
                return;
            }
            self.apply_one(target, element, path, inherited);
        }
    }

    fn operation_of(&mut self, element: &NodeXml, inherited: EffectiveOp) -> Option<EffectiveOp> {
        let Some(attribute) = element
            .attributes
            .iter()
            .find(|a| is_operation_attribute(a))
        else {
            return Some(inherited);
        };
        match attribute.value.as_str() {
            "merge" => Some(EffectiveOp::Merge),
            "replace" => Some(EffectiveOp::Replace),
            "create" => Some(EffectiveOp::Create),
            "delete" => Some(EffectiveOp::Delete),
            "remove" => Some(EffectiveOp::Remove),
            other => {
                let mut error = protocol_error(
                    TagError::BadAttribute,
                    &format!("unknown operation attribute value : {other}"),
                );
                error.path = Some(self.running_path());
                self.signal(error);
                None
            }
        }
    }

    fn identity_of(
        &self,
        path: &[(Option<String>, String)],
        element: &NodeXml,
    ) -> Result<Identity, RpcError> {
        let light_path = LightPath {
            segments: path.to_vec(),
        };
        if let Some(keys) = self.schema.keys_of(&light_path) {
            let mut values = Vec::new();
            for key in keys {
                let Some(leaf) = element.children.iter().find(|e| e.name == *key) else {
                    return Err(application_error(
                        TagError::MissingElement,
                        &format!("key « {key} » missing from list entry"),
                        Some(self.running_path()),
                    ));
                };
                values.push((key.clone(), leaf.text.clone()));
            }
            Ok(Identity::Keys(values))
        } else if self.schema.is_leaf_list(&light_path) {
            Ok(Identity::DataValue(element.text.clone()))
        } else {
            Ok(Identity::Unique)
        }
    }

    fn apply_one(
        &mut self,
        target: &mut Vec<NodeXml>,
        element: &NodeXml,
        path: &mut Vec<(Option<String>, String)>,
        inherited: EffectiveOp,
    ) {
        path.push((element.namespace_names.clone(), element.name.clone()));
        self.text_path.push(element.name.clone());
        self.apply_level(target, element, path, inherited);
        self.text_path.pop();
        path.pop();
    }

    fn apply_level(
        &mut self,
        target: &mut Vec<NodeXml>,
        element: &NodeXml,
        path: &mut Vec<(Option<String>, String)>,
        inherited: EffectiveOp,
    ) {
        let Some(operation) = self.operation_of(element, inherited) else {
            return;
        };
        let identity = match self.identity_of(path, element) {
            Ok(identity) => identity,
            Err(error) => {
                self.signal(error);
                return;
            }
        };
        if let Identity::Keys(keys) = &identity
            && let Some(last) = self.text_path.last_mut()
        {
            for (key, value) in keys {
                last.push_str(&format!("[{key}='{}']", value.as_deref().unwrap_or("")));
            }
        }
        let position = target
            .iter()
            .position(|t| corresponds(t, element, &identity));
        match (operation, position) {
            (EffectiveOp::Create, Some(_)) => self.signal(application_error(
                TagError::DataExists,
                "the data already exists",
                Some(self.running_path()),
            )),
            (EffectiveOp::Create | EffectiveOp::Merge | EffectiveOp::Replace, None) => {
                target.push(clean(element))
            }
            (EffectiveOp::Replace, Some(i)) => {
                if let Some(location) = target.get_mut(i) {
                    *location = clean(element);
                }
            }
            (EffectiveOp::Merge, Some(i)) => {
                if let Some(existing) = target.get_mut(i) {
                    if element.children.is_empty() {
                        if element.text.is_some() {
                            existing.text = element.text.clone();
                        }
                    } else {
                        let mut children = std::mem::take(&mut existing.children);
                        self.apply_list(&mut children, &element.children, path, operation);
                        existing.children = children;
                    }
                }
            }
            (EffectiveOp::Delete, None) | (EffectiveOp::NoneEntry, None) => {
                self.signal(application_error(
                    TagError::DataMissing,
                    "the data does not exist",
                    Some(self.running_path()),
                ))
            }
            (EffectiveOp::Delete | EffectiveOp::Remove, Some(i)) => {
                target.remove(i);
            }
            (EffectiveOp::Remove, None) => {}
            (EffectiveOp::NoneEntry, Some(i)) => {
                if let Some(existing) = target.get_mut(i) {
                    let mut children = std::mem::take(&mut existing.children);
                    self.apply_list(&mut children, &element.children, path, operation);
                    existing.children = children;
                }
            }
        }
    }
}

/// Is sibling `candidate` the entry designated by `element`?
fn corresponds(candidate: &NodeXml, element: &NodeXml, identity: &Identity) -> bool {
    if candidate.name != element.name || candidate.namespace_names != element.namespace_names {
        return false;
    }
    match identity {
        Identity::Unique => true,
        Identity::Keys(keys) => keys.iter().all(|(key, value)| {
            candidate
                .children
                .iter()
                .find(|e| e.name == *key)
                .and_then(|e| e.text.as_deref())
                == value.as_deref()
        }),
        Identity::DataValue(value) => candidate.text == *value,
    }
}

// ---------------------------------------------------------------------------
// Subtree filter: evaluation
// ---------------------------------------------------------------------------

/// Part of a data element retained by a filter.
#[derive(Debug)]
enum Retention {
    /// The whole subtree.
    All,
    /// Only some children (index into the children of the data).
    Partial(Vec<(usize, Retention)>),
}

fn merge_retention_policies(a: Retention, b: Retention) -> Retention {
    match (a, b) {
        (Retention::All, _) | (_, Retention::All) => Retention::All,
        (Retention::Partial(mut x), Retention::Partial(y)) => {
            x.extend(y);
            partial_since(x)
        }
    }
}

fn partial_since(pairs: Vec<(usize, Retention)>) -> Retention {
    let mut by_index: BTreeMap<usize, Retention> = BTreeMap::new();
    for (index_value, retention) in pairs {
        let merged = match by_index.remove(&index_value) {
            Some(existing_entry) => merge_retention_policies(existing_entry, retention),
            None => retention,
        };
        by_index.insert(index_value, merged);
    }
    Retention::Partial(by_index.into_iter().collect())
}

fn materialize(data: &NodeXml, retention: &Retention) -> NodeXml {
    match retention {
        Retention::All => data.clone(),
        Retention::Partial(children) => {
            let mut copy = NodeXml {
                namespace_names: data.namespace_names.clone(),
                name: data.name.clone(),
                attributes: data.attributes.clone(),
                children: Vec::new(),
                text: None,
            };
            for (index_value, sub) in children {
                if let Some(child) = data.children.get(*index_value) {
                    copy.children.push(materialize(child, sub));
                }
            }
            copy
        }
    }
}

fn filter_text(node: &NodeXml) -> Option<&str> {
    node.text
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty())
}

/// Content-match node: a leaf with a value.
fn is_content(node: &NodeXml) -> bool {
    node.children.is_empty() && filter_text(node).is_some()
}

fn name_matches(filter: &NodeXml, data: &NodeXml) -> bool {
    filter.name == data.name
        && (filter.namespace_names.is_none() || filter.namespace_names == data.namespace_names)
}

fn attributes_match(filter: &NodeXml, data: &NodeXml) -> bool {
    filter.attributes.iter().all(|a| {
        data.attributes.iter().any(|b| {
            b.namespace_names == a.namespace_names && b.name == a.name && b.value == a.value
        })
    })
}

fn content_matches(filter: &NodeXml, data: &NodeXml) -> bool {
    name_matches(filter, data)
        && attributes_match(filter, data)
        && data.text.as_deref().map(str::trim) == filter_text(filter)
}

/// Evaluates a filter node against a data element (RFC 6241 §6.2).
fn evaluate(filter: &NodeXml, data: &NodeXml) -> Option<Retention> {
    if !name_matches(filter, data) || !attributes_match(filter, data) {
        return None;
    }
    if filter.children.is_empty() {
        return match filter_text(filter) {
            Some(_) if !content_matches(filter, data) => None,
            _ => Some(Retention::All),
        };
    }
    let (contents, others): (Vec<&NodeXml>, Vec<&NodeXml>) =
        filter.children.iter().partition(|e| is_content(e));
    let mut pairs = Vec::new();
    for content in &contents {
        let found_all: Vec<usize> = data
            .children
            .iter()
            .enumerate()
            .filter(|(_, e)| content_matches(content, e))
            .map(|(i, _)| i)
            .collect();
        if found_all.is_empty() {
            return None;
        }
        pairs.extend(found_all.into_iter().map(|i| (i, Retention::All)));
    }
    if others.is_empty() {
        return Some(Retention::All);
    }
    let mut found_other = false;
    for (i, child) in data.children.iter().enumerate() {
        for other in &others {
            if let Some(r) = evaluate(other, child) {
                found_other = true;
                pairs.push((i, r));
            }
        }
    }
    found_other.then(|| partial_since(pairs))
}

// ---------------------------------------------------------------------------
// Lightweight schema: YAML reading
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct SchemaYaml {
    #[serde(default)]
    lists: Vec<YamlList>,
    #[serde(default)]
    leaf_lists: Vec<String>,
}

#[derive(Deserialize)]
struct YamlList {
    path: String,
    #[serde(default)]
    keys: Vec<String>,
}

// ---------------------------------------------------------------------------
// XML parsing
// ---------------------------------------------------------------------------

const NS_XML: &str = "http://www.w3.org/XML/1998/namespace";
const MAX_DEPTH: usize = 512;

fn is_blank(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

fn is_name_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b == b':' || b >= 0x80
}

/// Replaces entity and character references. The error message is a text.
fn decode_entities(raw: &str) -> Result<String, String> {
    if !raw.contains('&') {
        return Ok(raw.to_string());
    }
    let mut output = String::with_capacity(raw.len());
    let mut remains = raw;
    while let Some(i) = remains.find('&') {
        output.push_str(&remains[..i]);
        let after = &remains[i + 1..];
        let Some(j) = after.find(';') else {
            return Err("unterminated entity reference".to_string());
        };
        let name = &after[..j];
        let character = match name {
            "lt" => '<',
            "gt" => '>',
            "amp" => '&',
            "quot" => '"',
            "apos" => '\'',
            _ => {
                let number_value = name.strip_prefix('#').and_then(|n| {
                    match n.strip_prefix('x').or_else(|| n.strip_prefix('X')) {
                        Some(hex) => u32::from_str_radix(hex, 16).ok(),
                        None => n.parse::<u32>().ok(),
                    }
                });
                number_value
                    .and_then(char::from_u32)
                    .ok_or_else(|| format!("unknown entity : &{name};"))?
            }
        };
        output.push(character);
        remains = &after[j + 1..];
    }
    output.push_str(remains);
    Ok(output)
}

struct Frame {
    qualified_name: String,
    node: NodeXml,
    declarations: usize,
    text: String,
}

enum Opening {
    Empty(NodeXml),
    Frame(Frame),
}

struct Parser<'a> {
    text: &'a str,
    bytes: &'a [u8],
    pos: usize,
    scopes: Vec<(String, Option<String>)>,
}

impl<'a> Parser<'a> {
    fn new(text: &'a str) -> Parser<'a> {
        Parser {
            text,
            bytes: text.as_bytes(),
            pos: 0,
            scopes: Vec::new(),
        }
    }

    fn error(&self, pos: usize, message: &str) -> XmlError {
        let prior = self.text.get(..pos).unwrap_or("");
        let line = 1 + prior.matches('\n').count();
        let column = 1 + prior.rsplit('\n').next().map_or(0, |l| l.chars().count());
        XmlError::Syntax {
            line,
            column,
            message: message.to_string(),
        }
    }

    fn current(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn starts_with(&self, pattern: &str) -> bool {
        self.bytes
            .get(self.pos..)
            .is_some_and(|r| r.starts_with(pattern.as_bytes()))
    }

    fn item_start(&self) -> bool {
        self.bytes
            .get(self.pos + 1)
            .is_some_and(|b| is_name_start(*b))
    }

    fn skip_blanks(&mut self) {
        while self.current().is_some_and(is_blank) {
            self.pos += 1;
        }
    }

    fn skip_until(&mut self, end: &str, message: &str) -> Result<(), XmlError> {
        let start = self.pos;
        let remains = self.text.get(self.pos..).unwrap_or("");
        match remains.find(end) {
            Some(i) => {
                self.pos += i + end.len();
                Ok(())
            }
            None => Err(self.error(start, message)),
        }
    }

    /// Whitespace, processing instructions and comments (before and after the root).
    fn skip_various(&mut self) -> Result<(), XmlError> {
        loop {
            self.skip_blanks();
            if self.starts_with("<?") {
                self.pos += 2;
                self.skip_until("?>", "unterminated processing instruction")?;
            } else if self.starts_with("<!--") {
                self.pos += 4;
                self.skip_until("-->", "unterminated comment")?;
            } else if self.starts_with("<!DOCTYPE") {
                return Err(XmlError::ForbiddenDtd);
            } else {
                return Ok(());
            }
        }
    }

    fn document(&mut self) -> Result<NodeXml, XmlError> {
        self.skip_various()?;
        match self.current() {
            None => return Err(XmlError::Empty),
            Some(b'<') if self.item_start() => {}
            Some(_) => {
                return Err(self.error(self.pos, "unexpected content outside the root element"));
            }
        }
        let root = self.content()?;
        self.skip_various()?;
        match self.current() {
            None => Ok(root),
            Some(b'<') if self.item_start() => Err(XmlError::MultipleRoots),
            Some(_) => Err(self.error(self.pos, "unexpected content after the root element")),
        }
    }

    fn read_name(&mut self) -> Result<String, XmlError> {
        let start = self.pos;
        if !self.current().is_some_and(is_name_start) {
            return Err(self.error(start, "XML name expected"));
        }
        while self.current().is_some_and(|b| {
            !is_blank(b) && !matches!(b, b'=' | b'>' | b'/' | b'<' | b'"' | b'\'' | b'&')
        }) {
            self.pos += 1;
        }
        Ok(self.text.get(start..self.pos).unwrap_or("").to_string())
    }

    fn find_prefix(&self, path_prefix: &str) -> Option<String> {
        if path_prefix == "xml" {
            return Some(NS_XML.to_string());
        }
        self.scopes
            .iter()
            .rev()
            .find(|(p, _)| p == path_prefix)
            .and_then(|(_, uri)| uri.clone())
    }

    /// Resolves a qualified name: (namespace, local name).
    fn resolve(
        &self,
        qualified_name: &str,
        is_attribute: bool,
    ) -> Result<(Option<String>, String), XmlError> {
        match qualified_name.split_once(':') {
            Some((path_prefix, local)) => match self.find_prefix(path_prefix) {
                Some(uri) => Ok((Some(uri), local.to_string())),
                None => Err(XmlError::UnknownPrefix {
                    path_prefix: path_prefix.to_string(),
                }),
            },
            None if is_attribute => Ok((None, qualified_name.to_string())),
            None => Ok((self.find_prefix(""), qualified_name.to_string())),
        }
    }

    fn open(&mut self) -> Result<Opening, XmlError> {
        let start = self.pos;
        self.pos += 1;
        let qualified_name = self.read_name()?;
        let mut raw_list: Vec<(String, String)> = Vec::new();
        let auto_closed = loop {
            self.skip_blanks();
            match self.current() {
                None => return Err(self.error(start, "unterminated tag")),
                Some(b'>') => {
                    self.pos += 1;
                    break false;
                }
                Some(b'/') => {
                    if self.starts_with("/>") {
                        self.pos += 2;
                        break true;
                    }
                    return Err(self.error(self.pos, "unexpected « / » in a tag"));
                }
                Some(_) => {
                    let name = self.read_name()?;
                    self.skip_blanks();
                    if self.current() != Some(b'=') {
                        return Err(self.error(self.pos, "« = » expected after the attribute name"));
                    }
                    self.pos += 1;
                    self.skip_blanks();
                    let quote = match self.current() {
                        Some(q @ (b'"' | b'\'')) => q,
                        _ => {
                            return Err(self.error(self.pos, "attribute value without quotes"));
                        }
                    };
                    self.pos += 1;
                    let value_start = self.pos;
                    let remains = self.text.get(self.pos..).unwrap_or("");
                    let Some(end) = remains.find(char::from(quote)) else {
                        return Err(self.error(start, "unterminated attribute value"));
                    };
                    let raw = remains.get(..end).unwrap_or("");
                    if raw.contains('<') {
                        return Err(self.error(value_start, "« < » not allowed in a value"));
                    }
                    self.pos += end + 1;
                    let value = decode_entities(raw)
                        .map_err(|message| self.error(value_start, &message))?;
                    if raw_list.iter().any(|(n, _)| *n == name) {
                        return Err(self.error(start, "duplicate attribute"));
                    }
                    raw_list.push((name, value));
                }
            }
        };
        let mut declarations = 0;
        for (name, value) in &raw_list {
            let target = if name == "xmlns" {
                Some(String::new())
            } else {
                name.strip_prefix("xmlns:").map(str::to_string)
            };
            if let Some(path_prefix) = target {
                let uri = (!value.is_empty()).then(|| value.clone());
                self.scopes.push((path_prefix, uri));
                declarations += 1;
            }
        }
        let (namespace_names, local_name) = self.resolve(&qualified_name, false)?;
        let mut node = NodeXml {
            namespace_names,
            name: local_name,
            attributes: Vec::new(),
            children: Vec::new(),
            text: None,
        };
        for (name, value) in raw_list {
            if name == "xmlns" || name.starts_with("xmlns:") {
                continue;
            }
            let (namespace_names, local) = self.resolve(&name, true)?;
            node.attributes.push(XmlAttribute {
                namespace_names,
                name: local,
                value,
            });
        }
        if auto_closed {
            self.scopes
                .truncate(self.scopes.len().saturating_sub(declarations));
            Ok(Opening::Empty(node))
        } else {
            Ok(Opening::Frame(Frame {
                qualified_name,
                node,
                declarations,
                text: String::new(),
            }))
        }
    }

    /// Reads the root element and all its content (starting from its `<`).
    fn content(&mut self) -> Result<NodeXml, XmlError> {
        let mut stack: Vec<Frame> = Vec::new();
        match self.open()? {
            Opening::Empty(node) => return Ok(node),
            Opening::Frame(frame) => stack.push(frame),
        }
        loop {
            let start = self.pos;
            if self.current().is_none() {
                return Err(self.error(start, "unexpected end of document"));
            }
            if self.starts_with("</") {
                self.pos += 2;
                let remains = self.text.get(self.pos..).unwrap_or("");
                let Some(end) = remains.find('>') else {
                    return Err(self.error(start, "unterminated closing tag"));
                };
                let name = remains.get(..end).unwrap_or("").trim();
                let correct = stack.last().is_some_and(|c| c.qualified_name == name);
                if !correct {
                    return Err(self.error(start, "unexpected closing tag"));
                }
                self.pos += end + 1;
                let Some(frame) = stack.pop() else {
                    return Err(self.error(start, "unexpected closing tag"));
                };
                self.scopes
                    .truncate(self.scopes.len().saturating_sub(frame.declarations));
                let mut node = frame.node;
                node.text = (!frame.text.is_empty()).then_some(frame.text);
                match stack.last_mut() {
                    Some(parent) => parent.node.children.push(node),
                    None => return Ok(node),
                }
            } else if self.starts_with("<!--") {
                self.pos += 4;
                self.skip_until("-->", "unterminated comment")?;
            } else if self.starts_with("<![CDATA[") {
                self.pos += 9;
                let remains = self.text.get(self.pos..).unwrap_or("");
                let Some(end) = remains.find("]]>") else {
                    return Err(self.error(start, "unterminated CDATA section"));
                };
                let raw = remains.get(..end).unwrap_or("");
                self.pos += end + 3;
                if let Some(frame) = stack.last_mut()
                    && !raw.bytes().all(is_blank)
                {
                    frame.text.push_str(raw);
                }
            } else if self.starts_with("<?") {
                self.pos += 2;
                self.skip_until("?>", "unterminated processing instruction")?;
            } else if self.starts_with("<!") {
                return Err(self.error(start, "unexpected declaration in an element"));
            } else if self.current() == Some(b'<') {
                if !self.item_start() {
                    return Err(self.error(start, "unexpected « < »"));
                }
                match self.open()? {
                    Opening::Empty(node) => {
                        if let Some(parent) = stack.last_mut() {
                            parent.node.children.push(node);
                        }
                    }
                    Opening::Frame(frame) => {
                        if stack.len() >= MAX_DEPTH {
                            return Err(self.error(start, "elements nested too deeply"));
                        }
                        stack.push(frame);
                    }
                }
            } else {
                let remains = self.text.get(self.pos..).unwrap_or("");
                let end = remains.find('<').unwrap_or(remains.len());
                let raw = remains.get(..end).unwrap_or("");
                self.pos += end;
                let decode = decode_entities(raw).map_err(|message| self.error(start, &message))?;
                if let Some(frame) = stack.last_mut()
                    && !decode.bytes().all(is_blank)
                {
                    frame.text.push_str(&decode);
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// XML serialization
// ---------------------------------------------------------------------------

fn escape_text(text: &str) -> String {
    let mut output = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => output.push_str("&amp;"),
            '<' => output.push_str("&lt;"),
            '>' => output.push_str("&gt;"),
            '\r' => output.push_str("&#13;"),
            '\n' => output.push_str("&#10;"),
            other => output.push(other),
        }
    }
    output
}

fn escape_attribute(text: &str) -> String {
    let mut output = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => output.push_str("&amp;"),
            '<' => output.push_str("&lt;"),
            '>' => output.push_str("&gt;"),
            '"' => output.push_str("&quot;"),
            '\r' => output.push_str("&#13;"),
            '\n' => output.push_str("&#10;"),
            '\t' => output.push_str("&#9;"),
            other => output.push(other),
        }
    }
    output
}

struct Writer {
    output: String,
    indented: bool,
    default_value: Option<String>,
    bindings: Vec<(String, String)>,
    force: Option<(String, String)>,
    counter: usize,
}

impl Writer {
    fn new(indented: bool, force: Option<(String, String)>) -> Writer {
        Writer {
            output: String::new(),
            indented,
            default_value: None,
            bindings: Vec::new(),
            force,
            counter: 0,
        }
    }

    fn document(mut self, node: &NodeXml) -> String {
        self.write(node, 0);
        self.output
    }

    fn prefix_of(&self, uri: &str) -> Option<String> {
        self.bindings
            .iter()
            .rev()
            .find(|(_, u)| u == uri)
            .map(|(p, _)| p.clone())
    }

    fn write(&mut self, node: &NodeXml, level: usize) {
        let default_before = self.default_value.clone();
        let bindings_before = self.bindings.len();
        let mut declarations = String::new();
        if level == 0
            && let Some((path_prefix, uri)) = self.force.clone()
        {
            declarations.push_str(&format!(
                " xmlns:{path_prefix}=\"{}\"",
                escape_attribute(&uri)
            ));
            self.bindings.push((path_prefix, uri));
        }
        let tag = match node.namespace_names.as_deref() {
            Some(uri) => match self.prefix_of(uri) {
                Some(path_prefix) => format!("{path_prefix}:{}", node.name),
                None => {
                    if self.default_value.as_deref() != Some(uri) {
                        declarations.push_str(&format!(" xmlns=\"{}\"", escape_attribute(uri)));
                        self.default_value = Some(uri.to_string());
                    }
                    node.name.clone()
                }
            },
            None => {
                if self.default_value.is_some() {
                    declarations.push_str(" xmlns=\"\"");
                    self.default_value = None;
                }
                node.name.clone()
            }
        };
        let mut attributes = String::new();
        for attribute in &node.attributes {
            let name = match attribute.namespace_names.as_deref() {
                None => attribute.name.clone(),
                Some(NS_XML) => format!("xml:{}", attribute.name),
                Some(uri) => {
                    let path_prefix = match self.prefix_of(uri) {
                        Some(p) => p,
                        None => {
                            self.counter += 1;
                            let p = format!("ns{}", self.counter);
                            declarations
                                .push_str(&format!(" xmlns:{p}=\"{}\"", escape_attribute(uri)));
                            self.bindings.push((p.clone(), uri.to_string()));
                            p
                        }
                    };
                    format!("{path_prefix}:{}", attribute.name)
                }
            };
            attributes.push_str(&format!(
                " {name}=\"{}\"",
                escape_attribute(&attribute.value)
            ));
        }
        if self.indented {
            if level > 0 {
                self.output.push('\n');
            }
            self.output.push_str(&"  ".repeat(level));
        }
        self.output
            .push_str(&format!("<{tag}{declarations}{attributes}"));
        if node.children.is_empty() {
            match &node.text {
                None => self.output.push_str("/>"),
                Some(text) => self
                    .output
                    .push_str(&format!(">{}</{tag}>", escape_text(text))),
            }
        } else {
            self.output.push('>');
            if let Some(text) = &node.text {
                self.output.push_str(&escape_text(text));
            }
            for child in &node.children {
                self.write(child, level + 1);
            }
            if self.indented {
                self.output.push('\n');
                self.output.push_str(&"  ".repeat(level));
            }
            self.output.push_str(&format!("</{tag}>"));
        }
        self.default_value = default_before;
        self.bindings.truncate(bindings_before);
    }
}

// ================================================================================================
// J2 extensions of the simulated store (WP203 contract, WP223 body): `candidate`
// complete, confirmed commit 1.1 (`persist`, `persist-id`, `cancel-commit`), `validate`, restart. The J1
// methods do not change (`validate_candidate_datastore` remains the simple `commit` of J0; WP223 adds to
// it the lightweight-schema validity check required by `commit_refuses_invalid_candidate_running_intact` without
// changing its result for a valid `candidate`).
// ================================================================================================
impl SimulatedStore {
    /// `<validate><source><candidate/></source></validate>`: checks `candidate` against the lightweight schema (list keys present, root `<data>`...)
    /// without changing anything.
    ///
    /// # Errors
    ///
    /// `operation-failed` or `missing-element` (type `application`) if `candidate` is invalid;
    /// `operation-not-supported` without `candidate`.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{SimulatedStore, LightSchema};
    /// let Ok(m) = SimulatedStore::new(LightSchema::empty(), None, true) else { return };
    /// assert!(m.validate_candidate_content().is_ok());
    /// ```
    pub fn validate_candidate_content(&self) -> Result<(), RpcError> {
        let candidate = self.candidate.as_ref().ok_or_else(ds_absent)?;
        self.validate_data(candidate)
    }

    /// `<commit><confirmed/>[<confirm-timeout>][<persist>]</commit>`: as `validate_candidate_datastore`, and keeps the **previous** state for the return.
    /// `now`: simulator clock. A confirmed commit already pending is
    /// **extended** (the deadline restarts, the return state remains
    /// the oldest: `RFC6241-8.4.1`, all changes of both commits are undone at
    /// expiry). `timeout`: 600 s by default for the caller.
    ///
    /// # Errors
    ///
    /// Those of `validate_candidate_datastore` (`in-use`, validity); `invalid-value` if a `persist` is given
    /// while a confirmation without `persist` is pending from another session.
    ///
    /// ```no_run
    /// use std::time::Duration;
    /// use nos_testkit::sim_store::{SimulatedStore, LightSchema};
    /// let Ok(mut m) = SimulatedStore::new(LightSchema::empty(), None, true) else { return };
    /// assert!(m.confirmed_commit(1, Duration::from_secs(60), Some("jeton"), None, Duration::ZERO).is_ok());
    /// ```
    pub fn confirmed_commit(
        &mut self,
        session: u32,
        timeout: std::time::Duration,
        persist: Option<&str>,
        persist_id: Option<&str>,
        now: std::time::Duration,
    ) -> Result<(), RpcError> {
        let first_confirmation = self.confirmation.is_none();
        if let Some(waiting) = &self.confirmation {
            match (&waiting.persist, persist_id) {
                (Some(old), Some(received)) if old == received => {}
                (Some(_), _) => {
                    return Err(protocol_error(
                        TagError::InvalidValue,
                        "persist-id missing or incorrect to extend the confirmation",
                    ));
                }
                (None, None) if waiting.session == session => {}
                (None, None) => {
                    return Err(protocol_error(
                        TagError::OperationFailed,
                        "a confirmation without persist must stay on the originating session",
                    ));
                }
                (None, Some(_)) => {
                    return Err(protocol_error(
                        TagError::InvalidValue,
                        "persist-id given without a pending persist",
                    ));
                }
            }
        } else if persist_id.is_some() {
            return Err(protocol_error(
                TagError::InvalidValue,
                "persist-id given without a pending confirmation",
            ));
        }
        let prior = self
            .before_confirmation
            .clone()
            .or_else(|| first_confirmation.then(|| Arc::clone(&self.running)));
        if let Err(error) = self.validate_candidate_datastore(session) {
            if first_confirmation {
                self.before_confirmation = None;
            }
            return Err(error);
        }
        self.before_confirmation = prior;
        let token = persist
            .map(str::to_string)
            .or_else(|| self.confirmation.as_ref().and_then(|c| c.persist.clone()));
        self.confirmation = Some(SimulatedConfirmation {
            session,
            persist: token,
            deadline: now.saturating_add(timeout),
        });
        Ok(())
    }

    /// `<commit/>` (`persist_id` `None`) or `<commit><persist-id>…</persist-id></commit>`: **confirms**
    /// the pending confirmed commit. Without `persist` at launch: same session required
    /// (`RFC6241-8.4.1-MUST-2`). Without a pending commit: a simple `commit` (J0 compatibility).
    ///
    /// # Errors
    ///
    /// `invalid-value` (wrong `persist-id`, the pending confirmation remains); `operation-failed` (other
    /// session without `persist`).
    ///
    /// ```no_run
    /// use std::time::Duration;
    /// use nos_testkit::sim_store::{SimulatedStore, LightSchema};
    /// let Ok(mut m) = SimulatedStore::new(LightSchema::empty(), None, true) else { return };
    /// assert!(m.confirm(1, Some("jeton"), Duration::ZERO).is_err());
    /// ```
    pub fn confirm(
        &mut self,
        session: u32,
        persist_id: Option<&str>,
        _now: std::time::Duration,
    ) -> Result<(), RpcError> {
        if let Some(waiting) = self.confirmation.clone() {
            self.verify_identity_confirmation(&waiting, session, persist_id)?;
            self.confirmation = None;
            self.before_confirmation = None;
            Ok(())
        } else {
            if persist_id.is_some() {
                return Err(protocol_error(
                    TagError::InvalidValue,
                    "persist-id given without a pending confirmation",
                ));
            }
            self.validate_candidate_datastore(session)
        }
    }

    /// `<cancel-commit/>` or `<cancel-commit><persist-id>…</persist-id></cancel-commit>`: **immediate** return
    /// to the state before the confirmed commit (`RFC6241-8.4.4.1`).
    ///
    /// # Errors
    ///
    /// `invalid-value` (wrong `persist-id`, or no pending confirmed commit); without `persist-id`
    /// from a session other than the one that started it: `operation-failed`.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{SimulatedStore, LightSchema};
    /// let Ok(mut m) = SimulatedStore::new(LightSchema::empty(), None, true) else { return };
    /// assert!(m.cancel_commit(1, None).is_err());
    /// ```
    pub fn cancel_commit(
        &mut self,
        session: u32,
        persist_id: Option<&str>,
    ) -> Result<(), RpcError> {
        let waiting = self.confirmation.clone().ok_or_else(|| {
            protocol_error(TagError::InvalidValue, "no confirmed commit is pending")
        })?;
        self.verify_identity_confirmation(&waiting, session, persist_id)?;
        self.restore_confirmation();
        Ok(())
    }

    /// To call when the clock advances: if the deadline of the confirmed commit is reached
    /// (`deadline <= now`) and the timer is not ignored, restores the previous state and returns
    /// `true`.
    ///
    /// ```no_run
    /// use std::time::Duration;
    /// use nos_testkit::sim_store::{SimulatedStore, LightSchema};
    /// let Ok(mut m) = SimulatedStore::new(LightSchema::empty(), None, true) else { return };
    /// assert!(!m.verify_expiration(Duration::from_secs(1), false));
    /// ```
    pub fn verify_expiration(&mut self, now: std::time::Duration, ignore_timer: bool) -> bool {
        if !ignore_timer
            && self
                .confirmation
                .as_ref()
                .is_some_and(|c| c.deadline <= now)
        {
            self.restore_confirmation();
            true
        } else {
            false
        }
    }

    /// The pending confirmed commit, if there is one.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{SimulatedStore, LightSchema};
    /// let Ok(m) = SimulatedStore::new(LightSchema::empty(), None, true) else { return };
    /// assert!(m.confirmation_pending().is_none());
    /// ```
    pub fn confirmation_pending(&self) -> Option<&SimulatedConfirmation> {
        self.confirmation.as_ref()
    }

    /// End of a session **with** return: `release_session` from J1 (locks, `candidate`) **plus** the
    /// return to the previous state if the session had started a confirmed commit **without** `persist`
    /// (`RFC6241-8.4.1-MUST-4`, `kill-session` included, `RFC6241-7.9-MUST-1`). With `persist`: nothing.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{SimulatedStore, LightSchema};
    /// let Ok(mut m) = SimulatedStore::new(LightSchema::empty(), None, true) else { return };
    /// m.terminate_session(1);
    /// ```
    pub fn terminate_session(&mut self, session: u32) {
        if self
            .confirmation
            .as_ref()
            .is_some_and(|c| c.session == session && c.persist.is_none())
        {
            self.restore_confirmation();
        }
        self.release_session(session);
    }

    /// Restart of the device (`RFC6241-8.4.1-MUST-5`): forgets **all** locks, sets
    /// `candidate` equal to `running` and restores `running` to the state before the pending confirmed commit
    /// (with or without `persist`), then forgets the confirmation.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{SimulatedStore, LightSchema};
    /// let Ok(mut m) = SimulatedStore::new(LightSchema::empty(), None, true) else { return };
    /// m.restart_server();
    /// ```
    pub fn restart_server(&mut self) {
        if self.confirmation.is_some() {
            self.restore_confirmation();
        }
        self.lock_running = None;
        self.lock_candidate = None;
        if let Some(candidate) = &mut self.candidate {
            *candidate = Arc::clone(&self.running);
        }
    }

    fn verify_identity_confirmation(
        &self,
        waiting: &SimulatedConfirmation,
        session: u32,
        token: Option<&str>,
    ) -> Result<(), RpcError> {
        match (&waiting.persist, token) {
            (Some(expected), Some(received)) if expected == received => Ok(()),
            (Some(_), _) => Err(protocol_error(
                TagError::InvalidValue,
                "persist-id missing or incorrect",
            )),
            (None, None) if waiting.session == session => Ok(()),
            (None, None) => Err(protocol_error(
                TagError::OperationFailed,
                "the confirmation must come from the originating session",
            )),
            (None, Some(_)) => Err(protocol_error(
                TagError::InvalidValue,
                "persist-id given without persist",
            )),
        }
    }

    fn restore_confirmation(&mut self) {
        if let Some(prior) = self.before_confirmation.take() {
            self.running = prior;
        }
        self.confirmation = None;
        if let Some(candidate) = &mut self.candidate {
            *candidate = Arc::clone(&self.running);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NS: &str = "urn:test:u";

    fn xml(text: &str) -> NodeXml {
        NodeXml::parse(text).unwrap()
    }

    fn syntax(text: &str) -> bool {
        matches!(NodeXml::parse(text), Err(XmlError::Syntax { .. }))
    }

    // exigence: BRIEF-BANC-2
    #[test]
    fn nested_and_redefined_namespaces() {
        let a = xml("<a xmlns=\"u1\"><b xmlns=\"u2\"><c/></b><d/><e xmlns=\"\"><f/></e></a>");
        assert_eq!(a.children[0].namespace_names.as_deref(), Some("u2"));
        assert_eq!(
            a.children[0].children[0].namespace_names.as_deref(),
            Some("u2")
        );
        assert_eq!(a.children[1].namespace_names.as_deref(), Some("u1"));
        assert_eq!(a.children[2].namespace_names, None);
        assert_eq!(a.children[2].children[0].namespace_names, None);
        let p = xml("<p:a xmlns:p=\"u1\"><p:b xmlns:p=\"u2\"/><p:c/></p:a>");
        assert_eq!(p.namespace_names.as_deref(), Some("u1"));
        assert_eq!(p.children[0].namespace_names.as_deref(), Some("u2"));
        assert_eq!(p.children[1].namespace_names.as_deref(), Some("u1"));
        let attribute = xml("<a xmlns:x=\"u1\"><b xmlns:x=\"u2\" x:k=\"1\"/><c x:k=\"2\"/></a>");
        assert_eq!(
            attribute.children[0].attributes[0]
                .namespace_names
                .as_deref(),
            Some("u2")
        );
        assert_eq!(
            attribute.children[1].attributes[0]
                .namespace_names
                .as_deref(),
            Some("u1")
        );
        let lang = xml("<a xml:lang=\"fr\"/>");
        assert_eq!(lang.attributes[0].namespace_names.as_deref(), Some(NS_XML));
    }

    // exigence: BRIEF-BANC-2
    #[test]
    fn serialization_exact() {
        let n = NodeXml::element(Some("urn:x"), "a")
            .with_child(NodeXml::element(Some("urn:x"), "b").with_text("1"));
        assert_eq!(n.serialize(), "<a xmlns=\"urn:x\"><b>1</b></a>");
        let without = NodeXml::element(Some("urn:x"), "a").with_child(NodeXml::element(None, "b"));
        assert_eq!(
            without.serialize(),
            "<a xmlns=\"urn:x\"><b xmlns=\"\"/></a>"
        );
        let attribute = NodeXml::element(None, "a").with_attribute(Some("urn:y"), "k", "v&\"<");
        assert_eq!(
            attribute.serialize(),
            "<a xmlns:ns1=\"urn:y\" ns1:k=\"v&amp;&quot;&lt;\"/>"
        );
        let two = NodeXml::element(None, "a")
            .with_attribute(Some("urn:y"), "k", "1")
            .with_attribute(Some("urn:y"), "l", "2");
        assert_eq!(
            two.serialize(),
            "<a xmlns:ns1=\"urn:y\" ns1:k=\"1\" ns1:l=\"2\"/>"
        );
        let lang = NodeXml::element(None, "a").with_attribute(Some(NS_XML), "lang", "fr");
        assert_eq!(lang.serialize(), "<a xml:lang=\"fr\"/>");
        let text = NodeXml::element(None, "a").with_text("x\ny\r&<>");
        assert_eq!(text.serialize(), "<a>x&#10;y&#13;&amp;&lt;&gt;</a>");
        assert_eq!(xml(&text.serialize()), text);
        assert_eq!(NodeXml::element(None, "a").with_text("").text, None);
    }

    // exigence: BRIEF-BANC-2
    #[test]
    fn serialization_with_prefix_and_indented() {
        let response = NodeXml::element(Some(NS_NETCONF_BASE), "rpc-reply")
            .with_child(NodeXml::element(Some(NS_NETCONF_BASE), "ok"))
            .with_child(NodeXml::element(Some("urn:x"), "d"));
        assert_eq!(
            response.serialize_with_prefix("nc", NS_NETCONF_BASE),
            format!(
                "<nc:rpc-reply xmlns:nc=\"{NS_NETCONF_BASE}\"><nc:ok/><d xmlns=\"urn:x\"/></nc:rpc-reply>"
            )
        );
        let tree = NodeXml::element(None, "a")
            .with_child(NodeXml::element(None, "b").with_text("1"))
            .with_child(NodeXml::element(None, "c"));
        assert_eq!(tree.serialize_indented(), "<a>\n  <b>1</b>\n  <c/>\n</a>");
        let line = NodeXml::element(None, "a").with_text("x\ny");
        assert_eq!(line.serialize_indented().lines().count(), 1);
    }

    // exigence: BRIEF-BANC-2
    #[test]
    fn xml_error_positions() {
        assert!(matches!(
            NodeXml::parse("<a>\n  <b></c></a>"),
            Err(XmlError::Syntax {
                line: 2,
                column: 6,
                ..
            })
        ));
        assert!(matches!(
            NodeXml::parse("<a"),
            Err(XmlError::Syntax {
                line: 1,
                column: 1,
                ..
            })
        ));
        let message = NodeXml::parse("<a></b>").unwrap_err().to_string();
        assert!(message.contains("line 1"), "{message}");
    }

    // exigence: BRIEF-BANC-2
    #[test]
    fn entities_and_references() {
        let a = xml("<a>&#65;&#x42;&#X43;&lt;&gt;&amp;&quot;&apos;</a>");
        assert_eq!(a.text.as_deref(), Some("ABC<>&\"'"));
        for bad in [
            "<a>&unknown;</a>",
            "<a>&amp</a>",
            "<a>&#xZZ;</a>",
            "<a>&#1114112;</a>",
            "<a k=\"&bad;\"/>",
        ] {
            assert!(syntax(bad), "{bad}");
        }
    }

    // exigence: BRIEF-BANC-2
    #[test]
    fn case_limits_of_xml_parse() {
        for bad in [
            "<a k=\"1\" k=\"2\"/>",
            "<a k=\"<\"/>",
            "<a><!-- x </a>",
            "<a><![CDATA[x</a>",
            "<a><!x></a>",
            "</a>",
            "<1a/>",
            "text",
            "<a/>text",
            "<a></a",
            "<a k=\"1/>",
            "<a / >",
            "<a><?pi</a>",
            "<a><</a>",
            "<?pi",
        ] {
            assert!(syntax(bad), "{bad}");
        }
        assert_eq!(xml("<a><![CDATA[ ]]></a>").text, None);
        assert_eq!(xml("<a>x<!--c-->y<?pi z?></a>").text.as_deref(), Some("xy"));
        assert_eq!(xml("<a/><!--c--><?pi?>\n").name, "a");
        assert_eq!(xml("<a><b/>\n<b/></a>").children.len(), 2);
        assert_eq!(
            NodeXml::parse("<p:a/>"),
            Err(XmlError::UnknownPrefix {
                path_prefix: "p".into()
            })
        );
        assert_eq!(
            NodeXml::parse("<a q:k=\"1\"/>"),
            Err(XmlError::UnknownPrefix {
                path_prefix: "q".into()
            })
        );
        assert_eq!(NodeXml::parse("<a/><b/>"), Err(XmlError::MultipleRoots));
        assert_eq!(
            NodeXml::parse("<a/><!DOCTYPE a>"),
            Err(XmlError::ForbiddenDtd)
        );
    }

    // exigence: BRIEF-BANC-2
    #[test]
    fn depth_limited() {
        let deep = |n: usize| format!("{}{}", "<a>".repeat(n), "</a>".repeat(n));
        assert!(NodeXml::parse(&deep(100)).is_ok());
        assert!(syntax(&deep(600)));
    }

    // exigence: BRIEF-BANC-2
    #[test]
    fn selector_case_limits() {
        for bad in [
            "/a[b='c'd]",
            "/a[]",
            "/a[='x']",
            "/a b",
            "/",
            "/a/",
            "/a[b='c]",
            "/a[b]",
        ] {
            assert!(
                matches!(Selector::parse(bad), Err(XmlError::Syntax { .. })),
                "{bad}"
            );
        }
        for (text, expected_value) in [
            ("interfaces", 1),
            ("/", 2),
            ("/a b", 3),
            ("/a[]", 4),
            ("/a[b]", 5),
            ("/a[b=c]", 6),
            ("/a[b='c", 8),
            ("/a[b='c'd]", 9),
        ] {
            assert!(
                matches!(
                    Selector::parse(text),
                    Err(XmlError::Syntax { line: 1, column, .. }) if column == expected_value
                ),
                "{text} : {:?}",
                Selector::parse(text)
            );
        }
        let s = Selector::parse("/a[b='x y']/c").unwrap();
        assert_eq!(
            s.steps[0].predicate,
            Some(("b".to_string(), "x y".to_string()))
        );
        let tree = xml("<r><a><b>x y</b><c>1</c></a><a><b>z</b><c>2</c></a></r>");
        let found_all = s.select(&tree);
        assert_eq!(found_all.len(), 1);
        assert_eq!(found_all[0].text.as_deref(), Some("1"));
        let all = Selector::parse("/a/c").unwrap().select(&tree);
        assert_eq!(all.len(), 2);
        assert!(
            Selector::parse("/a[b='q']")
                .unwrap()
                .select(&tree)
                .is_empty()
        );
    }

    // exigence: BRIEF-BANC-2
    #[test]
    fn light_path_limit_cases() {
        let c = LightPath::parse("/{http://x/y}a/{urn:z}b/c").unwrap();
        assert_eq!(
            c.segments,
            vec![
                (Some("http://x/y".to_string()), "a".to_string()),
                (Some("urn:z".to_string()), "b".to_string()),
                (None, "c".to_string()),
            ]
        );
        for bad in ["/{}a", "/a//b", "/", "/a/", "", "/a{b}"] {
            assert!(
                matches!(LightPath::parse(bad), Err(SchemaError::Path { .. })),
                "{bad}"
            );
        }
    }

    // exigence: BRIEF-BANC-2
    #[test]
    fn schema_yaml_case_limits() {
        let empty = LightSchema::from_yaml("{}").unwrap();
        assert!(empty.lists.is_empty() && empty.leaf_lists.is_empty());
        let without_keys = LightSchema::from_yaml("lists:\n  - path: /a\n").unwrap();
        assert_eq!(without_keys.lists[0].keys.len(), 0);
        assert!(matches!(
            LightSchema::from_yaml("leaf_lists:\n  - pas-un-chemin\n"),
            Err(SchemaError::Path { .. })
        ));
        let message = LightSchema::from_yaml("lists: [: :")
            .unwrap_err()
            .to_string();
        assert!(message.contains("YAML"), "{message}");
    }

    // exigence: RFC6241-4.3-MUST-1
    #[test]
    fn rpc_error_display_and_xml() {
        let e = protocol_error(TagError::InUse, "busy");
        assert_eq!(e.to_string(), "rpc-error in-use (type protocol) : busy");
        let without_message = RpcError {
            message: None,
            ..e.clone()
        };
        assert!(without_message.to_string().ends_with("no message"));
        let names: Vec<String> = e.to_xml().children.iter().map(|n| n.name.clone()).collect();
        assert_eq!(
            names,
            ["error-type", "error-tag", "error-severity", "error-message"]
        );
        let warning = RpcError {
            severity: Severity::Warning,
            ..e.clone()
        };
        let reread_entry = RpcError::from_xml(&warning.to_xml()).unwrap();
        assert_eq!(reread_entry.severity, Severity::Warning);
        let complete = RpcError {
            app_tag: Some("t".into()),
            path: Some("/p".into()),
            info: vec![NodeXml::element(None, "x")],
            ..e
        };
        let names: Vec<String> = complete
            .to_xml()
            .children
            .iter()
            .map(|n| n.name.clone())
            .collect();
        assert_eq!(
            names,
            [
                "error-type",
                "error-tag",
                "error-severity",
                "error-app-tag",
                "error-path",
                "error-message",
                "error-info"
            ]
        );
        assert_eq!(RpcError::from_xml(&complete.to_xml()), Ok(complete));
    }

    // exigence: RFC6241-4.3-MUST-1
    #[test]
    fn rpc_error_unknown_values() {
        let element = |name: &str, text: &str| NodeXml::element(None, name).with_text(text);
        let base = |severity: &str| {
            NodeXml::element(None, "rpc-error")
                .with_child(element("error-type", " rpc "))
                .with_child(element("error-tag", "in-use"))
                .with_child(element("error-severity", severity))
        };
        assert_eq!(
            RpcError::from_xml(&base("warning")).unwrap().severity,
            Severity::Warning
        );
        assert!(matches!(
            RpcError::from_xml(&base("grave")),
            Err(XmlError::InvalidField { ref field, .. }) if field == "error-severity"
        ));
        assert_eq!(ALL_TAGS.len(), 20);
    }

    // exigence: BRIEF-BANC-2
    #[test]
    fn operations_removed_from_created_data() {
        let mut m = store();
        apply(
            &mut m,
            "<item><a>1</a><b>x</b><c nc:operation=\"merge\" operation=\"garde\"/></item>",
            ErrorOption::StopOnError,
        )
        .unwrap();
        let data = m.snapshot(Datastore::Running);
        let c = data.children[0].children[0].child(Some(NS), "c").unwrap();
        assert_eq!(c.attributes.len(), 1);
        assert_eq!(c.attributes[0].name, "operation");
        assert_eq!(c.attributes[0].namespace_names, None);
    }

    // simulator behavior: a candidate that has become equal to running again is no longer marked modified (no precise RFC requirement)
    #[test]
    fn candidate_equal_but_distinct_is_not_modified() {
        let mut m = store();
        m.edit(
            1,
            Datastore::Candidate,
            &config("<tag>t</tag>"),
            OperationDefault::Merge,
            ErrorOption::StopOnError,
        )
        .unwrap();
        assert!(m.candidate_modified());
        apply(&mut m, "<tag>t</tag>", ErrorOption::StopOnError).unwrap();
        assert!(!m.candidate_modified());
    }

    // exigence: RFC6241-6.2.5-MUST-1
    #[test]
    fn filter_leaf_header_and_foreign_attribute() {
        let d = data(&format!("<a xmlns=\"{NS}\">1</a><b xmlns=\"{NS}\"/>"));
        let empty = filter_of(&format!("<a xmlns=\"{NS}\">2</a>")).apply(&d);
        assert!(empty.children.is_empty());
        let one = filter_of(&format!("<a xmlns=\"{NS}\">1</a>")).apply(&d);
        assert_eq!(one.children.len(), 1);
        let f = xml(&format!(
            "<filter xmlns=\"{NS_NETCONF_BASE}\" foo=\"xpath\" xmlns:q=\"urn:q\" q:type=\"xpath\"/>"
        ));
        assert!(SubtreeFilter::parse(&f).is_ok());
    }

    // exigence: BRIEF-BANC-2
    #[test]
    fn unusual_xml_names() {
        assert!(NodeXml::parse("<_a/>").is_ok());
        assert_eq!(xml("<éa>x</éa>").name, "éa");
        assert!(syntax("<-a/>"));
        assert!(syntax("<.a/>"));
    }

    fn data(content: &str) -> NodeXml {
        xml(&format!(
            "<data xmlns=\"{NS_NETCONF_BASE}\">{content}</data>"
        ))
    }

    fn filter_of(content: &str) -> SubtreeFilter {
        let f = xml(&format!(
            "<filter xmlns=\"{NS_NETCONF_BASE}\" type=\"subtree\">{content}</filter>"
        ));
        SubtreeFilter::parse(&f).unwrap()
    }

    // exigence: RFC6241-6.2.1-MUST-1
    #[test]
    fn filter_type_unmanaged() {
        let f = xml(&format!(
            "<filter xmlns=\"{NS_NETCONF_BASE}\" type=\"xpath\"/>"
        ));
        let error = SubtreeFilter::parse(&f).unwrap_err();
        assert_eq!(error.tag, TagError::OperationNotSupported);
        let without_type = xml(&format!("<filter xmlns=\"{NS_NETCONF_BASE}\"/>"));
        assert!(SubtreeFilter::parse(&without_type).is_ok());
    }

    // exigence: RFC6241-6.2.5-MUST-2
    #[test]
    fn filter_multiple_contents_and_merge() {
        let d = data(&format!(
            "<i xmlns=\"{NS}\"><e><name>e1</name><mtu>1500</mtu><desc>d</desc></e><e><name>e2</name><mtu>9</mtu></e></i>"
        ));
        let and = filter_of(&format!(
            "<i xmlns=\"{NS}\"><e><name>e1</name><mtu>1500</mtu></e></i>"
        ))
        .apply(&d);
        assert_eq!(and.children[0].children.len(), 1);
        let none = filter_of(&format!(
            "<i xmlns=\"{NS}\"><e><name>e1</name><mtu>2000</mtu></e></i>"
        ))
        .apply(&d);
        assert!(none.children.is_empty());
        // Two selections on the same entry: merged, document order is kept.
        let union = filter_of(&format!(
            "<i xmlns=\"{NS}\"><e><name>e1</name><mtu/></e></i><i xmlns=\"{NS}\"><e><name>e1</name><desc/></e></i>"
        ))
        .apply(&d);
        assert_eq!(union.children.len(), 1);
        let entries = &union.children[0].children;
        assert_eq!(entries.len(), 1);
        let names: Vec<&str> = entries[0]
            .children
            .iter()
            .map(|n| n.name.as_str())
            .collect();
        assert_eq!(names, ["name", "mtu", "desc"]);
        // A selection that finds nothing does not retain the container.
        let nothing = filter_of(&format!("<i xmlns=\"{NS}\"><e><absent/></e></i>")).apply(&d);
        assert!(nothing.children.is_empty());
        // Match text with surrounding whitespace; filter leaf without child.
        let blanks =
            filter_of(&format!("<i xmlns=\"{NS}\"><e><name>  e2 </name></e></i>")).apply(&d);
        assert_eq!(blanks.children[0].children.len(), 1);
        let leaf = filter_of(&format!("<i xmlns=\"{NS}\"><e><mtu>9</mtu></e></i>")).apply(&d);
        assert_eq!(
            leaf.children[0].children[0].children[0].text.as_deref(),
            Some("e2")
        );
    }

    fn schema_composite() -> LightSchema {
        LightSchema::from_yaml(
            "lists:\n  - path: /{urn:test:u}top/{urn:test:u}item\n    keys: [a, b]\nleaf_lists:\n  - /{urn:test:u}top/{urn:test:u}tag\n",
        )
        .unwrap()
    }

    fn store() -> SimulatedStore {
        SimulatedStore::new(schema_composite(), None, true).unwrap()
    }

    fn config(content: &str) -> NodeXml {
        xml(&format!(
            "<config xmlns=\"{NS_NETCONF_BASE}\" xmlns:nc=\"{NS_NETCONF_BASE}\"><top xmlns=\"{NS}\">{content}</top></config>"
        ))
    }

    fn apply(
        m: &mut SimulatedStore,
        content: &str,
        option: ErrorOption,
    ) -> Result<(), Vec<RpcError>> {
        m.edit(
            1,
            Datastore::Running,
            &config(content),
            OperationDefault::Merge,
            option,
        )
    }

    fn items(m: &SimulatedStore) -> Vec<(String, String, Vec<String>)> {
        let data = m.snapshot(Datastore::Running);
        data.children
            .iter()
            .flat_map(|top| top.named_children(Some(NS), "item"))
            .map(|i| {
                let text = |name: &str| {
                    i.child(Some(NS), name)
                        .and_then(|n| n.text.clone())
                        .unwrap_or_default()
                };
                let others = i
                    .children
                    .iter()
                    .filter(|n| n.name != "a" && n.name != "b")
                    .map(|n| n.name.clone())
                    .collect();
                (text("a"), text("b"), others)
            })
            .collect()
    }

    // exigence: BRIEF-BANC-2
    #[test]
    fn list_with_composite_key() {
        let mut m = store();
        apply(
            &mut m,
            "<item><a>1</a><b>x</b></item><item><a>1</a><b>y</b></item>",
            ErrorOption::StopOnError,
        )
        .unwrap();
        assert_eq!(items(&m).len(), 2);
        apply(
            &mut m,
            "<item><a>1</a><b>x</b><c>z</c></item>",
            ErrorOption::StopOnError,
        )
        .unwrap();
        assert_eq!(
            items(&m),
            vec![
                ("1".to_string(), "x".to_string(), vec!["c".to_string()]),
                ("1".to_string(), "y".to_string(), vec![]),
            ]
        );
        apply(
            &mut m,
            "<item nc:operation=\"delete\"><a>1</a><b>y</b></item>",
            ErrorOption::StopOnError,
        )
        .unwrap();
        assert_eq!(items(&m).len(), 1);
        let errors = apply(
            &mut m,
            "<item nc:operation=\"delete\"><a>9</a><b>8</b></item>",
            ErrorOption::StopOnError,
        )
        .unwrap_err();
        assert_eq!(errors[0].tag, TagError::DataMissing);
        assert_eq!(errors[0].error_type, ErrorType::Application);
        assert_eq!(errors[0].path.as_deref(), Some("/top/item[a='9'][b='8']"));
        let errors = apply(&mut m, "<item><a>1</a></item>", ErrorOption::StopOnError).unwrap_err();
        assert_eq!(errors[0].tag, TagError::MissingElement);
        assert_eq!(errors[0].path.as_deref(), Some("/top/item"));
    }

    // exigence: BRIEF-BANC-2
    #[test]
    fn list_leaves_and_inherited_operations() {
        let mut m = store();
        apply(
            &mut m,
            "<tag>t1</tag><tag>t2</tag>",
            ErrorOption::StopOnError,
        )
        .unwrap();
        apply(
            &mut m,
            "<tag nc:operation=\"delete\">t1</tag><tag nc:operation=\"remove\">t9</tag>",
            ErrorOption::StopOnError,
        )
        .unwrap();
        let data = m.snapshot(Datastore::Running);
        let tags: Vec<_> = data.children[0]
            .named_children(Some(NS), "tag")
            .iter()
            .map(|t| t.text.clone().unwrap())
            .collect();
        assert_eq!(tags, ["t2"]);
        // A container deleted as a block; a second delete fails, remove succeeds.
        let out = "<top nc:operation=\"delete\" xmlns=\"urn:test:u\"/>";
        let delete = |m: &mut SimulatedStore, op: &str| {
            let c = xml(&format!(
                "<config xmlns=\"{NS_NETCONF_BASE}\" xmlns:nc=\"{NS_NETCONF_BASE}\">{}</config>",
                out.replace("delete", op)
            ));
            m.edit(
                1,
                Datastore::Running,
                &c,
                OperationDefault::Merge,
                ErrorOption::StopOnError,
            )
        };
        delete(&mut m, "delete").unwrap();
        assert!(m.snapshot(Datastore::Running).children.is_empty());
        let errors = delete(&mut m, "delete").unwrap_err();
        assert_eq!(errors[0].tag, TagError::DataMissing);
        delete(&mut m, "remove").unwrap();
        let errors = delete(&mut m, "bogus").unwrap_err();
        assert_eq!(errors[0].tag, TagError::BadAttribute);
        assert_eq!(errors[0].path.as_deref(), Some("/top"));
    }

    // exigence: BRIEF-BANC-2
    #[test]
    fn error_options_count_errors() {
        let mut m = store();
        apply(
            &mut m,
            "<item><a>1</a><b>x</b></item><item><a>2</a><b>x</b></item>",
            ErrorOption::StopOnError,
        )
        .unwrap();
        let duplicates = "<item nc:operation=\"create\"><a>1</a><b>x</b></item><item nc:operation=\"create\"><a>2</a><b>x</b></item>";
        let stop = apply(&mut m, duplicates, ErrorOption::StopOnError).unwrap_err();
        assert_eq!(stop.len(), 1);
        let sequence = apply(&mut m, duplicates, ErrorOption::ContinueOnError).unwrap_err();
        assert_eq!(sequence.len(), 2);
        let returned = apply(&mut m, duplicates, ErrorOption::RollbackOnError).unwrap_err();
        assert_eq!(returned.len(), 1);
        assert_eq!(items(&m).len(), 2);
    }

    // exigence: RFC6241-7.5-MUST-2
    #[test]
    fn locks_and_datastores() {
        let mut m = store();
        // commit refused when candidate is locked by another session, accepted for the holder.
        m.acquire_lock(Datastore::Candidate, 2).unwrap();
        assert_eq!(
            m.validate_candidate_datastore(1).unwrap_err().tag,
            TagError::InUse
        );
        m.validate_candidate_datastore(2).unwrap();
        // Releasing a lock twice: the second is an error.
        m.unlock(Datastore::Candidate, 2).unwrap();
        assert_eq!(
            m.unlock(Datastore::Candidate, 2).unwrap_err().tag,
            TagError::OperationFailed
        );
        // Copy to a datastore locked by another session.
        m.acquire_lock(Datastore::Candidate, 3).unwrap();
        let error = m
            .do_copy(
                1,
                Datastore::Candidate,
                CopySource::Datastore(Datastore::Running),
            )
            .unwrap_err();
        assert_eq!(error.tag, TagError::InUse);
        let bad_value = m
            .do_copy(3, Datastore::Candidate, CopySource::Config(data("")))
            .unwrap_err();
        assert_eq!(bad_value.tag, TagError::BadElement);
        // A copy of running to candidate leaves no difference.
        m.release_session(3);
        m.do_copy(
            1,
            Datastore::Candidate,
            CopySource::Datastore(Datastore::Running),
        )
        .unwrap();
        assert!(!m.candidate_modified());
        // delete-config of candidate: empty, hence different from running if running is not empty.
        apply(&mut m, "<tag>t</tag>", ErrorOption::StopOnError).unwrap();
        m.delete(1, Datastore::Candidate).unwrap();
        assert!(m.snapshot(Datastore::Candidate).children.is_empty());
        assert!(m.candidate_modified());
        // Running's locks are not released by the end of another session.
        m.acquire_lock(Datastore::Running, 5).unwrap();
        m.release_session(6);
        assert_eq!(m.lock_holder(Datastore::Running), Some(5));
        m.release_session(5);
        assert_eq!(m.lock_holder(Datastore::Running), None);
    }

    // exigence: BRIEF-BANC-2
    #[test]
    fn direct_replacement_and_count() {
        let mut m = store();
        assert_eq!(m.line_count(Datastore::Running), 1);
        let new = data(&format!("<top xmlns=\"{NS}\"><tag>t</tag></top>"));
        assert!(m.replace_data(Datastore::Running, new.clone()));
        assert_eq!(m.snapshot(Datastore::Running), new);
        assert_eq!(m.line_count(Datastore::Running), 5);
        assert!(!m.replace_data(Datastore::Running, config("")));
        let mut without = SimulatedStore::new(LightSchema::empty(), None, false).unwrap();
        assert!(!without.replace_data(Datastore::Candidate, data("")));
        assert!(!without.candidate_modified());
        assert!(
            without
                .read(Datastore::Candidate, Some(&filter_of("")))
                .is_err()
        );
        without.abandon_candidate(1);
        assert!(!without.owns_candidate());
    }

    // exigence: BRIEF-BANC-2
    #[test]
    fn config_initial_shared_without_unnecessary_copy() {
        let shared_flag = Arc::new(data(&format!("<top xmlns=\"{NS}\"/>")));
        let mut m = SimulatedStore::new(LightSchema::empty(), Some(Arc::clone(&shared_flag)), true)
            .unwrap();
        assert!(Arc::ptr_eq(&m.running, &shared_flag));
        // A modification with no effect does not detach the shared configuration.
        apply(&mut m, "", ErrorOption::StopOnError).unwrap();
        assert!(Arc::ptr_eq(&m.running, &shared_flag));
        apply(&mut m, "<x/>", ErrorOption::StopOnError).unwrap();
        assert!(!Arc::ptr_eq(&m.running, &shared_flag));
        assert!(!Arc::ptr_eq(m.candidate.as_ref().unwrap(), &m.running));
    }

    // exigence: RFC6241-8.4.1-MUST-1
    #[test]
    fn confirmation_keeps_old_config_and_expires() {
        let schema = LightSchema::from_yaml(&format!(
            "lists:\n  - path: /{{{NS}}}top/{{{NS}}}item\n    keys: [name]\n"
        ))
        .unwrap();
        let mut m = SimulatedStore::new(
            schema,
            Some(Arc::new(data(&format!(
                "<top xmlns=\"{NS}\"><item><name>a</name></item></top>"
            )))),
            true,
        )
        .unwrap();
        let candidate = data(&format!(
            "<top xmlns=\"{NS}\"><item><name>b</name></item></top>"
        ));
        assert!(m.replace_data(Datastore::Candidate, candidate));
        assert!(
            m.confirmed_commit(
                9,
                std::time::Duration::from_secs(5),
                Some("jeton"),
                None,
                std::time::Duration::ZERO
            )
            .is_ok()
        );
        assert_eq!(
            m.confirmation_pending().map(|c| c.deadline),
            Some(std::time::Duration::from_secs(5))
        );
        assert!(m.verify_expiration(std::time::Duration::from_secs(5), false));
        assert_eq!(
            m.snapshot(Datastore::Running),
            data(&format!(
                "<top xmlns=\"{NS}\"><item><name>a</name></item></top>"
            ))
        );
    }
}
