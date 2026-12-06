//! XML codec for YANG data, with `quick-xml` (WP102 contract).
//!
//! Four functions: [`decoder_xml`] and [`encoder_xml`] for data trees (`<data>`,
//! `<config>`), [`decoder_edition_xml`] and [`encoder_edition_xml`] for edits
//! (`<edit-config>`). Invariants:
//!
//! - **I12** `decoder_xml(encoder_xml(a)) == a`, and `encoder_xml` is stable (re-encoding the tree
//!   decoded from the output gives the same bytes). Decoding
//!   is done with `scope: All` if the tree contains `config false` nodes (with
//!   `Config` they are rejected: `NodeNotConfig`), and with `attribute_default: true` if the
//!   encoding had `mark_defaults: true` (the marks then make the round trip);
//! - **I13** for a canonical edit `e` (see `merge.rs`):
//!   `decoder_edition_xml(schema, encoder_edition_xml(&e, o)?.as_bytes(), d) == e` (equality of
//!   `Edition`, that is, of the `roots`). Known exceptions: a `delete` / `remove` node carrying
//!   `value: Some(Chain(""))` (read back with `None`, see the decoder); an edit where a value of
//!   `yang:key` / `yang:value` contains both `'` and `"` (the encoding fails, see
//!   [`encoder_edition_xml`]); a non-canonical edit.
//!
//! Precondition of [`encoder_xml`]: the tree respects I1 (all its values are conformant). M1 says
//! nothing about a `instance-identifier` whose key value mixes `'` and `"` (not representable in
//! XPath 1.0): `DataValue::conforms_to` of `nos-data` rejects it (`InvalidValue`), so a valid tree
//! does not contain one, and the output is never wrong.
//!
//! # Input
//!
//! - A sequence of top-level elements, or a single `<config>` / `<data>` element of the namespace
//!   `urn:ietf:params:xml:ns:netconf:base:1.0` that contains them. If the first element is that
//!   wrapper, it is the only top-level element (otherwise `XmlMalformed`). An empty wrapper, or
//!   a document with no element (empty or blank bytes), gives an empty tree (an edit).
//! - UTF-8 is mandatory (a UTF-8 BOM is tolerated); an XML declaration is accepted if its
//!   `encoding` is absent or equals `UTF-8` (case-insensitive), otherwise `XmlMalformed`.
//! - `<!DOCTYPE`: `ForbiddenDoctype`. Only the five predefined entities and character references are
//!   recognized; any other entity: `XmlMalformed`. CDATA sections are text.
//!   Comments and processing instructions are ignored.
//! - Nesting depth greater than `max_depth`: `ExcessiveDepth`. The decoder
//!   must never panic, whatever the input.
//! - The namespace of each element is resolved through the `xmlns` in scope; it designates the module
//!   (`YangContext::module_by_namespace`). Unknown: `UnknownNamespace` (or element ignored
//!   with `Unknowns::Ignore`). A child element may change namespace (`augment`).
//! - Unknown element under its parent: `UnknownPath` (or ignored, with its content, with
//!   `Unknowns::Ignore`). Unknown attribute: `UnknownAttribute` (or ignored with `Ignore`); the
//!   `xmlns` declarations are always allowed.
//! - Leaf text taken as is, without whitespace removal. Non-blank
//!   text in a container or list, or an open child element in a leaf or
//!   leaf-list: `IncompatibleKind`. Order of checks: when a child element opens under
//!   a parent of leaf or leaf-list kind, the kind mismatch (`IncompatibleKind`) is
//!   checked and rejected first, before even the child's namespace
//!   check (including if its namespace is unknown or if the option `Unknowns::Ignore`
//!   is active). Whitespace between ignored elements.
//! - Invalid value: `InvalidValue`. List entry without all its keys:
//!   `MissingKeys`. Keys accepted at any position in the entry. Same node
//!   twice (leaf, container, list entry with the same keys,
//!   leaf-list entry with the same value): `DuplicatedItem`. Nodes of several
//!   cases of a choice: `MultipleCases`. Node `config false` with `scope: Config`: `NodeNotConfig`.
//! - Values that depend on the XML: a `identityref` `pref:name` (prefix bound by a
//!   `xmlns` in scope to a module namespace; without prefix: default
//!   namespace in scope) is translated into `module:name` before `DataValue::from_lexical`; an
//!   unbound prefix gives `InvalidValue`. A `instance-identifier` sees each `pref:name` translated into
//!   `module:name`, including in the predicates (RFC 7950 §9.13.2).
//!
//! # Canonical output (byte for byte)
//!
//! - No XML declaration. Double quotes. No superfluous space in a tag.
//! - Each top-level element, and each element that changes module relative to its
//!   parent, carries `xmlns="<namespace of the module>"`. The others do not carry any.
//! - The prefixes that a value needs (`identityref`, `instance-identifier`) are declared
//!   on the leaf element itself in the form `xmlns:<YANG prefix of the module>="<namespace>"` (prefix of `InfoModule::path_prefix`);
//!   if two modules of the same value have the same prefix, the
//!   second gets the prefix followed by `2`, then `3`... in
//!   order of first use. In a `instance-identifier`, all names (steps and predicate
//!   keys) are prefixed. A `identityref` is written `prefix:name`.
//! - **Reserved prefixes**: `nc`, `yang`, `wd`, `xml` and `xmlns` are never assigned to a module.
//!   If the YANG prefix of a module is one of them (or resembles a prefix already taken in the
//!   same value), the collision rule applies: we add `2`, then `3`... (`nc` gives `nc2`).
//! - **`yang:key` and `yang:value`** (edits): their values `identityref` are written `prefix:name`
//!   and `instance-identifier` as in a leaf text (prefixed names); the
//!   necessary `xmlns:prefix` are declared **on the element that carries the attribute** (hence sorted with its other
//!   `xmlns:*`). On decoding, prefixes are resolved with the `xmlns` in scope on this element and
//!   translated into `module:name` before `from_lexical`. The key names of `yang:key` are written without
//!   prefix; on decoding, a prefix must designate the module of the list. The order of keys in
//!   `yang:key` is imposed: it must strictly follow the order of the `key` clause of the YANG schema.
//! - **`yang:key` / `yang:value` literals**: XPath 1.0 syntax, without escaping: value between
//!   apostrophes, or between quotes if it contains an apostrophe. A value that contains both
//!   kinds of quotes is not representable: on decoding `InvalidAttribute`; on
//!   encoding `encoder_edition_xml` returns `Err(InvalidAttribute)` (never a wrong output).
//! - The `nc` prefixes (`urn:ietf:params:xml:ns:netconf:base:1.0`), `yang`
//!   (`urn:ietf:params:xml:ns:yang:1`) and `wd` (`urn:ietf:params:xml:ns:netconf:default:1.0`) are
//!   declared on the top-level element of which a descendant (or the element itself) needs them.
//! - Attribute order: `xmlns`, then the `xmlns:*` sorted by prefix (byte order), then
//!   `nc:operation`, `yang:insert`, `yang:key` / `yang:value`, `wd:default`.
//! - Escaping: `&` `<` `>` in text; `&` `<` `"` in attributes; `\r` is written `&#13;`
//!   (text and attributes). Nothing else is escaped.
//! - Element without content: `<name/>` (container without child, leaf `empty`, empty string).
//! - Child order: I5. A `ordered-by user` list follows the order of the tree.
//! - Indented mode (`indentation: Some(n)`): one element per line, `n` spaces per level,
//!   separator `\n`, no `\n` at the end; a leaf fits on one line. Compact mode: no
//!   space nor `\n`.
//! - `Envelope::Config` / `Data`: `<config xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">…</config>`
//!   (`data` likewise). Empty tree without wrapper: empty string; with wrapper: `<data xmlns="…"/>`.
//! - `mark_defaults: true`: the `is_default()` nodes carry `wd:default="true"` (RFC 6243 §6).
//!   Otherwise, the mark is not written.
//!
//! Worked examples: contract proposal, section "XML codec".

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use nos_yang::context::{SchemaNodeId, YangContext};
use nos_yang::schema::{NodeKind, NodeSchema, TypeKind};
use quick_xml::events::Event;
use quick_xml::{Reader, XmlVersion};

use crate::errors::DataError;
use crate::merge::{Edition, Insertion, NodeEdition, OperationKind};
use crate::path::{DataPath, Predicate, Step};
use crate::tree::{DataTree, NodeView, Position};
use crate::validation::Scope;
use crate::value::DataValue;

const NS_NETCONF_BASE: &str = "urn:ietf:params:xml:ns:netconf:base:1.0";
const NS_YANG_1: &str = "urn:ietf:params:xml:ns:yang:1";
const NS_WITH_DEFAULTS: &str = "urn:ietf:params:xml:ns:netconf:default:1.0";
const RESERVED_PREFIXES: &[&str] = &["nc", "yang", "wd", "xml", "xmlns"];

/// What to do with elements and attributes unknown to the schema.
///
/// ```
/// use nos_data::codec_xml::Unknowns;
///
/// assert_eq!(Unknowns::default(), Unknowns::Reject);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Unknowns {
    /// Error (`UnknownPath`, `UnknownNamespace`, `UnknownAttribute`).
    #[default]
    Reject,
    /// Ignore the element (with its content) or the attribute.
    Ignore,
}

/// NETCONF wrapper written around the data.
///
/// ```
/// use nos_data::codec_xml::Envelope;
///
/// assert_ne!(Envelope::Config, Envelope::Data);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Envelope {
    /// `<config>` (content of a `<edit-config>` or of a `<copy-config>`).
    Config,
    /// `<data>` (response to `<get>` / `<get-config>`).
    Data,
}

/// Decoding options.
///
/// ```
/// use nos_data::codec_xml::{Unknowns, DecodingOptions};
/// use nos_data::validation::Scope;
///
/// let o = DecodingOptions::default();
/// assert_eq!((o.scope, o.unknown_fields, o.attribute_default, o.max_depth), (Scope::Config, Unknowns::Reject, false, 256));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DecodingOptions {
    /// `Config`: a `config false` node is rejected (`NodeNotConfig`). `All`: allowed.
    pub scope: Scope,
    /// Handling of unknown elements and attributes. **Recommendation: `Reject` for any
    /// sync or drift detection** (an ignored element is data silently lost);
    /// `Ignore` is reserved for exploration, with the `*_detaille` functions which return the list
    /// of ignored elements.
    pub unknown_fields: Unknowns,
    /// Read the `wd:default` attribute of **trees** (RFC 6243 §6, values `true`, `false`, `1`, `0`,
    /// other: `InvalidAttribute`): `true` / `1` marks the node with `define_default` (its value must
    /// be an effective default of the node, otherwise `InvalidValue`). If `false`, the attribute is treated
    /// as an unknown attribute. **Edits**: in J1, `wd:default` is always rejected
    /// (`UnknownAttribute`), whatever this option (RFC 6243 §2.3.3 only concerns
    /// servers; to revisit if a device requires it).
    pub attribute_default: bool,
    /// Maximum nesting of elements (the wrapper does not count).
    pub max_depth: usize,
}

impl Default for DecodingOptions {
    /// `Config`, `Reject`, `attribute_default: false`, `max_depth: 256`.
    fn default() -> DecodingOptions {
        DecodingOptions {
            scope: Scope::Config,
            unknown_fields: Unknowns::Reject,
            attribute_default: false,
            max_depth: 256,
        }
    }
}

/// Encoding options.
///
/// ```
/// use nos_data::codec_xml::EncodingOptions;
///
/// let o = EncodingOptions::default();
/// assert_eq!((o.indentation, o.envelope, o.mark_defaults), (None, None, false));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct EncodingOptions {
    /// `None`: compact. `Some(n)`: indented by `n` spaces per level.
    pub indentation: Option<u8>,
    /// Wrapper to write, or `None`.
    pub envelope: Option<Envelope>,
    /// Write `wd:default="true"` on marked nodes (trees only).
    pub mark_defaults: bool,
}

/// Element or attribute ignored by a decoding with `Unknowns::Ignore`.
///
/// ```
/// use nos_data::path::DataPath;
/// use nos_data::codec_xml::ElementIgnore;
///
/// let e = ElementIgnore {
///     parent: DataPath::root(),
///     space: "urn:other".to_owned(),
///     name: "unknown".to_owned(),
///     is_attribute: false,
/// };
/// assert!(!e.is_attribute);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ElementIgnore {
    /// Path of the node that contained the ignored element (for an attribute: of the node that carried it; the
    /// root for a top-level element).
    pub parent: DataPath,
    /// Namespace URI; empty string if there is none.
    pub space: String,
    /// Local name of the element or attribute.
    pub name: String,
    /// `true` for an attribute, `false` for an element.
    pub is_attribute: bool,
}

// -------------------------------------------------------------------------------------------------
// XML namespace handling and prefixes
// -------------------------------------------------------------------------------------------------

#[derive(Default, Clone)]
struct SpaceScope {
    by_default: Option<String>,
    bindings: Vec<(String, String)>,
}

#[derive(Default)]
struct SpacesTracking {
    stacks: Vec<SpaceScope>,
}

impl SpacesTracking {
    fn open(&mut self) {
        self.stacks.push(SpaceScope::default());
    }

    fn close(&mut self) {
        self.stacks.pop();
    }

    fn fix_by_default(&mut self, uri: String) {
        if let Some(latest) = self.stacks.last_mut() {
            latest.by_default = Some(uri);
        }
    }

    fn bind_prefix(&mut self, path_prefix: String, uri: String) {
        if let Some(latest) = self.stacks.last_mut() {
            latest.bindings.push((path_prefix, uri));
        }
    }

    fn default_space(&self) -> &str {
        for scope in self.stacks.iter().rev() {
            if let Some(ref d) = scope.by_default {
                return d.as_str();
            }
        }
        ""
    }

    fn resolve_prefix(&self, path_prefix: &str) -> Option<&str> {
        if path_prefix == "xml" {
            return Some("http://www.w3.org/XML/1998/namespace");
        }
        for scope in self.stacks.iter().rev() {
            for (p, u) in scope.bindings.iter().rev() {
                if p == path_prefix {
                    return Some(u.as_str());
                }
            }
        }
        None
    }
}

// -------------------------------------------------------------------------------------------------
// Escaping and prefix allocation
// -------------------------------------------------------------------------------------------------

fn escape_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\r' => out.push_str("&#13;"),
            _ => out.push(c),
        }
    }
    out
}

fn escape_attribute(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '"' => out.push_str("&quot;"),
            '\r' => out.push_str("&#13;"),
            _ => out.push(c),
        }
    }
    out
}

fn position_in_text(bytes: &[u8], offset: usize) -> (u32, u32) {
    let offset = offset.min(bytes.len());
    let mut line = 1u32;
    let mut line_start = 0usize;
    for (i, &b) in bytes[..offset].iter().enumerate() {
        if b == b'\n' {
            line += 1;
            line_start = i + 1;
        }
    }
    let column = (offset - line_start + 1) as u32;
    (line, column)
}

fn allocate_prefixes(
    modules: &[&str],
    ctx: &YangContext,
) -> (Vec<(String, String)>, BTreeMap<String, String>) {
    let mut module_to_prefix = BTreeMap::new();
    let mut prefixes_taken = HashSet::new();

    for &m in modules {
        if module_to_prefix.contains_key(m) {
            continue;
        }
        let base_pref = match ctx.module_ref(m) {
            Some(info) => info.path_prefix.as_str(),
            None => m,
        };

        let is_reserved = RESERVED_PREFIXES.contains(&base_pref);
        let mut candidate = if is_reserved {
            format!("{base_pref}2")
        } else {
            base_pref.to_owned()
        };

        let mut counter = if is_reserved { 2 } else { 1 };
        while prefixes_taken.contains(&candidate) {
            counter += 1;
            candidate = format!("{base_pref}{counter}");
        }

        prefixes_taken.insert(candidate.clone());
        module_to_prefix.insert(m.to_owned(), candidate);
    }

    let mut declarations = Vec::new();
    for (m, pref) in &module_to_prefix {
        let uri = match ctx.module_ref(m) {
            Some(info) => info.namespace.clone(),
            None => String::new(),
        };
        declarations.push((pref.clone(), uri));
    }
    declarations.sort_by(|a, b| a.0.cmp(&b.0));

    (declarations, module_to_prefix)
}

fn union_contains_kind(tf: &nos_yang::schema::LeafType<'_>, wanted: TypeKind) -> bool {
    let resolved = tf.resolved_type();
    if resolved.kind() == wanted {
        return true;
    }
    if resolved.kind() == TypeKind::Union {
        return resolved
            .union_members()
            .iter()
            .any(|m| union_contains_kind(m, wanted));
    }
    false
}

fn resolve_text_value(
    schema: NodeSchema<'_>,
    text: &str,
    spaces: &SpacesTracking,
    node_path: &DataPath,
    ctx: &YangContext,
) -> Result<String, DataError> {
    let Some(tf) = schema.leaf_type().map(|t| t.resolved_type()) else {
        return Ok(text.to_owned());
    };

    match tf.kind() {
        TypeKind::Identityref => translate_identityref_lexical(text, spaces, node_path, ctx),
        TypeKind::InstanceIdentifier => {
            translate_instance_identifier_lexical(text, spaces, node_path, ctx)
        }
        TypeKind::Union => {
            if union_contains_kind(&tf, TypeKind::Identityref)
                && let Some(translation) =
                    translate_identityref_lexical(text, spaces, node_path, ctx)
                        .ok()
                        .filter(|t| {
                            matches!(
                                DataValue::from_lexical(schema, t),
                                Ok(DataValue::Identityref(_))
                            )
                        })
            {
                return Ok(translation);
            }
            if union_contains_kind(&tf, TypeKind::InstanceIdentifier)
                && let Some(translation) =
                    translate_instance_identifier_lexical(text, spaces, node_path, ctx)
                        .ok()
                        .filter(|t| {
                            matches!(
                                DataValue::from_lexical(schema, t),
                                Ok(DataValue::InstanceIdentifier(_))
                            )
                        })
            {
                return Ok(translation);
            }
            Ok(text.to_owned())
        }
        _ => Ok(text.to_owned()),
    }
}

fn translate_identityref_lexical(
    text: &str,
    spaces: &SpacesTracking,
    node_path: &DataPath,
    ctx: &YangContext,
) -> Result<String, DataError> {
    let (prefixe_opt, name) = match text.split_once(':') {
        Some((p, n)) => (Some(p), n),
        None => (None, text),
    };

    let space = match prefixe_opt {
        Some(p) => match spaces.resolve_prefix(p) {
            Some(uri) => uri,
            None => {
                return Err(DataError::InvalidValue {
                    path: node_path.clone(),
                    value: text.to_owned(),
                    reason: format!("XML prefix '{p}' not declared"),
                    label_app: None,
                });
            }
        },
        None => {
            let def = spaces.default_space();
            if def.is_empty() {
                return Err(DataError::InvalidValue {
                    path: node_path.clone(),
                    value: text.to_owned(),
                    reason: "no default namespace for the identity".to_owned(),
                    label_app: None,
                });
            }
            def
        }
    };

    let Some(info) = ctx.module_by_namespace(space) else {
        return Err(DataError::InvalidValue {
            path: node_path.clone(),
            value: text.to_owned(),
            reason: format!("no module for the namespace '{space}'"),
            label_app: None,
        });
    };

    Ok(format!("{}:{}", info.name, name))
}

fn translate_instance_identifier_lexical(
    text: &str,
    spaces: &SpacesTracking,
    node_path: &DataPath,
    ctx: &YangContext,
) -> Result<String, DataError> {
    if !text.starts_with('/') {
        return Err(DataError::InvalidValue {
            path: node_path.clone(),
            value: text.to_owned(),
            reason: "an instance-identifier must start with '/'".to_owned(),
            label_app: None,
        });
    }

    let mut out = String::with_capacity(text.len() + 16);
    let mut remains = text;

    while let Some(apres_slash) = remains.strip_prefix('/') {
        out.push('/');
        let increment_end = apres_slash
            .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-' | ':')))
            .unwrap_or(apres_slash.len());
        let (pas_str, sequence) = apres_slash.split_at(increment_end);
        if pas_str.is_empty() {
            return Err(DataError::InvalidValue {
                path: node_path.clone(),
                value: text.to_owned(),
                reason: "empty step in the instance-identifier".to_owned(),
                label_app: None,
            });
        }

        let (prefix_opt, local_nom) = match pas_str.split_once(':') {
            Some((p, n)) => (Some(p), n),
            None => (None, pas_str),
        };

        if let Some(p) = prefix_opt {
            let Some(uri) = spaces.resolve_prefix(p) else {
                return Err(DataError::InvalidValue {
                    path: node_path.clone(),
                    value: text.to_owned(),
                    reason: format!("XML prefix '{p}' not declared in the instance-identifier"),
                    label_app: None,
                });
            };
            let Some(info) = ctx.module_by_namespace(uri) else {
                return Err(DataError::InvalidValue {
                    path: node_path.clone(),
                    value: text.to_owned(),
                    reason: format!("module not found for '{uri}'"),
                    label_app: None,
                });
            };
            out.push_str(&info.name);
            out.push(':');
            out.push_str(local_nom);
        } else {
            let def = spaces.default_space();
            if let Some(info) = (!def.is_empty())
                .then(|| ctx.module_by_namespace(def))
                .flatten()
            {
                out.push_str(&info.name);
                out.push(':');
            }
            out.push_str(local_nom);
        }

        let mut after_step = sequence;
        while after_step.starts_with('[') {
            let mut in_quote: Option<char> = None;
            let mut bracket_end = None;
            for (idx, cur_path) in after_step.char_indices().skip(1) {
                if let Some(q) = in_quote {
                    if cur_path == q {
                        in_quote = None;
                    }
                } else if cur_path == '\'' || cur_path == '"' {
                    in_quote = Some(cur_path);
                } else if cur_path == ']' {
                    bracket_end = Some(idx);
                    break;
                }
            }

            let Some(bracket_end) = bracket_end else {
                return Err(DataError::InvalidValue {
                    path: node_path.clone(),
                    value: text.to_owned(),
                    reason: "unclosed predicate in the instance-identifier".to_owned(),
                    label_app: None,
                });
            };
            let predicate_body = &after_step[1..bracket_end];
            out.push('[');

            if let Some((left, right)) = predicate_body.split_once('=') {
                let left_trim = left.trim();
                let right_trim = right.trim();
                if let Some((p, n)) = left_trim.split_once(':') {
                    let Some(uri) = spaces.resolve_prefix(p) else {
                        return Err(DataError::InvalidValue {
                            path: node_path.clone(),
                            value: text.to_owned(),
                            reason: format!("XML prefix '{p}' not declared"),
                            label_app: None,
                        });
                    };
                    let Some(info) = ctx.module_by_namespace(uri) else {
                        return Err(DataError::InvalidValue {
                            path: node_path.clone(),
                            value: text.to_owned(),
                            reason: format!("module not found for '{uri}'"),
                            label_app: None,
                        });
                    };
                    out.push_str(&info.name);
                    out.push(':');
                    out.push_str(n);
                } else {
                    out.push_str(left_trim);
                }
                out.push('=');
                out.push_str(right_trim);
            } else {
                out.push_str(predicate_body.trim());
            }

            out.push(']');
            after_step = &after_step[bracket_end + 1..];
        }

        remains = after_step;
    }

    if !remains.is_empty() {
        return Err(DataError::InvalidValue {
            path: node_path.clone(),
            value: text.to_owned(),
            reason: format!("unexpected characters in the instance-identifier: '{remains}'"),
            label_app: None,
        });
    }

    Ok(out)
}

fn parse_yang_key(
    value_attr: &str,
    list_schema: NodeSchema<'_>,
    spaces: &SpacesTracking,
    path_elem: &DataPath,
    ctx: &YangContext,
) -> Result<Predicate, DataError> {
    let err_invalid = || DataError::InvalidAttribute {
        path: path_elem.clone(),
        attribute: "key".to_owned(),
        value: value_attr.to_owned(),
    };

    let schema_keys = list_schema.keys();
    let mut remains = value_attr.trim();
    let mut parsed_keys = Vec::new();

    while !remains.is_empty() {
        if !remains.starts_with('[') {
            return Err(err_invalid());
        }
        let bytes = remains.as_bytes();
        let mut i = 1;

        let mut dev_pos = None;
        while i < bytes.len() {
            if bytes[i] == b'=' {
                dev_pos = Some(i);
                i += 1;
                break;
            } else if bytes[i] == b']' {
                return Err(err_invalid());
            }
            i += 1;
        }
        let Some(eq) = dev_pos else {
            return Err(err_invalid());
        };
        let raw_key_name = remains[1..eq].trim();

        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            return Err(err_invalid());
        }
        let delim = bytes[i];
        if delim != b'\'' && delim != b'"' {
            return Err(err_invalid());
        }
        let val_start = i + 1;
        i += 1;

        while i < bytes.len() && bytes[i] != delim {
            i += 1;
        }
        if i >= bytes.len() {
            return Err(err_invalid());
        }
        let val_end = i;
        i += 1;

        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b']' {
            return Err(err_invalid());
        }
        i += 1;

        let val_str = &remains[val_start..val_end];

        let (prefix_opt, local_nom) = match raw_key_name.split_once(':') {
            Some((p, n)) => (Some(p), n),
            None => (None, raw_key_name),
        };
        if let Some(p) = prefix_opt {
            let is_current_module = p == list_schema.module()
                || spaces
                    .resolve_prefix(p)
                    .is_some_and(|ns| ns == list_schema.namespace());
            if !is_current_module {
                return Err(err_invalid());
            }
        }

        parsed_keys.push((local_nom.to_owned(), val_str.to_owned()));
        remains = remains[i..].trim();
    }

    if parsed_keys.len() != schema_keys.len() {
        return Err(err_invalid());
    }

    let mut result_keys = Vec::new();
    for (schema_cle, (key_name, val_str)) in schema_keys.iter().zip(parsed_keys) {
        if schema_cle.name() != key_name {
            return Err(err_invalid());
        }
        let val_resolved = resolve_text_value(*schema_cle, &val_str, spaces, path_elem, ctx)
            .map_err(|_| err_invalid())?;
        let canonical_form = match DataValue::from_lexical(*schema_cle, &val_resolved) {
            Ok(v) => v.canonical_form(),
            Err(_) => return Err(err_invalid()),
        };
        result_keys.push((key_name, canonical_form));
    }

    Ok(Predicate::Keys(result_keys))
}

// -------------------------------------------------------------------------------------------------
// Intermediate tree for decoding
// -------------------------------------------------------------------------------------------------

enum ReadData<'s> {
    Leaf {
        schema: NodeSchema<'s>,
        name: String,
        module: String,
        value: DataValue,
        is_default: bool,
    },
    LeavesList {
        schema: NodeSchema<'s>,
        name: String,
        module: String,
        value: DataValue,
        is_default: bool,
    },
    Container {
        schema: NodeSchema<'s>,
        name: String,
        module: String,
        is_presence: bool,
        children: Vec<ReadData<'s>>,
    },
    ListEntry {
        schema: NodeSchema<'s>,
        name: String,
        module: String,
        keys: Vec<(String, DataValue)>,
        children: Vec<ReadData<'s>>,
    },
}

impl<'s> ReadData<'s> {
    fn name(&self) -> &str {
        match self {
            ReadData::Leaf { name, .. }
            | ReadData::LeavesList { name, .. }
            | ReadData::Container { name, .. }
            | ReadData::ListEntry { name, .. } => name.as_str(),
        }
    }

    fn module(&self) -> &str {
        match self {
            ReadData::Leaf { module, .. }
            | ReadData::LeavesList { module, .. }
            | ReadData::Container { module, .. }
            | ReadData::ListEntry { module, .. } => module.as_str(),
        }
    }
}

struct FrameElem<'s> {
    schema_node: Option<NodeSchema<'s>>,
    name: String,
    module: String,
    path: DataPath,
    is_envelope: bool,
    is_ignored: bool,
    accented_text: String,
    has_text: bool,
    seen_children: HashSet<DataPath>,
    seen_choices: HashMap<SchemaNodeId, SchemaNodeId>,
    children: Vec<ReadData<'s>>,
    collected_keys: Vec<(String, DataValue)>,
    is_default: bool,
    operation: Option<OperationKind>,
    insertion: Option<Insertion>,
    revision_children: Vec<NodeEdition>,
    attr_insert: Option<String>,
    attr_key: Option<String>,
    attr_val: Option<String>,
}

fn update_edition_paths(nodes: &mut [NodeEdition], former: &DataPath, new_value: &DataPath) {
    for ed in nodes {
        if former.is_prefix_of(&ed.path) {
            let remains = &ed.path.steps()[former.depth()..];
            let mut n_steps = new_value.steps().to_vec();
            n_steps.extend_from_slice(remains);
            ed.path = DataPath::from_steps(n_steps);
        }
        update_edition_paths(&mut ed.children, former, new_value);
    }
}

fn update_seen_paths(seen: &mut HashSet<DataPath>, former: &DataPath, new_value: &DataPath) {
    let updated: HashSet<DataPath> = seen
        .drain()
        .map(|path| {
            if former.is_prefix_of(&path) {
                let remains = &path.steps()[former.depth()..];
                let mut n_steps = new_value.steps().to_vec();
                n_steps.extend_from_slice(remains);
                DataPath::from_steps(n_steps)
            } else {
                path
            }
        })
        .collect();
    *seen = updated;
}

// -------------------------------------------------------------------------------------------------
// Main decoder
// -------------------------------------------------------------------------------------------------

struct Decoder<'s> {
    schema: &'s Arc<YangContext>,
    options: &'s DecodingOptions,
    spaces: SpacesTracking,
    stack: Vec<FrameElem<'s>>,
    ignored_fields: Vec<ElementIgnore>,
    depth: usize,
    depth_ignored: usize,
    envelope_view: bool,
    envelope_closed: bool,
    first_seen_element: bool,
    mode_edition: bool,
    root_seen_children: HashSet<DataPath>,
    root_seen_choices: HashMap<SchemaNodeId, SchemaNodeId>,
    tree_roots: Vec<ReadData<'s>>,
    edition_roots: Vec<NodeEdition>,
}

impl<'s> Decoder<'s> {
    fn new(schema: &'s Arc<YangContext>, options: &'s DecodingOptions, mode_edition: bool) -> Self {
        Decoder {
            schema,
            options,
            spaces: SpacesTracking::default(),
            stack: Vec::new(),
            ignored_fields: Vec::new(),
            depth: 0,
            depth_ignored: 0,
            envelope_view: false,
            envelope_closed: false,
            first_seen_element: false,
            mode_edition,
            root_seen_children: HashSet::new(),
            root_seen_choices: HashMap::new(),
            tree_roots: Vec::new(),
            edition_roots: Vec::new(),
        }
    }

    fn current_parent_path(&self) -> DataPath {
        for frame in self.stack.iter().rev() {
            if !frame.is_envelope && !frame.is_ignored {
                return frame.path.clone();
            }
        }
        DataPath::root()
    }

    fn parent_schema_current(&self) -> Option<NodeSchema<'s>> {
        for frame in self.stack.iter().rev() {
            if !frame.is_envelope && !frame.is_ignored {
                return frame.schema_node;
            }
        }
        None
    }

    fn open_item(
        &mut self,
        e: &quick_xml::events::BytesStart<'_>,
        bytes: &[u8],
        pos: usize,
    ) -> Result<(), DataError> {
        let err_malformed = |reason: String| {
            let (line, column) = position_in_text(bytes, pos);
            DataError::XmlMalformed {
                line,
                column,
                reason,
            }
        };

        if self.envelope_closed {
            return Err(err_malformed(
                "element after the end of the NETCONF envelope".to_owned(),
            ));
        }

        self.spaces.open();

        let mut attributes_raw = Vec::new();
        for a_res in e.attributes() {
            let a = a_res.map_err(|err| err_malformed(err.to_string()))?;
            let k_str = a.key.as_ref();
            let v_str = a
                .normalized_value(XmlVersion::Implicit1_0)
                .map_err(|err| err_malformed(err.to_string()))?;

            if k_str == "xmlns" {
                self.spaces.fix_by_default(v_str.into_owned());
            } else if let Some(pref) = k_str.strip_prefix("xmlns:") {
                self.spaces.bind_prefix(pref.to_owned(), v_str.into_owned());
            } else {
                attributes_raw.push((k_str.to_owned(), v_str.into_owned()));
            }
        }

        let qname = e.name();
        let raw_tag = qname.as_ref();
        let (pref_elem, local_tag) = match raw_tag.split_once(':') {
            Some((p, n)) => (Some(p), n),
            None => (None, raw_tag),
        };

        let uri_elem = match pref_elem {
            Some(p) => match self.spaces.resolve_prefix(p) {
                Some(u) => u.to_owned(),
                None => {
                    return Err(err_malformed(format!("XML prefix '{p}' not declared")));
                }
            },
            None => self.spaces.default_space().to_owned(),
        };

        let is_first = !self.first_seen_element;
        self.first_seen_element = true;

        let is_envelope = is_first
            && uri_elem == NS_NETCONF_BASE
            && (local_tag == "config" || local_tag == "data");

        if is_envelope {
            self.envelope_view = true;
            if let Some((attr_k, _)) = attributes_raw.into_iter().next() {
                return Err(DataError::UnknownAttribute {
                    path: DataPath::root(),
                    attribute: attr_k,
                });
            }
            self.stack.push(FrameElem {
                schema_node: None,
                name: local_tag.to_owned(),
                module: String::new(),
                path: DataPath::root(),
                is_envelope: true,
                is_ignored: false,
                accented_text: String::new(),
                has_text: false,
                seen_children: HashSet::new(),
                seen_choices: HashMap::new(),
                children: Vec::new(),
                collected_keys: Vec::new(),
                is_default: false,
                operation: None,
                insertion: None,
                revision_children: Vec::new(),
                attr_insert: None,
                attr_key: None,
                attr_val: None,
            });
            return Ok(());
        }

        self.depth += 1;
        if self.depth > self.options.max_depth {
            return Err(DataError::ExcessiveDepth {
                limit: self.options.max_depth,
            });
        }

        if self.depth_ignored > 0 {
            self.depth_ignored += 1;
            self.stack.push(FrameElem {
                schema_node: None,
                name: local_tag.to_owned(),
                module: String::new(),
                path: self.current_parent_path(),
                is_envelope: false,
                is_ignored: true,
                accented_text: String::new(),
                has_text: false,
                seen_children: HashSet::new(),
                seen_choices: HashMap::new(),
                children: Vec::new(),
                collected_keys: Vec::new(),
                is_default: false,
                operation: None,
                insertion: None,
                revision_children: Vec::new(),
                attr_insert: None,
                attr_key: None,
                attr_val: None,
            });
            return Ok(());
        }

        let parent_path = self.current_parent_path();
        if self
            .parent_schema_current()
            .is_some_and(|p| matches!(p.kind(), NodeKind::Leaf | NodeKind::LeavesList))
        {
            return Err(DataError::IncompatibleKind {
                path: parent_path,
                reason: format!(
                    "a child element '{local_tag}' cannot be nested in a leaf or leaf-list",
                ),
            });
        }
        let module_info = self.schema.module_by_namespace(&uri_elem);

        let Some(mod_info) = module_info else {
            if self.options.unknown_fields == Unknowns::Reject {
                return Err(DataError::UnknownNamespace { space: uri_elem });
            } else {
                self.depth_ignored = 1;
                self.ignored_fields.push(ElementIgnore {
                    parent: parent_path.clone(),
                    space: uri_elem,
                    name: local_tag.to_owned(),
                    is_attribute: false,
                });
                self.stack.push(FrameElem {
                    schema_node: None,
                    name: local_tag.to_owned(),
                    module: String::new(),
                    path: parent_path,
                    is_envelope: false,
                    is_ignored: true,
                    accented_text: String::new(),
                    has_text: false,
                    seen_children: HashSet::new(),
                    seen_choices: HashMap::new(),
                    children: Vec::new(),
                    collected_keys: Vec::new(),
                    is_default: false,
                    operation: None,
                    insertion: None,
                    revision_children: Vec::new(),
                    attr_insert: None,
                    attr_key: None,
                    attr_val: None,
                });
                return Ok(());
            }
        };

        let schema_node = match self.parent_schema_current() {
            None => self
                .schema
                .roots()
                .into_iter()
                .find(|r| r.module() == mod_info.name && r.name() == local_tag),
            Some(parent_s) => parent_s.child(Some(&mod_info.name), local_tag),
        };

        let Some(s_node) = schema_node else {
            let unknown_path = parent_path.join(Step::simple(Some(&mod_info.name), local_tag));
            if self.options.unknown_fields == Unknowns::Reject {
                return Err(DataError::UnknownPath { path: unknown_path });
            } else {
                self.depth_ignored = 1;
                self.ignored_fields.push(ElementIgnore {
                    parent: parent_path.clone(),
                    space: uri_elem,
                    name: local_tag.to_owned(),
                    is_attribute: false,
                });
                self.stack.push(FrameElem {
                    schema_node: None,
                    name: local_tag.to_owned(),
                    module: mod_info.name,
                    path: parent_path,
                    is_envelope: false,
                    is_ignored: true,
                    accented_text: String::new(),
                    has_text: false,
                    seen_children: HashSet::new(),
                    seen_choices: HashMap::new(),
                    children: Vec::new(),
                    collected_keys: Vec::new(),
                    is_default: false,
                    operation: None,
                    insertion: None,
                    revision_children: Vec::new(),
                    attr_insert: None,
                    attr_key: None,
                    attr_val: None,
                });
                return Ok(());
            }
        };

        let path_elem_base = parent_path.join(Step::simple(Some(s_node.module()), s_node.name()));

        if self.options.scope == Scope::Config && !s_node.is_config() {
            return Err(DataError::NodeNotConfig {
                path: path_elem_base,
            });
        }

        let kind = s_node.kind();
        let is_valid = match kind {
            NodeKind::Leaf | NodeKind::LeavesList | NodeKind::Container { .. } => true,
            NodeKind::List => !s_node.keys().is_empty(),
            _ => false,
        };

        if !is_valid {
            if self.options.unknown_fields == Unknowns::Reject {
                return Err(DataError::IncompatibleKind {
                    path: path_elem_base,
                    reason: "kind not supported in J1".to_owned(),
                });
            } else {
                self.depth_ignored = 1;
                self.ignored_fields.push(ElementIgnore {
                    parent: parent_path.clone(),
                    space: uri_elem,
                    name: local_tag.to_owned(),
                    is_attribute: false,
                });
                self.stack.push(FrameElem {
                    schema_node: None,
                    name: local_tag.to_owned(),
                    module: s_node.module().to_owned(),
                    path: parent_path,
                    is_envelope: false,
                    is_ignored: true,
                    accented_text: String::new(),
                    has_text: false,
                    seen_children: HashSet::new(),
                    seen_choices: HashMap::new(),
                    children: Vec::new(),
                    collected_keys: Vec::new(),
                    is_default: false,
                    operation: None,
                    insertion: None,
                    revision_children: Vec::new(),
                    attr_insert: None,
                    attr_key: None,
                    attr_val: None,
                });
                return Ok(());
            }
        }

        let mut is_default = false;
        let mut op_opt = None;
        let mut ins_opt = None;
        let mut key_attr = None;
        let mut val_attr = None;
        let mut seen_attributes: HashSet<(String, String)> = HashSet::new();

        for (k_str, v_str) in attributes_raw {
            let (a_pref, a_local) = match k_str.split_once(':') {
                Some((p, n)) => (Some(p), n),
                None => (None, k_str.as_str()),
            };
            let a_uri = match a_pref {
                Some(p) => match self.spaces.resolve_prefix(p) {
                    Some(u) => u,
                    None => {
                        return Err(err_malformed(format!("XML prefix '{p}' not declared")));
                    }
                },
                None => "",
            };

            if !seen_attributes.insert((a_uri.to_owned(), a_local.to_owned())) {
                return Err(err_malformed(format!(
                    "attribute '{a_local}' duplicated in the namespace '{a_uri}'"
                )));
            }

            if !self.mode_edition {
                if a_uri == NS_WITH_DEFAULTS && a_local == "default" {
                    if self.options.attribute_default {
                        match v_str.as_str() {
                            "true" | "1" => is_default = true,
                            "false" | "0" => is_default = false,
                            _ => {
                                return Err(DataError::InvalidAttribute {
                                    path: path_elem_base,
                                    attribute: "default".to_owned(),
                                    value: v_str,
                                });
                            }
                        }
                    } else if self.options.unknown_fields == Unknowns::Reject {
                        return Err(DataError::UnknownAttribute {
                            path: path_elem_base,
                            attribute: "default".to_owned(),
                        });
                    } else {
                        self.ignored_fields.push(ElementIgnore {
                            parent: path_elem_base.clone(),
                            space: NS_WITH_DEFAULTS.to_owned(),
                            name: "default".to_owned(),
                            is_attribute: true,
                        });
                    }
                } else if self.options.unknown_fields == Unknowns::Reject {
                    return Err(DataError::UnknownAttribute {
                        path: path_elem_base,
                        attribute: a_local.to_owned(),
                    });
                } else {
                    self.ignored_fields.push(ElementIgnore {
                        parent: path_elem_base.clone(),
                        space: a_uri.to_owned(),
                        name: a_local.to_owned(),
                        is_attribute: true,
                    });
                }
            } else {
                if a_local == "default" {
                    return Err(DataError::UnknownAttribute {
                        path: path_elem_base,
                        attribute: "default".to_owned(),
                    });
                } else if a_uri == NS_NETCONF_BASE && a_local == "operation" {
                    let op_kind = OperationKind::from_xml(&v_str);
                    let Some(g) = op_kind else {
                        return Err(DataError::InvalidAttribute {
                            path: path_elem_base,
                            attribute: "operation".to_owned(),
                            value: v_str,
                        });
                    };
                    op_opt = Some(g);
                } else if a_uri == NS_YANG_1 && a_local == "insert" {
                    ins_opt = Some(v_str);
                } else if a_uri == NS_YANG_1 && a_local == "key" {
                    key_attr = Some(v_str);
                } else if a_uri == NS_YANG_1 && a_local == "value" {
                    val_attr = Some(v_str);
                } else if self.options.unknown_fields == Unknowns::Reject {
                    return Err(DataError::UnknownAttribute {
                        path: path_elem_base,
                        attribute: a_local.to_owned(),
                    });
                } else {
                    self.ignored_fields.push(ElementIgnore {
                        parent: path_elem_base.clone(),
                        space: a_uri.to_owned(),
                        name: a_local.to_owned(),
                        is_attribute: true,
                    });
                }
            }
        }

        let insertion_final = if self.mode_edition {
            if s_node.kind() == NodeKind::Leaf
                || matches!(s_node.kind(), NodeKind::Container { .. })
            {
                if ins_opt.is_some() {
                    return Err(DataError::UnknownAttribute {
                        path: path_elem_base,
                        attribute: "insert".to_owned(),
                    });
                }
                if key_attr.is_some() {
                    return Err(DataError::UnknownAttribute {
                        path: path_elem_base,
                        attribute: "key".to_owned(),
                    });
                }
                if val_attr.is_some() {
                    return Err(DataError::UnknownAttribute {
                        path: path_elem_base,
                        attribute: "value".to_owned(),
                    });
                }
                None
            } else {
                // For List and LeafList, validated in fermer_element
                None
            }
        } else {
            None
        };

        self.stack.push(FrameElem {
            schema_node: Some(s_node),
            name: local_tag.to_owned(),
            module: s_node.module().to_owned(),
            path: path_elem_base,
            is_envelope: false,
            is_ignored: false,
            accented_text: String::new(),
            has_text: false,
            seen_children: HashSet::new(),
            seen_choices: HashMap::new(),
            children: Vec::new(),
            collected_keys: Vec::new(),
            is_default,
            operation: op_opt,
            insertion: insertion_final,
            revision_children: Vec::new(),
            attr_insert: ins_opt,
            attr_key: key_attr,
            attr_val: val_attr,
        });

        Ok(())
    }

    fn add_text(&mut self, s: &str, bytes: &[u8], pos: usize) -> Result<(), DataError> {
        let Some(frame) = self.stack.last_mut() else {
            if !s.trim().is_empty() {
                let (line, column) = position_in_text(bytes, pos);
                return Err(DataError::XmlMalformed {
                    line,
                    column,
                    reason: "non-blank text outside any element".to_owned(),
                });
            }
            return Ok(());
        };

        if frame.is_envelope {
            if !s.trim().is_empty() {
                let (line, column) = position_in_text(bytes, pos);
                return Err(DataError::XmlMalformed {
                    line,
                    column,
                    reason: "non-blank text directly in the envelope".to_owned(),
                });
            }
            return Ok(());
        }

        if frame.is_ignored {
            return Ok(());
        }

        let Some(s_node) = frame.schema_node else {
            return Ok(());
        };

        match s_node.kind() {
            NodeKind::Container { .. } | NodeKind::List => {
                if !s.trim().is_empty() {
                    return Err(DataError::IncompatibleKind {
                        path: frame.path.clone(),
                        reason: "text in a container or a list".to_owned(),
                    });
                }
            }
            NodeKind::Leaf | NodeKind::LeavesList => {
                frame.has_text = true;
                frame.accented_text.push_str(s);
            }
            _ => {}
        }

        Ok(())
    }

    fn close_item(&mut self) -> Result<(), DataError> {
        let Some(mut frame) = self.stack.pop() else {
            return Ok(());
        };

        if frame.is_envelope {
            self.spaces.close();
            self.envelope_closed = true;
            return Ok(());
        }

        self.depth = self.depth.saturating_sub(1);

        if frame.is_ignored {
            self.spaces.close();
            if self.depth_ignored > 0 {
                self.depth_ignored -= 1;
            }
            return Ok(());
        }

        let s_node = match frame.schema_node {
            Some(s) => s,
            None => {
                self.spaces.close();
                return Ok(());
            }
        };

        let is_empty_type = s_node
            .leaf_type()
            .is_some_and(|tf| tf.kind() == TypeKind::Empty);

        match s_node.kind() {
            NodeKind::Leaf => {
                let value = if is_empty_type {
                    if !frame.accented_text.is_empty() {
                        return Err(DataError::InvalidValue {
                            path: frame.path.clone(),
                            value: frame.accented_text,
                            reason: "the empty type must not contain any text".to_owned(),
                            label_app: None,
                        });
                    }
                    DataValue::Empty
                } else if self.mode_edition
                    && (frame.operation == Some(OperationKind::Erasure)
                        || frame.operation == Some(OperationKind::Removal))
                    && !frame.has_text
                {
                    DataValue::Chain(String::new())
                } else {
                    let resolved = resolve_text_value(
                        s_node,
                        &frame.accented_text,
                        &self.spaces,
                        &frame.path,
                        self.schema,
                    )?;
                    match DataValue::from_lexical(s_node, &resolved) {
                        Ok(v) => v,
                        Err(DataError::InvalidValue {
                            value,
                            reason,
                            label_app,
                            ..
                        }) => {
                            return Err(DataError::InvalidValue {
                                path: frame.path.clone(),
                                value,
                                reason,
                                label_app,
                            });
                        }
                        Err(other) => return Err(other),
                    }
                };

                let child_leaf = frame.path.clone();

                if let Some(parent) = self
                    .stack
                    .last_mut()
                    .filter(|p| !p.is_envelope && !p.is_ignored)
                {
                    verify_choice_and_duplicate(parent, s_node, &child_leaf)?;

                    if s_node.is_key() {
                        parent
                            .collected_keys
                            .push((frame.name.clone(), value.clone()));
                    }

                    if self.mode_edition {
                        let erasure_without_text = !frame.has_text
                            && (frame.operation == Some(OperationKind::Erasure)
                                || frame.operation == Some(OperationKind::Removal));
                        let val_ed = if erasure_without_text {
                            None
                        } else {
                            Some(value)
                        };

                        parent.revision_children.push(NodeEdition {
                            path: child_leaf,
                            value: val_ed,
                            operation: frame.operation,
                            insertion: frame.insertion,
                            children: Vec::new(),
                        });
                    } else {
                        parent.children.push(ReadData::Leaf {
                            schema: s_node,
                            name: frame.name,
                            module: frame.module,
                            value,
                            is_default: frame.is_default,
                        });
                    }

                    if s_node.is_key() {
                        let expected_keys = parent
                            .schema_node
                            .filter(|p| p.kind() == NodeKind::List)
                            .map(|p| p.keys());
                        if let Some(expected_keys) = expected_keys {
                            let all_of_them = expected_keys
                                .iter()
                                .all(|k| parent.collected_keys.iter().any(|(n, _)| n == k.name()));
                            if all_of_them {
                                let predicate_keys: Vec<(String, String)> = expected_keys
                                    .iter()
                                    .filter_map(|k| {
                                        parent
                                            .collected_keys
                                            .iter()
                                            .find(|(n, _)| n == k.name())
                                            .map(|(n, v)| (n.clone(), v.canonical_form()))
                                    })
                                    .collect();
                                let mut steps = parent.path.steps().to_vec();
                                if let Some(latest) = steps.last_mut() {
                                    latest.predicate = Predicate::Keys(predicate_keys);
                                }
                                let former_child = parent.path.clone();
                                let new_child = DataPath::from_steps(steps);
                                update_edition_paths(
                                    &mut parent.revision_children,
                                    &former_child,
                                    &new_child,
                                );
                                update_seen_paths(
                                    &mut parent.seen_children,
                                    &former_child,
                                    &new_child,
                                );
                                parent.path = new_child;
                            }
                        }
                    }
                } else {
                    verify_choice_and_duplicate_maps(
                        &mut self.root_seen_choices,
                        &mut self.root_seen_children,
                        &DataPath::root(),
                        s_node,
                        &child_leaf,
                    )?;
                    if self.mode_edition {
                        let erasure_without_text = !frame.has_text
                            && (frame.operation == Some(OperationKind::Erasure)
                                || frame.operation == Some(OperationKind::Removal));
                        let val_ed = if erasure_without_text {
                            None
                        } else {
                            Some(value)
                        };

                        self.edition_roots.push(NodeEdition {
                            path: child_leaf,
                            value: val_ed,
                            operation: frame.operation,
                            insertion: frame.insertion,
                            children: Vec::new(),
                        });
                    } else {
                        self.tree_roots.push(ReadData::Leaf {
                            schema: s_node,
                            name: frame.name,
                            module: frame.module,
                            value,
                            is_default: frame.is_default,
                        });
                    }
                }
            }

            NodeKind::LeavesList => {
                let resolved = resolve_text_value(
                    s_node,
                    &frame.accented_text,
                    &self.spaces,
                    &frame.path,
                    self.schema,
                )?;
                let value = match DataValue::from_lexical(s_node, &resolved) {
                    Ok(v) => v,
                    Err(DataError::InvalidValue {
                        value,
                        reason,
                        label_app,
                        ..
                    }) => {
                        return Err(DataError::InvalidValue {
                            path: frame.path.clone(),
                            value,
                            reason,
                            label_app,
                        });
                    }
                    Err(other) => return Err(other),
                };

                let child_item = self.current_parent_path().join(Step::new_value(
                    Some(s_node.module()),
                    s_node.name(),
                    Predicate::DataValue(value.canonical_form()),
                ));

                if self.mode_edition {
                    if frame.attr_key.is_some() {
                        return Err(DataError::UnknownAttribute {
                            path: child_item.clone(),
                            attribute: "key".to_owned(),
                        });
                    }
                    if let Some(ref ins) = frame.attr_insert {
                        if !s_node.ordered_by_user() {
                            return Err(DataError::UnknownAttribute {
                                path: child_item.clone(),
                                attribute: "insert".to_owned(),
                            });
                        }
                        match ins.as_str() {
                            "first" => {
                                if frame.attr_val.is_some() {
                                    return Err(DataError::UnknownAttribute {
                                        path: child_item.clone(),
                                        attribute: "value".to_owned(),
                                    });
                                }
                                frame.insertion = Some(Insertion {
                                    position: Position::First,
                                });
                            }
                            "last" => {
                                if frame.attr_val.is_some() {
                                    return Err(DataError::UnknownAttribute {
                                        path: child_item.clone(),
                                        attribute: "value".to_owned(),
                                    });
                                }
                                frame.insertion = Some(Insertion {
                                    position: Position::Last,
                                });
                            }
                            "before" | "after" => {
                                let Some(ref v_val) = frame.attr_val else {
                                    return Err(DataError::MissingAttribute {
                                        path: child_item.clone(),
                                        attribute: "value".to_owned(),
                                    });
                                };
                                let v_resolved = resolve_text_value(
                                    s_node,
                                    v_val,
                                    &self.spaces,
                                    &child_item,
                                    self.schema,
                                )
                                .map_err(|_| {
                                    DataError::InvalidAttribute {
                                        path: child_item.clone(),
                                        attribute: "value".to_owned(),
                                        value: v_val.clone(),
                                    }
                                })?;
                                let val_parsed = DataValue::from_lexical(s_node, &v_resolved)
                                    .map_err(|_| DataError::InvalidAttribute {
                                        path: child_item.clone(),
                                        attribute: "value".to_owned(),
                                        value: v_val.clone(),
                                    })?;
                                let pred = Predicate::DataValue(val_parsed.canonical_form());
                                let pos = if ins == "before" {
                                    Position::Before(pred)
                                } else {
                                    Position::After(pred)
                                };
                                frame.insertion = Some(Insertion { position: pos });
                            }
                            other => {
                                return Err(DataError::InvalidAttribute {
                                    path: child_item.clone(),
                                    attribute: "insert".to_owned(),
                                    value: other.to_owned(),
                                });
                            }
                        }
                    } else if frame.attr_val.is_some() {
                        return Err(DataError::UnknownAttribute {
                            path: child_item.clone(),
                            attribute: "value".to_owned(),
                        });
                    }
                }

                if let Some(parent) = self
                    .stack
                    .last_mut()
                    .filter(|p| !p.is_envelope && !p.is_ignored)
                {
                    verify_choice_and_duplicate(parent, s_node, &child_item)?;

                    if self.mode_edition {
                        parent.revision_children.push(NodeEdition {
                            path: child_item,
                            value: Some(value),
                            operation: frame.operation,
                            insertion: frame.insertion,
                            children: Vec::new(),
                        });
                    } else {
                        parent.children.push(ReadData::LeavesList {
                            schema: s_node,
                            name: frame.name,
                            module: frame.module,
                            value,
                            is_default: frame.is_default,
                        });
                    }
                } else {
                    verify_choice_and_duplicate_maps(
                        &mut self.root_seen_choices,
                        &mut self.root_seen_children,
                        &DataPath::root(),
                        s_node,
                        &child_item,
                    )?;
                    if self.mode_edition {
                        self.edition_roots.push(NodeEdition {
                            path: child_item,
                            value: Some(value),
                            operation: frame.operation,
                            insertion: frame.insertion,
                            children: Vec::new(),
                        });
                    } else {
                        self.tree_roots.push(ReadData::LeavesList {
                            schema: s_node,
                            name: frame.name,
                            module: frame.module,
                            value,
                            is_default: frame.is_default,
                        });
                    }
                }
            }

            NodeKind::Container { presence } => {
                let child_content = frame.path.clone();
                if let Some(parent) = self
                    .stack
                    .last_mut()
                    .filter(|p| !p.is_envelope && !p.is_ignored)
                {
                    verify_choice_and_duplicate(parent, s_node, &child_content)?;

                    if self.mode_edition {
                        parent.revision_children.push(NodeEdition {
                            path: child_content,
                            value: None,
                            operation: frame.operation,
                            insertion: frame.insertion,
                            children: frame.revision_children,
                        });
                    } else {
                        parent.children.push(ReadData::Container {
                            schema: s_node,
                            name: frame.name,
                            module: frame.module,
                            is_presence: presence,
                            children: frame.children,
                        });
                    }
                } else {
                    verify_choice_and_duplicate_maps(
                        &mut self.root_seen_choices,
                        &mut self.root_seen_children,
                        &DataPath::root(),
                        s_node,
                        &child_content,
                    )?;
                    if self.mode_edition {
                        self.edition_roots.push(NodeEdition {
                            path: child_content,
                            value: None,
                            operation: frame.operation,
                            insertion: frame.insertion,
                            children: frame.revision_children,
                        });
                    } else {
                        self.tree_roots.push(ReadData::Container {
                            schema: s_node,
                            name: frame.name,
                            module: frame.module,
                            is_presence: presence,
                            children: frame.children,
                        });
                    }
                }
            }

            NodeKind::List => {
                let expected_keys = s_node.keys();
                let mut missing_items = Vec::new();
                let mut sorted_keys = Vec::new();

                for cle_schema in &expected_keys {
                    let name_k = cle_schema.name();
                    if let Some((_, v)) = frame.collected_keys.iter().find(|(k, _)| k == name_k) {
                        sorted_keys.push((name_k.to_owned(), v.clone()));
                    } else {
                        missing_items.push(name_k.to_owned());
                    }
                }

                if !missing_items.is_empty() {
                    return Err(DataError::MissingKeys {
                        path: frame.path,
                        keys: missing_items,
                    });
                }

                let predicate_keys = sorted_keys
                    .iter()
                    .map(|(k, v)| (k.clone(), v.canonical_form()))
                    .collect();

                let child_entry = self.current_parent_path().join(Step::new_value(
                    Some(s_node.module()),
                    s_node.name(),
                    Predicate::Keys(predicate_keys),
                ));

                if self.mode_edition {
                    if let Some(ref ins) = frame.attr_insert {
                        if !s_node.ordered_by_user() {
                            return Err(DataError::UnknownAttribute {
                                path: child_entry.clone(),
                                attribute: "insert".to_owned(),
                            });
                        }
                        if frame.attr_val.is_some() {
                            return Err(DataError::UnknownAttribute {
                                path: child_entry.clone(),
                                attribute: "value".to_owned(),
                            });
                        }
                        match ins.as_str() {
                            "first" => {
                                if frame.attr_key.is_some() {
                                    return Err(DataError::UnknownAttribute {
                                        path: child_entry.clone(),
                                        attribute: "key".to_owned(),
                                    });
                                }
                                frame.insertion = Some(Insertion {
                                    position: Position::First,
                                });
                            }
                            "last" => {
                                if frame.attr_key.is_some() {
                                    return Err(DataError::UnknownAttribute {
                                        path: child_entry.clone(),
                                        attribute: "key".to_owned(),
                                    });
                                }
                                frame.insertion = Some(Insertion {
                                    position: Position::Last,
                                });
                            }
                            "before" | "after" => {
                                let Some(ref k_val) = frame.attr_key else {
                                    return Err(DataError::MissingAttribute {
                                        path: child_entry.clone(),
                                        attribute: "key".to_owned(),
                                    });
                                };
                                let pred = parse_yang_key(
                                    k_val,
                                    s_node,
                                    &self.spaces,
                                    &child_entry,
                                    self.schema,
                                )?;
                                let pos = if ins == "before" {
                                    Position::Before(pred)
                                } else {
                                    Position::After(pred)
                                };
                                frame.insertion = Some(Insertion { position: pos });
                            }
                            other => {
                                return Err(DataError::InvalidAttribute {
                                    path: child_entry.clone(),
                                    attribute: "insert".to_owned(),
                                    value: other.to_owned(),
                                });
                            }
                        }
                    } else {
                        if frame.attr_key.is_some() {
                            return Err(DataError::UnknownAttribute {
                                path: child_entry.clone(),
                                attribute: "key".to_owned(),
                            });
                        }
                        if frame.attr_val.is_some() {
                            return Err(DataError::UnknownAttribute {
                                path: child_entry.clone(),
                                attribute: "value".to_owned(),
                            });
                        }
                    }

                    if frame.path != child_entry {
                        update_edition_paths(
                            &mut frame.revision_children,
                            &frame.path,
                            &child_entry,
                        );
                    }
                }

                if let Some(parent) = self
                    .stack
                    .last_mut()
                    .filter(|p| !p.is_envelope && !p.is_ignored)
                {
                    verify_choice_and_duplicate(parent, s_node, &child_entry)?;

                    if self.mode_edition {
                        let mut ordered_children =
                            Vec::with_capacity(frame.revision_children.len());
                        for (name_k, val_k) in &sorted_keys {
                            let child_k =
                                child_entry.join(Step::simple(Some(s_node.module()), name_k));
                            ordered_children.push(NodeEdition {
                                path: child_k,
                                value: Some(val_k.clone()),
                                operation: None,
                                insertion: None,
                                children: Vec::new(),
                            });
                        }

                        for child in frame.revision_children {
                            let is_key = expected_keys.iter().any(|k| {
                                k.name()
                                    == child
                                        .path
                                        .last_step()
                                        .map(|e| e.name.as_str())
                                        .unwrap_or("")
                            });
                            if !is_key {
                                ordered_children.push(child);
                            }
                        }

                        parent.revision_children.push(NodeEdition {
                            path: child_entry,
                            value: None,
                            operation: frame.operation,
                            insertion: frame.insertion,
                            children: ordered_children,
                        });
                    } else {
                        parent.children.push(ReadData::ListEntry {
                            schema: s_node,
                            name: frame.name,
                            module: frame.module,
                            keys: sorted_keys,
                            children: frame.children,
                        });
                    }
                } else {
                    verify_choice_and_duplicate_maps(
                        &mut self.root_seen_choices,
                        &mut self.root_seen_children,
                        &DataPath::root(),
                        s_node,
                        &child_entry,
                    )?;
                    if self.mode_edition {
                        let mut ordered_children =
                            Vec::with_capacity(frame.revision_children.len());
                        for (name_k, val_k) in &sorted_keys {
                            let child_k =
                                child_entry.join(Step::simple(Some(s_node.module()), name_k));
                            ordered_children.push(NodeEdition {
                                path: child_k,
                                value: Some(val_k.clone()),
                                operation: None,
                                insertion: None,
                                children: Vec::new(),
                            });
                        }
                        for child in frame.revision_children {
                            let is_key = expected_keys.iter().any(|k| {
                                k.name()
                                    == child
                                        .path
                                        .last_step()
                                        .map(|e| e.name.as_str())
                                        .unwrap_or("")
                            });
                            if !is_key {
                                ordered_children.push(child);
                            }
                        }

                        self.edition_roots.push(NodeEdition {
                            path: child_entry,
                            value: None,
                            operation: frame.operation,
                            insertion: frame.insertion,
                            children: ordered_children,
                        });
                    } else {
                        self.tree_roots.push(ReadData::ListEntry {
                            schema: s_node,
                            name: frame.name,
                            module: frame.module,
                            keys: sorted_keys,
                            children: frame.children,
                        });
                    }
                }
            }

            _ => {}
        }

        self.spaces.close();
        Ok(())
    }
}

fn verify_choice_and_duplicate(
    parent: &mut FrameElem<'_>,
    s_node: NodeSchema<'_>,
    child_node: &DataPath,
) -> Result<(), DataError> {
    verify_choice_and_duplicate_maps(
        &mut parent.seen_choices,
        &mut parent.seen_children,
        &parent.path,
        s_node,
        child_node,
    )
}

fn verify_choice_and_duplicate_maps(
    seen_choices: &mut HashMap<SchemaNodeId, SchemaNodeId>,
    seen_children: &mut HashSet<DataPath>,
    parent_path: &DataPath,
    s_node: NodeSchema<'_>,
    child_node: &DataPath,
) -> Result<(), DataError> {
    let mut cursor = s_node.parent();
    while let Some(p) = cursor {
        match p.kind() {
            NodeKind::Case => {
                let Some(choice) = p.parent() else {
                    break;
                };
                if let Some(&cas_deja) = seen_choices.get(&choice.id()) {
                    if cas_deja != p.id() {
                        return Err(DataError::MultipleCases {
                            path: parent_path.clone(),
                        });
                    }
                } else {
                    seen_choices.insert(choice.id(), p.id());
                }
                cursor = choice.parent();
            }
            NodeKind::Choice => cursor = p.parent(),
            _ => break,
        }
    }

    if seen_children.contains(child_node) {
        return Err(DataError::DuplicatedItem {
            path: child_node.clone(),
        });
    }
    seen_children.insert(child_node.clone());
    Ok(())
}

fn insert_data_into_tree(
    tree: &mut DataTree,
    parent_child: &DataPath,
    d: ReadData<'_>,
) -> Result<(), DataError> {
    match d {
        ReadData::Leaf {
            schema,
            value,
            is_default,
            ..
        } => {
            let cur_path = parent_child.join(Step::simple(Some(schema.module()), schema.name()));
            if is_default {
                tree.define_default(&cur_path, value)?;
            } else {
                tree.define_leaf(&cur_path, value)?;
            }
        }
        ReadData::LeavesList {
            schema,
            value,
            is_default,
            ..
        } => {
            let cur_path = parent_child.join(Step::new_value(
                Some(schema.module()),
                schema.name(),
                Predicate::DataValue(value.canonical_form()),
            ));
            if is_default {
                tree.define_default(&cur_path, value)?;
            } else {
                tree.define_leaf(&cur_path, value)?;
            }
        }
        ReadData::Container {
            schema,
            is_presence,
            children,
            ..
        } => {
            let cur_path = parent_child.join(Step::simple(Some(schema.module()), schema.name()));
            if is_presence {
                tree.create(&cur_path)?;
            }
            for child in children {
                insert_data_into_tree(tree, &cur_path, child)?;
            }
        }
        ReadData::ListEntry {
            schema,
            keys,
            children,
            ..
        } => {
            let predecessor_keys = keys
                .iter()
                .map(|(k, v)| (k.clone(), v.canonical_form()))
                .collect();
            let cur_path = parent_child.join(Step::new_value(
                Some(schema.module()),
                schema.name(),
                Predicate::Keys(predecessor_keys),
            ));

            for (cle_nom, cle_val) in keys {
                let child_key = cur_path.join(Step::simple(Some(schema.module()), &cle_nom));
                tree.define_leaf(&child_key, cle_val)?;
            }

            for child in children {
                let is_key = schema
                    .keys()
                    .iter()
                    .any(|k| k.name() == child.name() && k.module() == child.module());
                if !is_key {
                    insert_data_into_tree(tree, &cur_path, child)?;
                }
            }
        }
    }
    Ok(())
}

fn parse_xml_flow<'s>(
    schema: &'s Arc<YangContext>,
    bytes: &[u8],
    options: &'s DecodingOptions,
    mode_edition: bool,
) -> Result<Decoder<'s>, DataError> {
    let (octets_sans_bom, _has_bom) = if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        (&bytes[3..], true)
    } else {
        (bytes, false)
    };

    if std::str::from_utf8(octets_sans_bom).is_err() {
        return Err(DataError::XmlMalformed {
            line: 0,
            column: 0,
            reason: "non-UTF-8 stream".to_owned(),
        });
    }

    if octets_sans_bom.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(Decoder::new(schema, options, mode_edition));
    }

    let mut dec = Decoder::new(schema, options, mode_edition);
    let mut reader = Reader::from_reader(octets_sans_bom);
    reader.config_mut().trim_text(false);

    let mut buf = Vec::new();
    loop {
        let pos = reader.buffer_position() as usize;
        match reader.read_event_into(&mut buf) {
            Ok(Event::Decl(decl)) => match decl.encoding() {
                Some(Ok(enc_short)) => {
                    if !enc_short.as_bytes().eq_ignore_ascii_case(b"UTF-8") {
                        let (line, column) = position_in_text(octets_sans_bom, pos);
                        return Err(DataError::XmlMalformed {
                            line,
                            column,
                            reason: format!("unsupported XML encoding: {enc_short}"),
                        });
                    }
                }
                Some(Err(e)) => {
                    let (line, column) = position_in_text(octets_sans_bom, pos);
                    return Err(DataError::XmlMalformed {
                        line,
                        column,
                        reason: e.to_string(),
                    });
                }
                None => {}
            },
            Ok(Event::DocType(_)) => {
                return Err(DataError::ForbiddenDoctype);
            }
            Ok(Event::Start(ref e)) => {
                dec.open_item(e, octets_sans_bom, pos)?;
            }
            Ok(Event::Empty(ref e)) => {
                dec.open_item(e, octets_sans_bom, pos)?;
                dec.close_item()?;
            }
            Ok(Event::Text(ref t)) => {
                let s = quick_xml::escape::unescape(t).map_err(|e| {
                    let (line, column) = position_in_text(octets_sans_bom, pos);
                    DataError::XmlMalformed {
                        line,
                        column,
                        reason: e.to_string(),
                    }
                })?;
                dec.add_text(s.as_ref(), octets_sans_bom, pos)?;
            }
            Ok(Event::CData(ref c)) => {
                dec.add_text(c, octets_sans_bom, pos)?;
            }
            Ok(Event::GeneralRef(ref r)) => {
                let ref_str = format!("&{};", r.as_ref());
                let s = quick_xml::escape::unescape(&ref_str).map_err(|e| {
                    let (line, column) = position_in_text(octets_sans_bom, pos);
                    DataError::XmlMalformed {
                        line,
                        column,
                        reason: e.to_string(),
                    }
                })?;
                dec.add_text(s.as_ref(), octets_sans_bom, pos)?;
            }
            Ok(Event::End(_)) => {
                dec.close_item()?;
            }
            Ok(Event::Comment(_)) | Ok(Event::PI(_)) => {}
            Ok(Event::Eof) => break,
            Err(e) => {
                let (line, column) = position_in_text(octets_sans_bom, pos);
                return Err(DataError::XmlMalformed {
                    line,
                    column,
                    reason: e.to_string(),
                });
            }
        }
        buf.clear();
    }

    if !dec.stack.is_empty() {
        let (line, column) = position_in_text(octets_sans_bom, octets_sans_bom.len());
        return Err(DataError::XmlMalformed {
            line,
            column,
            reason: "unclosed tags at the end of the document".to_owned(),
        });
    }

    Ok(dec)
}

// -------------------------------------------------------------------------------------------------
// Public decoding functions
// -------------------------------------------------------------------------------------------------

/// Decodes XML data into a tree (input rules in the module documentation).
///
/// Order of checks for each element: namespace (`UnknownNamespace`), name
/// (`UnknownPath`), then `NodeNotConfig` (scope), then `IncompatibleKind` (unsupported kind or
/// inconsistent content), then attributes, then value (`InvalidValue`).
///
/// Nodes `wd:default` are only read if `options.attribute_default`. With `Unknowns::Ignore`,
/// ignored elements and attributes are not reported (see [`decode_xml_detailed`]).
/// Complexity O(document size); streaming read, the context stack is bounded by
/// `max_depth`.
///
/// Errors: `XmlMalformed`, `ForbiddenDoctype`, `ExcessiveDepth`, `UnknownNamespace`,
/// `UnknownPath`, `MissingKeys`, `InvalidValue`, `IncompatibleKind`, `DuplicatedItem`,
/// `MultipleCases`, `NodeNotConfig`, `UnknownAttribute`, `InvalidAttribute`.
///
/// ```no_run
/// use nos_data::codec_xml::{decoder_xml, DecodingOptions};
/// # fn example(ctx: &std::sync::Arc<nos_yang::context::YangContext>) -> Result<(), nos_data::errors::DataError> {
/// let xml = br#"<reseau xmlns="urn:example:example-network"><description>core</description></reseau>"#;
/// let tree = decoder_xml(ctx, xml, &DecodingOptions::default())?;
/// assert_eq!(tree.size(), 2);
/// # Ok(()) }
/// ```
pub fn decoder_xml(
    schema: &Arc<YangContext>,
    bytes: &[u8],
    options: &DecodingOptions,
) -> Result<DataTree, DataError> {
    let (tree, _) = decode_xml_detailed(schema, bytes, options)?;
    Ok(tree)
}

/// Same as [`decoder_xml`], and also returns the list of ignored elements and attributes (always empty
/// with `Unknowns::Reject`), in document order.
///
/// ```no_run
/// use nos_data::codec_xml::{decode_xml_detailed, Unknowns, DecodingOptions};
/// # fn example(ctx: &std::sync::Arc<nos_yang::context::YangContext>, xml: &[u8]) -> Result<(), nos_data::errors::DataError> {
/// let opt = DecodingOptions { unknown_fields: Unknowns::Ignore, ..DecodingOptions::default() };
/// let (tree, ignored_fields) = decode_xml_detailed(ctx, xml, &opt)?;
/// println!("{} nodes, {} ignored", tree.size(), ignored_fields.len());
/// # Ok(()) }
/// ```
pub fn decode_xml_detailed(
    schema: &Arc<YangContext>,
    bytes: &[u8],
    options: &DecodingOptions,
) -> Result<(DataTree, Vec<ElementIgnore>), DataError> {
    let dec = parse_xml_flow(schema, bytes, options, false)?;
    let mut tree = DataTree::new(schema.clone());

    let mut viewed_roots = HashSet::new();
    for root in dec.tree_roots {
        // A top-level list (or leaf-list) has several entries: the duplicate is
        // judged on the keys (or the value), as under a parent (`verify_choice_and_duplicate`).
        let step = match &root {
            ReadData::ListEntry {
                module, name, keys, ..
            } => Step::new_value(
                Some(module.as_str()),
                name.as_str(),
                Predicate::Keys(
                    keys.iter()
                        .map(|(k, v)| (k.clone(), v.canonical_form()))
                        .collect(),
                ),
            ),
            ReadData::LeavesList {
                module,
                name,
                value,
                ..
            } => Step::new_value(
                Some(module.as_str()),
                name.as_str(),
                Predicate::DataValue(value.canonical_form()),
            ),
            _ => Step::simple(Some(root.module()), root.name()),
        };
        let cur_path = DataPath::root().join(step);
        if viewed_roots.contains(&cur_path) {
            return Err(DataError::DuplicatedItem { path: cur_path });
        }
        viewed_roots.insert(cur_path);
        insert_data_into_tree(&mut tree, &DataPath::root(), root)?;
    }

    Ok((tree, dec.ignored_fields))
}

/// Decodes an edit `<edit-config>` (content of a `<config>`). Same input rules as
/// [`decoder_xml`], plus:
///
/// - allowed attributes: `nc:operation` (namespace `urn:ietf:params:xml:ns:netconf:base:1.0`
///   required; an `operation` without namespace is an unknown attribute), `yang:insert`,
///   `yang:key`, `yang:value` (namespace `urn:ietf:params:xml:ns:yang:1`); `wd:default` is
///   rejected (`UnknownAttribute`, see `DecodingOptions::attribute_default`);
/// - `operation`: `merge`, `replace`, `create`, `delete`, `remove` (otherwise `InvalidAttribute`);
/// - `insert`: `first`, `last`, `before`, `after` (otherwise `InvalidAttribute`), allowed only on
///   a list or leaf-list entry `ordered-by user` (otherwise `UnknownAttribute`);
///   `before` / `after` require `key` (list) or `value` (leaf-list): `MissingAttribute`;
///   `key` or `value` without `before` / `after`, or of the wrong kind: `UnknownAttribute`; `key` must
///   give exactly the keys of the list in the form `[key='v']...` (names with or without
///   prefix: the prefix must designate the module of the list; XPath 1.0 literals without escaping;
///   `identityref` / `instance-identifier` values translated as in leaf text),
///   values valid for the types: otherwise `InvalidAttribute` (including for a value that
///   mixes `'` and `"` in a literal);
/// - the attribute `operation` on the wrapper itself is rejected (`UnknownAttribute`);
/// - the key leaves of an entry are moved to the front, in the order of `key` (E2); a missing key:
///   `MissingKeys`; the predicate of the entry's path is built from them;
/// - an empty `delete` / `remove` leaf element gives `value: None`; with text,
///   `Some(..)`; the other leaves always have `Some(..)` (empty text included);
/// - the value of `yang:key` is only checked against the
///   existence of the entry at application (`InstanceMissing`).
///
/// The rendered edit is canonical (see `merge.rs`) and verifies I13.
///
/// ```no_run
/// use nos_data::codec_xml::{decoder_edition_xml, DecodingOptions};
/// # fn example(ctx: &std::sync::Arc<nos_yang::context::YangContext>, xml: &[u8]) -> Result<(), nos_data::errors::DataError> {
/// let e = decoder_edition_xml(ctx, xml, &DecodingOptions::default())?;
/// println!("{} root(s)", e.roots.len());
/// # Ok(()) }
/// ```
pub fn decoder_edition_xml(
    schema: &Arc<YangContext>,
    bytes: &[u8],
    options: &DecodingOptions,
) -> Result<Edition, DataError> {
    let (ed, _) = decode_xml_edition_detailed(schema, bytes, options)?;
    Ok(ed)
}

/// As [`decoder_edition_xml`], and also renders the ignored elements and attributes.
///
/// ```no_run
/// use nos_data::codec_xml::{decode_xml_edition_detailed, DecodingOptions};
/// # fn example(ctx: &std::sync::Arc<nos_yang::context::YangContext>, xml: &[u8]) -> Result<(), nos_data::errors::DataError> {
/// let (e, ignored_fields) = decode_xml_edition_detailed(ctx, xml, &DecodingOptions::default())?;
/// assert!(ignored_fields.is_empty() || !e.is_empty() || e.is_empty());
/// # Ok(()) }
/// ```
pub fn decode_xml_edition_detailed(
    schema: &Arc<YangContext>,
    bytes: &[u8],
    options: &DecodingOptions,
) -> Result<(Edition, Vec<ElementIgnore>), DataError> {
    let dec = parse_xml_flow(schema, bytes, options, true)?;
    let ed = Edition {
        schema: schema.clone(),
        roots: dec.edition_roots,
    };
    Ok((ed, dec.ignored_fields))
}

// -------------------------------------------------------------------------------------------------
// Encoding functions
// -------------------------------------------------------------------------------------------------

fn view_needs_wd(view: &NodeView<'_>) -> bool {
    if view.is_default() {
        return true;
    }
    for child in view.children() {
        if view_needs_wd(&child) {
            return true;
        }
    }
    false
}

fn edit_node_needs_nc(n: &NodeEdition) -> bool {
    if n.operation.is_some() {
        return true;
    }
    for child in &n.children {
        if edit_node_needs_nc(child) {
            return true;
        }
    }
    false
}

fn edit_node_needs_yang(n: &NodeEdition) -> bool {
    if n.insertion.is_some() {
        return true;
    }
    for child in &n.children {
        if edit_node_needs_yang(child) {
            return true;
        }
    }
    false
}

fn extract_value_modules(val: &DataValue) -> Vec<&str> {
    match val {
        DataValue::Identityref(id) => vec![id.module.as_str()],
        DataValue::InstanceIdentifier(path) => {
            let mut mods = Vec::new();
            for step in path.steps() {
                if let Some(ref m) = step.module {
                    mods.push(m.as_str());
                }
            }
            mods
        }
        _ => Vec::new(),
    }
}

fn format_value_with_prefixes(
    val: &DataValue,
    prefixes: &BTreeMap<String, String>,
) -> Result<String, String> {
    match val {
        DataValue::Identityref(id) => {
            let pref = prefixes
                .get(&id.module)
                .cloned()
                .unwrap_or_else(|| id.module.clone());
            Ok(format!("{pref}:{}", id.name))
        }
        DataValue::InstanceIdentifier(path) => {
            let mut out = String::new();
            for step in path.steps() {
                out.push('/');
                if let Some(ref m) = step.module {
                    let pref = prefixes.get(m).cloned().unwrap_or_else(|| m.clone());
                    out.push_str(&pref);
                    out.push(':');
                }
                out.push_str(&step.name);

                match &step.predicate {
                    Predicate::NoneValue => {}
                    Predicate::DataValue(v) => {
                        let a_apostrophe = v.contains('\'');
                        let has_quote = v.contains('"');
                        if a_apostrophe && has_quote {
                            return Err(format!("value mixing both quote kinds: {v}"));
                        }
                        out.push_str("[.=");
                        if a_apostrophe {
                            out.push('"');
                            out.push_str(v);
                            out.push('"');
                        } else {
                            out.push('\'');
                            out.push_str(v);
                            out.push('\'');
                        }
                        out.push(']');
                    }
                    Predicate::Keys(keys) => {
                        for (k, v) in keys {
                            let a_apostrophe = v.contains('\'');
                            let has_quote = v.contains('"');
                            if a_apostrophe && has_quote {
                                return Err(format!("key mixing both quote kinds: {v}"));
                            }
                            out.push('[');
                            if let Some(ref m) = step.module {
                                let pref = prefixes.get(m).cloned().unwrap_or_else(|| m.clone());
                                out.push_str(&pref);
                                out.push(':');
                            }
                            out.push_str(k);
                            out.push('=');
                            if a_apostrophe {
                                out.push('"');
                                out.push_str(v);
                                out.push('"');
                            } else {
                                out.push('\'');
                                out.push_str(v);
                                out.push('\'');
                            }
                            out.push(']');
                        }
                    }
                }
            }
            Ok(out)
        }
        _ => Ok(val.canonical_form()),
    }
}

fn find_schema_node<'c>(path: &DataPath, ctx: &'c YangContext) -> Option<NodeSchema<'c>> {
    let mut current: Option<NodeSchema<'c>> = None;
    for step in path.steps() {
        match current {
            None => {
                let mod_name = step.module.as_deref()?;
                current = ctx
                    .roots()
                    .into_iter()
                    .find(|r| r.module() == mod_name && r.name() == step.name);
            }
            Some(parent) => {
                current = parent.child(step.module.as_deref(), &step.name);
            }
        }
        current?;
    }
    current
}

fn extract_predicate_modules(pred: &Predicate, s_node: Option<NodeSchema<'_>>) -> Vec<String> {
    let mut mods = Vec::new();
    let Some(s) = s_node else {
        return mods;
    };
    match pred {
        Predicate::DataValue(v) => {
            if let Ok(val) = DataValue::from_lexical(s, v) {
                for m in extract_value_modules(&val) {
                    mods.push(m.to_owned());
                }
            }
        }
        Predicate::Keys(keys) => {
            let schema_keys = s.keys();
            for (k, v) in keys {
                if let Some(val) = schema_keys
                    .iter()
                    .find(|c| c.name() == k)
                    .and_then(|cle_s| DataValue::from_lexical(*cle_s, v).ok())
                {
                    for m in extract_value_modules(&val) {
                        mods.push(m.to_owned());
                    }
                }
            }
        }
        Predicate::NoneValue => {}
    }
    mods
}

fn format_insert_value(
    v: &str,
    s_node: Option<NodeSchema<'_>>,
    prefixes_map: &BTreeMap<String, String>,
    path: &DataPath,
) -> Result<String, DataError> {
    if let Some(val) = s_node.and_then(|s| DataValue::from_lexical(s, v).ok()) {
        return format_value_with_prefixes(&val, prefixes_map).map_err(|_| {
            DataError::InvalidAttribute {
                path: path.clone(),
                attribute: "value".to_owned(),
                value: v.to_owned(),
            }
        });
    }
    Ok(v.to_owned())
}

fn format_yang_key(
    keys: &[(String, String)],
    path: &DataPath,
    list_schema: Option<NodeSchema<'_>>,
    prefixes: &BTreeMap<String, String>,
) -> Result<String, DataError> {
    let mut out = String::new();
    let schema_keys = list_schema.map(|s| s.keys());
    for (k, v) in keys {
        let val_resolved = if let Some(ref cs) = schema_keys {
            if let Some(cle_s) = cs.iter().find(|c| c.name() == k) {
                if let Ok(val) = DataValue::from_lexical(*cle_s, v) {
                    format_value_with_prefixes(&val, prefixes).map_err(|_| {
                        DataError::InvalidAttribute {
                            path: path.clone(),
                            attribute: "key".to_owned(),
                            value: v.clone(),
                        }
                    })?
                } else {
                    v.clone()
                }
            } else {
                v.clone()
            }
        } else {
            v.clone()
        };

        let a_apostrophe = val_resolved.contains('\'');
        let has_quote = val_resolved.contains('"');
        if a_apostrophe && has_quote {
            return Err(DataError::InvalidAttribute {
                path: path.clone(),
                attribute: "key".to_owned(),
                value: val_resolved,
            });
        }
        out.push('[');
        out.push_str(k);
        out.push('=');
        if a_apostrophe {
            out.push_str("&quot;");
            out.push_str(&escape_attribute(&val_resolved));
            out.push_str("&quot;");
        } else {
            out.push('\'');
            out.push_str(&escape_attribute(&val_resolved));
            out.push('\'');
        }
        out.push(']');
    }
    Ok(out)
}

fn write_tree_node(
    view: &NodeView<'_>,
    parent_module: Option<&str>,
    is_root: bool,
    level: usize,
    options: &EncodingOptions,
    ctx: &YangContext,
    out: &mut String,
) {
    let indent_spaces = options.indentation;
    if let Some(sp) = indent_spaces {
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(&" ".repeat(level * sp as usize));
    }

    let name = view.name();
    let module = view.module();

    out.push('<');
    out.push_str(name);

    let need_xmlns = is_root || parent_module != Some(module);
    if let Some(info) = ctx.module_ref(module).filter(|_| need_xmlns) {
        out.push_str(" xmlns=\"");
        out.push_str(&info.namespace);
        out.push('"');
    }

    let mut declarations_prefix = Vec::new();
    let mut prefixes_map = BTreeMap::new();
    if let Some(val) = view.value() {
        let mods = extract_value_modules(val);
        if !mods.is_empty() {
            let (decls, map) = allocate_prefixes(&mods, ctx);
            declarations_prefix = decls;
            prefixes_map = map;
        }
    }

    let mut all_prefixes: Vec<(String, String)> = Vec::new();
    if is_root && options.mark_defaults && view_needs_wd(view) {
        all_prefixes.push(("wd".to_owned(), NS_WITH_DEFAULTS.to_owned()));
    }
    all_prefixes.extend(declarations_prefix);
    all_prefixes.sort_by(|a, b| a.0.cmp(&b.0));

    for (pref, uri) in all_prefixes {
        out.push_str(" xmlns:");
        out.push_str(&pref);
        out.push_str("=\"");
        out.push_str(&uri);
        out.push('"');
    }

    if options.mark_defaults && view.is_default() {
        out.push_str(" wd:default=\"true\"");
    }

    let children = view.children();
    let val_opt = view.value();

    if let Some(val) = val_opt {
        let raw_text =
            format_value_with_prefixes(val, &prefixes_map).unwrap_or_else(|_| val.canonical_form());
        if raw_text.is_empty() {
            out.push_str("/>");
        } else {
            out.push('>');
            out.push_str(&escape_text(&raw_text));
            out.push_str("</");
            out.push_str(name);
            out.push('>');
        }
    } else if children.is_empty() {
        out.push_str("/>");
    } else {
        out.push('>');
        for child in children {
            write_tree_node(&child, Some(module), false, level + 1, options, ctx, out);
        }
        if let Some(sp) = indent_spaces {
            out.push('\n');
            out.push_str(&" ".repeat(level * sp as usize));
        }
        out.push_str("</");
        out.push_str(name);
        out.push('>');
    }
}

/// Encodes a tree as canonical XML (output rules in the module documentation). Cannot
/// fail (precondition: I1, see the module). Deterministic. Complexity O(n).
///
/// ```no_run
/// use nos_data::codec_xml::{encoder_xml, EncodingOptions};
/// # fn example(a: &nos_data::tree::DataTree) {
/// let compact = encoder_xml(a, &EncodingOptions::default());
/// let indented = encoder_xml(a, &EncodingOptions { indentation: Some(2), ..EncodingOptions::default() });
/// assert!(indented.len() >= compact.len());
/// # }
/// ```
pub fn encoder_xml(tree: &DataTree, options: &EncodingOptions) -> String {
    let roots = tree.roots();
    if roots.is_empty() {
        return match options.envelope {
            Some(Envelope::Config) => {
                format!("<config xmlns=\"{NS_NETCONF_BASE}\"/>")
            }
            Some(Envelope::Data) => {
                format!("<data xmlns=\"{NS_NETCONF_BASE}\"/>")
            }
            None => String::new(),
        };
    }

    let mut out = String::new();
    let ctx = tree.schema();

    let root_level = match options.envelope {
        Some(Envelope::Config) => {
            out.push_str("<config xmlns=\"");
            out.push_str(NS_NETCONF_BASE);
            out.push_str("\">");
            1
        }
        Some(Envelope::Data) => {
            out.push_str("<data xmlns=\"");
            out.push_str(NS_NETCONF_BASE);
            out.push_str("\">");
            1
        }
        None => 0,
    };

    for r in &roots {
        write_tree_node(r, None, true, root_level, options, ctx, &mut out);
    }

    if let Some(env) = options.envelope {
        let tag = match env {
            Envelope::Config => "config",
            Envelope::Data => "data",
        };
        if let Some(sp) = options.indentation {
            out.push('\n');
            let _ = sp;
        }
        out.push_str("</");
        out.push_str(tag);
        out.push('>');
    }

    out
}

fn write_revision_node(
    n: &NodeEdition,
    parent_module: Option<&str>,
    is_root: bool,
    level: usize,
    options: &EncodingOptions,
    ctx: &YangContext,
    out: &mut String,
) -> Result<(), DataError> {
    let indent_spaces = options.indentation;
    if let Some(sp) = indent_spaces {
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(&" ".repeat(level * sp as usize));
    }

    let latest = n
        .path
        .last_step()
        .ok_or_else(|| DataError::IncompatibleKind {
            path: n.path.clone(),
            reason: "empty edit path".to_owned(),
        })?;

    let name = &latest.name;
    let module = latest.module.as_deref().unwrap_or("");

    out.push('<');
    out.push_str(name);

    let need_xmlns = is_root || parent_module != Some(module);
    if let Some(info) = ctx.module_ref(module).filter(|_| need_xmlns) {
        out.push_str(" xmlns=\"");
        out.push_str(&info.namespace);
        out.push('"');
    }

    let s_node = find_schema_node(&n.path, ctx);

    let mut needed_modules: Vec<String> = Vec::new();
    if let Some(ref val) = n.value {
        for m in extract_value_modules(val) {
            needed_modules.push(m.to_owned());
        }
    }
    if let Some(ref ins) = n.insertion {
        match &ins.position {
            Position::Before(pred) | Position::After(pred) => {
                needed_modules.extend(extract_predicate_modules(pred, s_node));
            }
            Position::First | Position::Last => {}
        }
    }

    let mut declarations_prefix = Vec::new();
    let mut prefixes_map = BTreeMap::new();
    if !needed_modules.is_empty() {
        let mods_ref: Vec<&str> = needed_modules.iter().map(|s| s.as_str()).collect();
        let (decls, map) = allocate_prefixes(&mods_ref, ctx);
        declarations_prefix = decls;
        prefixes_map = map;
    }

    let mut all_prefixes: Vec<(String, String)> = Vec::new();
    if is_root {
        if edit_node_needs_nc(n) {
            all_prefixes.push(("nc".to_owned(), NS_NETCONF_BASE.to_owned()));
        }
        if edit_node_needs_yang(n) {
            all_prefixes.push(("yang".to_owned(), NS_YANG_1.to_owned()));
        }
    }
    all_prefixes.extend(declarations_prefix);
    all_prefixes.sort_by(|a, b| a.0.cmp(&b.0));

    for (pref, uri) in all_prefixes {
        out.push_str(" xmlns:");
        out.push_str(&pref);
        out.push_str("=\"");
        out.push_str(&uri);
        out.push('"');
    }

    if let Some(op) = n.operation {
        out.push_str(" nc:operation=\"");
        out.push_str(op.xml_name());
        out.push('"');
    }

    if let Some(ref ins) = n.insertion {
        match &ins.position {
            Position::First => {
                out.push_str(" yang:insert=\"first\"");
            }
            Position::Last => {
                out.push_str(" yang:insert=\"last\"");
            }
            Position::Before(pred) => {
                out.push_str(" yang:insert=\"before\"");
                match pred {
                    Predicate::Keys(keys) => {
                        let k_str = format_yang_key(keys, &n.path, s_node, &prefixes_map)?;
                        out.push_str(" yang:key=\"");
                        out.push_str(&k_str);
                        out.push('"');
                    }
                    Predicate::DataValue(v) => {
                        let val_formatted = format_insert_value(v, s_node, &prefixes_map, &n.path)?;
                        out.push_str(" yang:value=\"");
                        out.push_str(&escape_attribute(&val_formatted));
                        out.push('"');
                    }
                    Predicate::NoneValue => {}
                }
            }
            Position::After(pred) => {
                out.push_str(" yang:insert=\"after\"");
                match pred {
                    Predicate::Keys(keys) => {
                        let k_str = format_yang_key(keys, &n.path, s_node, &prefixes_map)?;
                        out.push_str(" yang:key=\"");
                        out.push_str(&k_str);
                        out.push('"');
                    }
                    Predicate::DataValue(v) => {
                        let val_formatted = format_insert_value(v, s_node, &prefixes_map, &n.path)?;
                        out.push_str(" yang:value=\"");
                        out.push_str(&escape_attribute(&val_formatted));
                        out.push('"');
                    }
                    Predicate::NoneValue => {}
                }
            }
        }
    }

    if let Some(ref val) = n.value {
        let raw_text = format_value_with_prefixes(val, &prefixes_map).map_err(|reason| {
            DataError::InvalidValue {
                path: n.path.clone(),
                value: val.canonical_form(),
                reason,
                label_app: None,
            }
        })?;

        if raw_text.is_empty() {
            out.push_str("/>");
        } else {
            out.push('>');
            out.push_str(&escape_text(&raw_text));
            out.push_str("</");
            out.push_str(name);
            out.push('>');
        }
    } else if n.children.is_empty() {
        out.push_str("/>");
    } else {
        out.push('>');
        for child in &n.children {
            write_revision_node(child, Some(module), false, level + 1, options, ctx, out)?;
        }
        if let Some(sp) = indent_spaces {
            out.push('\n');
            out.push_str(&" ".repeat(level * sp as usize));
        }
        out.push_str("</");
        out.push_str(name);
        out.push('>');
    }

    Ok(())
}

/// Encodes an edit as canonical XML: same rules as [`encoder_xml`], plus `nc:operation`
/// (value of `OperationKind::xml_name`), `yang:insert` (`first`, `last`, `before`, `after`) and
/// `yang:key` (form `[key='v'][cle2='w']`, key names **without prefix**, XPath 1.0 literals: between
/// apostrophes or, if the value contains one, between double quotes; the `"` is written `&quot;` in
/// the attribute) / `yang:value` (canonical value). Children are written in the order of `roots`
/// / `children`; the field `mark_defaults` is ignored. A `None` value gives an element without
/// text.
///
/// **Returns a `Result`** (departure from a signature that would return `String`, choice of WP102: never a
/// wrong output). Error `InvalidAttribute { path, attribute: "key" | "value", value }` if a
/// value of `yang:key` / `yang:value` contains both `'` and `"` (not representable in
/// XPath 1.0), and `InvalidValue` if the text of a `instance-identifier` leaf mixes both
/// kinds of quotes in a key value. A non-canonical edit gives an output without
/// guarantee. Checks I13.
///
/// ```no_run
/// use nos_data::codec_xml::{encoder_edition_xml, EncodingOptions};
/// # fn example(e: &nos_data::merge::Edition) -> Result<(), nos_data::errors::DataError> {
/// let xml = encoder_edition_xml(e, &EncodingOptions::default())?;
/// # let _ = xml; Ok(()) }
/// ```
pub fn encoder_edition_xml(
    edition: &Edition,
    options: &EncodingOptions,
) -> Result<String, DataError> {
    if edition.roots.is_empty() {
        return Ok(match options.envelope {
            Some(Envelope::Config) => {
                format!("<config xmlns=\"{NS_NETCONF_BASE}\"/>")
            }
            Some(Envelope::Data) => {
                format!("<data xmlns=\"{NS_NETCONF_BASE}\"/>")
            }
            None => String::new(),
        });
    }

    let mut out = String::new();
    let ctx = &edition.schema;

    let root_level = match options.envelope {
        Some(Envelope::Config) => {
            out.push_str("<config xmlns=\"");
            out.push_str(NS_NETCONF_BASE);
            out.push_str("\">");
            1
        }
        Some(Envelope::Data) => {
            out.push_str("<data xmlns=\"");
            out.push_str(NS_NETCONF_BASE);
            out.push_str("\">");
            1
        }
        None => 0,
    };

    for r in &edition.roots {
        write_revision_node(r, None, true, root_level, options, ctx, &mut out)?;
    }

    if let Some(env) = options.envelope {
        let tag = match env {
            Envelope::Config => "config",
            Envelope::Data => "data",
        };
        if let Some(sp) = options.indentation {
            out.push('\n');
            let _ = sp;
        }
        out.push_str("</");
        out.push_str(tag);
        out.push('>');
    }

    Ok(out)
}

// -------------------------------------------------------------------------------------------------
// Unit tests of the module
// -------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // exigence: BRIEF-TEST-3
    #[test]
    fn test_table_prefixes_scope() {
        let mut s = SpacesTracking::default();
        assert_eq!(s.default_space(), "");
        assert_eq!(s.resolve_prefix("p"), None);

        s.open();
        s.fix_by_default("urn:test:racine".to_owned());
        s.bind_prefix("p".to_owned(), "urn:test:p1".to_owned());
        assert_eq!(s.default_space(), "urn:test:racine");
        assert_eq!(s.resolve_prefix("p"), Some("urn:test:p1"));

        // Shadowing in a nested scope
        s.open();
        s.bind_prefix("p".to_owned(), "urn:test:p2".to_owned());
        s.fix_by_default("urn:test:imbrique".to_owned());
        assert_eq!(s.default_space(), "urn:test:imbrique");
        assert_eq!(s.resolve_prefix("p"), Some("urn:test:p2"));

        // Popping: restoration of the parent scope
        s.close();
        assert_eq!(s.default_space(), "urn:test:racine");
        assert_eq!(s.resolve_prefix("p"), Some("urn:test:p1"));

        s.close();
        assert_eq!(s.default_space(), "");
        assert_eq!(s.resolve_prefix("p"), None);
    }

    // exigence: RFC7950-9.1-MUST-2
    #[test]
    fn test_escape_text_and_attribute() {
        let raw = "a & b < c > d \" e ' f \r\n";
        let escaped_text = escape_text(raw);
        assert_eq!(escaped_text, "a &amp; b &lt; c &gt; d \" e ' f &#13;\n");

        let attr_escaped = escape_attribute(raw);
        assert_eq!(attr_escaped, "a &amp; b &lt; c > d &quot; e ' f &#13;\n");
    }

    // exigence: RFC7950-7.8.6-MUST-1
    #[test]
    fn test_first_level_list_multiple_entries() {
        let yang = r#"module t-racines { yang-version 1.1; namespace "urn:t-racines"; prefix tr;
            list vpn { key name; leaf name { type string; } leaf desc { type string; } }
            leaf-list tag { type string; } }"#;
        let ctx = nos_yang::context::ContextBuilder::new()
            .add_module_text(yang, nos_yang::context::FormatSource::Yang)
            .unwrap()
            .compile()
            .unwrap();
        let ctx = Arc::new(ctx);
        let two = r#"<vpn xmlns="urn:t-racines"><name>a</name><desc>x</desc></vpn><vpn xmlns="urn:t-racines"><name>b</name></vpn><tag xmlns="urn:t-racines">p</tag><tag xmlns="urn:t-racines">q</tag>"#;
        let tree = decoder_xml(&ctx, two.as_bytes(), &DecodingOptions::default()).unwrap();
        // 2 entries (key + desc for a, key for b) and 2 leaf-list values
        assert_eq!(tree.size(), 7);

        let same_key = r#"<vpn xmlns="urn:t-racines"><name>a</name></vpn><vpn xmlns="urn:t-racines"><name>a</name></vpn>"#;
        assert!(matches!(
            decoder_xml(&ctx, same_key.as_bytes(), &DecodingOptions::default()),
            Err(DataError::DuplicatedItem { .. })
        ));
        let same_value = r#"<tag xmlns="urn:t-racines">p</tag><tag xmlns="urn:t-racines">p</tag>"#;
        assert!(matches!(
            decoder_xml(&ctx, same_value.as_bytes(), &DecodingOptions::default()),
            Err(DataError::DuplicatedItem { .. })
        ));
    }

    // exigence: RFC7950-9.10.3-MUST-1
    #[test]
    fn test_allocation_prefixes_reserved() {
        let m1_txt = r#"module m1 { yang-version 1.1; namespace "urn:m1"; prefix nc; }"#;
        let m2_txt = r#"module m2 { yang-version 1.1; namespace "urn:m2"; prefix yang; }"#;
        let ctx = nos_yang::context::ContextBuilder::new()
            .add_module_text(m1_txt, nos_yang::context::FormatSource::Yang)
            .unwrap()
            .add_module_text(m2_txt, nos_yang::context::FormatSource::Yang)
            .unwrap()
            .compile()
            .unwrap();

        let (decls, map) = allocate_prefixes(&["m1", "m2"], &ctx);
        assert_eq!(map.get("m1"), Some(&"nc2".to_owned()));
        assert_eq!(map.get("m2"), Some(&"yang2".to_owned()));
        assert_eq!(decls.len(), 2);
        assert_eq!(decls[0].0, "nc2");
        assert_eq!(decls[1].0, "yang2");
    }

    // exigence: RFC7950-7.8.6-MUST-1
    #[test]
    fn test_analysis_yang_key() {
        let yang = r#"module test-key {
            yang-version 1.1;
            namespace "urn:test:key";
            prefix tk;
            list table {
                key "nom id";
                leaf nom { type string; }
                leaf id { type uint32; }
            }
        }"#;
        let ctx = Arc::new(
            nos_yang::context::ContextBuilder::new()
                .add_module_text(yang, nos_yang::context::FormatSource::Yang)
                .unwrap()
                .compile()
                .unwrap(),
        );
        let list_schema = ctx.node("/test-key:table").unwrap();
        let cur_path = DataPath::root();
        let mut spaces = SpacesTracking::default();
        spaces.open();
        spaces.bind_prefix("tk".to_owned(), "urn:test:key".to_owned());

        // Valid keys with apostrophes and quotes
        let k1 = parse_yang_key(
            "[nom='alpha'][id='12']",
            list_schema,
            &spaces,
            &cur_path,
            &ctx,
        )
        .unwrap();
        assert_eq!(
            k1,
            Predicate::Keys(vec![
                ("nom".to_owned(), "alpha".to_owned()),
                ("id".to_owned(), "12".to_owned())
            ])
        );

        let k2 = parse_yang_key(
            r#"[nom="l'un"][id="42"]"#,
            list_schema,
            &spaces,
            &cur_path,
            &ctx,
        )
        .unwrap();
        match k2 {
            Predicate::Keys(keys) => assert_eq!(keys[0].1, "l'un"),
            _ => panic!("Keys expected"),
        }

        let k3 = parse_yang_key(
            "[tk:nom='x'][tk:id='1']",
            list_schema,
            &spaces,
            &cur_path,
            &ctx,
        )
        .unwrap();
        match k3 {
            Predicate::Keys(keys) => assert_eq!(keys[0].0, "nom"),
            _ => panic!("Keys expected"),
        }

        // Invalid key: missing separator
        assert!(parse_yang_key("[nom]", list_schema, &spaces, &cur_path, &ctx).is_err());
        // Invalid key: no string delimiter
        assert!(parse_yang_key("[nom=alpha]", list_schema, &spaces, &cur_path, &ctx).is_err());
        // Invalid key: unclosed quote
        assert!(parse_yang_key("[nom='alpha]", list_schema, &spaces, &cur_path, &ctx).is_err());
        // Invalid key: unclosed bracket
        assert!(parse_yang_key("[nom='alpha'", list_schema, &spaces, &cur_path, &ctx).is_err());
        // Invalid key: wrong prefix
        assert!(
            parse_yang_key(
                "[inconnu:nom='a'][id='1']",
                list_schema,
                &spaces,
                &cur_path,
                &ctx
            )
            .is_err()
        );
        // Invalid key: incorrect key count
        assert!(parse_yang_key("[nom='a']", list_schema, &spaces, &cur_path, &ctx).is_err());
    }

    // exigence: RFC7950-9.13.2-MUST-1
    #[test]
    fn test_format_xml_path_predicates() {
        let mut prefixes = BTreeMap::new();
        prefixes.insert("m".to_owned(), "p".to_owned());

        let cur_path = DataPath::root().join(Step::new_value(
            Some("m"),
            "items",
            Predicate::DataValue("val1".to_owned()),
        ));
        let xml_path =
            format_value_with_prefixes(&DataValue::InstanceIdentifier(cur_path), &prefixes)
                .unwrap();
        assert_eq!(xml_path, "/p:items[.='val1']");

        let keys = vec![("k".to_owned(), "val'quote".to_owned())];
        let ch2 = DataPath::root().join(Step::new_value(Some("m"), "table", Predicate::Keys(keys)));
        let xml_path2 =
            format_value_with_prefixes(&DataValue::InstanceIdentifier(ch2), &prefixes).unwrap();
        assert_eq!(xml_path2, r#"/p:table[p:k="val'quote"]"#);

        let cles3 = vec![("k".to_owned(), "val'quote\"double".to_owned())];
        let ch3 =
            DataPath::root().join(Step::new_value(Some("m"), "table", Predicate::Keys(cles3)));
        assert!(
            format_value_with_prefixes(&DataValue::InstanceIdentifier(ch3), &prefixes).is_err()
        );
    }

    // exigence: RFC7950-9.13.2-MUST-2
    #[test]
    fn test_translate_instance_identifier_lexical_boundary_cases() {
        let yang = r#"module test-iid {
            yang-version 1.1;
            namespace "urn:test:iid";
            prefix ti;
            leaf cible { type string; }
        }"#;
        let ctx = Arc::new(
            nos_yang::context::ContextBuilder::new()
                .add_module_text(yang, nos_yang::context::FormatSource::Yang)
                .unwrap()
                .compile()
                .unwrap(),
        );
        let s_leaf = ctx.node("/test-iid:cible").unwrap();
        let cur_path = DataPath::root();
        let mut spaces = SpacesTracking::default();
        spaces.open();
        spaces.bind_prefix("ti".to_owned(), "urn:test:iid".to_owned());
        spaces.fix_by_default("urn:test:iid".to_owned());

        // Must start with /
        assert!(
            translate_instance_identifier_lexical("sans-slash", &spaces, &cur_path, &ctx).is_err()
        );
        // Unclosed predicate
        assert!(
            translate_instance_identifier_lexical("/ti:cible[k='v'", &spaces, &cur_path, &ctx)
                .is_err()
        );
        // Undeclared prefix
        assert!(
            translate_instance_identifier_lexical("/inconnu:cible", &spaces, &cur_path, &ctx)
                .is_err()
        );
        // Predicate with undeclared prefix
        assert!(
            translate_instance_identifier_lexical("/ti:cible[inc:k='v']", &spaces, &cur_path, &ctx)
                .is_err()
        );
        // Valid resolution without step prefix (uses default namespace)
        let translation =
            translate_instance_identifier_lexical("/cible[k='v']", &spaces, &cur_path, &ctx)
                .unwrap();
        assert_eq!(translation, "/test-iid:cible[k='v']");
        // Positional / leaf-list predicate
        let translation_pos =
            translate_instance_identifier_lexical("/ti:cible[.='v']", &spaces, &cur_path, &ctx)
                .unwrap();
        assert_eq!(translation_pos, "/test-iid:cible[.='v']");
        // Translation in resoudre_valeur_texte
        let res = resolve_text_value(s_leaf, "simple", &spaces, &cur_path, &ctx).unwrap();
        assert_eq!(res, "simple");
    }

    // exigence: RFC6241-7.2-MUST-1, RFC7950-7.8.6-MUST-1
    #[test]
    fn test_encode_edit_xml_variants() {
        let yang = r#"module test-ed {
            yang-version 1.1;
            namespace "urn:test:ed";
            prefix ted;
            leaf-list tags {
                type string;
                ordered-by user;
            }
        }"#;
        let ctx = Arc::new(
            nos_yang::context::ContextBuilder::new()
                .add_module_text(yang, nos_yang::context::FormatSource::Yang)
                .unwrap()
                .compile()
                .unwrap(),
        );

        let edit_empty = Edition {
            schema: ctx.clone(),
            roots: Vec::new(),
        };
        let opts_empty = EncodingOptions::default();
        assert_eq!(encoder_edition_xml(&edit_empty, &opts_empty).unwrap(), "");

        let opts_cfg = EncodingOptions {
            envelope: Some(Envelope::Config),
            ..Default::default()
        };
        assert_eq!(
            encoder_edition_xml(&edit_empty, &opts_cfg).unwrap(),
            format!("<config xmlns=\"{NS_NETCONF_BASE}\"/>")
        );

        let opts_data = EncodingOptions {
            envelope: Some(Envelope::Data),
            ..Default::default()
        };
        assert_eq!(
            encoder_edition_xml(&edit_empty, &opts_data).unwrap(),
            format!("<data xmlns=\"{NS_NETCONF_BASE}\"/>")
        );

        // Edit with leaf-list insertion and wrapper
        let child_tag = DataPath::root().join(Step::new_value(
            Some("test-ed"),
            "tags",
            Predicate::DataValue("first_item".to_owned()),
        ));

        let edit_not_empty = Edition {
            schema: ctx.clone(),
            roots: vec![NodeEdition {
                path: child_tag,
                value: Some(DataValue::Chain("first_item".to_owned())),
                operation: Some(OperationKind::Creation),
                insertion: Some(Insertion {
                    position: Position::First,
                }),
                children: Vec::new(),
            }],
        };

        let xml_cfg = encoder_edition_xml(
            &edit_not_empty,
            &EncodingOptions {
                envelope: Some(Envelope::Config),
                indentation: Some(2),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(xml_cfg.contains("yang:insert=\"first\""));
        assert!(xml_cfg.contains("nc:operation=\"create\""));
        assert!(xml_cfg.contains("</config>"));

        let xml_data = encoder_edition_xml(
            &edit_not_empty,
            &EncodingOptions {
                envelope: Some(Envelope::Data),
                indentation: Some(2),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(xml_data.contains("</data>"));

        // Positions Last, Before and After with Predicate::DataValue
        let child_tag2 = DataPath::root().join(Step::new_value(
            Some("test-ed"),
            "tags",
            Predicate::DataValue("second".to_owned()),
        ));

        let ed_positions = Edition {
            schema: ctx.clone(),
            roots: vec![
                NodeEdition {
                    path: child_tag2.clone(),
                    value: Some(DataValue::Chain("second".to_owned())),
                    operation: None,
                    insertion: Some(Insertion {
                        position: Position::Last,
                    }),
                    children: Vec::new(),
                },
                NodeEdition {
                    path: child_tag2.clone(),
                    value: Some(DataValue::Chain("before".to_owned())),
                    operation: None,
                    insertion: Some(Insertion {
                        position: Position::Before(Predicate::DataValue("ref_val".to_owned())),
                    }),
                    children: Vec::new(),
                },
                NodeEdition {
                    path: child_tag2,
                    value: Some(DataValue::Chain("after".to_owned())),
                    operation: None,
                    insertion: Some(Insertion {
                        position: Position::After(Predicate::DataValue("ref_val".to_owned())),
                    }),
                    children: Vec::new(),
                },
            ],
        };
        let xml_pos = encoder_edition_xml(&ed_positions, &EncodingOptions::default()).unwrap();
        assert!(xml_pos.contains("yang:insert=\"last\""));
        assert!(xml_pos.contains("yang:insert=\"before\" yang:value=\"ref_val\""));
        assert!(xml_pos.contains("yang:insert=\"after\" yang:value=\"ref_val\""));
    }

    // exigence: RFC6241-3-MUST-1
    #[test]
    fn test_xml_malformed_and_entities() {
        let yang = r#"module test-err {
            yang-version 1.1;
            namespace "urn:test:err";
            prefix te;
            leaf mot { type string; }
        }"#;
        let ctx = Arc::new(
            nos_yang::context::ContextBuilder::new()
                .add_module_text(yang, nos_yang::context::FormatSource::Yang)
                .unwrap()
                .compile()
                .unwrap(),
        );

        // Unsupported encoding in the declaration
        let bad_encoding =
            b"<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><mot xmlns=\"urn:test:err\">x</mot>";
        let err1 = decoder_xml(&ctx, bad_encoding, &DecodingOptions::default());
        assert!(matches!(err1, Err(DataError::XmlMalformed { .. })));

        // Unescaped / invalid entity
        let bad_entity = b"<mot xmlns=\"urn:test:err\">&inconnue;</mot>";
        let err2 = decoder_xml(&ctx, bad_entity, &DecodingOptions::default());
        assert!(matches!(err2, Err(DataError::XmlMalformed { .. })));
    }

    // exigence: RFC7950-7.8.6-MUST-1
    #[test]
    fn test_reread_format_yang_key_escape_ampersand() {
        let keys = vec![("cle".to_owned(), "o'k & co".to_owned())];
        let path = DataPath::root();
        let prefixes = BTreeMap::new();
        let res = format_yang_key(&keys, &path, None, &prefixes).unwrap();
        assert_eq!(res, "[cle=&quot;o'k &amp; co&quot;]");
    }

    // exigence: RFC7950-9.13.2-MUST-2
    #[test]
    fn test_reread_instance_identifier_unexpected_end_and_bracket_in_quotes() {
        let yang = r#"module test-iid2 {
            yang-version 1.1;
            namespace "urn:test:iid2";
            prefix ti2;
            list element {
                key nom;
                leaf nom { type string; }
            }
        }"#;
        let ctx = Arc::new(
            nos_yang::context::ContextBuilder::new()
                .add_module_text(yang, nos_yang::context::FormatSource::Yang)
                .unwrap()
                .compile()
                .unwrap(),
        );
        let mut spaces = SpacesTracking::default();
        spaces.open();
        spaces.bind_prefix("ti2".to_owned(), "urn:test:iid2".to_owned());
        let cur_path = DataPath::root();

        // Unexpected characters after the path: must be rejected
        let err_junk = translate_instance_identifier_lexical(
            "/ti2:element[nom='alpha'] junk",
            &spaces,
            &cur_path,
            &ctx,
        );
        assert!(matches!(err_junk, Err(DataError::InvalidValue { .. })));

        // Closing bracket ']' inside a quoted value
        let ok_bracket = translate_instance_identifier_lexical(
            "/ti2:element[nom='a]b']",
            &spaces,
            &cur_path,
            &ctx,
        )
        .unwrap();
        assert_eq!(ok_bracket, "/test-iid2:element[nom='a]b']");
    }

    // exigence: RFC7950-9.10.3-MUST-1, RFC7950-7.8.6-MUST-1, RFC7950-7.7.9-MUST-1
    #[test]
    fn test_reread_round_trip_yang_key_and_value_identityref() {
        let yang = r#"module test-mod-id {
            yang-version 1.1;
            namespace "urn:test:mod:id";
            prefix tmid;

            identity base-proto;
            identity tcp {
                base base-proto;
            }

            list regle {
                key proto;
                ordered-by user;
                leaf proto {
                    type identityref {
                        base base-proto;
                    }
                }
                leaf desc { type string; }
            }

            leaf-list protos {
                type identityref {
                    base base-proto;
                }
                ordered-by user;
            }
        }"#;
        let ctx = Arc::new(
            nos_yang::context::ContextBuilder::new()
                .add_module_text(yang, nos_yang::context::FormatSource::Yang)
                .unwrap()
                .compile()
                .unwrap(),
        );

        let child_rule = DataPath::root().join(Step::new_value(
            Some("test-mod-id"),
            "regle",
            Predicate::Keys(vec![("proto".to_owned(), "test-mod-id:tcp".to_owned())]),
        ));
        let child_proto = child_rule.join(Step::simple(Some("test-mod-id"), "proto"));
        let child_description = child_rule.join(Step::simple(Some("test-mod-id"), "desc"));

        let child_ll = DataPath::root().join(Step::new_value(
            Some("test-mod-id"),
            "protos",
            Predicate::DataValue("test-mod-id:tcp".to_owned()),
        ));

        let s_proto = ctx.node("/test-mod-id:regle/proto").unwrap();
        let val_tcp_key = DataValue::from_lexical(s_proto, "test-mod-id:tcp").unwrap();

        let s_protos = ctx.node("/test-mod-id:protos").unwrap();
        let val_tcp_ll = DataValue::from_lexical(s_protos, "test-mod-id:tcp").unwrap();

        let edition = Edition {
            schema: ctx.clone(),
            roots: vec![
                NodeEdition {
                    path: child_rule.clone(),
                    value: None,
                    operation: Some(OperationKind::Merge),
                    insertion: Some(Insertion {
                        position: Position::Before(Predicate::Keys(vec![(
                            "proto".to_owned(),
                            "test-mod-id:tcp".to_owned(),
                        )])),
                    }),
                    children: vec![
                        NodeEdition {
                            path: child_proto,
                            value: Some(val_tcp_key),
                            operation: None,
                            insertion: None,
                            children: Vec::new(),
                        },
                        NodeEdition {
                            path: child_description,
                            value: Some(DataValue::Chain("desc-tcp".to_owned())),
                            operation: None,
                            insertion: None,
                            children: Vec::new(),
                        },
                    ],
                },
                NodeEdition {
                    path: child_ll,
                    value: Some(val_tcp_ll),
                    operation: Some(OperationKind::Merge),
                    insertion: Some(Insertion {
                        position: Position::After(Predicate::DataValue(
                            "test-mod-id:tcp".to_owned(),
                        )),
                    }),
                    children: Vec::new(),
                },
            ],
        };

        let xml = encoder_edition_xml(&edition, &EncodingOptions::default()).unwrap();
        // The element must declare the XML prefix for the module of the identity
        assert!(xml.contains("xmlns:tmid=\"urn:test:mod:id\""));
        assert!(xml.contains("yang:key=\"[proto='tmid:tcp']\""));
        assert!(xml.contains("yang:value=\"tmid:tcp\""));

        // Decode round trip
        let (ed_relue, _) =
            decode_xml_edition_detailed(&ctx, xml.as_bytes(), &DecodingOptions::default()).unwrap();
        assert_eq!(ed_relue.roots, edition.roots);
    }

    // exigence: RFC7950-7.7.9-MUST-1, RFC7950-9.10.3-MUST-1
    #[test]
    fn test_reread_decoding_yang_value_identityref_and_invalid() {
        let yang = r#"module test-mod-id2 {
            yang-version 1.1;
            namespace "urn:test:mod:id2";
            prefix tmid2;

            identity base-proto;
            identity udp {
                base base-proto;
            }

            leaf-list protos {
                type identityref {
                    base base-proto;
                }
                ordered-by user;
            }
        }"#;
        let ctx = Arc::new(
            nos_yang::context::ContextBuilder::new()
                .add_module_text(yang, nos_yang::context::FormatSource::Yang)
                .unwrap()
                .compile()
                .unwrap(),
        );

        // Decoding with a resolved prefix to module:name
        let xml_ok = format!(
            r#"<protos xmlns="urn:test:mod:id2" xmlns:tmid2="urn:test:mod:id2" xmlns:yang="{NS_YANG_1}" yang:insert="before" yang:value="tmid2:udp">tmid2:udp</protos>"#
        );
        let (ed, _) =
            decode_xml_edition_detailed(&ctx, xml_ok.as_bytes(), &DecodingOptions::default())
                .unwrap();
        assert_eq!(
            ed.roots[0].insertion,
            Some(Insertion {
                position: Position::Before(Predicate::DataValue("test-mod-id2:udp".to_owned())),
            })
        );

        // Invalid value for yang:value: must return AttributInvalide
        let xml_err = format!(
            r#"<protos xmlns="urn:test:mod:id2" xmlns:yang="{NS_YANG_1}" yang:insert="before" yang:value="non-existant">udp</protos>"#
        );
        let res =
            decode_xml_edition_detailed(&ctx, xml_err.as_bytes(), &DecodingOptions::default());
        assert!(
            matches!(res, Err(DataError::InvalidAttribute { attribute, .. }) if attribute == "value")
        );
    }

    // exigence: RFC7950-9.13.2-MUST-1, RFC7950-9.13.2-MUST-2, RFC7950-7.8.6-MUST-1, RFC7950-7.7.9-MUST-1
    #[test]
    fn test_reread_round_trip_yang_key_and_value_instance_identifier() {
        let yang_target = r#"module test-target {
            yang-version 1.1;
            namespace "urn:test:target";
            prefix tgt;

            container cible {
                leaf nom {
                    type string;
                }
            }
        }"#;

        let yang_iid = r#"module test-mod-iid {
            yang-version 1.1;
            namespace "urn:test:mod:iid";
            prefix tmiid;

            import test-target {
                prefix tgt;
            }

            list regle {
                key cible-ref;
                ordered-by user;
                leaf cible-ref {
                    type instance-identifier;
                }
                leaf desc {
                    type string;
                }
            }

            leaf-list refs {
                type instance-identifier;
                ordered-by user;
            }
        }"#;

        let ctx = Arc::new(
            nos_yang::context::ContextBuilder::new()
                .add_module_text(yang_target, nos_yang::context::FormatSource::Yang)
                .unwrap()
                .add_module_text(yang_iid, nos_yang::context::FormatSource::Yang)
                .unwrap()
                .compile()
                .unwrap(),
        );

        let target_route = "/test-target:cible/test-target:nom";
        let s_target_ref = ctx.node("/test-mod-iid:regle/cible-ref").unwrap();
        let val_iid_key = DataValue::from_lexical(s_target_ref, target_route).unwrap();

        let s_refs = ctx.node("/test-mod-iid:refs").unwrap();
        let val_iid_ll = DataValue::from_lexical(s_refs, target_route).unwrap();

        let canonical_target = val_iid_key.canonical_form();

        let child_rule = DataPath::root().join(Step::new_value(
            Some("test-mod-iid"),
            "regle",
            Predicate::Keys(vec![("cible-ref".to_owned(), canonical_target.clone())]),
        ));
        let child_key = child_rule.join(Step::simple(Some("test-mod-iid"), "cible-ref"));
        let child_description = child_rule.join(Step::simple(Some("test-mod-iid"), "desc"));

        let child_ll = DataPath::root().join(Step::new_value(
            Some("test-mod-iid"),
            "refs",
            Predicate::DataValue(canonical_target.clone()),
        ));

        let edition = Edition {
            schema: ctx.clone(),
            roots: vec![
                NodeEdition {
                    path: child_rule,
                    value: None,
                    operation: Some(OperationKind::Merge),
                    insertion: Some(Insertion {
                        position: Position::Before(Predicate::Keys(vec![(
                            "cible-ref".to_owned(),
                            canonical_target.clone(),
                        )])),
                    }),
                    children: vec![
                        NodeEdition {
                            path: child_key,
                            value: Some(val_iid_key),
                            operation: None,
                            insertion: None,
                            children: Vec::new(),
                        },
                        NodeEdition {
                            path: child_description,
                            value: Some(DataValue::Chain("desc-iid".to_owned())),
                            operation: None,
                            insertion: None,
                            children: Vec::new(),
                        },
                    ],
                },
                NodeEdition {
                    path: child_ll,
                    value: Some(val_iid_ll),
                    operation: Some(OperationKind::Merge),
                    insertion: Some(Insertion {
                        position: Position::After(Predicate::DataValue(canonical_target)),
                    }),
                    children: Vec::new(),
                },
            ],
        };

        let xml = encoder_edition_xml(&edition, &EncodingOptions::default()).unwrap();

        // Check of declared xmlns and of the yang:key and yang:value attributes
        assert!(xml.contains("xmlns:tgt=\"urn:test:target\""));
        assert!(xml.contains("xmlns:yang=\"urn:ietf:params:xml:ns:yang:1\""));
        assert!(xml.contains("xmlns:nc=\"urn:ietf:params:xml:ns:netconf:base:1.0\""));
        assert!(xml.contains("yang:key=\"[cible-ref='/tgt:cible/tgt:nom']\""));
        assert!(xml.contains("yang:value=\"/tgt:cible/tgt:nom\""));

        // Decode round trip and strict equality of the edit
        let (ed_relue, _) =
            decode_xml_edition_detailed(&ctx, xml.as_bytes(), &DecodingOptions::default()).unwrap();
        assert_eq!(ed_relue.roots, edition.roots);
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn test_reread_child_in_leaf_rejected_in_ignore_mode() {
        let yang = r#"module test-leaf-child {
            yang-version 1.1;
            namespace "urn:test:leaf:child";
            prefix tlc;
            container cont {
                leaf mtu { type uint16; }
            }
        }"#;
        let ctx = Arc::new(
            nos_yang::context::ContextBuilder::new()
                .add_module_text(yang, nos_yang::context::FormatSource::Yang)
                .unwrap()
                .compile()
                .unwrap(),
        );

        let xml = r#"<cont xmlns="urn:test:leaf:child"><mtu>15<x/>00</mtu></cont>"#;
        let opts = DecodingOptions {
            unknown_fields: Unknowns::Ignore,
            ..Default::default()
        };
        let res = decoder_xml(&ctx, xml.as_bytes(), &opts);
        assert!(matches!(res, Err(DataError::IncompatibleKind { .. })));
    }

    // exigence: RFC7950-9.1-MUST-2
    #[test]
    fn test_reread_sort_deterministic_xmlns() {
        let yang = r#"module test-sort-ns {
            yang-version 1.1;
            namespace "urn:test:sort:ns";
            prefix abc;

            identity my-base;
            identity my-id {
                base my-base;
            }

            leaf item {
                type identityref {
                    base my-base;
                }
            }
        }"#;
        let ctx = Arc::new(
            nos_yang::context::ContextBuilder::new()
                .add_module_text(yang, nos_yang::context::FormatSource::Yang)
                .unwrap()
                .compile()
                .unwrap(),
        );

        let s_item = ctx.node("/test-sort-ns:item").unwrap();
        let val_item = DataValue::from_lexical(s_item, "test-sort-ns:my-id").unwrap();

        let cur_path = DataPath::root().join(Step::simple(Some("test-sort-ns"), "item"));
        let ed = Edition {
            schema: ctx.clone(),
            roots: vec![NodeEdition {
                path: cur_path,
                value: Some(val_item),
                operation: Some(OperationKind::Merge),
                insertion: None,
                children: Vec::new(),
            }],
        };

        let xml = encoder_edition_xml(&ed, &EncodingOptions::default()).unwrap();
        // xmlns:abc comes before xmlns:nc in alphabetical order
        let pos_abc = xml.find("xmlns:abc=").unwrap();
        let pos_nc = xml.find("xmlns:nc=").unwrap();
        assert!(pos_abc < pos_nc);
    }

    // exigence: RFC6243-3.4-MUST-1, RFC7950-9.1-MUST-2
    #[test]
    fn test_reread_sort_deterministic_xmlns_encode_xml_defaults() {
        let yang = r#"module test-sort-defauts {
            yang-version 1.1;
            namespace "urn:test:sort:defauts";
            prefix abc;

            identity base-statut;
            identity actif {
                base base-statut;
            }

            leaf statut {
                type identityref {
                    base base-statut;
                }
                default actif;
            }
        }"#;
        let ctx = Arc::new(
            nos_yang::context::ContextBuilder::new()
                .add_module_text(yang, nos_yang::context::FormatSource::Yang)
                .unwrap()
                .compile()
                .unwrap(),
        );

        let cur_path = DataPath::root().join(Step::simple(Some("test-sort-defauts"), "statut"));
        let mut tree = DataTree::new(ctx.clone());
        let s_status = ctx.node("/test-sort-defauts:statut").unwrap();
        let val = DataValue::from_lexical(s_status, "test-sort-defauts:actif").unwrap();
        tree.define_default(&cur_path, val).unwrap();

        let opts = EncodingOptions {
            mark_defaults: true,
            ..Default::default()
        };
        let xml = encoder_xml(&tree, &opts);
        // xmlns:abc comes before xmlns:wd in alphabetical order
        let pos_abc = xml.find("xmlns:abc=").unwrap();
        let pos_wd = xml.find("xmlns:wd=").unwrap();
        assert!(pos_abc < pos_wd);
        assert!(xml.contains("wd:default=\"true\""));
    }

    // exigence: RFC7950-9.13.2-MUST-1
    #[test]
    fn test_reread_format_value_with_prefixes_predicate_value_quotes() {
        let prefixes = BTreeMap::new();

        // Value without quotes: enclosed in apostrophes
        let ch1 = DataPath::root().join(Step::new_value(
            Some("m"),
            "items",
            Predicate::DataValue("simple".to_owned()),
        ));
        let xml1 =
            format_value_with_prefixes(&DataValue::InstanceIdentifier(ch1), &prefixes).unwrap();
        assert_eq!(xml1, "/m:items[.='simple']");

        // Value with an apostrophe: enclosed in double quotes
        let ch2 = DataPath::root().join(Step::new_value(
            Some("m"),
            "items",
            Predicate::DataValue("val'quote".to_owned()),
        ));
        let xml2 =
            format_value_with_prefixes(&DataValue::InstanceIdentifier(ch2), &prefixes).unwrap();
        assert_eq!(xml2, "/m:items[.=\"val'quote\"]");

        // Value with both: must fail
        let ch3 = DataPath::root().join(Step::new_value(
            Some("m"),
            "items",
            Predicate::DataValue("val'quote\"both".to_owned()),
        ));
        assert!(
            format_value_with_prefixes(&DataValue::InstanceIdentifier(ch3), &prefixes).is_err()
        );
    }

    // exigence: RFC6241-3-MUST-1
    #[test]
    fn test_reread_text_outside_element_or_in_envelope_rejected() {
        let yang = r#"module test-root-text {
            yang-version 1.1;
            namespace "urn:test:root:text";
            prefix trt;
            leaf val { type string; }
        }"#;
        let ctx = Arc::new(
            nos_yang::context::ContextBuilder::new()
                .add_module_text(yang, nos_yang::context::FormatSource::Yang)
                .unwrap()
                .compile()
                .unwrap(),
        );

        let opts = DecodingOptions::default();
        // Text before the root element
        let res1 = decoder_xml(
            &ctx,
            b"junk <val xmlns=\"urn:test:root:text\">ok</val>",
            &opts,
        );
        assert!(matches!(res1, Err(DataError::XmlMalformed { .. })));

        // Text after the root element
        let res2 = decoder_xml(
            &ctx,
            b"<val xmlns=\"urn:test:root:text\">ok</val> junk",
            &opts,
        );
        assert!(matches!(res2, Err(DataError::XmlMalformed { .. })));

        // Direct text in the wrapper
        let res3 = decoder_xml(
            &ctx,
            b"<config xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\">junk<val xmlns=\"urn:test:root:text\">ok</val></config>",
            &opts,
        );
        assert!(matches!(res3, Err(DataError::XmlMalformed { .. })));
    }

    // exigence: RFC6241-3-MUST-1
    #[test]
    fn test_reread_attribute_duplicated_two_prefixes_same_namespace() {
        let yang = r#"module test-dup-attr {
            yang-version 1.1;
            namespace "urn:test:dup:attr";
            prefix tda;
            leaf actif { type boolean; }
        }"#;
        let ctx = Arc::new(
            nos_yang::context::ContextBuilder::new()
                .add_module_text(yang, nos_yang::context::FormatSource::Yang)
                .unwrap()
                .compile()
                .unwrap(),
        );

        let xml = br#"<actif xmlns="urn:test:dup:attr"
            xmlns:p1="urn:ietf:params:xml:ns:netconf:base:1.0"
            xmlns:p2="urn:ietf:params:xml:ns:netconf:base:1.0"
            p1:operation="merge"
            p2:operation="replace">true</actif>"#;

        let res = decoder_edition_xml(&ctx, xml, &DecodingOptions::default());
        assert!(matches!(res, Err(DataError::XmlMalformed { .. })));
    }

    #[test]
    fn xml_key_after_child_duplicate_leafref_identityref_and_root_choices() {
        let yang = r#"
        module t-xml-audit {
          yang-version 1.1;
          namespace "urn:test:xml:audit";
          prefix txa;
          identity base-id;
          identity sub-id { base base-id; }
          choice root-ch {
            case rc1 { leaf r1 { type string; } }
            case rc2 { leaf r2 { type string; } }
          }
          container c {
            leaf id-target { type identityref { base base-id; } }
            leaf lr-id { type leafref { path "../id-target"; } }
            list item {
              key k;
              leaf k { type string; }
              leaf desc { type string; }
            }
            choice outer {
              case oa {
                choice inner {
                  case ia { leaf x { type string; } }
                }
              }
              case ob { leaf y { type string; } }
            }
          }
        }
        "#;
        let Ok(b) = nos_yang::context::ContextBuilder::new()
            .add_module_text(yang, nos_yang::context::FormatSource::Yang)
        else {
            panic!("module parse");
        };
        let Ok(compiled) = b.compile() else {
            panic!("schema compile");
        };
        let ctx = Arc::new(compiled);
        let opts = DecodingOptions::default();

        // CORE-11: duplicate child separated by list key
        let dup_xml = br#"<c xmlns="urn:test:xml:audit"><item><desc>a</desc><k>k1</k><desc>b</desc></item></c>"#;
        assert!(matches!(
            decoder_xml(&ctx, dup_xml, &opts),
            Err(DataError::DuplicatedItem { .. })
        ));

        // CORE-20(1): leafref to identityref resolves XML namespace prefix
        let lr_xml = br#"<c xmlns="urn:test:xml:audit" xmlns:p="urn:test:xml:audit"><id-target>p:sub-id</id-target><lr-id>p:sub-id</lr-id></c>"#;
        let Ok(tree_lr) = decoder_xml(&ctx, lr_xml, &opts) else {
            panic!("leafref to identityref must resolve XML prefix");
        };
        let Ok(lr_path) = DataPath::parse("/t-xml-audit:c/lr-id") else {
            panic!("lr path");
        };
        assert_eq!(
            tree_lr
                .obtain(&lr_path)
                .map(|v| v.value().map(DataValue::canonical_form)),
            Some(Some("t-xml-audit:sub-id".to_owned()))
        );

        // CORE-21: MultipleCases on root choice and nested choice, and duplicate root in edition
        let root_cases = br#"<config xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><r1 xmlns="urn:test:xml:audit">a</r1><r2 xmlns="urn:test:xml:audit">b</r2></config>"#;
        assert!(matches!(
            decoder_xml(&ctx, root_cases, &opts),
            Err(DataError::MultipleCases { .. })
        ));
        assert!(matches!(
            decoder_edition_xml(&ctx, root_cases, &opts),
            Err(DataError::MultipleCases { .. })
        ));
        let nested_cases = br#"<c xmlns="urn:test:xml:audit"><x>1</x><y>2</y></c>"#;
        assert!(matches!(
            decoder_xml(&ctx, nested_cases, &opts),
            Err(DataError::MultipleCases { .. })
        ));
        let dup_ed = br#"<config xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><r1 xmlns="urn:test:xml:audit">a</r1><r1 xmlns="urn:test:xml:audit">b</r1></config>"#;
        assert!(matches!(
            decoder_edition_xml(&ctx, dup_ed, &opts),
            Err(DataError::DuplicatedItem { .. })
        ));
    }
}
