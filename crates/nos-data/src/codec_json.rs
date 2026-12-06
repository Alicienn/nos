//! JSON codec (RFC 7951) for YANG data trees.
//!
//! Same API shape as [`crate::codec_xml`]: [`decoder_json`] and [`decode_json_detailed`] read, [`encoder_json`],
//! [`encode_json_target`] and [`encode_json_to`] write. The inputs and outputs of
//! operations (`rpc`, `action`), which [`DataTree`] cannot
//! represent, go through [`OperationTree`], [`decoder_operation_json`] and [`encoder_operation_json`]. The
//! bodies are to be written by WP410.
//!
//! # Input
//!
//! - UTF-8 bytes (RFC 7951 §5); a UTF-8 BOM is tolerated (as with XML).
//!   Non-UTF-8 text, invalid JSON, a top-level value that is not an object,
//!   empty text: `JsonMalformed` (line and column). Text longer than `max_size`: `ExcessiveSize`,
//!   checked before any reading. No input makes the reader panic.
//! - **Depth**: each JSON object and each JSON array opens one level
//!   (the top-level value is at level 1); beyond `max_depth` (256 by default):
//!   `ExcessiveDepth`. The in-house strict JSON parser keeps the order of members
//!   and the exact lexical form of numbers; duplicates are detected
//!   during parsing. Arrays also keep order `ordered-by user`. `encode_json_to` first builds the
//!   complete string: this is not a true stream.
//! - A duplicate member in the same object (I-JSON, RFC 7951 §7, which
//!   refers to RFC 7493 §2.3): `DuplicateJsonMember`. The same node written under two
//!   spellings (`mtu` and `example-network:mtu`) is not the same member name: `DuplicatedItem`.
//! - Member name (RFC 7951 §4): `module:name` (name of the **module**, not its prefix) or
//!   `name`. At the top level, the prefix is mandatory (without prefix: `UnknownNamespace` with an
//!   empty `space`; unknown module: `UnknownNamespace` with the prefix). Under a parent, the simple
//!   name designates the module of the parent; the qualified name of the same module
//!   is accepted (never written). Unknown member under a known parent: `UnknownPath`.
//! - Value forms (RFC 7951 §6): see section 3 of the contract proposal.
//!   `int64`, `uint64` and `decimal64` are read as strings only (a JSON number: `InvalidValue`); a
//!   non-integer number (`1.5`) or a number out of range for an integer type:
//!   `InvalidValue`; `decimal64`: the string `"3.50"` is accepted on input (trailing zeros
//!   allowed), output is canonical (`"3.5"`); `empty` is `[null]`; `identityref` and `instance-identifier` carry
//!   module names; the `instance-identifier` is read in both of its forms (qualified at each
//!   step, or only at the first step and at module changes).
//! - **`Resource` and `Child`** (RFC 8040 §4.5, §4.4.1): the tree rendered is the
//!   **complete tree from the root**: the ancestors are created (containers) and
//!   the keys of the ancestor lists are taken from the path; the decoded node is
//!   grafted below them. `Resource(path)`: exactly one top-level member, the node designated
//!   by the path (other node: `UnknownPath`). `Child(path)` (body of a `POST`, the path is that of
//!   the **parent**): exactly one member, a direct child of the parent (otherwise
//!   `UnknownPath`); a list or a leaf-list is written as an array of **a single** entry
//!   (zero or several: `IncompatibleKind`). Body keys different from those of the path, or
//!   leaf-list value different from that of the path: `InvalidValue`.
//! - Leaf-list and list: JSON array; the order of the array is the
//!   tree order for an entry `ordered-by user`. An array where the node is not a
//!   list, or an object where the node is a leaf: `IncompatibleKind`. Missing keys:
//!   `MissingKeys`. Same entry twice: `DuplicatedItem`. Several cases of a choice: `MultipleCases`.
//!   `anydata` and `anyxml`: `IncompatibleKind`. Node `config false` with `scope: Config`: `NodeNotConfig`.
//! - Metadata (RFC 7951 §5.7, RFC 7952 §5.2.1): only `ietf-netconf-with-defaults:default` is
//!   understood, and only with `metadata_default: true`; its value is a JSON boolean
//!   (otherwise `InvalidValue`). For a list or a leaf-list, `"@name"` is an array of the
//!   same length as `"name"`, each element of which is `null` or a metadata
//!   object (other length or other form: `IncompatibleKind`). `"@name"` without `"name"`: `UnknownPath`.
//!   Any other metadata is rejected (`UnknownAttribute`) with `Unknowns::Reject`, or added to the
//!   list of ignored elements with `Unknowns::Ignore`. `"@@name"` follows the RFC 7951
//!   escaping of a data name that begins with `@`; if the schema does
//!   not know it, it is rejected or ignored as a member, not as metadata.
//! - `Unknowns::Ignore` also applies to the unknown parameters of
//!   operations. The members ignored by `decode_json_detailed` and the
//!   operation children are traversed in document order.
//!
//! # Canonical output (byte for byte)
//!
//! - Top-level members and members that change module: `module:name`; the others: `name`.
//! - Member order: that of the tree ([`DataTree::roots`] and its children),
//!   deterministic; an entry `ordered-by user` keeps the order of the tree.
//! - Compact: no space nor `\n`, `,` and `:` run together. Indented (`indentation: Some(n)`): one
//!   member per line, `n` spaces per level, `\n` between the lines, no trailing `\n`.
//! - String escaping: `"` `\` and control characters (`\n`, `\r`, `\t`, `\b`, `\f`
//!   in short form, the others as `\u00XX`); nothing else is escaped (UTF-8 written as is).
//! - Empty tree: `{}`. With `envelope: Some(EnvelopeJson::Data)`: the whole document is the
//!   only member `"ietf-restconf:data"` (RFC 8040 appendix B.3.3). `decoder_json` with `Data`
//!   accepts both forms (bare document, or only the member `ietf-restconf:data`
//!   that contains it). `encode_json_target` never writes the envelope.
//! - `identityref`: always qualified (`module:identity`), even when the identity is that of the
//!   module of the leaf; the decoder also accepts the simple name in that case.
//! - `instance-identifier`: the first step and every step that changes module carry `module:`; the
//!   other steps are simple; the same rule applies to the names of predicates
//!   (qualified if their module is not that of the list, RFC 7951 §6.11).
//! - Nodes marked by `define_default`: with `DefaultMode::ReportAllBrands`, the member `"@name": {"ietf-netconf-with-defaults:default": true}` is
//!   written just before the member `name` (for a leaf-list or a
//!   list, a parallel `"@name"` array, `null` for the unmarked
//!   elements, written only if at least one element is marked).
//!
//! Worked examples: contract proposal, section 3.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::sync::Arc;

use nos_yang::context::{SchemaNodeId, YangContext};
use nos_yang::schema::{NodeKind, NodeSchema, TypeKind};

use crate::codec_xml::{ElementIgnore, Unknowns};
use crate::defaults::DefaultMode;
use crate::errors::DataError;
use crate::path::{DataPath, Predicate, Step};
use crate::tree::{DataTree, NodeView};
use crate::validation::Scope;
use crate::value::DataValue;

/// JSON syntax tree specific to the decoder: the objects are ordered and the numbers
/// stay lexical, so as to lose neither integer precision nor decimal representation.
#[derive(Debug, Clone, PartialEq)]
enum JsonValue<'a> {
    Object(JsonObject<'a>),
    Array(Vec<JsonValue<'a>>),
    String(String),
    Number(Cow<'a, str>),
    Bool(bool),
    Null,
}

#[derive(Debug, Clone, PartialEq, Default)]
struct JsonObject<'a> {
    fields: Vec<(String, JsonValue<'a>)>,
    index: Option<HashMap<String, usize>>,
}
impl<'a> JsonObject<'a> {
    fn from_entries(fields: Vec<(String, JsonValue<'a>)>) -> Self {
        let index = (fields.len() > 8).then(|| {
            fields
                .iter()
                .enumerate()
                .map(|(i, (key, _))| (key.clone(), i))
                .collect()
        });
        Self { fields, index }
    }
    fn push(&mut self, key: String, value: JsonValue<'a>) {
        let i = self.fields.len();
        if self.index.is_none() && i >= 8 {
            self.index = Some(
                self.fields
                    .iter()
                    .enumerate()
                    .map(|(i, (key, _))| (key.clone(), i))
                    .collect(),
            );
        }
        if let Some(index) = &mut self.index {
            index.insert(key.clone(), i);
        }
        self.fields.push((key, value));
    }
    fn len(&self) -> usize {
        self.fields.len()
    }
    fn is_empty(&self) -> bool {
        self.fields.is_empty()
    }
    fn iter(&self) -> std::slice::Iter<'_, (String, JsonValue<'a>)> {
        self.fields.iter()
    }
    fn get(&self, key: &str) -> Option<&JsonValue<'a>> {
        if let Some(index) = &self.index {
            index
                .get(key)
                .and_then(|i| self.fields.get(*i))
                .map(|(_, v)| v)
        } else {
            self.fields.iter().find(|(k, _)| k == key).map(|(_, v)| v)
        }
    }
    fn contains_key(&self, key: &str) -> bool {
        self.get(key).is_some()
    }
    fn keys(&self) -> impl Iterator<Item = &String> {
        self.fields.iter().map(|(k, _)| k)
    }
    fn remove(&mut self, key: &str) -> Option<JsonValue<'a>> {
        let i = if let Some(index) = &mut self.index {
            index.remove(key)?
        } else {
            self.fields.iter().position(|(k, _)| k == key)?
        };
        let value = self.fields.remove(i).1;
        if self.index.is_some() {
            self.index = Some(
                self.fields
                    .iter()
                    .enumerate()
                    .map(|(i, (key, _))| (key.clone(), i))
                    .collect(),
            );
        }
        Some(value)
    }
    fn insert(&mut self, key: String, value: JsonValue<'a>) {
        let existing = match &self.index {
            Some(index) => index.get(&key).copied(),
            None => self.fields.iter().position(|(k, _)| k == &key),
        };
        if let Some(i) = existing {
            let old = &mut self.fields[i].1;
            *old = value;
        } else {
            self.push(key, value);
        }
    }
}
impl<'a> IntoIterator for JsonObject<'a> {
    type Item = (String, JsonValue<'a>);
    type IntoIter = std::vec::IntoIter<(String, JsonValue<'a>)>;
    fn into_iter(self) -> Self::IntoIter {
        self.fields.into_iter()
    }
}
impl<'b, 'a> IntoIterator for &'b JsonObject<'a> {
    type Item = &'b (String, JsonValue<'a>);
    type IntoIter = std::slice::Iter<'b, (String, JsonValue<'a>)>;
    fn into_iter(self) -> Self::IntoIter {
        self.fields.iter()
    }
}

impl<'a> JsonValue<'a> {
    fn as_object(&self) -> Option<&JsonObject<'_>> {
        if let Self::Object(v) = self {
            Some(v)
        } else {
            None
        }
    }
    fn as_object_mut(&mut self) -> Option<&mut JsonObject<'a>> {
        if let Self::Object(v) = self {
            Some(v)
        } else {
            None
        }
    }
    fn as_array(&self) -> Option<&Vec<Self>> {
        if let Self::Array(v) = self {
            Some(v)
        } else {
            None
        }
    }
    fn as_bool(&self) -> Option<bool> {
        if let Self::Bool(v) = self {
            Some(*v)
        } else {
            None
        }
    }
    fn is_object(&self) -> bool {
        matches!(self, Self::Object(_))
    }
    fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }
    fn rendered(&self) -> String {
        match self {
            Self::Object(fields) => format!(
                "{{{}}}",
                fields
                    .iter()
                    .map(|(k, v)| format!("{}:{}", json_string(k), v.rendered()))
                    .collect::<Vec<_>>()
                    .join(",")
            ),
            Self::Array(values) => format!(
                "[{}]",
                values
                    .iter()
                    .map(Self::rendered)
                    .collect::<Vec<_>>()
                    .join(",")
            ),
            Self::String(s) => json_string(s),
            Self::Number(n) => n.to_string(),
            Self::Bool(b) => b.to_string(),
            Self::Null => "null".to_owned(),
        }
    }
}
impl std::fmt::Display for JsonValue<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.rendered())
    }
}

#[derive(Debug)]
enum ParseJsonError {
    Malformed(usize, String),
    Duplicate(String, Vec<String>),
    Depth,
    TooManyValues,
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    limit: usize,
    values: usize,
    max_values: usize,
}

impl<'a> JsonParser<'a> {
    fn parse(bytes: &'a [u8], limit: usize) -> Result<JsonValue<'a>, ParseJsonError> {
        let mut p = Self {
            bytes,
            pos: 0,
            limit,
            values: 0,
            max_values: (bytes.len() / 2 + 1).min(1_000_000),
        };
        p.ws();
        let value = p.value(0, &mut Vec::new())?;
        p.ws();
        if p.pos != bytes.len() {
            return Err(ParseJsonError::Malformed(
                p.pos,
                "data after the JSON value".to_owned(),
            ));
        }
        Ok(value)
    }
    fn ws(&mut self) {
        while self
            .bytes
            .get(self.pos)
            .is_some_and(|b| matches!(b, b' ' | b'\n' | b'\r' | b'\t'))
        {
            self.pos += 1;
        }
    }
    fn value(
        &mut self,
        parent_depth: usize,
        parents: &mut Vec<String>,
    ) -> Result<JsonValue<'a>, ParseJsonError> {
        self.ws();
        let Some(&b) = self.bytes.get(self.pos) else {
            return Err(ParseJsonError::Malformed(
                self.pos,
                "value expected".to_owned(),
            ));
        };
        if self.values >= self.max_values {
            return Err(ParseJsonError::TooManyValues);
        }
        self.values += 1;
        match b {
            b'{' | b'[' => {
                let depth = parent_depth + 1;
                if depth > self.limit {
                    return Err(ParseJsonError::Depth);
                }
                self.pos += 1;
                if b == b'{' {
                    self.ws();
                    let mut members = JsonObject::default();

                    if self.consume(b'}') {
                        return Ok(JsonValue::Object(members));
                    }
                    loop {
                        self.ws();
                        let key = self.chain()?;
                        if members.contains_key(&key) {
                            return Err(ParseJsonError::Duplicate(key, parents.clone()));
                        }
                        self.ws();
                        self.wait_byte(b':', "':' expected after the name")?;
                        parents.push(key.clone());
                        let value = self.value(depth, parents)?;
                        parents.pop();
                        members.push(key, value);
                        self.ws();
                        if self.consume(b'}') {
                            break;
                        }
                        self.wait_byte(b',', "',' or '}' expected")?;
                        if self.bytes.get(self.pos) == Some(&b'}') {
                            return Err(ParseJsonError::Malformed(
                                self.pos,
                                "trailing comma not allowed".to_owned(),
                            ));
                        }
                    }
                    Ok(JsonValue::Object(members))
                } else {
                    self.ws();
                    let mut values = Vec::new();
                    if self.consume(b']') {
                        return Ok(JsonValue::Array(values));
                    }
                    loop {
                        values.push(self.value(depth, parents)?);
                        self.ws();
                        if self.consume(b']') {
                            break;
                        }
                        self.wait_byte(b',', "',' or ']' expected")?;
                        if self.bytes.get(self.pos) == Some(&b']') {
                            return Err(ParseJsonError::Malformed(
                                self.pos,
                                "trailing comma not allowed".to_owned(),
                            ));
                        }
                    }
                    Ok(JsonValue::Array(values))
                }
            }
            b'"' => self.chain().map(JsonValue::String),
            b't' => self.literal(b"true", JsonValue::Bool(true)),
            b'f' => self.literal(b"false", JsonValue::Bool(false)),
            b'n' => self.literal(b"null", JsonValue::Null),
            b'-' | b'0'..=b'9' => self.count(),
            _ => Err(ParseJsonError::Malformed(
                self.pos,
                "invalid JSON value".to_owned(),
            )),
        }
    }
    fn consume(&mut self, b: u8) -> bool {
        if self.bytes.get(self.pos) == Some(&b) {
            self.pos += 1;
            true
        } else {
            false
        }
    }
    fn wait_byte(&mut self, b: u8, why: &str) -> Result<(), ParseJsonError> {
        if self.consume(b) {
            Ok(())
        } else {
            Err(ParseJsonError::Malformed(self.pos, why.to_owned()))
        }
    }
    fn literal(
        &mut self,
        expected: &[u8],
        value: JsonValue<'a>,
    ) -> Result<JsonValue<'a>, ParseJsonError> {
        if self.bytes.get(self.pos..self.pos + expected.len()) == Some(expected) {
            self.pos += expected.len();
            Ok(value)
        } else {
            Err(ParseJsonError::Malformed(
                self.pos,
                "invalid JSON literal".to_owned(),
            ))
        }
    }
    fn chain(&mut self) -> Result<String, ParseJsonError> {
        self.wait_byte(b'"', "string expected")?;
        let mut out = String::new();
        let mut segment = self.pos;
        loop {
            let b = *self.bytes.get(self.pos).ok_or_else(|| {
                ParseJsonError::Malformed(self.pos, "unterminated string".to_owned())
            })?;
            match b {
                b'"' => {
                    let s = std::str::from_utf8(&self.bytes[segment..self.pos]).map_err(|e| {
                        ParseJsonError::Malformed(
                            segment + e.valid_up_to(),
                            "invalid UTF-8".to_owned(),
                        )
                    })?;
                    out.push_str(s);
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    let s = std::str::from_utf8(&self.bytes[segment..self.pos]).map_err(|e| {
                        ParseJsonError::Malformed(
                            segment + e.valid_up_to(),
                            "invalid UTF-8".to_owned(),
                        )
                    })?;
                    out.push_str(s);
                    self.pos += 1;
                    let esc = *self.bytes.get(self.pos).ok_or_else(|| {
                        ParseJsonError::Malformed(self.pos, "incomplete escape".to_owned())
                    })?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let first = self.hex4()?;
                            let scalar = if (0xD800..=0xDBFF).contains(&first) {
                                if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                    return Err(ParseJsonError::Malformed(
                                        self.pos,
                                        "incomplete surrogate pair".to_owned(),
                                    ));
                                }
                                self.pos += 2;
                                let second = self.hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&second) {
                                    return Err(ParseJsonError::Malformed(
                                        self.pos - 4,
                                        "invalid surrogate pair".to_owned(),
                                    ));
                                }
                                0x10000
                                    + (((first - 0xD800) as u32) << 10)
                                    + (second - 0xDC00) as u32
                            } else if (0xDC00..=0xDFFF).contains(&first) {
                                return Err(ParseJsonError::Malformed(
                                    self.pos - 4,
                                    "isolated surrogate".to_owned(),
                                ));
                            } else {
                                first as u32
                            };
                            out.push(char::from_u32(scalar).ok_or_else(|| {
                                ParseJsonError::Malformed(self.pos, "invalid code point".to_owned())
                            })?);
                        }
                        _ => {
                            return Err(ParseJsonError::Malformed(
                                self.pos - 1,
                                "invalid JSON escape".to_owned(),
                            ));
                        }
                    }
                    segment = self.pos;
                }
                0..=0x1f => {
                    return Err(ParseJsonError::Malformed(
                        self.pos,
                        "unescaped control character".to_owned(),
                    ));
                }
                _ => self.pos += 1,
            }
        }
    }
    fn hex4(&mut self) -> Result<u16, ParseJsonError> {
        let mut n = 0u16;
        for _ in 0..4 {
            let b = *self.bytes.get(self.pos).ok_or_else(|| {
                ParseJsonError::Malformed(self.pos, "incomplete unicode escape".to_owned())
            })?;
            self.pos += 1;
            let d = match b {
                b'0'..=b'9' => b - b'0',
                b'a'..=b'f' => b - b'a' + 10,
                b'A'..=b'F' => b - b'A' + 10,
                _ => {
                    return Err(ParseJsonError::Malformed(
                        self.pos - 1,
                        "hexadecimal digit expected".to_owned(),
                    ));
                }
            };
            n = (n << 4) | d as u16;
        }
        Ok(n)
    }
    fn count(&mut self) -> Result<JsonValue<'a>, ParseJsonError> {
        let start = self.pos;
        self.consume(b'-');
        match self.bytes.get(self.pos) {
            Some(b'0') => {
                self.pos += 1;
                if self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                    return Err(ParseJsonError::Malformed(
                        self.pos,
                        "leading zero not allowed".to_owned(),
                    ));
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                    self.pos += 1;
                }
            }
            _ => {
                return Err(ParseJsonError::Malformed(
                    self.pos,
                    "digit expected".to_owned(),
                ));
            }
        }
        if self.consume(b'.') {
            let before = self.pos;
            while self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                self.pos += 1;
            }
            if before == self.pos {
                return Err(ParseJsonError::Malformed(
                    self.pos,
                    "digit expected after the point".to_owned(),
                ));
            }
        }
        if self
            .bytes
            .get(self.pos)
            .is_some_and(|b| matches!(b, b'e' | b'E'))
        {
            self.pos += 1;
            if self
                .bytes
                .get(self.pos)
                .is_some_and(|b| matches!(b, b'+' | b'-'))
            {
                self.pos += 1;
            }
            let before = self.pos;
            while self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                self.pos += 1;
            }
            if before == self.pos {
                return Err(ParseJsonError::Malformed(
                    self.pos,
                    "incomplete exponent".to_owned(),
                ));
            }
        }
        let number = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|e| {
            ParseJsonError::Malformed(start + e.valid_up_to(), "invalid UTF-8 number".to_owned())
        })?;
        Ok(JsonValue::Number(Cow::Borrowed(number)))
    }
}

/// JSON decoding options.
///
/// ```
/// use nos_data::codec_json::JsonDecodingOptions;
/// use nos_data::codec_xml::Unknowns;
/// use nos_data::validation::Scope;
///
/// let o = JsonDecodingOptions::default();
/// assert_eq!(
///     (o.scope, o.unknown_fields, o.metadata_default, o.max_depth, o.max_size),
///     (Scope::Config, Unknowns::Reject, false, 256, 16 * 1024 * 1024),
/// );
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct JsonDecodingOptions {
    /// `Config`: a node `config false` is refused (`NodeNotConfig`). `All`: allowed.
    pub scope: Scope,
    /// Handling of unknown members and metadata. **Recommendation: `Reject`**
    /// for any synchronization; `Ignore` is reserved for exploration, with [`decode_json_detailed`].
    pub unknown_fields: Unknowns,
    /// Read the metadata `ietf-netconf-with-defaults:default`: `true` marks the node with
    /// `define_default` (its value must be an effective default of the node, otherwise `InvalidValue`).
    /// If `false`, this metadata is treated as unknown metadata.
    pub metadata_default: bool,
    /// Maximum nesting of JSON objects and arrays (each one
    /// counts for one level); beyond: `ExcessiveDepth`. The default is 256.
    pub max_depth: usize,
    /// Maximum size of the text in bytes; beyond: `ExcessiveSize`.
    pub max_size: usize,
}

impl Default for JsonDecodingOptions {
    /// `Config`, `Reject`, `metadata_default: false`, `max_depth: 256`, `max_size: 16 MiB`.
    ///
    /// ```
    /// use nos_data::codec_json::JsonDecodingOptions;
    ///
    /// assert_eq!(JsonDecodingOptions::default().max_depth, 256);
    /// ```
    fn default() -> JsonDecodingOptions {
        JsonDecodingOptions {
            scope: Scope::Config,
            unknown_fields: Unknowns::Reject,
            metadata_default: false,
            max_depth: 256,
            max_size: 16 * 1024 * 1024,
        }
    }
}

/// JSON encoding options.
///
/// ```
/// use nos_data::codec_json::JsonEncodingOptions;
/// use nos_data::defaults::DefaultMode;
/// use nos_data::validation::Scope;
///
/// let o = JsonEncodingOptions::default();
/// assert_eq!(
///     (o.indentation, o.defaults_mode, o.scope, o.envelope),
///     (None, DefaultMode::Explicit, Scope::Config, None),
/// );
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct JsonEncodingOptions {
    /// `None`: compact. `Some(n)`: indented by `n` spaces per level.
    pub indentation: Option<u8>,
    /// `with-defaults` write mode (RFC 6243). `Explicit` by default, the server's base mode. `ReportAllBrands` writes the
    /// `default` metadata on each marked node.
    pub defaults_mode: DefaultMode,
    /// `Config`: the `config false` nodes are not written. `All`: everything is written.
    pub scope: Scope,
    /// RESTCONF wrapper around the [`encoder_json`] document, or `None`. No effect on
    /// [`encode_json_target`].
    pub envelope: Option<EnvelopeJson>,
}

/// RESTCONF wrapper written around the document (like `Envelope` of the XML codec).
///
/// ```
/// use nos_data::codec_json::EnvelopeJson;
///
/// assert_eq!(EnvelopeJson::Data, EnvelopeJson::Data);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EnvelopeJson {
    /// `{"ietf-restconf:data": {...}}` (RFC 8040 appendix B.3.3, response to a `GET` of the datastore).
    Data,
}

impl Default for JsonEncodingOptions {
    /// Compact, `DefaultMode::Explicit`, `Scope::Config`, without wrapper.
    ///
    /// ```
    /// use nos_data::codec_json::JsonEncodingOptions;
    ///
    /// assert_eq!(JsonEncodingOptions::default().indentation, None);
    /// ```
    fn default() -> JsonEncodingOptions {
        JsonEncodingOptions {
            indentation: None,
            defaults_mode: DefaultMode::Explicit,
            scope: Scope::Config,
            envelope: None,
        }
    }
}

/// What the JSON text to decode represents.
///
/// ```
/// use nos_data::path::DataPath;
/// use nos_data::codec_json::JsonDecodingContext;
///
/// let c = JsonDecodingContext::Resource(DataPath::root());
/// assert_ne!(c, JsonDecodingContext::Data);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonDecodingContext {
    /// Complete document of a datastore: several top-level members allowed; the wrapper
    /// `ietf-restconf:data` is accepted.
    Data,
    /// Body of a RESTCONF `PUT` or `PATCH` request (RFC 8040 §4.5): exactly one top-level member,
    /// which must be the node designated by the path (otherwise `UnknownPath`). The rendered tree is
    /// complete from the root (ancestors and keys taken from the path). Keys or value
    /// different from those of the path: `InvalidValue`.
    Resource(DataPath),
    /// Body of a RESTCONF `POST` creation request (RFC 8040 §4.4.1): the path is that of the
    /// **parent**; exactly one member, a direct child of the parent; list and leaf-list as an
    /// array with a single entry (otherwise `IncompatibleKind`). The rendered tree is complete from the
    /// root, as for `Resource`.
    Child(DataPath),
    /// Input of the operation (`rpc` or `action`) designated by the path: a single member
    /// `module:input`. For [`decoder_operation_json`] only.
    OperationEntry(DataPath),
    /// Output of the operation designated by the path: a single member `module:output`. For
    /// [`decoder_operation_json`] only.
    OperationOutput(DataPath),
}

/// Side of an operation: its parameters (`input`) or its result (`output`).
///
/// ```
/// use nos_data::codec_json::OperationDirection;
///
/// assert_ne!(OperationDirection::Entry, OperationDirection::Output);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OperationDirection {
    /// `input`.
    Entry,
    /// `output`.
    Output,
}

/// A node of an operation input or output, addressed by its schema identifier.
///
/// ```no_run
/// use nos_data::codec_json::NodeOperation;
/// use nos_data::value::DataValue;
/// # fn example(id: nos_yang::context::SchemaNodeId) {
/// let n = NodeOperation::Leaf { node: id, value: DataValue::Uint16(9) };
/// assert!(matches!(n, NodeOperation::Leaf { .. }));
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeOperation {
    /// Leaf and its value.
    Leaf {
        /// Schema node of the leaf.
        node: SchemaNodeId,
        /// The value.
        value: DataValue,
    },
    /// One value of a leaf-list (the order of the parent vector is authoritative).
    ListLeaf {
        /// Schema node of the leaf-list.
        node: SchemaNodeId,
        /// The value.
        value: DataValue,
    },
    /// Container and its children.
    Container {
        /// Schema node of the container.
        node: SchemaNodeId,
        /// Children, in document order.
        children: Vec<NodeOperation>,
    },
    /// A list entry: its keys (in the order of the `key` clause) and its other children.
    List {
        /// Schema node of the list.
        node: SchemaNodeId,
        /// Schema node of each key and its value, in the order of the `key` clause.
        keys: Vec<(SchemaNodeId, DataValue)>,
        /// Children other than the keys.
        children: Vec<NodeOperation>,
    },
}

/// Input or output of an operation (`rpc` or `action`), read or written in JSON. Does not touch
/// [`DataTree`] (nos-data contract unchanged).
///
/// ```no_run
/// use nos_data::codec_json::OperationDirection;
/// # fn example(a: &nos_data::codec_json::OperationTree) {
/// assert_eq!(a.direction, OperationDirection::Entry);
/// assert!(a.nodes.len() < 100);
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct OperationTree {
    /// The schema context.
    pub schema: Arc<YangContext>,
    /// Path of the operation (`rpc`: top-level path; `action`: path of the node that carries it, with
    /// its keys, followed by its name).
    pub operation: DataPath,
    /// Input or output.
    pub direction: OperationDirection,
    /// Top-level nodes of the input or output, in document order.
    pub nodes: Vec<NodeOperation>,
}

impl PartialEq for OperationTree {
    /// Equality of operations: same path, same direction, same nodes, and same schema (the same
    /// `Arc`, or two schemas with the same fingerprint).
    ///
    /// ```no_run
    /// # fn example(a: &nos_data::codec_json::OperationTree, b: &nos_data::codec_json::OperationTree) {
    /// assert!(a == &a.clone() && a != b);
    /// # }
    /// ```
    fn eq(&self, other: &OperationTree) -> bool {
        (Arc::ptr_eq(&self.schema, &other.schema)
            || self.schema.fingerprint() == other.schema.fingerprint())
            && self.operation == other.operation
            && self.direction == other.direction
            && self.nodes == other.nodes
    }
}

/// Decodes a JSON data document (RFC 7951) into a tree, using the schema. Rules: see the module
/// documentation (including the rendered tree for `Resource` and `Child`). The `OperationEntry` and
/// `OperationOutput` contexts are rejected by `IncompatibleKind` (use [`decoder_operation_json`]).
///
/// Errors: `JsonMalformed`, `ExcessiveSize`, `ExcessiveDepth`, `DuplicateJsonMember`,
/// `UnknownNamespace`, `UnknownPath`, `MissingKeys`, `InvalidValue`, `IncompatibleKind`,
/// `DuplicatedItem`, `MultipleCases`, `NodeNotConfig`, `UnknownAttribute`.
///
/// ```no_run
/// use nos_data::codec_json::{decoder_json, JsonDecodingContext, JsonDecodingOptions};
/// # fn example(ctx: &std::sync::Arc<nos_yang::context::YangContext>) -> Result<(), nos_data::errors::DataError> {
/// let json = br#"{"example-network:network":{"description":"core"}}"#;
/// let tree = decoder_json(ctx, json, &JsonDecodingContext::Data, &JsonDecodingOptions::default())?;
/// assert_eq!(tree.size(), 2);
/// # Ok(()) }
/// ```
pub fn decoder_json(
    schema: &Arc<YangContext>,
    bytes: &[u8],
    context: &JsonDecodingContext,
    options: &JsonDecodingOptions,
) -> Result<DataTree, DataError> {
    decode_json_detailed(schema, bytes, context, options).map(|(a, _)| a)
}

/// Like [`decoder_json`], and also returns the list of ignored members and metadata (always
/// empty with `Unknowns::Reject`), in document order. For an ignored member,
/// [`ElementIgnore::space`] is the **module name** (empty if there was none);
/// `is_attribute` is `true` for a metadata item (`@name`).
///
/// ```no_run
/// use nos_data::codec_json::{decode_json_detailed, JsonDecodingContext, JsonDecodingOptions};
/// use nos_data::codec_xml::Unknowns;
/// # fn example(ctx: &std::sync::Arc<nos_yang::context::YangContext>, json: &[u8]) -> Result<(), nos_data::errors::DataError> {
/// let opt = JsonDecodingOptions { unknown_fields: Unknowns::Ignore, ..JsonDecodingOptions::default() };
/// let (tree, ignored_fields) = decode_json_detailed(ctx, json, &JsonDecodingContext::Data, &opt)?;
/// println!("{} nodes, {} ignored", tree.size(), ignored_fields.len());
/// # Ok(()) }
/// ```
pub fn decode_json_detailed(
    schema: &Arc<YangContext>,
    bytes: &[u8],
    context: &JsonDecodingContext,
    options: &JsonDecodingOptions,
) -> Result<(DataTree, Vec<ElementIgnore>), DataError> {
    let text = prepare_json(bytes, options)?;
    let mut root = parse_json(text, options)?;
    let Some(obj) = root.as_object() else {
        return Err(root_object_error(
            text,
            "the top-level JSON value must be an object",
        ));
    };
    if matches!(context, JsonDecodingContext::Data)
        && obj.contains_key("ietf-restconf:data")
        && obj.len() != 1
    {
        return Err(kind(
            &DataPath::root(),
            "the ietf-restconf:data envelope must be the only top-level member",
        ));
    }
    let wrapped = matches!(context, JsonDecodingContext::Data)
        && obj.len() == 1
        && obj
            .get("ietf-restconf:data")
            .is_some_and(JsonValue::is_object);
    let mut document = if wrapped {
        root.as_object_mut()
            .and_then(|m| m.remove("ietf-restconf:data"))
            .unwrap_or(JsonValue::Null)
    } else {
        root
    };
    if let JsonDecodingContext::Resource(_) | JsonDecodingContext::Child(_) = context {
        document = wrap_context(schema, document, context)?;
    } else if matches!(
        context,
        JsonDecodingContext::OperationEntry(_) | JsonDecodingContext::OperationOutput(_)
    ) {
        return Err(kind(
            &DataPath::root(),
            "this context requires decoder_operation_json",
        ));
    }
    let Some(data) = document.as_object() else {
        return Err(root_object_error(
            text,
            "the top-level JSON value must be an object",
        ));
    };
    let mut tree = DataTree::new(schema.clone());
    let mut ignored_fields = Vec::new();
    let mut seen_items = SeenItems::default();
    let mut meta_views = HashSet::new();
    let roots = schema.roots();
    let mut root_marks = Vec::new();
    for (key, value) in data {
        if key.starts_with('@') {
            if !key.starts_with("@@") && options.metadata_default {
                let attr = key.strip_prefix('@').unwrap_or(key);
                let (module, local) = attr
                    .split_once(':')
                    .map_or((None, attr), |(m, n)| (Some(m), n));
                let Some(sibling) = roots
                    .iter()
                    .find(|n| n.name() == local && module.is_none_or(|m| n.module() == m))
                    .copied()
                else {
                    if options.unknown_fields == Unknowns::Ignore {
                        ignored_fields.push(ElementIgnore {
                            parent: DataPath::root(),
                            space: module.unwrap_or("").to_owned(),
                            name: local.to_owned(),
                            is_attribute: true,
                        });
                        continue;
                    }
                    return Err(DataError::UnknownPath {
                        path: DataPath::root().join(Step::simple(module, local)),
                    });
                };
                let path =
                    DataPath::root().join(Step::simple(Some(sibling.module()), sibling.name()));
                if !meta_views.insert(sibling.id()) {
                    return Err(DataError::DuplicatedItem { path });
                }
                match sibling.kind() {
                    NodeKind::Leaf => {
                        verify_meta_extra(value, &path, options, &mut ignored_fields)?;
                        let flag = value
                            .as_object()
                            .and_then(|m| m.get("ietf-netconf-with-defaults:default"))
                            .map(|v| metadata_flag_value(v, &path))
                            .transpose()?
                            .unwrap_or(false);
                        root_marks.push((sibling, value.clone(), flag));
                    }
                    NodeKind::LeavesList => {
                        let tags = value
                            .as_array()
                            .ok_or_else(|| kind(&path, "metadata array expected"))?;
                        for tag in tags {
                            if !tag.is_null() {
                                verify_meta_extra(tag, &path, options, &mut ignored_fields)?;
                            }
                        }
                        root_marks.push((sibling, value.clone(), false));
                    }
                    _ => return Err(kind(&path, "metadata on this kind is not supported")),
                }
                continue;
            }
            if options.unknown_fields == Unknowns::Ignore {
                let (name, is_attribute) = if let Some(escaped) = key.strip_prefix("@@") {
                    (format!("@{escaped}"), false)
                } else {
                    (key.strip_prefix('@').unwrap_or(key).to_owned(), true)
                };
                ignored_fields.push(ElementIgnore {
                    parent: DataPath::root(),
                    space: String::new(),
                    name,
                    is_attribute,
                });
                continue;
            }
            return Err(DataError::UnknownAttribute {
                path: DataPath::root(),
                attribute: key.clone(),
            });
        }
        let Some((module, name)) = key.split_once(':') else {
            return Err(DataError::UnknownNamespace {
                space: String::new(),
            });
        };
        if schema.module(module).is_none() {
            if options.unknown_fields == Unknowns::Ignore {
                ignored_fields.push(ElementIgnore {
                    parent: DataPath::root(),
                    space: module.to_owned(),
                    name: name.to_owned(),
                    is_attribute: false,
                });
                continue;
            }
            return Err(DataError::UnknownNamespace {
                space: module.to_owned(),
            });
        }
        let Some(node) = roots
            .iter()
            .find(|n| n.module() == module && n.name() == name)
            .copied()
        else {
            if options.unknown_fields == Unknowns::Ignore {
                ignored_fields.push(ElementIgnore {
                    parent: DataPath::root(),
                    space: module.to_owned(),
                    name: name.to_owned(),
                    is_attribute: false,
                });
                continue;
            }
            return Err(DataError::UnknownPath {
                path: DataPath::root().join(Step::simple(Some(module), name)),
            });
        };
        decode_node(
            &mut tree,
            node,
            value,
            &DataPath::root(),
            options,
            &mut ignored_fields,
            &mut seen_items,
        )?;
    }
    for (node, mark, marked) in root_marks {
        let path = DataPath::root().join(Step::simple(Some(node.module()), node.name()));
        let value_key = format!("{}:{}", node.module(), node.name());
        let Some(root_value) = data.get(&value_key) else {
            return Err(DataError::UnknownPath { path });
        };
        if node.kind() == NodeKind::Leaf && marked {
            if let Some(value) = tree.obtain(&path).and_then(|v| v.value()).cloned() {
                verify_default_value(node, &value, &path)?;
                tree.delete(&path)?;
                tree.define_default(&path, value)?;
            }
        } else if node.kind() == NodeKind::LeavesList {
            let values = root_value
                .as_array()
                .ok_or_else(|| DataError::UnknownPath { path: path.clone() })?;
            let tags = mark
                .as_array()
                .ok_or_else(|| kind(&path, "parallel metadata array expected"))?;
            if values.len() != tags.len() {
                return Err(kind(
                    &path,
                    "metadata and value arrays have different lengths",
                ));
            }
            for (value, tag) in values.iter().zip(tags) {
                if tag.as_object().is_some() && metadata_flag(tag, &path, node.name())? {
                    let typed = scalar(schema, node, value, &path)?;
                    verify_default_value(node, &typed, &path)?;
                    let item = DataPath::root().join(Step::new_value(
                        Some(node.module()),
                        node.name(),
                        Predicate::DataValue(typed.canonical_form()),
                    ));
                    tree.delete(&item)?;
                    tree.define_default(&item, typed)?;
                }
            }
        }
    }
    Ok((tree, ignored_fields))
}

fn wrap_context<'a>(
    ctx: &Arc<YangContext>,
    doc: JsonValue<'a>,
    context: &JsonDecodingContext,
) -> Result<JsonValue<'a>, DataError> {
    let (path, resource) = match context {
        JsonDecodingContext::Resource(p) => (p, true),
        JsonDecodingContext::Child(p) => (p, false),
        _ => return Ok(doc),
    };
    let JsonValue::Object(current) = doc else {
        return Err(kind(&DataPath::root(), "JSON object expected"));
    };
    if current.len() != 1 {
        return Err(kind(
            &DataPath::root(),
            "exactly one member is expected in this context",
        ));
    }
    let (received, value) = match current.into_iter().next() {
        Some(x) => x,
        None => return Err(kind(&DataPath::root(), "a member is expected")),
    };
    let (modu, local) = received
        .split_once(':')
        .ok_or_else(|| DataError::UnknownNamespace {
            space: String::new(),
        })?;
    let steps = path.steps();
    if resource && steps.is_empty() {
        return Err(kind(path, "the root path designates no node"));
    }
    let target_index = if resource {
        steps.len() - 1
    } else {
        steps.len()
    };
    let parent_schema = if target_index == 0 {
        None
    } else {
        Some(
            ctx.node(&schema_path(steps, target_index - 1))
                .map_err(|_| DataError::UnknownPath { path: path.clone() })?,
        )
    };
    let target = if resource {
        Some(
            ctx.node(&schema_path(steps, steps.len() - 1))
                .map_err(|_| DataError::UnknownPath { path: path.clone() })?,
        )
    } else if target_index == 0 {
        ctx.roots()
            .into_iter()
            .find(|n| n.module() == modu && n.name() == local)
    } else {
        parent_schema.and_then(|p| p.child(Some(modu), local))
    };
    let Some(target) = target else {
        return Err(DataError::UnknownPath { path: path.clone() });
    };
    if target.module() != modu || target.name() != local {
        return Err(DataError::UnknownPath { path: path.clone() });
    }
    let singleton = Some(target);
    if matches!(
        singleton.map(|n| n.kind()),
        Some(NodeKind::List | NodeKind::LeavesList)
    ) {
        let Some(items) = value.as_array() else {
            return Err(kind(path, "array required for a list"));
        };
        if items.len() != 1 {
            return Err(kind(path, "exactly one entry is required in this context"));
        }
        if resource && let Predicate::Keys(expected) = &steps[steps.len() - 1].predicate {
            let item = items
                .first()
                .and_then(JsonValue::as_object)
                .ok_or_else(|| kind(path, "list entry object expected"))?;
            for (k, v) in expected {
                let list = ctx
                    .node(&schema_path(steps, steps.len() - 1))
                    .map_err(|_| DataError::UnknownPath { path: path.clone() })?;
                let key = list.keys().into_iter().find(|key| key.name() == k);
                let canonical = if let Some(key) = key {
                    let key_value = item
                        .get(k)
                        .or_else(|| item.get(&format!("{}:{k}", key.module())))
                        .ok_or_else(|| DataError::MissingKeys {
                            path: path.clone(),
                            keys: vec![k.clone()],
                        })?;
                    Some(scalar(ctx, key, key_value, path)?.canonical_form())
                } else {
                    None
                };
                let expected_canonical =
                    if let Some(key) = list.keys().into_iter().find(|key| key.name() == k) {
                        DataValue::from_lexical(key, v)?.canonical_form()
                    } else {
                        v.clone()
                    };
                if canonical.as_deref() != Some(expected_canonical.as_str()) {
                    return Err(DataError::InvalidValue {
                        path: path.clone(),
                        value: item
                            .get(k)
                            .map_or_else(|| "<missing>".to_owned(), value_short),
                        reason: format!("key {k} differs from the resource path"),
                        label_app: None,
                    });
                }
            }
        }
        if resource && let Predicate::DataValue(expected) = &steps[steps.len() - 1].predicate {
            let typed = ctx
                .node(&schema_path(steps, steps.len() - 1))
                .map_err(|_| DataError::UnknownPath { path: path.clone() })?;
            let received = items
                .first()
                .ok_or_else(|| kind(path, "leaf-list value missing"))?;
            let actual = scalar(ctx, typed, received, path)?.canonical_form();
            let expected_canonical = DataValue::from_lexical(typed, expected)?.canonical_form();
            if actual != expected_canonical {
                return Err(DataError::InvalidValue {
                    path: path.clone(),
                    value: value_short(received),
                    reason: "the value differs from the resource path".to_owned(),
                    label_app: None,
                });
            }
        }
    } else if resource && let Predicate::DataValue(expected) = &steps[steps.len() - 1].predicate {
        let typed = ctx
            .node(&schema_path(steps, steps.len() - 1))
            .map_err(|_| DataError::UnknownPath { path: path.clone() })?;
        let actual = scalar(ctx, typed, &value, path)?.canonical_form();
        let expected_canonical = DataValue::from_lexical(typed, expected)?.canonical_form();
        if actual != expected_canonical {
            return Err(DataError::InvalidValue {
                path: path.clone(),
                value: value_short(&value),
                reason: "the value differs from the resource path".to_owned(),
                label_app: None,
            });
        }
    }
    if !resource
        && !matches!(target.kind(), NodeKind::Container { presence: true })
        && value.as_object().is_some_and(JsonObject::is_empty)
    {
        return Err(DataError::MissingKeys {
            path: path.clone(),
            keys: vec!["body entry".to_owned()],
        });
    }
    let mut wrapped = JsonValue::Object(JsonObject::from_entries(vec![(received, value)]));
    let wrap_count = if resource {
        steps.len().saturating_sub(1)
    } else {
        steps.len()
    };
    for idx in (0..wrap_count).rev() {
        let step = &steps[idx];
        let name = if idx == 0 || steps[idx - 1].module.as_deref() != step.module.as_deref() {
            format!("{}:{}", step.module.as_deref().unwrap_or(""), step.name)
        } else {
            step.name.clone()
        };
        let mut value = wrapped;
        if let Predicate::Keys(keys) = &step.predicate {
            let mut ent = match value {
                JsonValue::Object(obj) => obj,
                _ => JsonObject::default(),
            };
            let list = ctx
                .node(&schema_path(steps, idx))
                .map_err(|_| DataError::UnknownPath { path: path.clone() })?;
            for (k, v) in keys {
                let key = list
                    .keys()
                    .into_iter()
                    .find(|key| key.name() == k)
                    .ok_or_else(|| DataError::UnknownPath { path: path.clone() })?;
                let typed = DataValue::from_lexical(key, v)?;
                let json = json_scalar_owned(&typed);
                ent.insert(k.clone(), json);
            }
            value = JsonValue::Array(vec![JsonValue::Object(JsonObject::from_entries(
                ent.into_iter().collect(),
            ))]);
        }
        wrapped = JsonValue::Object(JsonObject::from_entries(vec![(name, value)]));
    }
    Ok(wrapped)
}
fn schema_path(steps: &[Step], end: usize) -> String {
    let mut p = String::new();
    for (i, s) in steps.iter().take(end + 1).enumerate() {
        p.push('/');
        if i == 0 || steps[i - 1].module != s.module {
            p.push_str(s.module.as_deref().unwrap_or(""));
            p.push(':')
        }
        p.push_str(&s.name);
    }
    p
}

/// Encodes the full tree as canonical JSON (output rules in the module documentation).
/// Cannot fail (precondition: the tree respects I1). Deterministic. Empty tree: `{}`.
///
/// ```no_run
/// use nos_data::codec_json::{encoder_json, JsonEncodingOptions};
/// # fn example(a: &nos_data::tree::DataTree) {
/// let compact = encoder_json(a, &JsonEncodingOptions::default());
/// let indented = encoder_json(a, &JsonEncodingOptions { indentation: Some(2), ..JsonEncodingOptions::default() });
/// assert!(indented.len() >= compact.len());
/// # }
/// ```
pub fn encoder_json(tree: &DataTree, options: &JsonEncodingOptions) -> String {
    let complete;
    let reduced;
    let tree = match options.defaults_mode {
        DefaultMode::ReportAll | DefaultMode::ReportAllBrands => {
            complete = crate::defaults::full_form(tree);
            &complete
        }
        DefaultMode::Reduce => {
            reduced = crate::defaults::reduced_form(tree);
            &reduced
        }
        DefaultMode::Explicit => tree,
    };
    let mut s = String::new();
    let mut members = Vec::new();
    let roots = tree.roots();
    let mut i = 0;
    while i < roots.len() {
        let n = &roots[i];
        let mut j = i + 1;
        while j < roots.len() && roots[j].module() == n.module() && roots[j].name() == n.name() {
            j += 1;
        }
        let selected: Vec<_> = roots[i..j].iter().filter(|x| include(x, options)).collect();
        if !selected.is_empty() {
            if options.defaults_mode == DefaultMode::ReportAllBrands {
                if n.schema().kind() == NodeKind::LeavesList
                    && selected.iter().any(|x| x.is_default())
                {
                    let tags: Vec<_> = selected
                        .iter()
                        .map(|x| {
                            if x.is_default() {
                                meta_default()
                            } else {
                                "null".to_owned()
                            }
                        })
                        .collect();
                    members.push((
                        format!("@{}:{}", n.module(), n.name()),
                        render_raw_array(
                            &tags,
                            options.indentation,
                            if options.envelope.is_some() { 3 } else { 2 },
                        ),
                    ));
                } else if n.schema().kind() == NodeKind::Leaf && n.is_default() {
                    members.push((format!("@{}:{}", n.module(), n.name()), meta_default()));
                }
            }
            let value = match n.schema().kind() {
                NodeKind::List => render_array_refs(
                    &selected,
                    options,
                    if options.envelope.is_some() { 3 } else { 2 },
                ),
                NodeKind::LeavesList => render_array_values_refs(
                    &selected,
                    options.indentation,
                    if options.envelope.is_some() { 3 } else { 2 },
                ),
                _ => render_node(n, options, if options.envelope.is_some() { 2 } else { 1 }),
            };
            members.push((format!("{}:{}", n.module(), n.name()), value));
        }
        i = j;
    }
    render_object(
        &members,
        &mut s,
        options.indentation,
        if options.envelope.is_some() { 1 } else { 0 },
    );
    if options.envelope.is_some() {
        let mut out = String::new();
        render_object(
            &[("ietf-restconf:data".to_owned(), s)],
            &mut out,
            options.indentation,
            0,
        );
        out
    } else {
        s
    }
}

/// Encodes a single node of the tree, for a RESTCONF `GET` response: an object with a single
/// top-level member, the designated node (qualified by its module), with its descendants. A
/// list or leaf-list entry is written as a single-element array. Path absent from the tree:
/// `UnknownPath`. Node `config false` with `scope: Config`: `NodeNotConfig` (it is not
/// written). `envelope` has no effect.
///
/// ```no_run
/// use nos_data::path::DataPath;
/// use nos_data::codec_json::{encode_json_target, JsonEncodingOptions};
/// # fn example(a: &nos_data::tree::DataTree) -> Result<(), nos_data::errors::DataError> {
/// let path = DataPath::parse("/ex-reseau:reseau")?;
/// let json = encode_json_target(a, &path, &JsonEncodingOptions::default())?;
/// assert!(json.starts_with("{\"example-network:network\":"));
/// # Ok(()) }
/// ```
pub fn encode_json_target(
    tree: &DataTree,
    path: &DataPath,
    options: &JsonEncodingOptions,
) -> Result<String, DataError> {
    let complete;
    let reduced;
    let source = match options.defaults_mode {
        DefaultMode::ReportAll | DefaultMode::ReportAllBrands => {
            complete = crate::defaults::full_form(tree);
            &complete
        }
        DefaultMode::Reduce => {
            reduced = crate::defaults::reduced_form(tree);
            &reduced
        }
        DefaultMode::Explicit => tree,
    };
    let Some(n) = source.obtain(path) else {
        return Err(DataError::UnknownPath { path: path.clone() });
    };
    if options.scope == Scope::Config && !n.schema().is_config() {
        return Err(DataError::NodeNotConfig { path: path.clone() });
    }
    if !include(&n, options) {
        return Ok("{}".to_owned());
    }
    let mut members = Vec::with_capacity(2);
    if options.defaults_mode == DefaultMode::ReportAllBrands && n.is_default() {
        match n.schema().kind() {
            NodeKind::LeavesList => {
                members.push((
                    format!("@{}:{}", n.module(), n.name()),
                    render_raw_array(&[meta_default()], options.indentation, 2),
                ));
            }
            NodeKind::Leaf => {
                members.push((format!("@{}:{}", n.module(), n.name()), meta_default()));
            }
            _ => {}
        }
    }
    let value = match n.schema().kind() {
        NodeKind::List => render_array_refs(&[&n], options, 2),
        NodeKind::LeavesList => render_array_values_refs(&[&n], options.indentation, 2),
        _ => render_node(&n, options, 1),
    };
    members.push((format!("{}:{}", n.module(), n.name()), value));
    let mut out = String::new();
    render_object(&members, &mut out, options.indentation, 0);
    Ok(out)
}

/// Like [`encoder_json`], to a stream (large responses): writes exactly the same text. The
/// errors are those of the stream.
///
/// ```no_run
/// use nos_data::codec_json::{encode_json_to, JsonEncodingOptions};
/// # fn example(a: &nos_data::tree::DataTree) -> std::io::Result<()> {
/// let mut output: Vec<u8> = Vec::new();
/// encode_json_to(a, &JsonEncodingOptions::default(), &mut output)?;
/// assert!(!output.is_empty());
/// # Ok(()) }
/// ```
pub fn encode_json_to<W: Write>(
    tree: &DataTree,
    options: &JsonEncodingOptions,
    output: &mut W,
) -> std::io::Result<()> {
    output.write_all(encoder_json(tree, options).as_bytes())
}

/// Decodes the input or output of an operation. `context` must be `OperationEntry(path)` or
/// `OperationOutput(path)` (otherwise `IncompatibleKind`); the document is an object with the single
/// member `module:input` (or `module:output`) of the designated operation. A path that does not designate a
/// `rpc` or a `action`: `UnknownPath`. The name, value, key and bound rules are
/// those of [`decoder_json`]; `scope` does not apply (an operation has no `config`). An empty body
/// (zero bytes) is not JSON: `JsonMalformed`; it is up to the gate not to call the decoder when the
/// operation has no body.
///
/// ```no_run
/// use nos_data::path::DataPath;
/// use nos_data::codec_json::{decoder_operation_json, JsonDecodingContext, JsonDecodingOptions};
/// # fn example(ctx: &std::sync::Arc<nos_yang::context::YangContext>) -> Result<(), nos_data::errors::DataError> {
/// let op = DataPath::parse("/ex-reseau:redemarrer")?;
/// let json = br#"{"example-network:input":{"timeout":5}}"#;
/// let context = JsonDecodingContext::OperationEntry(op);
/// let tree = decoder_operation_json(ctx, json, &context, &JsonDecodingOptions::default())?;
/// assert_eq!(tree.nodes.len(), 1);
/// # Ok(()) }
/// ```
pub fn decoder_operation_json(
    schema: &Arc<YangContext>,
    bytes: &[u8],
    context: &JsonDecodingContext,
    options: &JsonDecodingOptions,
) -> Result<OperationTree, DataError> {
    let (operation, direction) = match context {
        JsonDecodingContext::OperationEntry(p) => (p, OperationDirection::Entry),
        JsonDecodingContext::OperationOutput(p) => (p, OperationDirection::Output),
        _ => {
            return Err(kind(&DataPath::root(), "operation context expected"));
        }
    };
    let text = prepare_json(bytes, options)?;
    let value = parse_json(text, options)?;
    let obj = value
        .as_object()
        .ok_or_else(|| root_object_error(text, "the top-level JSON value must be an object"))?;
    if obj.len() != 1 {
        return Err(kind(
            &DataPath::root(),
            "exactly one operation member is required",
        ));
    }
    let operation_schema = schema
        .node(&schema_path(
            operation.steps(),
            operation.depth().saturating_sub(1),
        ))
        .map_err(|_| DataError::UnknownPath {
            path: operation.clone(),
        })?;
    if !matches!(operation_schema.kind(), NodeKind::Rpc | NodeKind::Action) {
        return Err(DataError::UnknownPath {
            path: operation.clone(),
        });
    }
    let name = if direction == OperationDirection::Entry {
        "input"
    } else {
        "output"
    };
    let Some((k, body)) = obj.iter().next() else {
        return Err(kind(operation, "operation member missing"));
    };
    if k != &format!("{}:{name}", operation_schema.module()) {
        return Err(DataError::UnknownPath {
            path: operation.join(Step::simple(Some(operation_schema.module()), name)),
        });
    }
    let schema_body = operation_schema
        .child(None, name)
        .ok_or_else(|| DataError::UnknownPath {
            path: operation.join(Step::simple(Some(operation_schema.module()), name)),
        })?;
    let body_object = body
        .as_object()
        .ok_or_else(|| kind(operation, "input/output object expected"))?;
    let mut nodes = Vec::new();
    let mut consumed = HashSet::new();
    for (key, value) in body_object {
        if key.starts_with('@') {
            if options.unknown_fields == Unknowns::Ignore {
                continue;
            }
            return Err(DataError::UnknownAttribute {
                path: operation.clone(),
                attribute: key.clone(),
            });
        }
        let (module, local) = key
            .split_once(':')
            .map_or((None, key.as_str()), |(m, n)| (Some(m), n));
        let Some(child) = schema_body.child(module, local) else {
            if options.unknown_fields == Unknowns::Ignore {
                continue;
            }
            return Err(DataError::UnknownPath {
                path: operation.join(Step::simple(module.or(Some(schema_body.module())), local)),
            });
        };
        if !consumed.insert(child.id()) {
            return Err(DataError::DuplicatedItem {
                path: operation.join(Step::simple(Some(child.module()), child.name())),
            });
        }
        nodes.extend(decode_operation_nodes(
            schema, child, value, operation, options,
        )?);
    }
    Ok(OperationTree {
        schema: schema.clone(),
        operation: operation.clone(),
        direction,
        nodes,
    })
}

/// Decodes and validates the JSON body of a top-level YANG `notification` (RFC 7951): a single
/// member `module:name` holding the children of the notification, all checked against the schema.
///
/// Errors: `UnknownPath` if the member is not a notification of the schema (or a child is unknown
/// and `unknown_fields` is not `Ignore`), `InvalidValue` / `IncompatibleKind` for a wrong value.
///
/// ```no_run
/// use nos_data::codec_json::{decoder_notification_json, JsonDecodingOptions};
/// # fn example(ctx: &std::sync::Arc<nos_yang::context::YangContext>) -> Result<(), nos_data::errors::DataError> {
/// let json = br#"{"example-network:link-change":{"name":"eth0"}}"#;
/// let nodes = decoder_notification_json(ctx, json, &JsonDecodingOptions::default())?;
/// assert_eq!(nodes.len(), 1);
/// # Ok(()) }
/// ```
pub fn decoder_notification_json(
    schema: &Arc<YangContext>,
    bytes: &[u8],
    options: &JsonDecodingOptions,
) -> Result<Vec<NodeOperation>, DataError> {
    let text = prepare_json(bytes, options)?;
    let value = parse_json(text, options)?;
    let obj = value
        .as_object()
        .ok_or_else(|| root_object_error(text, "the top-level JSON value must be an object"))?;
    if obj.len() != 1 {
        return Err(kind(
            &DataPath::root(),
            "exactly one notification member is required",
        ));
    }
    let Some((key, body)) = obj.iter().next() else {
        return Err(kind(&DataPath::root(), "notification member missing"));
    };
    let (module, local) = key
        .split_once(':')
        .ok_or_else(|| kind(&DataPath::root(), "the notification name must be qualified"))?;
    let unknown = || DataError::UnknownPath {
        path: DataPath::root().join(Step::simple(Some(module), local)),
    };
    let notification = schema
        .node(&format!("/{module}:{local}"))
        .map_err(|_| unknown())?;
    if notification.kind() != NodeKind::Notification {
        return Err(unknown());
    }
    let path = DataPath::root().join(Step::simple(Some(notification.module()), local));
    let body_object = body
        .as_object()
        .ok_or_else(|| kind(&path, "notification object expected"))?;
    let mut nodes = Vec::new();
    let mut consumed = HashSet::new();
    for (name, value) in body_object {
        if name.starts_with('@') {
            if options.unknown_fields == Unknowns::Ignore {
                continue;
            }
            return Err(DataError::UnknownAttribute {
                path: path.clone(),
                attribute: name.clone(),
            });
        }
        let (child_module, child_local) = name
            .split_once(':')
            .map_or((None, name.as_str()), |(m, n)| (Some(m), n));
        let Some(child) = notification.child(child_module, child_local) else {
            if options.unknown_fields == Unknowns::Ignore {
                continue;
            }
            return Err(DataError::UnknownPath {
                path: path.join(Step::simple(
                    child_module.or(Some(notification.module())),
                    child_local,
                )),
            });
        };
        if !consumed.insert(child.id()) {
            return Err(DataError::DuplicatedItem {
                path: path.join(Step::simple(Some(child.module()), child.name())),
            });
        }
        nodes.extend(decode_operation_nodes(
            schema, child, value, &path, options,
        )?);
    }
    Ok(nodes)
}

/// Encodes the input or output of an operation: `{"module:input": {...}}` (or `output`), with the
/// same output rules as [`encoder_json`]. Error: `UnknownPath` if a node identifier matches no
/// node in the tree's schema.
///
/// ```no_run
/// use nos_data::codec_json::{encoder_operation_json, JsonEncodingOptions};
/// # fn example(a: &nos_data::codec_json::OperationTree) -> Result<(), nos_data::errors::DataError> {
/// let json = encoder_operation_json(a, &JsonEncodingOptions::default())?;
/// assert!(json.starts_with('{'));
/// # Ok(()) }
/// ```
pub fn encoder_operation_json(
    tree: &OperationTree,
    options: &JsonEncodingOptions,
) -> Result<String, DataError> {
    let op = tree
        .schema
        .node(&schema_path(
            tree.operation.steps(),
            tree.operation.depth().saturating_sub(1),
        ))
        .map_err(|_| DataError::UnknownPath {
            path: tree.operation.clone(),
        })?;
    let label = if tree.direction == OperationDirection::Entry {
        "input"
    } else {
        "output"
    };
    let fields = operation_nodes_json(&tree.schema, &tree.nodes, options, op.module(), 1)?;
    let mut inner = String::new();
    render_object(&fields, &mut inner, options.indentation, 1);
    let mut outer = String::new();
    render_object(
        &[(format!("{}:{label}", op.module()), inner)],
        &mut outer,
        options.indentation,
        0,
    );
    Ok(outer)
}

fn decode_operation_nodes(
    ctx: &Arc<YangContext>,
    n: NodeSchema<'_>,
    v: &JsonValue,
    path: &DataPath,
    options: &JsonDecodingOptions,
) -> Result<Vec<NodeOperation>, DataError> {
    let cur_path = path.join(Step::simple(Some(n.module()), n.name()));
    match n.kind() {
        NodeKind::Leaf => Ok(vec![NodeOperation::Leaf {
            node: n.id(),
            value: scalar(ctx, n, v, &cur_path)?,
        }]),
        NodeKind::LeavesList => {
            let arr = v
                .as_array()
                .ok_or_else(|| kind(&cur_path, "array expected"))?;
            let mut nodes = Vec::new();
            let mut seen_values = HashSet::new();
            for x in arr {
                let val = scalar(ctx, n, x, &cur_path)?;
                if !seen_values.insert(val.clone()) {
                    return Err(DataError::DuplicatedItem {
                        path: cur_path.clone(),
                    });
                }
                nodes.push(NodeOperation::ListLeaf {
                    node: n.id(),
                    value: val,
                });
            }
            Ok(nodes)
        }
        NodeKind::List => {
            let arr = v
                .as_array()
                .ok_or_else(|| kind(&cur_path, "array expected"))?;
            let mut out = Vec::new();
            let mut seen_entries = HashSet::new();
            for item in arr {
                let obj = item
                    .as_object()
                    .ok_or_else(|| kind(&cur_path, "list entry object expected"))?;
                let mut keys = Vec::new();
                for key in n.keys() {
                    if obj.get(key.name()).is_some()
                        && obj
                            .get(&format!("{}:{}", key.module(), key.name()))
                            .is_some()
                    {
                        return Err(DataError::DuplicatedItem {
                            path: cur_path.clone(),
                        });
                    }
                    let x = obj
                        .get(key.name())
                        .or_else(|| obj.get(&format!("{}:{}", key.module(), key.name())))
                        .ok_or_else(|| DataError::MissingKeys {
                            path: cur_path.clone(),
                            keys: vec![key.name().to_owned()],
                        })?;
                    keys.push((key.id(), scalar(ctx, key, x, &cur_path)?));
                }
                let entry_key = keys
                    .iter()
                    .map(|(id, value)| (*id, value.canonical_form()))
                    .collect::<Vec<_>>();
                if !seen_entries.insert(entry_key) {
                    return Err(DataError::DuplicatedItem {
                        path: cur_path.clone(),
                    });
                }
                let mut children = Vec::new();
                let mut seen_children = HashSet::new();
                for (k, x) in obj {
                    if k.starts_with('@') {
                        if options.unknown_fields == Unknowns::Ignore {
                            continue;
                        }
                        return Err(DataError::UnknownAttribute {
                            path: cur_path.clone(),
                            attribute: k.clone(),
                        });
                    }
                    if n.keys().iter().any(|key| {
                        k == key.name() || k == &format!("{}:{}", key.module(), key.name())
                    }) {
                        continue;
                    }
                    let (m, name) = k
                        .split_once(':')
                        .map_or((None, k.as_str()), |(m, n)| (Some(m), n));
                    let Some(child) = n.child(m, name) else {
                        if options.unknown_fields == Unknowns::Ignore {
                            continue;
                        }
                        return Err(DataError::UnknownPath {
                            path: cur_path.join(Step::simple(m.or(Some(n.module())), name)),
                        });
                    };
                    if !seen_children.insert(child.id()) {
                        return Err(DataError::DuplicatedItem {
                            path: cur_path.join(Step::simple(Some(child.module()), child.name())),
                        });
                    }
                    children.extend(decode_operation_nodes(ctx, child, x, &cur_path, options)?);
                }
                out.push(NodeOperation::List {
                    node: n.id(),
                    keys,
                    children,
                });
            }
            Ok(out)
        }
        NodeKind::Container { .. } | NodeKind::Entry | NodeKind::Output => {
            let obj = v
                .as_object()
                .ok_or_else(|| kind(&cur_path, "object expected"))?;
            let mut children = Vec::new();
            let mut seen_children = HashSet::new();
            for (k, x) in obj {
                if k.starts_with('@') {
                    if options.unknown_fields == Unknowns::Ignore {
                        continue;
                    }
                    return Err(DataError::UnknownAttribute {
                        path: cur_path.clone(),
                        attribute: k.clone(),
                    });
                }
                let (m, name) = k
                    .split_once(':')
                    .map_or((None, k.as_str()), |(m, n)| (Some(m), n));
                let Some(c) = n.child(m, name) else {
                    if options.unknown_fields == Unknowns::Ignore {
                        continue;
                    }
                    return Err(DataError::UnknownPath {
                        path: cur_path.join(Step::simple(m, name)),
                    });
                };
                if !seen_children.insert(c.id()) {
                    return Err(DataError::DuplicatedItem {
                        path: cur_path.join(Step::simple(Some(c.module()), c.name())),
                    });
                }
                children.extend(decode_operation_nodes(ctx, c, x, &cur_path, options)?)
            }
            Ok(vec![NodeOperation::Container {
                node: n.id(),
                children,
            }])
        }
        _ => Err(kind(&cur_path, "operation kind not supported")),
    }
}
fn operation_node_json(
    ctx: &Arc<YangContext>,
    n: &NodeOperation,
    o: &JsonEncodingOptions,
    parent_module: &str,
    depth: usize,
) -> Result<(String, String), DataError> {
    let id = match n {
        NodeOperation::Leaf { node, .. }
        | NodeOperation::ListLeaf { node, .. }
        | NodeOperation::Container { node, .. }
        | NodeOperation::List { node, .. } => *node,
    };
    let s = ctx.node_by_id(id).ok_or_else(|| DataError::UnknownPath {
        path: DataPath::root(),
    })?;
    let name = if s.module() == parent_module {
        s.name().to_owned()
    } else {
        format!("{}:{}", s.module(), s.name())
    };
    let val = match n {
        NodeOperation::Leaf { value, .. } | NodeOperation::ListLeaf { value, .. } => {
            scalar_json(value)
        }
        NodeOperation::Container { children, .. } => {
            let fields = operation_nodes_json(ctx, children, o, s.module(), depth + 1)?;
            let mut out = String::new();
            render_object(&fields, &mut out, o.indentation, depth + 1);
            out
        }
        NodeOperation::List { keys, children, .. } => {
            let mut fields = Vec::new();
            for (id, val) in keys {
                let key = ctx.node_by_id(*id).ok_or_else(|| DataError::UnknownPath {
                    path: DataPath::root(),
                })?;
                fields.push((key.name().to_owned(), scalar_json(val)));
            }
            fields.extend(operation_nodes_json(
                ctx,
                children,
                o,
                s.module(),
                depth + 1,
            )?);
            let mut out = String::new();
            render_object(&fields, &mut out, o.indentation, depth + 1);
            out
        }
    };
    Ok((name, val))
}
fn operation_nodes_json(
    ctx: &Arc<YangContext>,
    nodes: &[NodeOperation],
    o: &JsonEncodingOptions,
    parent_module: &str,
    depth: usize,
) -> Result<Vec<(String, String)>, DataError> {
    let mut fields = Vec::new();
    let mut i = 0;
    while i < nodes.len() {
        let id = operation_node_id(&nodes[i]);
        let mut j = i + 1;
        while j < nodes.len() && operation_node_id(&nodes[j]) == id {
            j += 1
        }
        let node_depth = if matches!(nodes[i], NodeOperation::List { .. }) {
            depth + 1
        } else {
            depth
        };
        let (name, value) = operation_node_json(ctx, &nodes[i], o, parent_module, node_depth)?;
        let rendered = match nodes[i] {
            NodeOperation::List { .. } => {
                let mut vals = vec![value];
                vals.extend(
                    nodes[i + 1..j]
                        .iter()
                        .map(|x| {
                            operation_node_json(ctx, x, o, parent_module, depth + 1).map(|(_, v)| v)
                        })
                        .collect::<Result<Vec<_>, _>>()?,
                );
                render_json_array_strings(&vals, o.indentation, depth + 1)
            }
            NodeOperation::ListLeaf { .. } => {
                let mut vals = vec![value];
                vals.extend(
                    nodes[i + 1..j]
                        .iter()
                        .map(|x| {
                            operation_node_json(ctx, x, o, parent_module, depth).map(|(_, v)| v)
                        })
                        .collect::<Result<Vec<_>, _>>()?,
                );
                render_json_array_strings(&vals, o.indentation, depth + 1)
            }
            _ => value,
        };
        fields.push((name, rendered));
        i = j;
    }
    Ok(fields)
}
fn render_json_array_strings(values: &[String], indent: Option<u8>, depth: usize) -> String {
    let mut out = String::from("[");
    for (i, value) in values.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        if let Some(width) = indent {
            out.push('\n');
            out.push_str(&" ".repeat(width as usize * depth));
        }
        out.push_str(value);
    }
    if !values.is_empty()
        && let Some(width) = indent
    {
        out.push('\n');
        out.push_str(&" ".repeat(width as usize * depth.saturating_sub(1)));
    }
    out.push(']');
    out
}
fn operation_node_id(n: &NodeOperation) -> SchemaNodeId {
    match n {
        NodeOperation::Leaf { node, .. }
        | NodeOperation::ListLeaf { node, .. }
        | NodeOperation::Container { node, .. }
        | NodeOperation::List { node, .. } => *node,
    }
}

fn prepare_json<'a>(bytes: &'a [u8], options: &JsonDecodingOptions) -> Result<&'a str, DataError> {
    if bytes.len() > options.max_size {
        return Err(DataError::ExcessiveSize {
            limit: options.max_size,
        });
    }
    let text =
        std::str::from_utf8(bytes).map_err(|e| json_err(bytes, e.valid_up_to(), e.to_string()))?;
    Ok(text.strip_prefix('\u{feff}').unwrap_or(text))
}

fn parse_json<'a>(
    text: &'a str,
    options: &JsonDecodingOptions,
) -> Result<JsonValue<'a>, DataError> {
    // The parser is recursive; 256 leaves a comfortable margin for the stack and stays under the
    // contract's security ceiling (1024).
    let limit = options.max_depth.min(256);
    match JsonParser::parse(text.as_bytes(), limit) {
        Ok(value) => Ok(value),
        Err(ParseJsonError::Depth) => Err(DataError::ExcessiveDepth { limit }),
        Err(ParseJsonError::TooManyValues) => Err(DataError::ExcessiveSize { limit: text.len() }),
        Err(error) => Err(parse_json_error(error, text.as_bytes())),
    }
}

fn parse_json_error(error: ParseJsonError, bytes: &[u8]) -> DataError {
    match error {
        ParseJsonError::Depth => DataError::ExcessiveDepth { limit: 256 },
        ParseJsonError::TooManyValues => DataError::ExcessiveSize { limit: bytes.len() },
        ParseJsonError::Duplicate(name, parents) => DataError::DuplicateJsonMember {
            path: parent_paths(&parents),
            name,
        },
        ParseJsonError::Malformed(pos, reason) => json_err(bytes, pos, reason),
    }
}

fn is_json_integer(count: &str) -> bool {
    !count.contains(['.', 'e', 'E'])
}

fn json_err(b: &[u8], pos: usize, reason: String) -> DataError {
    let p = pos.min(b.len());
    let t = String::from_utf8_lossy(&b[..p]);
    let line = t.bytes().filter(|x| *x == b'\n').count() as u32 + 1;
    let column = t
        .rsplit('\n')
        .next()
        .map_or(1, |s| s.chars().count() as u32 + 1);
    DataError::JsonMalformed {
        line,
        column,
        reason,
    }
}
fn root_object_error(text: &str, reason: &str) -> DataError {
    let position = text
        .as_bytes()
        .iter()
        .position(|b| !matches!(b, b' ' | b'\n' | b'\r' | b'\t'))
        .unwrap_or(0);
    json_err(text.as_bytes(), position, reason.to_owned())
}
fn value_short(value: &JsonValue<'_>) -> String {
    match value {
        JsonValue::String(value) => {
            let mut chars = value.chars();
            let prefix = chars.by_ref().take(96).collect::<String>();
            if chars.next().is_some() {
                format!("{}…", json_string(&prefix))
            } else {
                json_string(value)
            }
        }
        JsonValue::Number(number) => short_text(number),
        JsonValue::Object(_) => "{…}".to_owned(),
        JsonValue::Array(_) => "[…]".to_owned(),
        JsonValue::Bool(value) => value.to_string(),
        JsonValue::Null => "null".to_owned(),
    }
}
fn short_text(value: &str) -> String {
    let mut chars = value.chars();
    let prefix = chars.by_ref().take(100).collect::<String>();
    if chars.next().is_some() {
        format!("{prefix}…")
    } else {
        prefix
    }
}

fn parent_paths(parents: &[String]) -> DataPath {
    let mut path = DataPath::root();
    for key in parents {
        if key == "ietf-restconf:data" {
            continue;
        }
        let (module, name) = key
            .split_once(':')
            .map_or((None, key.as_str()), |(m, n)| (Some(m), n));
        let inherits = path.last_step().and_then(|e| e.module.as_deref());
        path = path.join(Step::simple(module.or(inherits), name));
    }
    path
}
/// What the decoding has already seen: items (duplicates) and the case chosen in each choice
/// under each parent (a document must not mix several cases of one choice, as for XML).
#[derive(Default)]
struct SeenItems {
    items: HashSet<DataPath>,
    cases: HashMap<(DataPath, SchemaNodeId), SchemaNodeId>,
}

impl SeenItems {
    fn insert(&mut self, path: DataPath) -> bool {
        self.items.insert(path)
    }

    /// Records the cases that the node `n` (child of `parent`) belongs to, outermost choices
    /// included; `MultipleCases` if another case of one of these choices was already used.
    fn record_cases(&mut self, n: NodeSchema<'_>, parent: &DataPath) -> Result<(), DataError> {
        let mut cursor = n.parent();
        while let Some(p) = cursor {
            match p.kind() {
                NodeKind::Case => {
                    let Some(choice) = p.parent() else {
                        break;
                    };
                    let key = (parent.clone(), choice.id());
                    match self.cases.get(&key) {
                        Some(&known) if known != p.id() => {
                            return Err(DataError::MultipleCases {
                                path: parent.clone(),
                            });
                        }
                        Some(_) => {}
                        None => {
                            self.cases.insert(key, p.id());
                        }
                    }
                    cursor = choice.parent();
                }
                NodeKind::Choice => cursor = p.parent(),
                _ => break,
            }
        }
        Ok(())
    }
}

fn decode_node(
    a: &mut DataTree,
    n: NodeSchema<'_>,
    v: &JsonValue,
    parent: &DataPath,
    o: &JsonDecodingOptions,
    ign: &mut Vec<ElementIgnore>,
    seen_items: &mut SeenItems,
) -> Result<(), DataError> {
    seen_items.record_cases(n, parent)?;
    let cur_path = parent.join(Step::simple(Some(n.module()), n.name()));
    if o.scope == Scope::Config && !n.is_config() {
        return Err(DataError::NodeNotConfig { path: cur_path });
    }
    match n.kind() {
        NodeKind::Container { .. } => {
            let Some(obj) = v.as_object() else {
                return Err(kind(&cur_path, "object expected"));
            };
            if matches!(n.kind(), NodeKind::Container { presence: true }) {
                a.create(&cur_path)?;
            }
            let mut marks: Vec<(String, JsonValue)> = Vec::new();
            let mut metadata_seen = HashSet::new();
            for (k, x) in obj {
                if k.starts_with('@') {
                    if k.starts_with("@@") {
                        if o.unknown_fields == Unknowns::Ignore {
                            ign.push(ElementIgnore {
                                parent: cur_path.clone(),
                                space: n.module().to_owned(),
                                name: k.strip_prefix('@').unwrap_or(k).to_owned(),
                                is_attribute: false,
                            });
                            continue;
                        }
                        return Err(DataError::UnknownAttribute {
                            path: cur_path.clone(),
                            attribute: k.clone(),
                        });
                    }
                    let attribute = k.strip_prefix('@').unwrap_or(k);
                    let (module_attribut, name) = attribute
                        .split_once(':')
                        .map_or((None, attribute), |(module, name)| (Some(module), name));
                    if name.is_empty() {
                        if o.unknown_fields == Unknowns::Ignore {
                            ign.push(ElementIgnore {
                                parent: cur_path.clone(),
                                space: n.module().to_owned(),
                                name: String::new(),
                                is_attribute: true,
                            });
                            continue;
                        }
                        return Err(DataError::UnknownAttribute {
                            path: cur_path.clone(),
                            attribute: k.clone(),
                        });
                    }
                    if !o.metadata_default {
                        if o.unknown_fields == Unknowns::Reject {
                            return Err(DataError::UnknownAttribute {
                                path: cur_path.join(Step::simple(Some(n.module()), name)),
                                attribute: k.clone(),
                            });
                        }
                        ign.push(ElementIgnore {
                            parent: cur_path.clone(),
                            space: n.module().to_owned(),
                            name: name.to_owned(),
                            is_attribute: true,
                        });
                        continue;
                    }
                    let Some(sibling) = n.child(module_attribut, name) else {
                        if o.unknown_fields == Unknowns::Ignore {
                            ign.push(ElementIgnore {
                                parent: cur_path.clone(),
                                space: module_attribut.unwrap_or(n.module()).to_owned(),
                                name: name.to_owned(),
                                is_attribute: true,
                            });
                            continue;
                        }
                        return Err(DataError::UnknownPath {
                            path: cur_path
                                .join(Step::simple(module_attribut.or(Some(n.module())), name)),
                        });
                    };
                    let sibling_path =
                        cur_path.join(Step::simple(Some(sibling.module()), sibling.name()));
                    if !metadata_seen.insert(sibling.id()) {
                        return Err(DataError::DuplicatedItem { path: sibling_path });
                    }
                    match sibling.kind() {
                        NodeKind::Leaf => {
                            if !x.is_object() {
                                return Err(kind(&cur_path, "metadata object expected"));
                            }
                            verify_meta_extra(x, &sibling_path, o, ign)?;
                            if let Some(flag) = x
                                .as_object()
                                .and_then(|m| m.get("ietf-netconf-with-defaults:default"))
                            {
                                let flag = metadata_flag_value(flag, &sibling_path)?;
                                marks.push((
                                    format!("{}:{}", sibling.module(), sibling.name()),
                                    JsonValue::Bool(flag),
                                ));
                            } else {
                                marks.push((
                                    format!("{}:{}", sibling.module(), sibling.name()),
                                    JsonValue::Bool(false),
                                ));
                            }
                        }
                        NodeKind::LeavesList => {
                            let Some(items) = x.as_array() else {
                                return Err(kind(&cur_path, "metadata array expected"));
                            };
                            for item in items {
                                if !item.is_null() {
                                    if !item.is_object() {
                                        return Err(kind(
                                            &cur_path,
                                            "metadata element neither null nor object",
                                        ));
                                    }
                                    verify_meta_extra(item, &sibling_path, o, ign)?;
                                    if let Some(flag) = item
                                        .as_object()
                                        .and_then(|m| m.get("ietf-netconf-with-defaults:default"))
                                    {
                                        metadata_flag_value(flag, &sibling_path)?;
                                    }
                                }
                            }
                            marks.push((
                                format!("{}:{}", sibling.module(), sibling.name()),
                                x.clone(),
                            ));
                        }
                        _ => {
                            return Err(kind(&cur_path, "metadata on this kind is not supported"));
                        }
                    }
                    continue;
                }
                let (m, name) = k
                    .split_once(':')
                    .map_or((None, k.as_str()), |(m, n)| (Some(m), n));
                let Some(child) = n.child(m, name) else {
                    if o.unknown_fields == Unknowns::Ignore {
                        ign.push(ElementIgnore {
                            parent: cur_path.clone(),
                            space: m.unwrap_or(n.module()).to_owned(),
                            name: name.to_owned(),
                            is_attribute: false,
                        });
                        continue;
                    }
                    if let Some(module) = m
                        && module != n.module()
                        && a.schema().module(module).is_none()
                    {
                        return Err(DataError::UnknownNamespace {
                            space: module.to_owned(),
                        });
                    }
                    return Err(DataError::UnknownPath {
                        path: cur_path.join(Step::simple(m.or(Some(n.module())), name)),
                    });
                };
                let normalized = cur_path.join(Step::simple(Some(child.module()), child.name()));
                if !seen_items.insert(normalized.clone()) {
                    return Err(DataError::DuplicatedItem { path: normalized });
                }
                decode_node(a, child, x, &cur_path, o, ign, seen_items)?;
            }
            for (name, mark) in &marks {
                let (_, local) = name.split_once(':').unwrap_or((n.module(), name.as_str()));
                let Some(value) = obj.get(local).or_else(|| obj.get(name)) else {
                    return Err(DataError::UnknownPath {
                        path: cur_path.join(Step::simple(Some(n.module()), local)),
                    });
                };
                let Some((module, local)) = name.split_once(':') else {
                    continue;
                };
                let Some(child) = n.child(Some(module), local) else {
                    continue;
                };
                if child.kind() == NodeKind::Leaf && mark.as_bool() == Some(true) {
                    let path = cur_path.join(Step::simple(Some(child.module()), child.name()));
                    if let Some(value) = a.obtain(&path).and_then(|v| v.value()).cloned() {
                        verify_default_value(child, &value, &path)?;
                        a.delete(&path)?;
                        a.define_default(&path, value)?;
                    }
                } else if child.kind() == NodeKind::LeavesList {
                    let values = value
                        .as_array()
                        .ok_or_else(|| kind(&cur_path, "array expected"))?;
                    let tags = mark
                        .as_array()
                        .ok_or_else(|| kind(&cur_path, "parallel metadata array expected"))?;
                    if values.len() != tags.len() {
                        return Err(kind(
                            &cur_path,
                            "metadata and value arrays have different lengths",
                        ));
                    }
                    for (value, tag) in values.iter().zip(tags) {
                        if tag.as_object().is_some() && metadata_flag(tag, &cur_path, local)? {
                            let val = scalar(a.schema(), child, value, &cur_path)?;
                            let path = cur_path.join(Step::new_value(
                                Some(child.module()),
                                child.name(),
                                Predicate::DataValue(val.canonical_form()),
                            ));
                            verify_default_value(child, &val, &path)?;
                            a.delete(&path)?;
                            a.define_default(&path, val)?;
                        }
                    }
                }
            }
        }
        NodeKind::List => {
            let Some(arr) = v.as_array() else {
                return Err(kind(&cur_path, "array expected for a list"));
            };
            for item in arr {
                let Some(obj) = item.as_object() else {
                    return Err(kind(&cur_path, "list entry object expected"));
                };
                let mut keyvals = Vec::new();
                for k in n.keys() {
                    let simple = obj.get(k.name());
                    let qualified = obj.get(&format!("{}:{}", k.module(), k.name()));
                    if simple.is_some() && qualified.is_some() {
                        return Err(DataError::DuplicatedItem {
                            path: cur_path.join(Step::simple(Some(n.module()), n.name())),
                        });
                    }
                    let Some(x) = simple.or(qualified) else {
                        return Err(DataError::MissingKeys {
                            path: cur_path.clone(),
                            keys: vec![k.name().to_owned()],
                        });
                    };
                    let val = scalar(a.schema(), k, x, &cur_path)?;
                    keyvals.push((k.name().to_owned(), val));
                }
                let pred = Predicate::Keys(
                    keyvals
                        .iter()
                        .map(|(k, v)| (k.clone(), v.canonical_form()))
                        .collect(),
                );
                let entry = parent.join(Step::new_value(Some(n.module()), n.name(), pred));
                if !seen_items.insert(entry.clone()) {
                    return Err(DataError::DuplicatedItem { path: entry });
                }
                for (k, val) in &keyvals {
                    a.define_leaf(&entry.join(Step::simple(Some(n.module()), k)), val.clone())?;
                }
                let mut entry_marks = HashSet::new();
                let mut entry_list_marks = Vec::new();
                let mut seen_meta = HashSet::new();
                let mut seen_children = HashSet::new();
                for (k, meta) in obj.iter().filter(|(k, _)| k.starts_with('@')) {
                    if k.starts_with("@@") {
                        continue;
                    }
                    let attribute = k.strip_prefix('@').unwrap_or(k);
                    let (module_attribut, name) = attribute
                        .split_once(':')
                        .map_or((None, attribute), |(module, name)| (Some(module), name));
                    if !o.metadata_default {
                        if o.unknown_fields == Unknowns::Reject {
                            return Err(DataError::UnknownAttribute {
                                path: entry.clone(),
                                attribute: k.clone(),
                            });
                        }
                        continue;
                    }
                    let Some(child) = n.child(module_attribut, name) else {
                        if o.unknown_fields == Unknowns::Ignore {
                            ign.push(ElementIgnore {
                                parent: entry.clone(),
                                space: module_attribut.unwrap_or(n.module()).to_owned(),
                                name: name.to_owned(),
                                is_attribute: true,
                            });
                            continue;
                        }
                        return Err(DataError::UnknownPath {
                            path: entry
                                .join(Step::simple(module_attribut.or(Some(n.module())), name)),
                        });
                    };
                    if !obj.contains_key(child.name())
                        && !obj.contains_key(&format!("{}:{}", child.module(), child.name()))
                    {
                        return Err(DataError::UnknownPath {
                            path: entry.join(Step::simple(Some(child.module()), child.name())),
                        });
                    }
                    if !seen_meta.insert(child.id()) {
                        return Err(DataError::DuplicatedItem {
                            path: entry.join(Step::simple(Some(child.module()), child.name())),
                        });
                    }
                    match child.kind() {
                        NodeKind::Leaf if meta.is_object() => {
                            let mut ignored_metadata = Vec::new();
                            verify_meta_extra(
                                meta,
                                &entry.join(Step::simple(Some(child.module()), child.name())),
                                o,
                                &mut ignored_metadata,
                            )?;
                            if let Some(flag) = meta
                                .as_object()
                                .and_then(|m| m.get("ietf-netconf-with-defaults:default"))
                                && metadata_flag_value(flag, &entry)?
                            {
                                entry_marks.insert(format!("{}:{}", child.module(), child.name()));
                            }
                        }
                        NodeKind::LeavesList => {
                            let tags = meta
                                .as_array()
                                .ok_or_else(|| kind(&entry, "parallel metadata array expected"))?;
                            let data = obj
                                .get(child.name())
                                .or_else(|| {
                                    obj.get(&format!("{}:{}", child.module(), child.name()))
                                })
                                .and_then(JsonValue::as_array)
                                .ok_or_else(|| kind(&entry, "value array expected"))?;
                            if tags.len() != data.len() {
                                return Err(kind(
                                    &entry,
                                    "metadata and value arrays have different lengths",
                                ));
                            }
                            for tag in tags {
                                if tag.is_null() {
                                    continue;
                                }
                                if !tag.is_object() {
                                    return Err(kind(
                                        &entry,
                                        "metadata element neither null nor object",
                                    ));
                                }
                                let mut ignored_metadata = Vec::new();
                                verify_meta_extra(
                                    tag,
                                    &entry.join(Step::simple(Some(child.module()), child.name())),
                                    o,
                                    &mut ignored_metadata,
                                )?;
                                if let Some(flag) = tag
                                    .as_object()
                                    .and_then(|m| m.get("ietf-netconf-with-defaults:default"))
                                {
                                    metadata_flag_value(flag, &entry)?;
                                }
                            }
                            entry_list_marks.push((child.id(), tags.clone()));
                        }
                        _ => return Err(kind(&entry, "metadata on an incompatible kind")),
                    }
                }
                for (k, x) in obj {
                    if k.starts_with('@') {
                        if k.starts_with("@@") {
                            if o.unknown_fields == Unknowns::Ignore {
                                ign.push(ElementIgnore {
                                    parent: entry.clone(),
                                    space: n.module().to_owned(),
                                    name: k.strip_prefix('@').unwrap_or(k).to_owned(),
                                    is_attribute: false,
                                });
                                continue;
                            }
                            return Err(DataError::UnknownAttribute {
                                path: entry.clone(),
                                attribute: k.clone(),
                            });
                        }
                        let attribute = k.strip_prefix('@').unwrap_or(k);
                        let (module_attribut, local) = attribute
                            .split_once(':')
                            .map_or((None, attribute), |(module, local)| (Some(module), local));
                        if !o.metadata_default {
                            if o.unknown_fields == Unknowns::Reject {
                                return Err(DataError::UnknownAttribute {
                                    path: entry.clone(),
                                    attribute: k.clone(),
                                });
                            }
                            ign.push(ElementIgnore {
                                parent: entry.clone(),
                                space: n.module().to_owned(),
                                name: local.to_owned(),
                                is_attribute: true,
                            });
                        } else if let Some(child) = n.child(module_attribut, local) {
                            verify_meta_extra(
                                x,
                                &entry.join(Step::simple(Some(child.module()), child.name())),
                                o,
                                ign,
                            )?;
                        } else if o.unknown_fields == Unknowns::Ignore {
                            ign.push(ElementIgnore {
                                parent: entry.clone(),
                                space: module_attribut.unwrap_or(n.module()).to_owned(),
                                name: local.to_owned(),
                                is_attribute: true,
                            });
                        } else {
                            return Err(DataError::UnknownPath {
                                path: entry.join(Step::simple(
                                    module_attribut.or(Some(n.module())),
                                    local,
                                )),
                            });
                        }
                        continue;
                    }
                    if n.keys()
                        .iter()
                        .any(|z| k == z.name() || k == &format!("{}:{}", z.module(), z.name()))
                    {
                        continue;
                    }
                    let (m, name) = k
                        .split_once(':')
                        .map_or((None, k.as_str()), |(m, n)| (Some(m), n));
                    let Some(child) = n.child(m, name) else {
                        if o.unknown_fields == Unknowns::Ignore {
                            ign.push(ElementIgnore {
                                parent: entry.clone(),
                                space: m.unwrap_or(n.module()).to_owned(),
                                name: name.to_owned(),
                                is_attribute: false,
                            });
                            continue;
                        }
                        return Err(DataError::UnknownPath {
                            path: entry.join(Step::simple(m, name)),
                        });
                    };
                    if !n.keys().iter().any(|key| key.id() == child.id())
                        && !seen_children.insert(child.id())
                    {
                        return Err(DataError::DuplicatedItem {
                            path: entry.join(Step::simple(Some(child.module()), child.name())),
                        });
                    }
                    decode_node(a, child, x, &entry, o, ign, seen_items)?;
                    if entry_marks.contains(&format!("{}:{}", child.module(), child.name()))
                        && child.kind() == NodeKind::Leaf
                    {
                        let p = entry.join(Step::simple(Some(child.module()), child.name()));
                        if let Some(value) = a.obtain(&p).and_then(|v| v.value()).cloned() {
                            verify_default_value(child, &value, &p)?;
                            a.delete(&p)?;
                            a.define_default(&p, value)?;
                        }
                    }
                    if child.kind() == NodeKind::LeavesList
                        && let Some((_, tags)) =
                            entry_list_marks.iter().find(|(id, _)| *id == child.id())
                        && let Some(values) = x.as_array()
                    {
                        for (value, tag) in values.iter().zip(tags) {
                            if tag.as_object().is_some()
                                && metadata_flag(tag, &entry, child.name())?
                            {
                                let typed = scalar(a.schema(), child, value, &entry)?;
                                let p = entry.join(Step::new_value(
                                    Some(child.module()),
                                    child.name(),
                                    Predicate::DataValue(typed.canonical_form()),
                                ));
                                verify_default_value(child, &typed, &p)?;
                                a.delete(&p)?;
                                a.define_default(&p, typed)?;
                            }
                        }
                    }
                }
            }
        }
        NodeKind::LeavesList => {
            let Some(arr) = v.as_array() else {
                return Err(kind(&cur_path, "array expected"));
            };
            for x in arr {
                let val = scalar(a.schema(), n, x, &cur_path)?;
                let it = parent.join(Step::new_value(
                    Some(n.module()),
                    n.name(),
                    Predicate::DataValue(val.canonical_form()),
                ));
                if !seen_items.insert(it.clone()) {
                    return Err(DataError::DuplicatedItem { path: it });
                }
                a.define_leaf(&it, val)?;
            }
        }
        NodeKind::Leaf => {
            let leaf_type = n.leaf_type().map(|t| t.resolved_type());
            let array_incompatible = v.as_array().is_some()
                && leaf_type
                    .as_ref()
                    .is_none_or(|t| !matches!(t.kind(), TypeKind::Empty | TypeKind::Union));
            if v.is_object()
                || (array_incompatible
                    && leaf_type
                        .as_ref()
                        .is_none_or(|t| t.kind() != TypeKind::Bits))
            {
                return Err(kind(&cur_path, "a scalar JSON value is expected"));
            }
            let val = scalar(a.schema(), n, v, &cur_path)?;
            a.define_leaf(&cur_path, val)?
        }
        _ => return Err(kind(&cur_path, "YANG kind not supported")),
    }
    Ok(())
}
fn kind(c: &DataPath, r: &str) -> DataError {
    DataError::IncompatibleKind {
        path: c.clone(),
        reason: r.to_owned(),
    }
}
fn metadata_flag(v: &JsonValue, path: &DataPath, attribute: &str) -> Result<bool, DataError> {
    let Some(meta) = v.as_object() else {
        return Err(kind(path, "metadata object expected"));
    };
    let Some(flag) = meta.get("ietf-netconf-with-defaults:default") else {
        return Err(DataError::UnknownAttribute {
            path: path.clone(),
            attribute: attribute.to_owned(),
        });
    };
    metadata_flag_value(flag, path)
}
fn metadata_flag_value(flag: &JsonValue, path: &DataPath) -> Result<bool, DataError> {
    flag.as_bool().ok_or_else(|| DataError::InvalidValue {
        path: path.clone(),
        value: value_short(flag),
        reason: "default must be a JSON boolean".to_owned(),
        label_app: None,
    })
}
fn verify_default_value(
    n: NodeSchema<'_>,
    value: &DataValue,
    path: &DataPath,
) -> Result<(), DataError> {
    let valid = n
        .defaults()
        .iter()
        .any(|d| DataValue::from_lexical(n, d).is_ok_and(|v| v == *value));
    if valid {
        Ok(())
    } else {
        Err(DataError::InvalidValue {
            path: path.clone(),
            value: value.canonical_form(),
            reason: "the marked value is not an effective default".to_owned(),
            label_app: None,
        })
    }
}
fn verify_meta_extra(
    v: &JsonValue,
    path: &DataPath,
    o: &JsonDecodingOptions,
    ign: &mut Vec<ElementIgnore>,
) -> Result<(), DataError> {
    if let Some(m) = v.as_object() {
        for key in m
            .keys()
            .filter(|k| k.as_str() != "ietf-netconf-with-defaults:default")
        {
            if o.unknown_fields == Unknowns::Reject {
                return Err(DataError::UnknownAttribute {
                    path: path.clone(),
                    attribute: key.clone(),
                });
            }
            let (space, name) = key
                .split_once(':')
                .map_or(("", key.as_str()), |(a, b)| (a, b));
            ign.push(ElementIgnore {
                parent: path.clone(),
                space: space.to_owned(),
                name: name.to_owned(),
                is_attribute: true,
            });
        }
    }
    Ok(())
}
fn scalar(
    _ctx: &YangContext,
    n: NodeSchema<'_>,
    v: &JsonValue,
    c: &DataPath,
) -> Result<DataValue, DataError> {
    let resolved = n.leaf_type().map(|t| t.resolved_type());
    if resolved
        .as_ref()
        .is_some_and(|t| t.kind() == TypeKind::Union)
    {
        return scalar_union(n, v, c);
    }
    let ty = resolved.map(|t| t.kind());
    let txt = match (ty, v) {
        (
            Some(TypeKind::Int64 | TypeKind::Uint64 | TypeKind::Decimal64 { .. }),
            JsonValue::String(s),
        ) => s.to_string(),
        (
            Some(
                TypeKind::Chain
                | TypeKind::Enumeration
                | TypeKind::Bits
                | TypeKind::Binary
                | TypeKind::Identityref
                | TypeKind::InstanceIdentifier,
            ),
            JsonValue::String(s),
        ) => s.to_string(),
        (Some(TypeKind::Leafref), JsonValue::String(s)) => s.to_string(),
        (Some(TypeKind::Leafref), JsonValue::Number(x)) if is_json_integer(x) => x.to_string(),
        (Some(TypeKind::Boolean), JsonValue::Bool(b)) => b.to_string(),
        (
            Some(
                TypeKind::Int8
                | TypeKind::Int16
                | TypeKind::Int32
                | TypeKind::Uint8
                | TypeKind::Uint16
                | TypeKind::Uint32,
            ),
            JsonValue::Number(x),
        ) if is_json_integer(x) => x.to_string(),
        (Some(TypeKind::Empty), JsonValue::Array(a)) if a.len() == 1 && a[0].is_null() => {
            String::new()
        }
        _ => {
            return Err(DataError::InvalidValue {
                path: c.clone(),
                value: value_short(v),
                reason: "JSON form incompatible with the YANG type".to_owned(),
                label_app: None,
            });
        }
    };
    let parsed = DataValue::from_lexical(n, &txt).map_err(|e| match e {
        DataError::InvalidValue {
            value,
            reason,
            label_app,
            ..
        } => DataError::InvalidValue {
            path: c.clone(),
            value: short_text(&value),
            reason,
            label_app,
        },
        x => x,
    })?;
    Ok(parsed)
}
fn scalar_union(
    n: NodeSchema<'_>,
    v: &JsonValue<'_>,
    c: &DataPath,
) -> Result<DataValue, DataError> {
    let (category, text) = match v {
        JsonValue::String(s) => (crate::value::JsonScalarCategory::String, s.as_str()),
        JsonValue::Number(s) if is_json_integer(s) => {
            (crate::value::JsonScalarCategory::NumberInt, s.as_ref())
        }
        JsonValue::Bool(b) => (
            crate::value::JsonScalarCategory::Bool,
            if *b { "true" } else { "false" },
        ),
        // `[null]` is the JSON form of `empty` (RFC 7951 §6.9).
        JsonValue::Array(a) if a.len() == 1 && a[0].is_null() => {
            (crate::value::JsonScalarCategory::Empty, "")
        }
        _ => {
            return Err(DataError::InvalidValue {
                path: c.clone(),
                value: value_short(v),
                reason: "JSON form incompatible with the union".to_owned(),
                label_app: None,
            });
        }
    };
    crate::value::parse_union_by_json_category(n, category, text).map_err(|e| match e {
        DataError::InvalidValue {
            reason, label_app, ..
        } => DataError::InvalidValue {
            path: c.clone(),
            value: value_short(v),
            reason,
            label_app,
        },
        other => other,
    })
}
fn include(v: &NodeView<'_>, o: &JsonEncodingOptions) -> bool {
    if o.scope == Scope::Config && !v.schema().is_config() {
        return false;
    }
    match o.defaults_mode {
        DefaultMode::Explicit | DefaultMode::Reduce => !v.is_default(),
        _ => true,
    }
}
fn render_node(v: &NodeView<'_>, o: &JsonEncodingOptions, depth: usize) -> String {
    match v.schema().kind() {
        NodeKind::Container { .. } | NodeKind::List => {
            let mut m = Vec::new();
            let children = v.children();
            let mut i = 0;
            while i < children.len() {
                let c = &children[i];
                let mut j = i + 1;
                while j < children.len()
                    && children[j].module() == c.module()
                    && children[j].name() == c.name()
                {
                    j += 1
                }
                let selected: Vec<_> = children[i..j].iter().filter(|x| include(x, o)).collect();
                if !selected.is_empty() {
                    let name = if c.module() != v.module() {
                        format!("{}:{}", c.module(), c.name())
                    } else {
                        c.name().to_owned()
                    };
                    let value = match c.schema().kind() {
                        NodeKind::List => render_array_refs(&selected, o, depth + 2),
                        NodeKind::LeavesList => {
                            render_array_values_refs(&selected, o.indentation, depth + 2)
                        }
                        _ => render_node(c, o, depth + 1),
                    };
                    if o.defaults_mode == DefaultMode::ReportAllBrands {
                        if c.schema().kind() == NodeKind::LeavesList
                            && selected.iter().any(|x| x.is_default())
                        {
                            let tags: Vec<String> = selected
                                .iter()
                                .map(|x| {
                                    if x.is_default() {
                                        meta_default()
                                    } else {
                                        "null".to_owned()
                                    }
                                })
                                .collect();
                            let meta_name = if c.module() != v.module() {
                                format!("@{}:{}", c.module(), c.name())
                            } else {
                                format!("@{}", c.name())
                            };
                            m.push((meta_name, render_raw_array(&tags, o.indentation, depth + 2)));
                        } else if c.schema().kind() == NodeKind::Leaf && c.is_default() {
                            let meta_name = if c.module() != v.module() {
                                format!("@{}:{}", c.module(), c.name())
                            } else {
                                format!("@{}", c.name())
                            };
                            m.push((meta_name, meta_default()));
                        }
                    }
                    m.push((name, value));
                }
                i = j;
            }
            let mut s = String::new();
            render_object(&m, &mut s, o.indentation, depth);
            s
        }
        NodeKind::LeavesList => v.value().map_or("null".to_owned(), scalar_json),
        _ => v.value().map_or("null".to_owned(), scalar_json),
    }
}
fn render_array_refs(nodes: &[&NodeView<'_>], o: &JsonEncodingOptions, depth: usize) -> String {
    let mut s = String::from("[");
    for (i, n) in nodes.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        if let Some(w) = o.indentation {
            s.push('\n');
            s.push_str(&" ".repeat(w as usize * depth));
        }
        s.push_str(&render_node(n, o, depth));
    }
    if !nodes.is_empty()
        && let Some(w) = o.indentation
    {
        s.push('\n');
        s.push_str(&" ".repeat(w as usize * depth.saturating_sub(1)));
    }
    s.push(']');
    s
}
fn render_array_values_refs(nodes: &[&NodeView<'_>], indent: Option<u8>, depth: usize) -> String {
    let mut s = String::from("[");
    for (i, n) in nodes.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        if let Some(w) = indent {
            s.push('\n');
            s.push_str(&" ".repeat(w as usize * depth));
        }
        s.push_str(&n.value().map_or("null".to_owned(), scalar_json));
    }
    if !nodes.is_empty()
        && let Some(w) = indent
    {
        s.push('\n');
        s.push_str(&" ".repeat(w as usize * depth.saturating_sub(1)));
    }
    s.push(']');
    s
}
fn scalar_json(v: &DataValue) -> String {
    match v {
        DataValue::Chain(s) | DataValue::Enumeration(s) => json_string(s),
        DataValue::InstanceIdentifier(c) => json_string(&c.to_string()),
        DataValue::Identityref(i) => json_string(&i.to_string()),
        DataValue::Binary(b) => json_string(&encode_base64(b)),
        DataValue::Bits(b) => json_string(&b.join(" ")),
        DataValue::Decimal64 { .. } | DataValue::Uint64(_) | DataValue::Int64(_) => {
            json_string(&v.canonical_form())
        }
        DataValue::Boolean(b) => b.to_string(),
        DataValue::Empty => "[null]".to_owned(),
        x => x.canonical_form(),
    }
}
fn json_scalar_owned(v: &DataValue) -> JsonValue<'static> {
    match v {
        DataValue::Chain(s) | DataValue::Enumeration(s) => JsonValue::String(s.clone()),
        DataValue::Boolean(b) => JsonValue::Bool(*b),
        DataValue::Empty => JsonValue::Array(vec![JsonValue::Null]),
        DataValue::Int8(_)
        | DataValue::Int16(_)
        | DataValue::Int32(_)
        | DataValue::Uint8(_)
        | DataValue::Uint16(_)
        | DataValue::Uint32(_) => JsonValue::Number(Cow::Owned(v.canonical_form())),
        _ => JsonValue::String(match v {
            DataValue::InstanceIdentifier(c) => c.to_string(),
            DataValue::Identityref(i) => i.to_string(),
            DataValue::Binary(b) => encode_base64(b),
            DataValue::Bits(b) => b.join(" "),
            _ => v.canonical_form(),
        }),
    }
}
fn json_string(s: &str) -> String {
    let mut o = String::new();
    o.push('"');
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            '\u{08}' => o.push_str("\\b"),
            '\u{0c}' => o.push_str("\\f"),
            c if c < ' ' => o.push_str(&format!("\\u{:04X}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}
fn meta_default() -> String {
    "{\"ietf-netconf-with-defaults:default\":true}".to_owned()
}
fn render_raw_array(values: &[String], indent: Option<u8>, depth: usize) -> String {
    let mut s = String::from("[");
    for (i, v) in values.iter().enumerate() {
        if i > 0 {
            s.push(',')
        }
        if let Some(w) = indent {
            s.push('\n');
            s.push_str(&" ".repeat(w as usize * depth));
        }
        s.push_str(v);
    }
    if !values.is_empty()
        && let Some(w) = indent
    {
        s.push('\n');
        s.push_str(&" ".repeat(w as usize * depth.saturating_sub(1)));
    }
    s.push(']');
    s
}
fn encode_base64(b: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for c in b.chunks(3) {
        let n = ((c[0] as u32) << 16)
            | ((c.get(1).copied().unwrap_or(0) as u32) << 8)
            | c.get(2).copied().unwrap_or(0) as u32;
        for j in 0..4 {
            if j > c.len() {
                s.push('=')
            } else {
                s.push(T[((n >> (18 - 6 * j)) & 63) as usize] as char)
            }
        }
    }
    s
}
fn render_object(m: &[(String, String)], out: &mut String, indent: Option<u8>, depth: usize) {
    out.push('{');
    for (i, (k, v)) in m.iter().enumerate() {
        if i > 0 {
            out.push(',')
        }
        if let Some(n) = indent {
            out.push('\n');
            out.push_str(&" ".repeat(n as usize * (depth + 1)));
        }
        out.push_str(&json_string(k));
        if indent.is_some() {
            out.push_str(": ")
        } else {
            out.push(':')
        }
        out.push_str(v)
    }
    if !m.is_empty()
        && let Some(n) = indent
    {
        out.push('\n');
        out.push_str(&" ".repeat(n as usize * depth));
    }
    out.push('}')
}

#[cfg(test)]
mod tests {
    use super::{
        JsonDecodingContext, JsonDecodingOptions, JsonEncodingOptions, JsonObject, JsonParser,
        JsonValue, OperationDirection, decode_json_detailed, decoder_json, decoder_operation_json,
        encode_json_target, encoder_json, encoder_operation_json, json_err, json_string,
        parse_json,
    };
    use crate::codec_xml::Unknowns;
    use crate::defaults::DefaultMode;
    use crate::errors::DataError;
    use crate::path::DataPath;
    use crate::tree::DataTree;
    use crate::value::DataValue;
    use nos_yang::context::{ContextBuilder, FormatSource};
    use std::borrow::Cow;
    use std::fmt::Write as _;
    use std::sync::Arc;

    fn schema_order() -> Arc<nos_yang::context::YangContext> {
        let yang = r#"module ordre { yang-version 1.1; namespace "urn:ordre"; prefix o;
            container root {
                leaf ok { type uint8; }
                leaf flag { type boolean; }
                leaf choice { type union { type boolean; type string { length "2..4"; pattern "[a-z]+"; } } }
                leaf numeric-choice { type union { type uint8; type string; } }
                leaf decimal-choice { type union { type decimal64 { fraction-digits 2; } type string; } }
                list items { key k; leaf k { type uint8; } leaf descr { type string; }
                    leaf-list ll { type string; default a; default b; } }
            }
            leaf defaulted { type string; default x; }
            leaf-list root-tags { type string; default a; default b; }
            rpc op { input {
                leaf second { type string; } leaf first { type string; }
                container deep { container inner { leaf value { type string; }
                    list entry { key id; leaf id { type string; } leaf descr { type string; } } } }
            } }
        }"#;
        let builder = ContextBuilder::new()
            .add_module_text(yang, FormatSource::Yang)
            .unwrap_or_else(|e| panic!("invalid test model: {e}"));
        Arc::new(
            builder
                .compile()
                .unwrap_or_else(|e| panic!("invalid test compilation: {e}")),
        )
    }

    #[test]
    fn depth_255_256_257_and_chosen_limit() {
        // default limit 256, no unbounded recursion.
        // exigence: BRIEF-TEST-7
        let default_value = JsonDecodingOptions::default();
        for level in [255, 256] {
            let text = format!("{}0{}", "[".repeat(level), "]".repeat(level));
            assert!(parse_json(&text, &default_value).is_ok(), "level {level}");
        }
        let text = format!("{}0{}", "[".repeat(257), "]".repeat(257));
        assert!(matches!(
            parse_json(&text, &default_value),
            Err(DataError::ExcessiveDepth { limit: 256 })
        ));
        let limit_10 = JsonDecodingOptions {
            max_depth: 10,
            ..default_value
        };
        let text = format!("{}0{}", "[".repeat(10), "]".repeat(10));
        assert!(parse_json(&text, &limit_10).is_ok());
        let text = format!("{}0{}", "[".repeat(11), "]".repeat(11));
        assert!(matches!(
            parse_json(&text, &limit_10),
            Err(DataError::ExcessiveDepth { limit: 10 })
        ));
    }

    #[test]
    fn chains_utf8_substitutions_and_duplicates() {
        // RFC 8259 §7: UTF-8 characters and surrogate pairs.
        // exigence: BRIEF-TEST-1
        let value = JsonParser::parse("[\"😀\", \"\\ud83d\\ude00\"]".as_bytes(), 256)
            .unwrap_or(JsonValue::Null);
        assert_eq!(
            value,
            JsonValue::Array(vec![
                JsonValue::String("😀".to_owned()),
                JsonValue::String("😀".to_owned())
            ])
        );
        assert!(JsonParser::parse(br#""\ud800""#, 256).is_err());
        assert!(JsonParser::parse(br#""\udc00""#, 256).is_err());
        assert!(matches!(
            JsonParser::parse(br#"{"a":1,"a":2}"#, 256),
            Err(super::ParseJsonError::Duplicate(_, _))
        ));
        let controls = JsonParser::parse(br#""\"\\\/\b\f\n\r\t\u0061""#, 256)
            .expect("simple JSON escapes and BMP Unicode");
        assert_eq!(
            controls,
            JsonValue::String("\"\\/\u{8}\u{c}\n\r\ta".to_owned())
        );
        for invalid in [b"\"\xff\"".as_slice(), b"\"a\xff\\n\"", b"\"\\u12"] {
            assert!(JsonParser::parse(invalid, 256).is_err());
        }
        assert!(JsonParser::parse(b"1\xff", 256).is_err());
    }

    #[test]
    fn parser_preserves_order_of_objects_and_lexical_numbers() {
        // WP410: the document order must reach the ignored elements and operations.
        // exigence: BRIEF-TEST-1
        let value = JsonParser::parse(br#"{"z":18446744073709551615,"a":1.2300}"#, 256)
            .unwrap_or(JsonValue::Null);
        let object = value.as_object().expect("object produced by the parser");
        assert_eq!(
            object
                .iter()
                .map(|(key, _)| key.as_str())
                .collect::<Vec<_>>(),
            vec!["z", "a"]
        );
        assert_eq!(
            object.get("z").map(ToString::to_string).as_deref(),
            Some("18446744073709551615")
        );
        assert_eq!(
            object.get("a").map(ToString::to_string).as_deref(),
            Some("1.2300")
        );
        assert_eq!(
            value.to_string(),
            r#"{"z":18446744073709551615,"a":1.2300}"#
        );
    }

    #[test]
    fn parser_rejects_invalid_json_syntaxes() {
        // RFC 8259: strict number, string and escape grammars.
        // exigence: BRIEF-TEST-1
        for invalid in [
            &b"01"[..],
            b"-",
            b"1.",
            b"1e+",
            br#""\u12xz""#,
            br#""\uD800""#,
            br#""\uD800\u0041""#,
            b"\"a\x01b\"",
            b"\"a\\",
        ] {
            assert!(JsonParser::parse(invalid, 256).is_err());
        }
        for invalid in [
            &b""[..],
            b"?",
            b"truX",
            b"{\"a\" 1}",
            b"{\"a\":1,}",
            b"[1,]",
            b"1x",
            b"-x",
            b"1e",
            b"1e-",
            b"1.0e+",
            br#""\x""#,
            br#""\u1""#,
            br#""\uD800x""#,
            br#""\uD800\uD800""#,
            br#""\uDC00""#,
        ] {
            assert!(JsonParser::parse(invalid, 256).is_err(), "{invalid:?}");
        }
    }

    #[test]
    fn json_small_indexed_objects_and_mutations_are_coherent() {
        let mut small = JsonObject::default();
        small.push("a".to_owned(), JsonValue::Bool(true));
        assert!(small.contains_key("a"));
        assert!(!small.contains_key("b"));
        assert_eq!(small.remove("absent"), None);
        small.insert("a".to_owned(), JsonValue::Null);
        assert_eq!(small.get("a"), Some(&JsonValue::Null));
        assert_eq!(small.remove("a"), Some(JsonValue::Null));

        let entries = (0..10)
            .map(|i| {
                (
                    format!("k{i}"),
                    JsonValue::Number(Cow::Owned(i.to_string())),
                )
            })
            .collect();
        let mut indexed = JsonObject::from_entries(entries);
        assert_eq!(
            indexed.get("k9"),
            Some(&JsonValue::Number(Cow::Owned("9".to_owned())))
        );
        indexed.insert("k9".to_owned(), JsonValue::Bool(false));
        assert_eq!(indexed.get("k9"), Some(&JsonValue::Bool(false)));
        assert!(indexed.remove("k4").is_some());
        assert_eq!(indexed.get("k9"), Some(&JsonValue::Bool(false)));
        assert_eq!(indexed.len(), 9);
        assert!(!indexed.is_empty());
        assert_eq!(indexed.keys().count(), 9);
        assert!(indexed.iter().count() == 9);
        assert_eq!(indexed.into_iter().count(), 9);

        let mut value = JsonValue::Object(JsonObject::default());
        assert!(value.as_object_mut().is_some());
        assert!(JsonValue::Array(vec![]).as_array().is_some());
        assert!(JsonValue::Bool(false).as_object_mut().is_none());
        assert_eq!(JsonValue::Bool(true).as_bool(), Some(true));
        assert!(JsonValue::Null.is_null());
        assert!(!JsonValue::Bool(false).is_object());
        assert_eq!(
            JsonValue::Array(vec![JsonValue::Null]).to_string(),
            "[null]"
        );
        assert_eq!(JsonValue::Bool(false).to_string(), "false");
        assert_eq!(JsonValue::Number(Cow::Borrowed("1.2")).to_string(), "1.2");
        assert_eq!(JsonValue::String("text".to_owned()).to_string(), "\"text\"");
    }

    #[test]
    fn orders_ignored_and_children_operation_follow_document() {
        // WP410: exact document order kept in the detailed outputs.
        // exigence: BRIEF-TEST-1
        let schema = schema_order();
        let options = JsonDecodingOptions {
            unknown_fields: Unknowns::Ignore,
            ..JsonDecodingOptions::default()
        };
        let (_, ignored) = decode_json_detailed(
            &schema,
            br#"{"ordre:root":{"inconnu-z":1,"@":{},"@@echappe":2,"inconnu-a":2,"ok":1}}"#,
            &JsonDecodingContext::Data,
            &options,
        )
        .unwrap_or_else(|e| panic!("invalid order document: {e}"));
        assert_eq!(
            ignored.iter().map(|x| x.name.as_str()).collect::<Vec<_>>(),
            vec!["inconnu-z", "", "@echappe", "inconnu-a"]
        );

        let path =
            DataPath::parse("/ordre:op").unwrap_or_else(|e| panic!("invalid operation path: {e}"));
        let operation = decoder_operation_json(
            &schema,
            br#"{"ordre:input":{"inconnu":"x","first":"a","deep":{"inner":{"value":"d"}},"second":"b"}}"#,
            &JsonDecodingContext::OperationEntry(path),
            &options,
        )
        .unwrap_or_else(|e| panic!("invalid operation input: {e}"));
        let names = operation
            .nodes
            .iter()
            .map(|n| {
                schema
                    .node_by_id(super::operation_node_id(n))
                    .map(|s| s.name().to_owned())
                    .unwrap_or_default()
            })
            .collect::<Vec<_>>();
        assert_eq!(operation.direction, OperationDirection::Entry);
        assert_eq!(names, vec!["first", "deep", "second"]);
        let encoded = encoder_operation_json(
            &operation,
            &super::JsonEncodingOptions {
                indentation: Some(2),
                ..super::JsonEncodingOptions::default()
            },
        )
        .unwrap_or_else(|e| panic!("invalid operation encoding: {e}"));
        assert_eq!(
            encoded,
            "{\n  \"ordre:input\": {\n    \"first\": \"a\",\n    \"deep\": {\n      \"inner\": {\n        \"value\": \"d\"\n      }\n    },\n    \"second\": \"b\"\n  }\n}"
        );
    }

    #[test]
    fn hostile_depth_is_refused_before_filling_stack() {
        // A million opening arrays cause no overflow.
        // exigence: BRIEF-TEST-7
        let text = "[".repeat(1_000_000);
        assert!(matches!(
            JsonParser::parse(text.as_bytes(), 256),
            Err(super::ParseJsonError::Depth)
        ));
    }

    #[test]
    fn malformed_json_positions_are_exact_line_column() {
        let error = json_err(b"{\"a\":1,\n\"b\":}", 12, "syntax".to_owned());
        assert!(matches!(
            error,
            DataError::JsonMalformed {
                line: 2,
                column: 5,
                ..
            }
        ));
    }

    #[test]
    fn json_string_escaped_controls() {
        assert_eq!(json_string("a\n\"é"), r#""a\n\"é""#);
    }

    #[test]
    fn duplicates_orthographic_in_containers_lists_and_operations() {
        let schema = schema_order();
        for json in [
            br#"{"ordre:root":{"ok":1,"ordre:ok":2}}"#.as_slice(),
            br#"{"ordre:root":{"items":[{"k":1,"descr":"x","ordre:descr":"y"}]}}"#,
            br#"{"ordre:root":{"items":[{"k":1,"ll":["a"],"ordre:ll":["b"]}]}}"#,
        ] {
            assert!(matches!(
                decode_json_detailed(
                    &schema,
                    json,
                    &JsonDecodingContext::Data,
                    &JsonDecodingOptions::default()
                ),
                Err(DataError::DuplicatedItem { .. })
            ));
        }
        let path = DataPath::parse("/ordre:op").expect("valid operation path");
        for json in [
            br#"{"ordre:input":{"deep":{"inner":{"value":"a","ordre:value":"b"}}}}"#.as_slice(),
            br#"{"ordre:input":{"deep":{"inner":{"entry":[{"id":"a","descr":"x","ordre:descr":"y"}]}}}}"#,
            br#"{"ordre:input":{"deep":{"inner":{"entry":[{"id":"a"},{"id":"a"}]}}}}"#,
        ] {
            assert!(matches!(
                decoder_operation_json(&schema, json, &JsonDecodingContext::OperationEntry(path.clone()), &JsonDecodingOptions::default()),
                Err(DataError::DuplicatedItem { .. })
            ));
        }
    }

    #[test]
    fn operations_group_recursively_and_indent_arrays() {
        let schema = schema_order();
        let path = DataPath::parse("/ordre:op").expect("valid operation path");
        let tree = decoder_operation_json(
            &schema,
            br#"{"ordre:input":{"deep":{"inner":{"entry":[{"id":"a","descr":"A"},{"id":"b","descr":"B"}]}}}}"#,
            &JsonDecodingContext::OperationEntry(path),
            &JsonDecodingOptions::default(),
        ).expect("valid nested list array");
        let text = encoder_operation_json(
            &tree,
            &JsonEncodingOptions {
                indentation: Some(2),
                ..JsonEncodingOptions::default()
            },
        )
        .expect("operation encoding");
        assert!(text.contains("\"entry\": [\n"));
        assert_eq!(text.matches("\"id\":").count(), 2);
        let reparsed = decoder_operation_json(
            &schema,
            text.as_bytes(),
            &JsonDecodingContext::OperationEntry(tree.operation.clone()),
            &JsonDecodingOptions::default(),
        )
        .expect("re-parsable output");
        assert_eq!(reparsed.nodes, tree.nodes);
    }

    #[test]
    fn operation_errors_and_options_ignore_cover_invalid_forms() {
        let schema = schema_order();
        let op = DataPath::parse("/ordre:op").expect("rpc path");
        let root = DataPath::parse("/ordre:root").expect("container path");
        let opts = JsonDecodingOptions::default();
        for (body, context) in [
            (
                br#"[]"#.as_slice(),
                JsonDecodingContext::OperationEntry(op.clone()),
            ),
            (br#"{}"#, JsonDecodingContext::OperationEntry(op.clone())),
            (
                br#"{"ordre:input":1}"#,
                JsonDecodingContext::OperationEntry(op.clone()),
            ),
            (
                br#"{"ordre:output":{}}"#,
                JsonDecodingContext::OperationEntry(op.clone()),
            ),
            (
                br#"{"ordre:input":{}}"#,
                JsonDecodingContext::OperationEntry(root.clone()),
            ),
            (
                br#"{"ordre:input":{"@meta":1}}"#,
                JsonDecodingContext::OperationEntry(op.clone()),
            ),
            (
                br#"{"ordre:input":{"unknown":1}}"#,
                JsonDecodingContext::OperationEntry(op.clone()),
            ),
        ] {
            assert!(
                decoder_operation_json(&schema, body, &context, &opts).is_err(),
                "{body:?}"
            );
        }
        assert!(
            decoder_operation_json(
                &schema,
                br#"{"ordre:input":{"@meta":1,"unknown":1}}"#,
                &JsonDecodingContext::OperationEntry(op.clone()),
                &JsonDecodingOptions {
                    unknown_fields: Unknowns::Ignore,
                    ..opts
                }
            )
            .is_ok()
        );
        assert!(
            decoder_operation_json(
                &schema,
                br#"{"ordre:input":{"first":"a","ordre:first":"b"}}"#,
                &JsonDecodingContext::OperationEntry(op.clone()),
                &opts
            )
            .is_err()
        );
        assert!(
            decoder_operation_json(
                &schema,
                br#"{"ordre:input":{"deep":{"inner":{"entry":[{}]}}}}"#,
                &JsonDecodingContext::OperationEntry(op.clone()),
                &opts
            )
            .is_err()
        );
        assert!(
            decoder_operation_json(
                &schema,
                br#"{"ordre:input":{"deep":{"inner":{"entry":[{"id":"a","id":"a"}]}}}}"#,
                &JsonDecodingContext::OperationEntry(op.clone()),
                &opts
            )
            .is_err()
        );
        assert!(decoder_operation_json(&schema, br#"{"ordre:input":{"deep":{"inner":{"entry":[{"id":"a","descr":"x","ordre:descr":"y"}]}}}}"#,
            &JsonDecodingContext::OperationEntry(op.clone()), &opts).is_err());
        assert!(
            decoder_operation_json(
                &schema,
                br#"{"ordre:input":{"deep":{"inner":{"entry":[{"id":"a","x":1}]}}}}"#,
                &JsonDecodingContext::OperationEntry(op.clone()),
                &opts
            )
            .is_err()
        );
        let output = DataPath::parse("/ordre:op").expect("rpc output path");
        assert!(
            decoder_operation_json(
                &schema,
                br#"{"ordre:output":{}}"#,
                &JsonDecodingContext::OperationOutput(output),
                &opts
            )
            .is_err()
        );
        assert!(
            decoder_operation_json(&schema, br#"{}"#, &JsonDecodingContext::Data, &opts).is_err()
        );
    }

    #[test]
    fn encoding_target_and_root_cover_reduction_and_envelope() {
        let schema = schema_order();
        let (tree, _) = decode_json_detailed(
            &schema,
            br#"{"ordre:root":{"ok":2},"ordre:defaulted":"custom"}"#,
            &JsonDecodingContext::Data,
            &JsonDecodingOptions::default(),
        )
        .expect("root tree");
        let missing = DataPath::parse("/ordre:unknown").expect("missing path");
        assert!(encode_json_target(&tree, &missing, &JsonEncodingOptions::default()).is_err());
        let reduced = encoder_json(
            &tree,
            &JsonEncodingOptions {
                defaults_mode: DefaultMode::Reduce,
                envelope: Some(super::EnvelopeJson::Data),
                ..JsonEncodingOptions::default()
            },
        );
        assert!(reduced.starts_with("{\"ietf-restconf:data\":"));
        assert!(reduced.contains("\"ordre:root\""));
    }

    #[test]
    fn unknown_ignored_and_invalid_metadata_are_signaled() {
        let schema = schema_order();
        let options = JsonDecodingOptions {
            unknown_fields: Unknowns::Ignore,
            metadata_default: true,
            ..JsonDecodingOptions::default()
        };
        let (_, ignored) = decode_json_detailed(
            &schema,
            br#"{"@ghost":1,"@@escaped":2,"other:unknown":3,"ordre:unknown":4}"#,
            &JsonDecodingContext::Data,
            &options,
        )
        .expect("unknown members ignored");
        assert_eq!(ignored.len(), 4);
        assert_eq!(
            ignored.iter().map(|x| x.is_attribute).collect::<Vec<_>>(),
            vec![true, false, false, false]
        );
        assert!(
            decode_json_detailed(
                &schema,
                br#"{"@ordre:missing":{}}"#,
                &JsonDecodingContext::Data,
                &options,
            )
            .is_ok()
        );
        assert!(
            decode_json_detailed(
                &schema,
                br#"{"@ordre:root":{},"ordre:root":{}}"#,
                &JsonDecodingContext::Data,
                &options,
            )
            .is_err()
        );
        assert!(
            decode_json_detailed(
                &schema,
                br#"{"ietf-restconf:data":{},"ordre:root":{}}"#,
                &JsonDecodingContext::Data,
                &options,
            )
            .is_err()
        );
    }

    #[test]
    fn metadata_defaults_on_entry_leaf_list_and_roots() {
        let schema = schema_order();
        let options = JsonDecodingOptions {
            metadata_default: true,
            ..JsonDecodingOptions::default()
        };
        let input = br#"{"@ordre:defaulted":{"ietf-netconf-with-defaults:default":true},"ordre:defaulted":"x","@ordre:root-tags":[null],"ordre:root-tags":["tag"],"ordre:root":{"items":[{"k":1,"@ll":[null,{"ietf-netconf-with-defaults:default":true}],"ll":["a","b"]}]}}"#;
        let (tree, _) = decode_json_detailed(&schema, input, &JsonDecodingContext::Data, &options)
            .expect("RFC 7952 metadata");
        let output = encoder_json(
            &tree,
            &JsonEncodingOptions {
                defaults_mode: DefaultMode::ReportAllBrands,
                ..JsonEncodingOptions::default()
            },
        );
        assert!(output.contains("\"@ordre:defaulted\""));
        assert!(output.contains("\"@ll\":[null,{\"ietf-netconf-with-defaults:default\":true}]"));
        assert!(output.contains("\"ll\":[\"a\",\"b\"]"));

        let missing = br#"{"@ordre:defaulted":{"ietf-netconf-with-defaults:default":true}}"#;
        assert!(matches!(
            decode_json_detailed(&schema, missing, &JsonDecodingContext::Data, &options),
            Err(DataError::UnknownPath { .. })
        ));
        let duplicate_meta = br#"{"@defaulted":{},"@ordre:defaulted":{},"ordre:defaulted":"x"}"#;
        assert!(matches!(
            decode_json_detailed(
                &schema,
                duplicate_meta,
                &JsonDecodingContext::Data,
                &options
            ),
            Err(DataError::DuplicatedItem { .. })
        ));
        let duplicate_in_entry =
            br#"{"ordre:root":{"items":[{"k":1,"descr":"x","@descr":{},"@ordre:descr":{}}]}}"#;
        assert!(matches!(
            decode_json_detailed(
                &schema,
                duplicate_in_entry,
                &JsonDecodingContext::Data,
                &options
            ),
            Err(DataError::DuplicatedItem { .. })
        ));
    }

    #[test]
    fn path_canonizes_keys_and_rejects_missing_key() {
        let schema = schema_order();
        let path = DataPath::parse("/ordre:root/items[k='01']").expect("numeric path");
        let body = br#"{"ordre:items":[{"k":1,"descr":"x"}]}"#;
        let canonical_result = decode_json_detailed(
            &schema,
            body,
            &JsonDecodingContext::Resource(path.clone()),
            &JsonDecodingOptions::default(),
        );
        assert!(canonical_result.is_ok(), "{canonical_result:?}");
        let missing = br#"{"ordre:items":[{"descr":"x"}]}"#;
        assert!(matches!(
            decode_json_detailed(
                &schema,
                missing,
                &JsonDecodingContext::Resource(path),
                &JsonDecodingOptions::default()
            ),
            Err(DataError::MissingKeys { .. })
        ));
    }

    #[test]
    fn contexts_resource_child_and_predicate_leaf_list() {
        let schema = schema_order();
        let options = JsonDecodingOptions::default();
        let root = DataPath::parse("/ordre:root").expect("root path");
        let full = br#"{"ordre:root":{"ok":2}}"#;
        assert!(
            decode_json_detailed(
                &schema,
                full,
                &JsonDecodingContext::Resource(root.clone()),
                &options
            )
            .is_ok()
        );
        let child = br#"{"ordre:ok":2}"#;
        assert!(
            decode_json_detailed(
                &schema,
                child,
                &JsonDecodingContext::Child(root.clone()),
                &options
            )
            .is_ok()
        );
        let child_list = br#"{"ordre:items":[{"k":1,"descr":"x"}]}"#;
        assert!(
            decode_json_detailed(
                &schema,
                child_list,
                &JsonDecodingContext::Child(root.clone()),
                &options
            )
            .is_ok()
        );

        let target = DataPath::parse("/ordre:root-tags[.='tag']").expect("leaf-list target");
        assert!(
            decode_json_detailed(
                &schema,
                br#"{"ordre:root-tags":["tag"]}"#,
                &JsonDecodingContext::Resource(target.clone()),
                &options
            )
            .is_ok()
        );
        assert!(matches!(
            decode_json_detailed(
                &schema,
                br#"{"ordre:root-tags":["other"]}"#,
                &JsonDecodingContext::Resource(target),
                &options
            ),
            Err(DataError::InvalidValue { .. })
        ));

        assert!(matches!(
            decode_json_detailed(
                &schema,
                br#"{"ordre:root":{"ok":1},"ordre:defaulted":"x"}"#,
                &JsonDecodingContext::Resource(root.clone()),
                &options
            ),
            Err(DataError::IncompatibleKind { .. })
        ));
        assert!(matches!(
            decode_json_detailed(
                &schema,
                br#"{"ordre:defaulted":"x"}"#,
                &JsonDecodingContext::Resource(root),
                &options
            ),
            Err(DataError::UnknownPath { .. })
        ));
        let empty = DataPath::root();
        assert!(matches!(
            decode_json_detailed(
                &schema,
                br#"{"ordre:root":{}}"#,
                &JsonDecodingContext::Resource(empty),
                &options
            ),
            Err(DataError::IncompatibleKind { .. })
        ));
    }

    #[test]
    fn root_errors_depth_limit_value_and_kind_are_uniform() {
        let schema = schema_order();
        let bytes = b"\n [1]";
        let data_error = decode_json_detailed(
            &schema,
            bytes,
            &JsonDecodingContext::Data,
            &JsonDecodingOptions::default(),
        )
        .expect_err("root object required");
        let path = DataPath::parse("/ordre:op").expect("operation path");
        let op_error = decoder_operation_json(
            &schema,
            bytes,
            &JsonDecodingContext::OperationEntry(path),
            &JsonDecodingOptions::default(),
        )
        .expect_err("root object required");
        assert_eq!(data_error, op_error);
        assert!(matches!(
            data_error,
            DataError::JsonMalformed {
                line: 2,
                column: 2,
                ..
            }
        ));

        let deep = format!("{}0{}", "[".repeat(257), "]".repeat(257));
        let options = JsonDecodingOptions {
            max_depth: 4096,
            ..JsonDecodingOptions::default()
        };
        assert!(matches!(
            parse_json(&deep, &options),
            Err(DataError::ExcessiveDepth { limit: 256 })
        ));
        let limit_bytes = 16 * 1024 * 1024;
        let mut huge = String::with_capacity(limit_bytes);
        huge.push_str("{\"devices\":[");
        for index in 0..200_000_u32 {
            let separator = if index == 0 { "" } else { "," };
            let before_entry = huge.len();
            write!(
                huge,
                "{separator}{{\"name\":\"edge-router-{index:06}\",\"management\":\"2001:db8::{index:x}\",\"description\":\"uplink-port-{index:06}-site-paris\"}}"
            )
            .expect("write into the test string");
            if huge.len().saturating_add(2) > limit_bytes {
                huge.truncate(before_entry);
                break;
            }
        }
        huge.push_str("]}");
        huge.extend(std::iter::repeat_n(' ', limit_bytes - huge.len()));
        assert_eq!(huge.len(), limit_bytes);
        let start = std::time::Instant::now();
        let outcome = parse_json(&huge, &JsonDecodingOptions::default());
        println!("realistic 16 MiB JSON parse: {:?}", start.elapsed());
        assert!(outcome.is_ok());
        let too_many_values = format!("[{}0]", "0,".repeat(1_000_000));
        assert!(matches!(
            JsonParser::parse(too_many_values.as_bytes(), 256),
            Err(super::ParseJsonError::TooManyValues)
        ));
        let long = format!(
            "{{\"ordre:root\":{{\"flag\":{}}}}}",
            json_string(&"x".repeat(200))
        );
        let error = decode_json_detailed(
            &schema,
            long.as_bytes(),
            &JsonDecodingContext::Data,
            &JsonDecodingOptions::default(),
        )
        .expect_err("invalid type");
        if let DataError::InvalidValue { value, .. } = error {
            assert!(value.chars().count() <= 101);
        } else {
            panic!("value error expected: {error}");
        }
        let array_leaf = br#"{"ordre:root":{"ok":[]}}"#;
        assert!(matches!(
            decode_json_detailed(
                &schema,
                array_leaf,
                &JsonDecodingContext::Data,
                &JsonDecodingOptions::default()
            ),
            Err(DataError::IncompatibleKind { .. })
        ));
    }

    #[test]
    fn target_applies_defaults_indentation_and_ignores_unknown_metadata() {
        let schema = schema_order();
        let empty = decode_json_detailed(
            &schema,
            br#"{"ordre:root":{}}"#,
            &JsonDecodingContext::Data,
            &JsonDecodingOptions::default(),
        )
        .expect("empty container")
        .0;
        let path = DataPath::parse("/ordre:defaulted").expect("target path");
        let options = JsonEncodingOptions {
            defaults_mode: DefaultMode::ReportAll,
            indentation: Some(2),
            ..JsonEncodingOptions::default()
        };
        let rendered =
            encode_json_target(&empty, &path, &options).expect("target with default value");
        assert!(rendered.starts_with("{\n  \"ordre:defaulted\": \"x\"\n}"));
        let ignore = JsonDecodingOptions {
            unknown_fields: Unknowns::Ignore,
            metadata_default: true,
            ..JsonDecodingOptions::default()
        };
        let (_, ignored) = decode_json_detailed(
            &schema,
            br#"{"ordre:root":{"@unknown":{},"ok":1}}"#,
            &JsonDecodingContext::Data,
            &ignore,
        )
        .expect("unknown metadata ignored");
        assert_eq!(ignored.len(), 1);
        assert!(ignored[0].is_attribute);
    }

    #[test]
    fn union_validates_members_in_order_per_json_form() {
        let schema = schema_order();
        let options = JsonDecodingOptions::default();
        let bool_json = br#"{"ordre:root":{"choice":true}}"#;
        let (tree, _) =
            decode_json_detailed(&schema, bool_json, &JsonDecodingContext::Data, &options)
                .expect("union boolean");
        let bool_path = DataPath::parse("/ordre:root/choice").expect("choice path");
        assert_eq!(
            tree.obtain(&bool_path).and_then(|v| v.value()).cloned(),
            Some(crate::value::DataValue::Boolean(true))
        );

        let string_json = br#"{"ordre:root":{"choice":"abc"}}"#;
        let (tree, _) =
            decode_json_detailed(&schema, string_json, &JsonDecodingContext::Data, &options)
                .expect("valid string member");
        assert_eq!(
            tree.obtain(&bool_path).and_then(|v| v.value()).cloned(),
            Some(crate::value::DataValue::Chain("abc".to_owned()))
        );
        let numeric_union_path =
            DataPath::parse("/ordre:root/numeric-choice").expect("numeric-choice path");
        for (document, expected) in [
            (
                br#"{"ordre:root":{"numeric-choice":42}}"#.as_slice(),
                crate::value::DataValue::Uint8(42),
            ),
            (
                br#"{"ordre:root":{"numeric-choice":"abc"}}"#.as_slice(),
                crate::value::DataValue::Chain("abc".to_owned()),
            ),
        ] {
            let (tree, _) =
                decode_json_detailed(&schema, document, &JsonDecodingContext::Data, &options)
                    .expect("JSON form selects the matching member of the union");
            assert_eq!(
                tree.obtain(&numeric_union_path)
                    .and_then(|node| node.value())
                    .cloned(),
                Some(expected)
            );
        }
        let bad_string = br#"{"ordre:root":{"choice":"A1"}}"#;
        assert!(matches!(
            decode_json_detailed(&schema, bad_string, &JsonDecodingContext::Data, &options),
            Err(DataError::InvalidValue { .. })
        ));

        let decimal = br#"{"ordre:root":{"decimal-choice":"1.25"}}"#;
        let (_, _) = decode_json_detailed(&schema, decimal, &JsonDecodingContext::Data, &options)
            .expect("decimal64 as string");
        let numeric_decimal = br#"{"ordre:root":{"decimal-choice":1.25}}"#;
        assert!(matches!(
            decode_json_detailed(
                &schema,
                numeric_decimal,
                &JsonDecodingContext::Data,
                &options
            ),
            Err(DataError::InvalidValue { .. })
        ));
    }

    #[test]
    fn json_operations_truncated_are_syntax_errors() {
        let schema = schema_order();
        let operation = DataPath::parse("/ordre:op").expect("valid RPC path");
        for body in [
            b"[".as_slice(),
            b"{".as_slice(),
            b"{\"a\":".as_slice(),
            b"[1,".as_slice(),
        ] {
            assert!(matches!(
                decoder_operation_json(
                    &schema,
                    body,
                    &JsonDecodingContext::OperationEntry(operation.clone()),
                    &JsonDecodingOptions::default(),
                ),
                Err(DataError::JsonMalformed { .. })
            ));
        }
    }

    #[test]
    fn operation_json_beyond_size_limit_refused() {
        let schema = schema_order();
        let operation = DataPath::parse("/ordre:op").expect("valid RPC path");
        let options = JsonDecodingOptions {
            max_size: 2,
            ..JsonDecodingOptions::default()
        };
        assert!(matches!(
            decoder_operation_json(
                &schema,
                b"{} ",
                &JsonDecodingContext::OperationEntry(operation),
                &options,
            ),
            Err(DataError::ExcessiveSize { limit: 2 })
        ));
    }

    #[test]
    fn root_leaflist_metadata_union_categories_and_presence_edge_cases() {
        let yang = r#"
        module t-json-audit {
          yang-version 1.1;
          namespace "urn:test:json:audit";
          prefix tja;
          leaf-list racine-ll {
            type uint8;
            default 5;
          }
          container box {
            container p {
              presence "enable";
              leaf x { type string; }
            }
            leaf u64 { type union { type uint8; type uint64; } }
            leaf rev { type union { type string; type uint8; } }
            leaf lr-union { type leafref { path "../rev"; } }
            leaf-list ll-union { type union { type uint8; type string; } }
            leaf def-leaf { type uint8; default 9; }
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
        let schema = Arc::new(compiled);

        // CORE-09: root leaf-list with @module:ll default metadata
        let opt_meta = JsonDecodingOptions {
            metadata_default: true,
            ..JsonDecodingOptions::default()
        };
        let root_ll_json = br#"{"@t-json-audit:racine-ll":[{"ietf-netconf-with-defaults:default":true}],"t-json-audit:racine-ll":[5]}"#;
        let Ok(tree_ll) =
            decoder_json(&schema, root_ll_json, &JsonDecodingContext::Data, &opt_meta)
        else {
            panic!("root leaf-list metadata should decode");
        };
        let Ok(ll_item_path) = DataPath::parse("/t-json-audit:racine-ll[.='5']") else {
            panic!("ll path");
        };
        assert_eq!(
            tree_ll.obtain(&ll_item_path).map(|v| v.is_default()),
            Some(true)
        );

        // CORE-10(a, b, c): union categories, leafref to union, leaf-list of union
        let union_json =
            br#"{"t-json-audit:box":{"u64":"42","rev":42,"lr-union":"42","ll-union":["42"]}}"#;
        let Ok(tree_u) = decoder_json(
            &schema,
            union_json,
            &JsonDecodingContext::Data,
            &JsonDecodingOptions::default(),
        ) else {
            panic!("union categories should decode");
        };
        let Ok(u64_p) = DataPath::parse("/t-json-audit:box/u64") else {
            panic!("p");
        };
        let Ok(rev_p) = DataPath::parse("/t-json-audit:box/rev") else {
            panic!("p");
        };
        let Ok(lru_p) = DataPath::parse("/t-json-audit:box/lr-union") else {
            panic!("p");
        };
        let Ok(llu_p) = DataPath::parse("/t-json-audit:box/ll-union[.='42']") else {
            panic!("p");
        };
        assert_eq!(
            tree_u.obtain(&u64_p).and_then(|v| v.value()).cloned(),
            Some(DataValue::Uint64(42))
        );
        assert_eq!(
            tree_u.obtain(&rev_p).and_then(|v| v.value()).cloned(),
            Some(DataValue::Uint8(42))
        );
        assert_eq!(
            tree_u.obtain(&lru_p).and_then(|v| v.value()).cloned(),
            Some(DataValue::Chain("42".to_owned()))
        );
        assert_eq!(
            tree_u.obtain(&llu_p).and_then(|v| v.value()).cloned(),
            Some(DataValue::Chain("42".to_owned()))
        );

        // CORE-32(a) & (b): presence container with only unknown foreign-module field under Unknowns::Ignore
        let opt_ignore = JsonDecodingOptions {
            unknown_fields: Unknowns::Ignore,
            ..JsonDecodingOptions::default()
        };
        let pres_json = br#"{"t-json-audit:box":{"p":{"unknown-mod:ghost":1}}}"#;
        let Ok((tree_p, ignored)) =
            decode_json_detailed(&schema, pres_json, &JsonDecodingContext::Data, &opt_ignore)
        else {
            panic!("presence container with ignored foreign field must decode");
        };
        let Ok(p_path) = DataPath::parse("/t-json-audit:box/p") else {
            panic!("p");
        };
        assert!(tree_p.obtain(&p_path).is_some());
        assert_eq!(ignored.len(), 1);

        // CORE-32(c): Child context with empty presence container
        let Ok(box_path) = DataPath::parse("/t-json-audit:box") else {
            panic!("box");
        };
        let Ok(tree_child) = decoder_json(
            &schema,
            br#"{"t-json-audit:p":{}}"#,
            &JsonDecodingContext::Child(box_path),
            &JsonDecodingOptions::default(),
        ) else {
            panic!("empty presence container in Child context must decode");
        };
        assert!(tree_child.obtain(&p_path).is_some());

        // CORE-32(d): encode_json_target with DefaultMode::ReportAllBrands emits @module:name
        let mut tree_def = DataTree::new(Arc::clone(&schema));
        let Ok(x_path) = DataPath::parse("/t-json-audit:box/p/x") else {
            panic!("x");
        };
        let Ok(def_path) = DataPath::parse("/t-json-audit:box/def-leaf") else {
            panic!("def");
        };
        assert!(tree_def.define_text(&x_path, "ok").is_ok());
        let Ok(target_json) = encode_json_target(
            &tree_def,
            &def_path,
            &JsonEncodingOptions {
                defaults_mode: DefaultMode::ReportAllBrands,
                ..JsonEncodingOptions::default()
            },
        ) else {
            panic!("encode_json_target must succeed");
        };
        assert!(target_json.contains("\"@t-json-audit:def-leaf\""));
    }
}
