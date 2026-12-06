//! Typed values of YANG leaves (contract of WP102).
//!
//! A [`DataValue`] is always **kept in canonical form** (RFC 7950 §9.1). Derived `Eq`, `Hash` and
//! `Ord` compare variants and their values: the order is numeric within an integer variant
//! and is used to sort "system" lists. A `DataValue` enters a tree only if it conforms to the type
//! of the leaf (invariant I1); every check goes through `NodeSchema::canonize` of M1.
//!
//! # Round trip (I14)
//!
//! For an overlapping union, the variant may change on XML re-reading: `Chain("42")` and
//! `Uint8(42)` remain distinct like `DataValue`. Comparisons in the tree and the diff use
//! the canonical form of the leaf type to treat these variants as equivalent. XML parsing
//! always chooses the first member accepted according to RFC 7950 §9.12 (and JSON follows RFC 7951 §6.10).
//! `decimal64` (same `mantissa` and same `digits`),
//! `identityref` (`module:name`), `instance-identifier` (see the limit below) and `bits` (order
//! of the positions). The canonical form is not necessarily injective for the branches of a
//! union.
//!
//! # Limit: `instance-identifier`
//!
//! `NodeSchema` does not give access to the `YangContext`. `DataValue::from_lexical` can therefore
//! normalize a `instance-identifier` (keys in the order of `key`, canonical values, all
//! keys present) only if the path starts from the **same top-level node** as the leaf; otherwise
//! it keeps the keys as M1 verified them (modules filled in at each step, nothing more).
//! Full normalization is done on writing into a tree, which has the context:
//! `DataTree::define_text` normalizes, and `define_leaf` and `define_default` refuse
//! (`InvalidValue`) a value that is not already normalized. Outside the tree, two
//! equivalent `instance-identifier` pointing to another top-level node may therefore
//! be different for `==`.
//!
//! # Choosing the variant
//!
//! `DataValue::from_lexical` chooses the variant based on `CanonicalValue::kind` (the
//! **effective** type: target of a `leafref`, selected member of a `union`):
//!
//! | `TypeKind` | Variant |
//! |---|---|
//! | `Int8` to `Int64`, `Uint8` to `Uint64` | `Int8` to `Int64`, `Uint8` to `Uint64` |
//! | `Decimal64 { digits }` | `Decimal64 { mantissa, digits }` (mantissa = value × 10^digits) |
//! | `Chain` | `Chain` |
//! | `Boolean` | `Boolean` |
//! | `Enumeration` | `Enumeration(name)` |
//! | `Bits` | `Bits(names sorted by position)` |
//! | `Binary` | `Binary(decoded bytes)` |
//! | `Identityref` | `Identityref(Identity)` |
//! | `Empty` | `Empty` |
//! | `InstanceIdentifier` | `InstanceIdentifier(normalized path)` |
//! | `Leafref`, `Union` | never (replaced by the effective type) |

use nos_yang::context::Identity;
use nos_yang::errors::YangError;
use nos_yang::schema::{CanonicalValue, LeafType, NodeSchema, TypeKind};

use crate::errors::DataError;
use crate::path::{DataPath, Predicate, Step, resolve_from_context};

/// Value of a leaf or of a leaf-list entry, in canonical form.
///
/// `Eq`, `Hash` and `Ord` derived types preserve the variant identity and the natural order of values.
/// Comparisons that depend on the leaf type treat unions specially in the tree.
///
/// ```
/// use nos_data::value::DataValue;
///
/// assert!(DataValue::Uint16(9) < DataValue::Uint16(10));
/// assert!(DataValue::Chain("10".to_owned()) < DataValue::Chain("9".to_owned()));
/// assert!(DataValue::Int8(100) < DataValue::Uint8(1)); // variants: declaration order
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum DataValue {
    /// `int8`.
    Int8(i8),
    /// `int16`.
    Int16(i16),
    /// `int32`.
    Int32(i32),
    /// `int64`.
    Int64(i64),
    /// `uint8`.
    Uint8(u8),
    /// `uint16`.
    Uint16(u16),
    /// `uint32`.
    Uint32(u32),
    /// `uint64`.
    Uint64(u64),
    /// `decimal64`: the value is `mantissa / 10^digits`, with `digits` equal to the
    /// `fraction-digits` of the leaf's type.
    Decimal64 {
        /// Value multiplied by `10^digits`.
        mantissa: i64,
        /// `fraction-digits` (1 to 18).
        digits: u8,
    },
    /// `string`.
    Chain(String),
    /// `boolean`.
    Boolean(bool),
    /// `enumeration`: the name of the value.
    Enumeration(String),
    /// `bits`: the names of the set bits, sorted by increasing position, without duplicates.
    Bits(Vec<String>),
    /// `binary`: the decoded bytes.
    Binary(Vec<u8>),
    /// `identityref`: the identity (defining module and name).
    Identityref(Identity),
    /// `empty`.
    Empty,
    /// `instance-identifier`: path (module names as prefixes), normalized by the tree on
    /// writing.
    InstanceIdentifier(DataPath),
}

pub(crate) fn equal_for_node(node: NodeSchema<'_>, a: &DataValue, b: &DataValue) -> bool {
    if a == b {
        return true;
    }
    if node
        .leaf_type()
        .is_some_and(|t| t.resolved_type().kind() == TypeKind::Union)
    {
        match (
            node.canonize(&a.canonical_form()),
            node.canonize(&b.canonical_form()),
        ) {
            (Ok(a), Ok(b)) => a.text == b.text,
            _ => a == b,
        }
    } else {
        a == b
    }
}

impl DataValue {
    /// Reads `text` (**internal** lexical form of M1: `module:name` for a `identityref`, module names in the `instance-identifier`)
    /// with the leaf type `node`.
    ///
    /// Goes through `NodeSchema::canonize`: no type rule is reimplemented here. For
    /// `InstanceIdentifier`, the canonicalized text is then parsed, and normalized **only if**
    /// the path starts from the same top-level node as the leaf (see the limit in the
    /// module documentation: otherwise, keys and values are kept as M1 verified them, and
    /// the tree normalizes on writing).
    /// Errors: `ValeurInvalide { chemin: schema path of the node without predicate, valeur: text,
    /// raison, etiquette_app: None }` when M1 refused current value (or when the node is neither `Feuille`
    /// nor `LeavesList`); `Schema(..)` for any other M1 error. No panic, including
    /// for a text containing NUL.
    ///
    /// ```no_run
    /// use nos_data::value::DataValue;
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// # let ctx = nos_yang::context::ContextBuilder::new().compile()?;
    /// let mtu = ctx.node("/ex-reseau:reseau/interface/mtu")?;
    /// assert_eq!(DataValue::from_lexical(mtu, "+1500")?, DataValue::Uint16(1500));
    /// assert!(DataValue::from_lexical(mtu, "9217").is_err());
    /// # Ok(()) }
    /// ```
    pub fn from_lexical(node: NodeSchema<'_>, text: &str) -> Result<DataValue, DataError> {
        let canonical_form = node
            .canonize(text)
            .map_err(|e| convert_error(node, text, e))?;
        DataValue::from_canonical(node, &canonical_form)
    }

    /// Text canonical form (the same as `CanonicalValue::text` of M1):
    /// integers in decimal without `+` or leading zeros; `Decimal64` with at least one digit before and
    /// after the decimal point and without superfluous trailing zeros (`mantissa` 700, `digits` 2 gives `7.0`;
    /// 150 gives `1.5`); `Chain` and `Enumeration` unchanged; `Boolean` `true` / `false`;
    /// `Bits` names separated by a space; `Binary` standard base64 with padding, no spaces;
    /// `Identityref` `module:name`; `Empty` empty string; `InstanceIdentifier` the text form of
    /// `DataPath` (`Display`).
    ///
    /// ```no_run
    /// use nos_data::value::DataValue;
    ///
    /// assert_eq!(DataValue::Decimal64 { mantissa: 700, digits: 2 }.canonical_form(), "7.0");
    /// assert_eq!(DataValue::Bits(vec!["a".to_owned(), "b".to_owned()]).canonical_form(), "a b");
    /// ```
    pub fn canonical_form(&self) -> String {
        match self {
            DataValue::Int8(v) => v.to_string(),
            DataValue::Int16(v) => v.to_string(),
            DataValue::Int32(v) => v.to_string(),
            DataValue::Int64(v) => v.to_string(),
            DataValue::Uint8(v) => v.to_string(),
            DataValue::Uint16(v) => v.to_string(),
            DataValue::Uint32(v) => v.to_string(),
            DataValue::Uint64(v) => v.to_string(),
            DataValue::Decimal64 { mantissa, digits } => format_decimal(*mantissa, *digits),
            DataValue::Chain(s) | DataValue::Enumeration(s) => s.clone(),
            DataValue::Boolean(b) => b.to_string(),
            DataValue::Bits(names) => names.join(" "),
            DataValue::Binary(bytes) => encoder_base64(bytes),
            DataValue::Identityref(identity) => identity.to_string(),
            DataValue::Empty => String::new(),
            DataValue::InstanceIdentifier(path) => path.to_string(),
        }
    }

    /// Kind of type that this value represents (`Decimal64` keeps its `digits`).
    ///
    /// ```no_run
    /// use nos_data::value::DataValue;
    /// use nos_yang::schema::TypeKind;
    ///
    /// assert_eq!(DataValue::Uint16(1).kind(), TypeKind::Uint16);
    /// ```
    pub fn kind(&self) -> TypeKind {
        match self {
            DataValue::Int8(_) => TypeKind::Int8,
            DataValue::Int16(_) => TypeKind::Int16,
            DataValue::Int32(_) => TypeKind::Int32,
            DataValue::Int64(_) => TypeKind::Int64,
            DataValue::Uint8(_) => TypeKind::Uint8,
            DataValue::Uint16(_) => TypeKind::Uint16,
            DataValue::Uint32(_) => TypeKind::Uint32,
            DataValue::Uint64(_) => TypeKind::Uint64,
            DataValue::Decimal64 { digits, .. } => TypeKind::Decimal64 { digits: *digits },
            DataValue::Chain(_) => TypeKind::Chain,
            DataValue::Boolean(_) => TypeKind::Boolean,
            DataValue::Enumeration(_) => TypeKind::Enumeration,
            DataValue::Bits(_) => TypeKind::Bits,
            DataValue::Binary(_) => TypeKind::Binary,
            DataValue::Identityref(_) => TypeKind::Identityref,
            DataValue::Empty => TypeKind::Empty,
            DataValue::InstanceIdentifier(_) => TypeKind::InstanceIdentifier,
        }
    }

    /// Checks that the value is valid for the leaf `node` **and** in its canonical form:
    /// `node.canonize(&self.canonical_form())` must succeed, return the same text and the same variant,
    /// except for a union `Chain` previously chosen from JSON: RFC 7951 chooses the
    /// branch according to the JSON form, whereas `from_lexical` keeps the order of RFC 7950 §9.12.
    ///
    /// Errors: `InvalidValue` (type, range, length, pattern... ; variant that does not match the
    /// effective type of the canonicalized value; `InstanceIdentifier` whose key value mixes
    /// `'` and `"`, a refusal specific to `nos-data` because it cannot be represented in XML).
    ///
    /// ```no_run
    /// use nos_data::value::DataValue;
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// # let ctx = nos_yang::context::ContextBuilder::new().compile()?;
    /// let mtu = ctx.node("/ex-reseau:reseau/interface/mtu")?;
    /// assert!(DataValue::Uint16(1500).conforms_to(mtu).is_ok());
    /// assert!(DataValue::Chain("x".to_owned()).conforms_to(mtu).is_err());
    /// # Ok(()) }
    /// ```
    pub fn conforms_to(&self, node: NodeSchema<'_>) -> Result<(), DataError> {
        let text = self.canonical_form();
        if let DataValue::InstanceIdentifier(path) = self
            && path_mixes_quotes(path)
        {
            return Err(invalid(
                node,
                &text,
                "instance-identifier predicate mixes apostrophe and quote",
            ));
        }
        let in_union = node
            .leaf_type()
            .is_some_and(|leaf_type| leaf_type.resolved_type().kind() == TypeKind::Union);
        if in_union {
            let Some(category) = json_category_of_kind(self.kind()) else {
                return Err(invalid(node, &text, "invalid value kind"));
            };
            let reread_entry = parse_union_by_json_category(node, category, &text)?;
            let reread_text = reread_entry.canonical_form();
            if reread_text != text {
                return Err(invalid(
                    node,
                    &text,
                    format!("the value is not in canonical form ('{reread_text}')"),
                ));
            }
            if reread_entry != *self {
                let reason = if self.kind() == TypeKind::InstanceIdentifier
                    && reread_entry.kind() == TypeKind::InstanceIdentifier
                {
                    format!("instance-identifier not normalized (expected form: {reread_text})")
                } else {
                    format!(
                        "the variant {:?} is not that of the effective type of the leaf ({:?})",
                        self.kind(),
                        reread_entry.kind()
                    )
                };
                return Err(invalid(node, &text, reason));
            }
            return Ok(());
        }
        let canonical_form = node
            .canonize(&text)
            .map_err(|e| convert_error(node, &text, e))?;
        if canonical_form.text != text {
            return Err(invalid(
                node,
                &text,
                format!(
                    "the value is not in canonical form ('{}')",
                    canonical_form.text
                ),
            ));
        }
        let reread_entry = DataValue::from_canonical(node, &canonical_form)?;
        if reread_entry != *self {
            let reason = if self.kind() == TypeKind::InstanceIdentifier
                && reread_entry.kind() == TypeKind::InstanceIdentifier
            {
                format!(
                    "instance-identifier not normalized (expected form: {})",
                    reread_entry.canonical_form()
                )
            } else {
                format!(
                    "the variant {:?} is not that of the effective type of the leaf ({:?})",
                    self.kind(),
                    reread_entry.kind()
                )
            };
            return Err(invalid(node, &text, reason));
        }
        Ok(())
    }

    /// Builds the value from the result of `NodeSchema::canonize`: the variant follows
    /// `CanonicalValue::kind`, the content is read from `CanonicalValue::text`.
    pub(crate) fn from_canonical(
        node: NodeSchema<'_>,
        canonical_form: &CanonicalValue,
    ) -> Result<DataValue, DataError> {
        let t = canonical_form.text.as_str();
        let unexpected = || invalid(node, t, "unexpected canonical form");
        match canonical_form.kind {
            TypeKind::Int8 => t.parse().map(DataValue::Int8).map_err(|_| unexpected()),
            TypeKind::Int16 => t.parse().map(DataValue::Int16).map_err(|_| unexpected()),
            TypeKind::Int32 => t.parse().map(DataValue::Int32).map_err(|_| unexpected()),
            TypeKind::Int64 => t.parse().map(DataValue::Int64).map_err(|_| unexpected()),
            TypeKind::Uint8 => t.parse().map(DataValue::Uint8).map_err(|_| unexpected()),
            TypeKind::Uint16 => t.parse().map(DataValue::Uint16).map_err(|_| unexpected()),
            TypeKind::Uint32 => t.parse().map(DataValue::Uint32).map_err(|_| unexpected()),
            TypeKind::Uint64 => t.parse().map(DataValue::Uint64).map_err(|_| unexpected()),
            TypeKind::Decimal64 { digits } => read_decimal(t, digits)
                .map(|mantissa| DataValue::Decimal64 { mantissa, digits })
                .ok_or_else(unexpected),
            TypeKind::Chain => Ok(DataValue::Chain(t.to_owned())),
            TypeKind::Boolean => match t {
                "true" => Ok(DataValue::Boolean(true)),
                "false" => Ok(DataValue::Boolean(false)),
                _ => Err(unexpected()),
            },
            TypeKind::Enumeration => Ok(DataValue::Enumeration(t.to_owned())),
            TypeKind::Bits => Ok(DataValue::Bits(
                t.split(' ')
                    .filter(|name| !name.is_empty())
                    .map(str::to_owned)
                    .collect(),
            )),
            TypeKind::Binary => decoder_base64(t)
                .map(DataValue::Binary)
                .ok_or_else(unexpected),
            TypeKind::Identityref => t
                .split_once(':')
                .map(|(module, name)| DataValue::Identityref(Identity::new_value(module, name)))
                .ok_or_else(unexpected),
            TypeKind::Empty if t.is_empty() => Ok(DataValue::Empty),
            TypeKind::InstanceIdentifier => read_instance(node, t),
            TypeKind::Empty | TypeKind::Leafref | TypeKind::Union => Err(unexpected()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum JsonScalarCategory {
    Bool,
    Empty,
    NumberInt,
    String,
}

pub(crate) fn json_category_of_kind(kind: TypeKind) -> Option<JsonScalarCategory> {
    match kind {
        TypeKind::Boolean => Some(JsonScalarCategory::Bool),
        TypeKind::Empty => Some(JsonScalarCategory::Empty),
        TypeKind::Int8
        | TypeKind::Int16
        | TypeKind::Int32
        | TypeKind::Uint8
        | TypeKind::Uint16
        | TypeKind::Uint32 => Some(JsonScalarCategory::NumberInt),
        TypeKind::Int64
        | TypeKind::Uint64
        | TypeKind::Decimal64 { .. }
        | TypeKind::Chain
        | TypeKind::Enumeration
        | TypeKind::Bits
        | TypeKind::Binary
        | TypeKind::Identityref
        | TypeKind::InstanceIdentifier => Some(JsonScalarCategory::String),
        TypeKind::Leafref | TypeKind::Union => None,
    }
}

fn collect_union_members<'c>(leaf_type: LeafType<'c>, out: &mut Vec<LeafType<'c>>) {
    let resolved = leaf_type.resolved_type();
    if resolved.kind() == TypeKind::Union {
        for member in resolved.union_members() {
            collect_union_members(member, out);
        }
    } else {
        out.push(resolved);
    }
}

/// Evaluates RFC 7951 §6.10 union member selection within a single JSON scalar category
/// (flattening nested unions and resolving `leafref` targets in declaration order).
pub(crate) fn parse_union_by_json_category(
    node: NodeSchema<'_>,
    category: JsonScalarCategory,
    text: &str,
) -> Result<DataValue, DataError> {
    node.verify_value_text(text)
        .map_err(|e| convert_error(node, text, e))?;
    let Some(leaf_type) = node.leaf_type().map(|t| t.resolved_type()) else {
        return Err(invalid(
            node,
            text,
            "the node is neither a leaf nor a leaf-list",
        ));
    };
    let mut members = Vec::new();
    collect_union_members(leaf_type, &mut members);
    for member in members {
        if json_category_of_kind(member.kind()) != Some(category) {
            continue;
        }
        if let Ok(canonical) = member.canonize_for_node(node, text)
            && let Ok(val) = DataValue::from_canonical(node, &canonical)
        {
            return Ok(val);
        }
    }
    Err(invalid(
        node,
        text,
        "no member of the union accepts this JSON form",
    ))
}

/// Schema path of a node, in the form of `DataPath` without predicate (the `path` of the
/// `InvalidValue` errors of `from_lexical`).
pub(crate) fn node_path(node: NodeSchema<'_>) -> DataPath {
    let mut steps = Vec::new();
    let mut current = if node.kind().is_data_node() {
        Some(node)
    } else {
        node.parent_data()
    };
    while let Some(n) = current {
        steps.push(Step::simple(Some(n.module()), n.name()));
        current = n.parent_data();
    }
    steps.reverse();
    DataPath::from_steps(steps)
}

/// `InvalidValue` error of a leaf of the schema (without `label_app`, see the contract).
pub(crate) fn invalid(node: NodeSchema<'_>, text: &str, reason: impl Into<String>) -> DataError {
    DataError::InvalidValue {
        path: node_path(node),
        value: text.to_owned(),
        reason: reason.into(),
        label_app: None,
    }
}

/// Converts an M1 error: `InvalidValue` becomes that of `nos-data`, the rest is wrapped.
fn convert_error(node: NodeSchema<'_>, text: &str, error: YangError) -> DataError {
    match error {
        YangError::InvalidValue { reason, .. } => invalid(node, text, reason),
        other => DataError::Schema(other),
    }
}

/// Reads a mantissa in the canonical form `[-]integer.decimals` of a `decimal64`.
fn read_decimal(text: &str, digits: u8) -> Option<i64> {
    let (negative, remains) = match text.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, text),
    };
    let (integer, fraction) = remains.split_once('.')?;
    let digits = usize::from(digits);
    let are_digits = |s: &str| s.bytes().all(|c| c.is_ascii_digit());
    if integer.is_empty()
        || fraction.is_empty()
        || fraction.len() > digits
        || !are_digits(integer)
        || !are_digits(fraction)
    {
        return None;
    }
    let mut everything = String::with_capacity(integer.len() + digits);
    everything.push_str(integer);
    everything.push_str(fraction);
    everything.extend(std::iter::repeat_n('0', digits - fraction.len()));
    let absolute_value: i128 = everything.parse().ok()?;
    i64::try_from(if negative {
        -absolute_value
    } else {
        absolute_value
    })
    .ok()
}

/// Canonical form of a `decimal64`: at least one digit on each side of the decimal point, no
/// superfluous trailing zero.
fn format_decimal(mantissa: i64, digits: u8) -> String {
    let signed = if mantissa < 0 { "-" } else { "" };
    let mut absolute_value = mantissa.unsigned_abs().to_string();
    let c = usize::from(digits);
    if absolute_value.len() <= c {
        absolute_value.insert_str(0, &"0".repeat(c + 1 - absolute_value.len()));
    }
    let (integer, fraction) = absolute_value.split_at(absolute_value.len() - c);
    let fraction = fraction.trim_end_matches('0');
    let fraction = if fraction.is_empty() { "0" } else { fraction };
    format!("{signed}{integer}.{fraction}")
}

const ALPHABET_BASE64: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard base64 (RFC 4648 §4) with padding.
fn encoder_base64(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for block in bytes.chunks(3) {
        let mut v: u32 = 0;
        for (i, byte) in block.iter().enumerate() {
            v |= u32::from(*byte) << (16 - 8 * i);
        }
        for k in 0..4 {
            if k <= block.len() {
                let rank = usize::try_from((v >> (18 - 6 * k)) & 0x3f).unwrap_or(0);
                output.push(char::from(
                    ALPHABET_BASE64.get(rank).copied().unwrap_or(b'='),
                ));
            } else {
                output.push('=');
            }
        }
    }
    output
}

fn value_base64(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Decodes standard base64 with padding (the canonical form of M1: no spaces).
fn decoder_base64(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return None;
    }
    let block_count = bytes.len() / 4;
    let mut output = Vec::with_capacity(block_count * 3);
    for (i, block) in bytes.chunks(4).enumerate() {
        let filling = block.iter().rev().take_while(|&&c| c == b'=').count();
        if filling > 2 || (filling > 0 && i + 1 != block_count) {
            return None;
        }
        let useful = 4 - filling;
        let mut v: u32 = 0;
        for (k, &c) in block.iter().take(useful).enumerate() {
            v |= u32::from(value_base64(c)?) << (18 - 6 * k);
        }
        for j in 0..useful - 1 {
            output.push(u8::try_from((v >> (16 - 8 * j)) & 0xff).ok()?);
        }
    }
    Some(output)
}

fn path_mixes_quotes(path: &DataPath) -> bool {
    let literal_mixes = |s: &str| s.contains('\'') && s.contains('"');
    path.steps().iter().any(|step| match &step.predicate {
        Predicate::NoneValue => false,
        Predicate::DataValue(v) => literal_mixes(v),
        Predicate::Keys(keys) => keys.iter().any(|(_, v)| literal_mixes(v)),
    })
}

/// Reads an `instance-identifier` canonicalized by M1: parsing then full schema normalization.
fn read_instance(node: NodeSchema<'_>, text: &str) -> Result<DataValue, DataError> {
    let denial = |reason: String| invalid(node, text, reason);
    let path = DataPath::parse(text).map_err(|e| denial(e.to_string()))?;
    if path_mixes_quotes(&path) {
        return Err(denial(
            "instance-identifier predicate mixes apostrophe and quote".to_owned(),
        ));
    }
    let normalized = normalize_instance(node, path).map_err(|e| denial(e.to_string()))?;
    Ok(DataValue::InstanceIdentifier(normalized))
}

/// Normalizes the path of an `instance-identifier` (modules at each step, keys in the order of `key`,
/// canonical values) across all top-level nodes of the `YangContext`.
fn normalize_instance(node: NodeSchema<'_>, path: DataPath) -> Result<DataPath, DataError> {
    let step = resolve_from_context(path.steps(), node.context())?;
    Ok(DataPath::from_steps(
        step.into_iter().map(|p| p.step).collect(),
    ))
}

/// Schema shared by the unit tests of the three files (invented module).
#[cfg(test)]
pub(crate) mod attempts {
    use std::sync::{Arc, OnceLock};

    use nos_yang::context::{ContextBuilder, FormatSource, YangContext};

    pub(crate) const MODULE: &str = r#"
module t-unite {
  yang-version 1.1; namespace "urn:nos:test:unite"; prefix tu;
  identity base-id; identity enfant-id { base base-id; }
  container racine {
    leaf nom-hote { type string; }
    leaf actif { type boolean; default true; }
    list interface {
      key nom;
      leaf nom { type string; }
      leaf mtu { type uint16 { range "68..9216"; } default 1500; }
      leaf description { type string; }
      leaf poids { type decimal64 { fraction-digits 2; } }
    leaf union-nombre { type union { type uint8; type string; } }
    leaf union-sans-chaine { type union { type uint8; type boolean; } }
      leaf-list groupes { type string; ordered-by user; }
      leaf-list etiquettes { type string; default "e1"; default "e2"; }
      container surveillance { presence "x"; leaf seuil { type uint8; } }
      container compteurs { config false; leaf entrees { type uint64; } }
      choice mode { default acces;
        case acces { leaf vlan { type uint16; default 1; } }
        case tronc { leaf-list vlans { type uint16; } leaf ids { type uint8; } } }
    }
    list voisin { key "adresse vrf"; leaf vrf { type string; } leaf adresse { type uint32; } leaf poids { type uint8; } }
    list regle { key seq; ordered-by user; leaf seq { type uint32; } leaf action { type enumeration { enum accepter; enum refuser; } } }
    list stats { config false; leaf n { type uint8; } }
    anydata donnees;
    leaf ref { type instance-identifier; }
    leaf-list libres { type uint16; }
  }
  container autre {
    leaf cible { type instance-identifier; }
    leaf-list chaines { type string; ordered-by user; }
    list ordonnee { key id; ordered-by user; leaf id { type uint32; } leaf v { type string; } }
    list union_systeme { key cle; leaf cle { type union { type uint8; type string; } } }
    list union_utilisateur { key cle; ordered-by user; leaf cle { type union { type uint8; type string; } } }
    leaf vide { type empty; }
    list paire { key "a b"; leaf a { type uint8; } leaf b { type uint8; } }
    leaf texte { type string; }
  }
  rpc action-x { input { leaf a { type string; } } }
  choice haut { case c1 { leaf h1 { type string; } } case c2 { leaf h2 { type string; } } }
}
"#;

    pub(crate) fn context() -> Arc<YangContext> {
        static C: OnceLock<Arc<YangContext>> = OnceLock::new();
        Arc::clone(C.get_or_init(|| {
            let b = ContextBuilder::new()
                .add_module_text(MODULE, FormatSource::Yang)
                .expect("test module");
            Arc::new(b.compile().expect("test schema"))
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::attempts::context;
    use super::*;
    use crate::path::Predicate;

    fn node(path: &str) -> NodeSchema<'static> {
        // The test context lives for the whole process.
        static C: std::sync::OnceLock<&'static nos_yang::context::YangContext> =
            std::sync::OnceLock::new();
        let ctx = C.get_or_init(|| {
            let shared: &'static std::sync::Arc<nos_yang::context::YangContext> =
                Box::leak(Box::new(context()));
            shared
        });
        ctx.node(path).expect("test node")
    }

    fn bad_text(kind: TypeKind, text: &str) -> bool {
        let n = node("/t-unite:racine/interface/mtu");
        let canonical = CanonicalValue {
            text: text.to_owned(),
            kind,
            union_member: None,
        };
        matches!(
            DataValue::from_canonical(n, &canonical),
            Err(DataError::InvalidValue { .. })
        )
    }

    // exigence: RFC7950-9.5.1-MUST-1
    #[test]
    fn base64_vectors_rfc4648() {
        let vectors: [(&[u8], &str); 7] = [
            (b"", ""),
            (b"f", "Zg=="),
            (b"fo", "Zm8="),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg=="),
            (b"fooba", "Zm9vYmE="),
            (b"foobar", "Zm9vYmFy"),
        ];
        for (bytes, text) in vectors {
            assert_eq!(encoder_base64(bytes), text);
            assert_eq!(decoder_base64(text), Some(bytes.to_vec()));
        }
        let all: Vec<u8> = (0..=255).collect();
        assert_eq!(decoder_base64(&encoder_base64(&all)), Some(all));
        let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let bytes = decoder_base64(alphabet).expect("full alphabet");
        assert_eq!(encoder_base64(&bytes), alphabet);
    }

    // exigence: RFC7950-9.5.1-MUST-1
    #[test]
    fn base64_denial() {
        for text in [
            "A", "AA", "AAA", "AA=A", "=AAA", "A===", "====", "AA==AAAA", "AA*A", "AAA ", "AA-_",
        ] {
            assert_eq!(decoder_base64(text), None, "{text:?}");
        }
        assert_eq!(decoder_base64("AA=="), Some(vec![0]));
        assert_eq!(decoder_base64("AAA="), Some(vec![0, 0]));
    }

    // exigence: RFC7950-9.3.2-MUST-1
    #[test]
    fn decimal_canonical_form() {
        let case: [(i64, u8, &str); 11] = [
            (0, 2, "0.0"),
            (5, 2, "0.05"),
            (-5, 2, "-0.05"),
            (700, 2, "7.0"),
            (150, 2, "1.5"),
            (-1234, 2, "-12.34"),
            (10, 1, "1.0"),
            (1, 18, "0.000000000000000001"),
            (1_000_000_000_000_000_000, 18, "1.0"),
            (i64::MIN, 18, "-9.223372036854775808"),
            (i64::MAX, 1, "922337203685477580.7"),
        ];
        for (mantissa, digits, expected) in case {
            let v = DataValue::Decimal64 { mantissa, digits };
            assert_eq!(v.canonical_form(), expected);
            assert_eq!(read_decimal(expected, digits), Some(mantissa), "{expected}");
        }
        // Trailing zeros accepted on reading, non-canonical forms refused.
        assert_eq!(read_decimal("1.50", 3), Some(1500));
        assert_eq!(read_decimal("1.5", 2), Some(150));
        for text in [
            "1.", ".5", "1.234", "a.1", "1.a", "-", "1", "", "--1.0", "+1.0",
        ] {
            assert_eq!(read_decimal(text, 2), None, "{text:?}");
        }
        assert_eq!(read_decimal("92233720368547758.08", 2), None);
        assert_eq!(read_decimal("-92233720368547758.08", 2), Some(i64::MIN));
        assert_eq!(read_decimal("-0.05", 2), Some(-5));
    }

    // exigence: RFC7950-9.1-MUST-2
    #[test]
    fn canonical_and_kind_of_each_variant() {
        let path = DataPath::from_steps(vec![
            Step::simple(Some("t-unite"), "racine"),
            Step::new_value(
                Some("t-unite"),
                "interface",
                Predicate::Keys(vec![("nom".to_owned(), "a".to_owned())]),
            ),
        ]);
        let case: Vec<(DataValue, &str, TypeKind)> = vec![
            (DataValue::Int8(-8), "-8", TypeKind::Int8),
            (DataValue::Int16(-16), "-16", TypeKind::Int16),
            (DataValue::Int32(-32), "-32", TypeKind::Int32),
            (
                DataValue::Int64(i64::MIN),
                "-9223372036854775808",
                TypeKind::Int64,
            ),
            (DataValue::Uint8(8), "8", TypeKind::Uint8),
            (DataValue::Uint16(16), "16", TypeKind::Uint16),
            (DataValue::Uint32(32), "32", TypeKind::Uint32),
            (
                DataValue::Uint64(u64::MAX),
                "18446744073709551615",
                TypeKind::Uint64,
            ),
            (
                DataValue::Decimal64 {
                    mantissa: 25,
                    digits: 1,
                },
                "2.5",
                TypeKind::Decimal64 { digits: 1 },
            ),
            (DataValue::Chain("x y".to_owned()), "x y", TypeKind::Chain),
            (DataValue::Boolean(true), "true", TypeKind::Boolean),
            (DataValue::Boolean(false), "false", TypeKind::Boolean),
            (
                DataValue::Enumeration("e".to_owned()),
                "e",
                TypeKind::Enumeration,
            ),
            (
                DataValue::Bits(vec!["a".to_owned(), "b".to_owned()]),
                "a b",
                TypeKind::Bits,
            ),
            (DataValue::Binary(vec![255, 0]), "/wA=", TypeKind::Binary),
            (
                DataValue::Identityref(Identity::new_value("m", "i")),
                "m:i",
                TypeKind::Identityref,
            ),
            (DataValue::Empty, "", TypeKind::Empty),
            (
                DataValue::InstanceIdentifier(path),
                "/t-unite:racine/interface[nom='a']",
                TypeKind::InstanceIdentifier,
            ),
        ];
        for (value, text, kind) in case {
            assert_eq!(value.canonical_form(), text, "{value:?}");
            assert_eq!(value.kind(), kind, "{value:?}");
        }
    }

    // exigence: RFC7950-9.1-MUST-1
    #[test]
    fn from_canonical_refuses_unexpected_forms() {
        assert!(bad_text(TypeKind::Int8, "x"));
        assert!(bad_text(TypeKind::Int8, "128"));
        assert!(bad_text(TypeKind::Uint64, "-1"));
        assert!(bad_text(TypeKind::Decimal64 { digits: 2 }, "1"));
        assert!(bad_text(TypeKind::Boolean, "oui"));
        assert!(bad_text(TypeKind::Binary, "***"));
        assert!(bad_text(TypeKind::Identityref, "nomodule"));
        assert!(bad_text(TypeKind::Empty, "x"));
        assert!(bad_text(TypeKind::Leafref, "x"));
        assert!(bad_text(TypeKind::Union, "x"));
        assert!(bad_text(TypeKind::InstanceIdentifier, "not a path"));
        let n = node("/t-unite:racine/interface/mtu");
        let ok = |kind, text: &str| {
            DataValue::from_canonical(
                n,
                &CanonicalValue {
                    text: text.to_owned(),
                    kind,
                    union_member: None,
                },
            )
        };
        assert_eq!(ok(TypeKind::Int16, "-5"), Ok(DataValue::Int16(-5)));
        assert_eq!(ok(TypeKind::Empty, ""), Ok(DataValue::Empty));
        assert_eq!(
            ok(TypeKind::Boolean, "false"),
            Ok(DataValue::Boolean(false))
        );
        assert_eq!(
            ok(TypeKind::Identityref, "m:i"),
            Ok(DataValue::Identityref(Identity::new_value("m", "i")))
        );
        assert_eq!(ok(TypeKind::Bits, ""), Ok(DataValue::Bits(Vec::new())));
        assert_eq!(
            ok(TypeKind::Bits, "a b"),
            Ok(DataValue::Bits(vec!["a".to_owned(), "b".to_owned()]))
        );
    }

    // exigence: RFC7950-9.13-MUST-1
    #[test]
    fn node_not_leaf() {
        let container = node("/t-unite:racine");
        match DataValue::from_lexical(container, "x") {
            Err(DataError::InvalidValue { path, value, .. }) => {
                assert_eq!(path.to_string(), "/t-unite:racine");
                assert_eq!(value, "x");
            }
            other => panic!("ValeurInvalide expected, got {other:?}"),
        }
        assert!(DataValue::Uint8(1).conforms_to(container).is_err());
        // Path of a node of another top-level module and of a node under a choice.
        assert_eq!(
            node_path(node("/t-unite:racine/interface/mtu")).to_string(),
            "/t-unite:racine/interface/mtu"
        );
        assert_eq!(node_path(node("/t-unite:h1")).to_string(), "/t-unite:h1");
    }

    // exigence: RFC7950-9.13-MUST-1
    #[test]
    fn instance_identifier_normalized_and_refused() {
        let target = node("/t-unite:racine/ref");
        let read = |t: &str| DataValue::from_lexical(target, t);
        // Keys put back in the order of `key`, canonical values.
        let v = read("/t-unite:racine/voisin[vrf='r'][adresse='+7']").expect("valid");
        assert_eq!(
            v.canonical_form(),
            "/t-unite:racine/voisin[adresse='7'][vrf='r']"
        );
        assert_eq!(v.conforms_to(target), Ok(()));
        // Missing key, unknown key name, repeated key: refused.
        for t in [
            "/t-unite:racine/voisin[adresse='7']",
            "/t-unite:racine/voisin[adresse='7'][vrf='r'][x='1']",
            "/t-unite:racine/voisin[adresse='7'][adresse='8'][vrf='r']",
            "/t-unite:racine/voisin[adresse='x'][vrf='r']",
        ] {
            assert!(
                matches!(read(t), Err(DataError::InvalidValue { .. })),
                "{t}"
            );
        }
        // A key value that mixes apostrophe and quote is not representable.
        let mixed = "/t-unite:racine/interface[nom=\"a'b\\\"c\"]";
        assert!(matches!(read(mixed), Err(DataError::InvalidValue { .. })));
        let mix = DataValue::InstanceIdentifier(DataPath::from_steps(vec![
            Step::simple(Some("t-unite"), "racine"),
            Step::new_value(
                Some("t-unite"),
                "interface",
                Predicate::Keys(vec![("nom".to_owned(), "a'b\"c".to_owned())]),
            ),
        ]));
        assert!(matches!(
            mix.conforms_to(target),
            Err(DataError::InvalidValue { .. })
        ));
        // A value with only one kind of quote remains valid and round-trips.
        let simple = read("/t-unite:racine/interface[nom=\"a'b\"]").expect("valid");
        assert_eq!(
            simple.canonical_form(),
            "/t-unite:racine/interface[nom=\"a'b\"]"
        );
        assert_eq!(
            DataValue::from_lexical(target, &simple.canonical_form()),
            Ok(simple)
        );
        // Mix in a leaf-list.
        assert!(read("/t-unite:racine/interface[nom='a']/groupes[.=\"x'y\\\"z\"]").is_err());
        // Path that starts from another top-level node: kept as M1 verified it, with the
        // modules filled in.
        let other = read("/t-unite:autre/ordonnee[id='3']/v").expect("valid");
        assert_eq!(other.canonical_form(), "/t-unite:autre/ordonnee[id='3']/v");
        let from_other = node("/t-unite:autre/cible");
        let v =
            DataValue::from_lexical(from_other, "/t-unite:racine/regle[seq='1']").expect("valid");
        assert_eq!(v.canonical_form(), "/t-unite:racine/regle[seq='1']");
        // conforms_to refuses a non-normalized path.
        let not_normalized = DataValue::InstanceIdentifier(DataPath::from_steps(vec![
            Step::simple(Some("t-unite"), "racine"),
            Step::new_value(
                Some("t-unite"),
                "voisin",
                Predicate::Keys(vec![
                    ("vrf".to_owned(), "r".to_owned()),
                    ("adresse".to_owned(), "7".to_owned()),
                ]),
            ),
        ]));
        assert!(not_normalized.conforms_to(target).is_err());
    }

    // exigence: RFC7950-9.1-MUST-1
    #[test]
    fn conforms_to_rejects_non_canonical_form() {
        let desc = node("/t-unite:racine/interface/poids");
        assert!(matches!(
            DataValue::Decimal64 {
                mantissa: 150,
                digits: 3
            }
            .conforms_to(desc),
            Err(DataError::InvalidValue { .. })
        ));
        let mtu = node("/t-unite:racine/interface/mtu");
        match DataValue::Uint16(9217).conforms_to(mtu) {
            Err(DataError::InvalidValue {
                path,
                value,
                label_app,
                ..
            }) => {
                assert_eq!(path.to_string(), "/t-unite:racine/interface/mtu");
                assert_eq!(value, "9217");
                assert_eq!(label_app, None);
            }
            other => panic!("ValeurInvalide expected, got {other:?}"),
        }
        match DataValue::Uint32(1500).conforms_to(mtu) {
            Err(DataError::InvalidValue { reason, .. }) => {
                assert!(
                    reason.contains("Uint32") && reason.contains("Uint16"),
                    "{reason}"
                );
            }
            other => panic!("ValeurInvalide expected, got {other:?}"),
        }
    }

    // exigence: RFC7951-6.10-MUST-1
    #[test]
    fn union_json_preserves_string_branch_without_changing_xml_order() {
        let union = node("/t-unite:racine/interface/union-nombre");
        let chain = DataValue::Chain("42".to_owned());
        assert_eq!(chain.conforms_to(union), Ok(()));
        assert_eq!(chain, DataValue::Chain("42".to_owned()));
        assert_eq!(DataValue::Uint8(42).conforms_to(union), Ok(()));
        assert_eq!(
            DataValue::from_lexical(union, "42"),
            Ok(DataValue::Uint8(42))
        );
        let text = DataValue::Chain("abc".to_owned());
        assert_eq!(text.conforms_to(union), Ok(()));
        assert_eq!(text, DataValue::Chain("abc".to_owned()));

        let without_chain = node("/t-unite:racine/interface/union-sans-chaine");
        assert!(
            DataValue::Chain("42".to_owned())
                .conforms_to(without_chain)
                .is_err()
        );
    }

    #[test]
    fn branches_union_of_same_text_remain_distinct_outside_typed_comparison() {
        let chain = DataValue::Chain("42".to_owned());
        let count = DataValue::Uint8(42);

        assert_ne!(chain, count);
        assert!(DataValue::Uint8(9) < DataValue::Uint8(10));
    }

    #[test]
    fn cross_root_instance_identifier_is_normalized_and_leafref_union_conforms() {
        let from_other = node("/t-unite:autre/cible");
        let Ok(v) =
            DataValue::from_lexical(from_other, "/t-unite:racine/voisin[vrf='r'][adresse='+7']")
        else {
            panic!("cross-root instance-identifier must succeed");
        };
        assert_eq!(
            v.canonical_form(),
            "/t-unite:racine/voisin[adresse='7'][vrf='r']"
        );
        assert_eq!(v.conforms_to(from_other), Ok(()));

        let yang = r#"
        module t-val-union {
          yang-version 1.1;
          namespace "urn:test:val:union";
          prefix tvu;
          container c {
            leaf u64 { type union { type uint8; type uint64; } }
            leaf rev { type union { type string; type uint8; } }
            leaf lr { type leafref { path "../rev"; } }
          }
        }
        "#;
        let Ok(builder) = nos_yang::context::ContextBuilder::new()
            .add_module_text(yang, nos_yang::context::FormatSource::Yang)
        else {
            panic!("module parse failed");
        };
        let Ok(ctx) = builder.compile() else {
            panic!("schema compile failed");
        };
        let Ok(u64_node) = ctx.node("/t-val-union:c/u64") else {
            panic!("u64 node");
        };
        let Ok(rev_node) = ctx.node("/t-val-union:c/rev") else {
            panic!("rev node");
        };
        let Ok(lr_node) = ctx.node("/t-val-union:c/lr") else {
            panic!("lr node");
        };
        assert_eq!(DataValue::Uint64(42).conforms_to(u64_node), Ok(()));
        assert_eq!(DataValue::Uint8(42).conforms_to(u64_node), Ok(()));
        assert_eq!(DataValue::Uint8(42).conforms_to(rev_node), Ok(()));
        assert_eq!(
            DataValue::Chain("42".to_owned()).conforms_to(rev_node),
            Ok(())
        );
        assert_eq!(DataValue::Uint8(42).conforms_to(lr_node), Ok(()));
        assert_eq!(
            DataValue::Chain("42".to_owned()).conforms_to(lr_node),
            Ok(())
        );
    }
}
