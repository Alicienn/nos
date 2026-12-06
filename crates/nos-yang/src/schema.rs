//! YANG schema tree exposed without libyang types (WP101 contract).
//!
//! A [`NodeSchema`] is a **borrowed handle** (`Copy`) to a [`crate::context::YangContext`]; its
//! storable identity is [`SchemaNodeId`]. The schema is copied once and
//! for all when the context is compiled into a Rust data
//! arena (no libyang pointer comes out of it).
//!
//! # Child order (deterministic)
//!
//! `children()` and `children_data()` return, in this order:
//! 1. the nodes defined by the parent's **main module**: text order,
//!    `uses` expanded in place (the module of a node coming from a `grouping` is
//!    the one that makes the `uses`, not the one that defines the `grouping`);
//! 2. then those defined by its **submodules**, in the
//!    order of the module's `include`, each in its text order;
//! 3. then those added by a `augment` **of the same module**
//!    (main module then submodules, in text order);
//! 4. then those added by a `augment` of **another module**, grouped by module
//!    name (ascending), and in the previous order within a module.
//!
//! Within each group, the `Action` then the nested `Notification` come **after** the
//! data nodes. This order never depends on the module load order or on
//! the process (WP110 guarantees it, re-sorting libyang's children if
//! needed). It is also the order that defines the rank of the [`SchemaNodeId`].
//!
//! # "Data" nodes
//!
//! All kinds are data nodes **except** [`NodeKind::Choice`] and [`NodeKind::Case`], which are
//! transparent in paths, in `parent_data`, `children_data` and `child`. Shorthand cases (`choice` of
//! which one case is a simple node) are represented by an implicit `Case`
//! node carrying the name of the node it contains (RFC 7950 §7.9.2).
//!
//! # Paths
//!
//! `schema_path()` follows the format of [`YangContext::node`](crate::context::YangContext::node).
//! The round trip `ctx.node(&n.schema_path())` returns a node with the same `id()` for **every node
//! except `Choice` and `Case`**; for these two kinds, `schema_path()` returns the path of
//! their nearest data ancestor (see the method).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::hash::{Hash, Hasher};

use crate::context::{Identity, SchemaNodeId, YangContext};
use crate::errors::YangError;
use crate::extensions::{DefinitionExtension, UsageExtension};

/// Kind of a schema node.
///
/// ```
/// use nos_yang::schema::NodeKind;
/// assert!(NodeKind::Leaf.is_data_node());
/// assert!(!NodeKind::Choice.is_data_node());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NodeKind {
    /// `container`. `presence` is `true` if the statement `presence` exists.
    Container {
        /// Container with presence (RFC 7950 §7.5.1).
        presence: bool,
    },
    /// `leaf`.
    Leaf,
    /// `leaf-list`.
    LeavesList,
    /// `list`.
    List,
    /// `choice`.
    Choice,
    /// `case` (explicit or shorthand).
    Case,
    /// `anydata`.
    Anydata,
    /// `anyxml`.
    Anyxml,
    /// `rpc`.
    Rpc,
    /// `action`.
    Action,
    /// `notification`.
    Notification,
    /// `input` of a `rpc` or of a `action` (name `input`).
    Entry,
    /// `output` of a `rpc` or of a `action` (name `output`).
    Output,
}

impl NodeKind {
    /// `false` for `Choice` and `Case`, `true` for all other kinds.
    ///
    /// ```
    /// use nos_yang::schema::NodeKind;
    /// assert!(NodeKind::Rpc.is_data_node());
    /// assert!(!NodeKind::Case.is_data_node());
    /// ```
    pub fn is_data_node(&self) -> bool {
        !matches!(self, NodeKind::Choice | NodeKind::Case)
    }
}

/// **Effective** base type of a leaf (after resolution of the `typedef`).
///
/// ```
/// use nos_yang::schema::TypeKind;
/// assert_eq!(TypeKind::Decimal64 { digits: 2 }, TypeKind::Decimal64 { digits: 2 });
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TypeKind {
    /// `int8`.
    Int8,
    /// `int16`.
    Int16,
    /// `int32`.
    Int32,
    /// `int64`.
    Int64,
    /// `uint8`.
    Uint8,
    /// `uint16`.
    Uint16,
    /// `uint32`.
    Uint32,
    /// `uint64`.
    Uint64,
    /// `decimal64` with its `fraction-digits`.
    Decimal64 {
        /// Number of digits after the decimal point (1 to 18).
        digits: u8,
    },
    /// `string`.
    Chain,
    /// `boolean`.
    Boolean,
    /// `enumeration`.
    Enumeration,
    /// `bits`.
    Bits,
    /// `binary`.
    Binary,
    /// `leafref`.
    Leafref,
    /// `identityref`.
    Identityref,
    /// `empty`.
    Empty,
    /// `union`.
    Union,
    /// `instance-identifier`.
    InstanceIdentifier,
}

/// Bound of a range or a length.
///
/// - Integer types, lengths of `string` and of `binary`: always `Integer`. The
///   keywords `min` and `max` are replaced by the real bounds of the
///   type (`int8`: -128 and 127; length `max`: 18446744073709551615).
/// - `decimal64`: always `Decimal`, with `digits` equal to the `fraction-digits` of the type; the
///   value is `mantissa / 10^digits` (`0..10000` with 2 digits: mantissas 0 and 1000000).
///
/// ```
/// use nos_yang::schema::Bound;
/// assert_eq!(Bound::Integer(68), Bound::Integer(68));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Bound {
    /// Signed 128-bit integer (covers `uint64`).
    Integer(i128),
    /// Fixed-point decimal.
    Decimal {
        /// Value multiplied by `10^digits`.
        mantissa: i64,
        /// Number of digits after the decimal point.
        digits: u8,
    },
}

/// Closed interval `min..max` (bounds included).
///
/// ```
/// use nos_yang::schema::{Bound, Range};
/// assert_eq!(Range::integers(68, 9216), Range { min: Bound::Integer(68), max: Bound::Integer(9216) });
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Range {
    /// Lower bound.
    pub min: Bound,
    /// Upper bound.
    pub max: Bound,
}

impl Range {
    /// Integer range.
    ///
    /// ```
    /// use nos_yang::schema::Range;
    /// let p = Range::integers(1, 64);
    /// assert_ne!(p, Range::integers(1, 65));
    /// ```
    pub fn integers(min: i128, max: i128) -> Range {
        Range {
            min: Bound::Integer(min),
            max: Bound::Integer(max),
        }
    }
}

/// A `pattern` statement.
///
/// ```
/// use nos_yang::schema::Pattern;
/// let m = Pattern { expression: "[a-z]+".to_owned(), inverse: false };
/// assert!(!m.inverse);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Pattern {
    /// XSD regular expression, **as written** in the model. It is
    /// implicitly anchored at the start and end (RFC 7950 §9.4.5).
    pub expression: String,
    /// `true` for `modify invert-match`.
    pub inverse: bool,
}

/// Value checked and put in canonical form (RFC 7950 §9.1).
///
/// ```
/// use nos_yang::schema::{TypeKind, CanonicalValue};
/// let v = CanonicalValue { text: "1500".to_owned(), kind: TypeKind::Uint16, union_member: None };
/// assert_eq!(v.text, "1500");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalValue {
    /// Canonical form.
    pub text: String,
    /// Kind of the **effective** type of the value: the member selected for a `union`
    /// (recursively), the target type for a `leafref`. It is therefore never `Union` nor `Leafref`.
    pub kind: TypeKind,
    /// Rank (from 0) of the member of the first-level `union` that
    /// accepted the value; `None` if the leaf's type is not a `union`.
    pub union_member: Option<usize>,
}

/// Handle to a node of the compiled schema. `Copy`, `Send + Sync`.
///
/// Two handles are `==` if and only if they have the same [`SchemaNodeId`].
///
/// ```no_run
/// # fn main() -> Result<(), nos_yang::errors::YangError> {
/// # let ctx = nos_yang::context::ContextBuilder::new().compile()?;
/// let n = ctx.node("/ex-reseau:reseau/interface")?;
/// let copy = n;
/// assert_eq!(n, copy);
/// # Ok(()) }
/// ```
#[derive(Clone, Copy)]
pub struct NodeSchema<'c> {
    ctx: &'c YangContext,
    idx: u32,
}

impl PartialEq for NodeSchema<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.idx == other.idx
    }
}

impl Eq for NodeSchema<'_> {}

impl Hash for NodeSchema<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.idx.hash(state);
    }
}

impl fmt::Debug for NodeSchema<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NoeudSchema")
            .field("id", &self.idx)
            .field("chemin", &self.d().path)
            .finish()
    }
}

impl<'c> NodeSchema<'c> {
    /// Storable identity of the node.
    ///
    /// ```no_run
    /// # fn example(n: nos_yang::schema::NodeSchema<'_>) { let _id = n.id(); }
    /// ```
    pub fn id(&self) -> SchemaNodeId {
        SchemaNodeId::new(self.idx)
    }

    /// Local name of the node (`input` / `output` for `Entry` / `Output`).
    ///
    /// ```no_run
    /// # fn example(n: nos_yang::schema::NodeSchema<'_>) { assert_eq!(n.name(), "mtu"); }
    /// ```
    pub fn name(&self) -> &'c str {
        &self.d().name
    }

    /// Name of the module that **defines** the node: that of the `augment` if applicable; a submodule
    /// counts as its module; for a node coming from a `grouping`, the module that performs the `uses`.
    ///
    /// ```no_run
    /// # fn example(n: nos_yang::schema::NodeSchema<'_>) { assert_eq!(n.module(), "ex-reseau"); }
    /// ```
    pub fn module(&self) -> &'c str {
        &self.d().module
    }

    /// XML namespace of the module of [`NodeSchema::module`].
    ///
    /// ```no_run
    /// # fn example(n: nos_yang::schema::NodeSchema<'_>) { let _ns = n.namespace(); }
    /// ```
    pub fn namespace(&self) -> &'c str {
        &self.d().ns
    }

    /// Kind of the node.
    ///
    /// ```no_run
    /// # fn example(n: nos_yang::schema::NodeSchema<'_>) {
    /// use nos_yang::schema::NodeKind;
    /// assert_eq!(n.kind(), NodeKind::Leaf);
    /// # }
    /// ```
    pub fn kind(&self) -> NodeKind {
        self.d().kind
    }

    /// `true` for a configuration data node (`config true`, default value inherited
    /// from the parent). `false` under `config false`, and always `false` for `Rpc`, `Action`,
    /// `Notification`, `Entry` and `Output`. `Choice` and `Case` inherit from the parent.
    ///
    /// ```no_run
    /// # fn example(n: nos_yang::schema::NodeSchema<'_>) { assert!(n.is_config()); }
    /// ```
    pub fn is_config(&self) -> bool {
        self.d().config
    }

    /// `true` if the node is a key of its list (`key` statement).
    ///
    /// ```no_run
    /// # fn example(n: nos_yang::schema::NodeSchema<'_>) { assert!(n.is_key()); }
    /// ```
    pub fn is_key(&self) -> bool {
        self.d().key
    }

    /// Direct parent in the schema, **without skipping** `Choice` and `Case`. `None`
    /// for a top-level node of a module (data, `rpc` or `notification`). Constant time.
    ///
    /// ```no_run
    /// # fn example(n: nos_yang::schema::NodeSchema<'_>) { let _p = n.parent(); }
    /// ```
    pub fn parent(&self) -> Option<NodeSchema<'c>> {
        self.d().parent.map(|p| self.neighbor(p))
    }

    /// Nearest ancestor that is neither `Choice` nor `Case`.
    ///
    /// ```no_run
    /// # fn example(n: nos_yang::schema::NodeSchema<'_>) { let _p = n.parent_data(); }
    /// ```
    pub fn parent_data(&self) -> Option<NodeSchema<'c>> {
        self.schema()
            .parent_data(self.idx)
            .map(|p| self.neighbor(p))
    }

    /// Direct children in the order described at the head of
    /// the module, `Choice` and `Case` included. A `rpc` or a `action` has as
    /// children `input` then `output` when they exist; a leaf has none.
    ///
    /// ```no_run
    /// # fn example(n: nos_yang::schema::NodeSchema<'_>) {
    /// let names: Vec<&str> = n.children().iter().map(|e| e.name()).collect();
    /// # let _ = names; }
    /// ```
    pub fn children(&self) -> Vec<NodeSchema<'c>> {
        self.d()
            .children
            .iter()
            .map(|&e| self.neighbor(e))
            .collect()
    }

    /// Data children: like [`NodeSchema::children`] but traversing `Choice` and `Case`
    /// (they do not appear; their children do, in schema order).
    ///
    /// ```no_run
    /// # fn example(n: nos_yang::schema::NodeSchema<'_>) { let _e = n.children_data(); }
    /// ```
    pub fn children_data(&self) -> Vec<NodeSchema<'c>> {
        self.schema()
            .children_data(self.idx)
            .into_iter()
            .map(|e| self.neighbor(e))
            .collect()
    }

    /// Data child named `name` (constant time on average: index by name). `module: None` means
    /// "the same module as this node" (rule for unprefixed paths); `Some(m)` requires
    /// module `m`. The `Choice` and `Case` are never rendered (traverse them via [`NodeSchema::children`]).
    ///
    /// ```no_run
    /// # fn example(n: nos_yang::schema::NodeSchema<'_>) {
    /// let _local = n.child(None, "mtu");
    /// let _augmente = n.child(Some("ex-augment"), "cout");
    /// # }
    /// ```
    pub fn child(&self, module: Option<&str>, name: &str) -> Option<NodeSchema<'c>> {
        let module = module.unwrap_or(self.d().module.as_str());
        self.schema()
            .lookup_child(Some(self.idx), module, name)
            .map(|e| self.neighbor(e))
    }

    /// Text of the `description` clause of the node, as
    /// written in the module (`None` if it has none).
    ///
    /// ```no_run
    /// # fn example(n: nos_yang::schema::NodeSchema<'_>) {
    /// let help = n.description().unwrap_or("");
    /// # let _ = help;
    /// # }
    /// ```
    pub fn description(&self) -> Option<&'c str> {
        self.d().description.as_deref()
    }

    /// Textual schema path (format of `YangContext::node`). For a `Choice` or a `Case`, the
    /// path of their nearest data ancestor; if they are top-level,
    /// the path `/module:` followed by the name of the node itself.
    ///
    /// ```no_run
    /// # fn example(n: nos_yang::schema::NodeSchema<'_>) {
    /// assert_eq!(n.schema_path(), "/ex-reseau:reseau/interface/mtu");
    /// # }
    /// ```
    pub fn schema_path(&self) -> String {
        self.d().path.clone()
    }

    /// Keys of a `List`, **in the order of the `key` statement** (not in the definition
    /// order of leaves). Empty for any other kind and for a list without key (`config false`).
    ///
    /// ```no_run
    /// # fn example(neighbor: nos_yang::schema::NodeSchema<'_>) {
    /// let names: Vec<&str> = neighbor.keys().iter().map(|c| c.name()).collect();
    /// assert_eq!(names, ["adresse", "vrf"]);
    /// # }
    /// ```
    pub fn keys(&self) -> Vec<NodeSchema<'c>> {
        self.d().keys.iter().map(|&c| self.neighbor(c)).collect()
    }

    /// `true` for a `List` or a `LeavesList` `ordered-by user`; `false` otherwise.
    ///
    /// ```no_run
    /// # fn example(rule: nos_yang::schema::NodeSchema<'_>) { assert!(rule.ordered_by_user()); }
    /// ```
    pub fn ordered_by_user(&self) -> bool {
        self.d().ordered
    }

    /// `true` if the node **explicitly** carries `mandatory true` (`Leaf`, `Choice`, `Anydata`, `Anyxml`).
    /// A list key is not `mandatory()` for all that (it is so by nature: use `is_key`).
    /// Does not compute the transitive obligation of a container (that
    /// is the job of validation, M2, from this and `min_elements`).
    ///
    /// ```no_run
    /// # fn example(threshold: nos_yang::schema::NodeSchema<'_>) { assert!(threshold.mandatory()); }
    /// ```
    pub fn mandatory(&self) -> bool {
        self.d().mandatory
    }

    /// `min-elements` of a `List` or a `LeavesList`; 0 if absent
    /// and for all other kinds.
    ///
    /// ```no_run
    /// # fn example(n: nos_yang::schema::NodeSchema<'_>) { assert_eq!(n.min_elements(), 0); }
    /// ```
    pub fn min_elements(&self) -> u32 {
        self.d().min
    }

    /// `max-elements` of a `List` or a `LeavesList`; `None` if `unbounded`, absent, or
    /// for any other kind.
    ///
    /// ```no_run
    /// # fn example(groups: nos_yang::schema::NodeSchema<'_>) { assert_eq!(groups.max_elements(), Some(8)); }
    /// ```
    pub fn max_elements(&self) -> Option<u32> {
        self.d().max
    }

    /// **Effective** default values, in canonical form, in the order of the `default` statements.
    ///
    /// - `Leaf` / `LeavesList` with `default` statements: these values (after deviation).
    /// - Without `default` statement, **and** non-mandatory leaf (`mandatory() == false`): the default
    ///   value of the `typedef` type, if it has one (RFC 7950 §7.6.1, §7.7.2).
    /// - Otherwise, and for any other kind (including `Choice`: see `case_default_value`): empty list.
    ///
    /// ```no_run
    /// # fn example(mtu: nos_yang::schema::NodeSchema<'_>) { assert_eq!(mtu.defaults(), ["1500"]); }
    /// ```
    pub fn defaults(&self) -> Vec<String> {
        self.d().defaults.clone()
    }

    /// For a `Choice`: its default case (`default`), if it exists. `None` otherwise.
    ///
    /// ```no_run
    /// # fn example(mode: nos_yang::schema::NodeSchema<'_>) { assert_eq!(mode.case_default_value().map(|c| c.name()), Some("acces")); }
    /// ```
    pub fn case_default_value(&self) -> Option<NodeSchema<'c>> {
        self.d().case_default.map(|c| self.neighbor(c))
    }

    /// The `(choice, case)` that **directly** contain this node, the innermost.
    /// For a `Case`: `(its choice, itself)`. `None` if the parent of the node is not a `Case`.
    ///
    /// ```no_run
    /// # fn example(vlan: nos_yang::schema::NodeSchema<'_>) {
    /// if let Some((choice, case)) = vlan.parent_choice() { assert_eq!((choice.name(), case.name()), ("mode", "acces")); }
    /// # }
    /// ```
    pub fn parent_choice(&self) -> Option<(NodeSchema<'c>, NodeSchema<'c>)> {
        self.schema()
            .parent_choice(self.idx)
            .map(|(choice, case)| (self.neighbor(choice), self.neighbor(case)))
    }

    /// `true` if the node itself carries a `when` condition, including that of a `uses`,
    /// a `augment`, a `choice` or a `case` that applies to it: a node under a `case` or a `choice`
    /// that has a `when` therefore returns `true`. The `when` of another ancestor does
    /// not count. True if and only if [`conditions_when`](NodeSchema::conditions_when) is
    /// not empty; the text of the conditions is exposed there.
    ///
    /// ```no_run
    /// # fn example(role: nos_yang::schema::NodeSchema<'_>) { assert!(role.a_condition_when()); }
    /// ```
    pub fn a_condition_when(&self) -> bool {
        !self.d().whens.is_empty()
    }

    /// Type of a `Leaf` or a `LeavesList`; `None` for any other kind.
    /// Constant time (handle, no copy of the restrictions).
    ///
    /// ```no_run
    /// # fn example(n: nos_yang::schema::NodeSchema<'_>) { let _t = n.leaf_type(); }
    /// ```
    pub fn leaf_type(&self) -> Option<LeafType<'c>> {
        self.d().type_.map(|t| LeafType {
            ctx: self.ctx,
            idx: t,
            node: Some(self.idx),
        })
    }

    /// Checks `text` against the leaf type and returns it in canonical
    /// form. No whitespace normalization: the text is taken as is.
    ///
    /// **Internal** lexical form (RFC 7951 for types depending on the XML context):
    ///
    /// | Type | Accepted | Canonical form |
    /// |---|---|---|
    /// | integers | `[+-]?[0-9]+` (decimal only: `0x10` is rejected), within the type and the ranges | decimal, without `+` or leading zero, `-0` becomes `0` |
    /// | `decimal64` | `[+-]?[0-9]+(\.[0-9]+)?`; at most `fraction-digits` **significant** decimals (trailing zeros in excess tolerated: `1.500` with 2 digits gives `1.5`, but `1.234` with 2 digits is rejected); value within the ranges and within the bounds of `i64` scaled | see the rule below |
    /// | `string` | length **in characters** (not in bytes) within the `length`, all `pattern` respected (`invert-match` included), only characters allowed by XML 1.0 (so no NUL) | unchanged |
    /// | `boolean` | `true` or `false` exactly | unchanged |
    /// | `enumeration` | an exact name (case included) | the name |
    /// | `bits` | names separated by ASCII spaces (empty accepted), no duplicate, all known | names sorted by increasing position, separated by a space |
    /// | `binary` | standard base64 (RFC 4648 §4) with padding, ASCII spaces ignored, padding bits **zero** (otherwise rejected), decoded length within the `length` | base64 without spaces |
    /// | `empty` | empty string only | empty string |
    /// | `identityref` | `module:identity` strictly derived from **all** bases (the base itself is rejected); without prefix, tolerated if the identity is that of the module of the node | `module:identity` |
    /// | `leafref` | valid for the actual type of the target; existence of the target is **not** checked (J2) | that of the actual type |
    /// | `union` | first member, in order, that accepts (a `leafref` to a `union` leaf: the effective type of the target, `union_member` rendered `None`) | that of this member |
    /// | `instance-identifier` | RFC 7950 §9.13 syntax with **module names** as prefixes, each step of which designates a schema node (existence of the instance is not checked) | unchanged (M2 normalizes via `DataPath`) |
    ///
    /// **Canonical form `decimal64`** (RFC 7950 §9.3.2): integer part without leading zero (a
    /// single `0` if it is zero), without `+`, sign `-` only if the value is non-zero,
    /// decimal part without trailing zero but with **at least one** digit. Examples: `007.50`
    /// gives `7.5`; `+1.5` gives `1.5`; `00.5` gives `0.5`; `-0.0` gives `0.0`; `-0` gives `0.0`;
    /// `7` gives `7.0`; `1.50` gives `1.5`; `-12.340` gives `-12.34`. The number of decimals is
    /// bounded by `fraction-digits` of the type: with 2 digits, `1.234` is rejected, `1.20` and `1.200` are
    /// accepted. Also rejects `.5`, `1.`, `1e3`, `NaN`, a space, an empty string.
    ///
    /// **Limits**: a text of more than 1 MiB (1,048,576 bytes) is
    /// rejected (`InvalidValue`, before any call to libyang); the evaluation of a
    /// `pattern` is bounded in time and memory (PCRE2 match limit): on
    /// overrun, `InvalidValue` with a reason citing the pattern and the limit.
    ///
    /// Errors: `InvalidValue { path: schema_path(), value: text, reason }`, `reason`
    /// naming the rule violated (range with its bounds, length, pattern, unknown name...). A node that
    /// is neither `Leaf` nor `LeavesList` also returns `InvalidValue`. No panic, including
    /// for a text containing NUL or very long.
    ///
    /// ```no_run
    /// # fn main() -> Result<(), nos_yang::errors::YangError> {
    /// # let ctx = nos_yang::context::ContextBuilder::new().compile()?;
    /// let mtu = ctx.node("/ex-reseau:reseau/interface/mtu")?;
    /// let v = mtu.canonize("+1500")?;
    /// assert_eq!(v.text, "1500");
    /// assert!(mtu.canonize("9217").is_err());
    /// # Ok(()) }
    /// ```
    pub fn canonize(&self, text: &str) -> Result<CanonicalValue, YangError> {
        self.canonize_internal(text)
    }

    /// The checks common to every type, which [`NodeSchema::canonize`] applies first: maximum
    /// size (1 MiB) and characters allowed by XML 1.0. For a caller that accepts a value
    /// without calling `canonize` (a `string` branch of a union chosen from its JSON form).
    ///
    /// Errors: `InvalidValue { path, value, reason }`.
    ///
    /// ```no_run
    /// # fn example(n: nos_yang::schema::NodeSchema<'_>) {
    /// assert!(n.verify_value_text("a\u{0}b").is_err());
    /// # }
    /// ```
    pub fn verify_value_text(&self, text: &str) -> Result<(), YangError> {
        verify_text(text).map_err(|reason| YangError::InvalidValue {
            path: self.d().path.clone(),
            value: text.to_owned(),
            reason,
        })
    }

    /// The context that compiled the node (to evaluate the `pattern` of a type, for example).
    ///
    /// ```no_run
    /// # fn example(n: nos_yang::schema::NodeSchema<'_>) {
    /// let _ctx: &nos_yang::context::YangContext = n.context();
    /// # }
    /// ```
    pub fn context(&self) -> &'c YangContext {
        self.ctx
    }
}

/// Type of a leaf: **effective** restrictions after resolution of the `typedef`.
///
/// `Send + Sync`. `==` compares the **identity** of the compiled type within the same
/// context (same type of the same leaf or of the same member), not the
/// structural equality of two separately written types that would be identical.
///
/// ```no_run
/// # fn example(n: nos_yang::schema::NodeSchema<'_>) {
/// if let Some(t) = n.leaf_type() { println!("{:?}", t.kind()); }
/// # }
/// ```
#[derive(Clone)]
pub struct LeafType<'c> {
    ctx: &'c YangContext,
    idx: u32,
    /// Node from which the type was obtained (for the target of a `leafref` of top level).
    node: Option<u32>,
}

impl PartialEq for LeafType<'_> {
    fn eq(&self, other: &Self) -> bool {
        std::ptr::eq(self.ctx, other.ctx) && self.idx == other.idx
    }
}

impl Eq for LeafType<'_> {}

impl fmt::Debug for LeafType<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TypeFeuille")
            .field("type", &self.idx)
            .field("genre", &self.d().kind)
            .finish()
    }
}

impl<'c> LeafType<'c> {
    /// Declared base type: `Leafref` and `Union` remain as they are
    /// (the value, itself, returns the effective type).
    ///
    /// ```no_run
    /// # fn example(t: nos_yang::schema::LeafType<'_>) { let _g = t.kind(); }
    /// ```
    pub fn kind(&self) -> TypeKind {
        self.d().kind
    }

    /// Name of the nearest `typedef` used, in the form `module:name` (`example-types:throughput`);
    /// `None` for a built-in type written directly.
    ///
    /// ```no_run
    /// # fn example(t: nos_yang::schema::LeafType<'_>) { assert_eq!(t.typedef_name().as_deref(), Some("ex-types:debit")); }
    /// ```
    pub fn typedef_name(&self) -> Option<String> {
        self.d().typedef.clone()
    }

    /// Effective ranges (`range`) of the integers and of the `decimal64`, disjoint, in
    /// increasing order, not merged. **Empty** if no `range` restriction exists in
    /// the type chain (the natural bounds of the type remain applied by `canonize`).
    ///
    /// ```no_run
    /// # fn example(t: nos_yang::schema::LeafType<'_>) {
    /// use nos_yang::schema::Range;
    /// assert_eq!(t.ranges(), [Range::integers(68, 9216)]);
    /// # }
    /// ```
    pub fn ranges(&self) -> Vec<Range> {
        self.d().ranges.clone()
    }

    /// Effective lengths (`length`) of `string` and `binary` (in
    /// characters / in decoded bytes), same rules as [`LeafType::ranges`].
    ///
    /// ```no_run
    /// # fn example(t: nos_yang::schema::LeafType<'_>) {
    /// use nos_yang::schema::Range;
    /// assert_eq!(t.lengths(), [Range::integers(1, 64)]);
    /// # }
    /// ```
    pub fn lengths(&self) -> Vec<Range> {
        self.d().lengths.clone()
    }

    /// Patterns of the string, all to be respected: those of the oldest
    /// `typedef` first, then those of the derived types, each in model order.
    ///
    /// ```no_run
    /// # fn example(t: nos_yang::schema::LeafType<'_>) { assert_eq!(t.patterns().len(), 1); }
    /// ```
    pub fn patterns(&self) -> Vec<Pattern> {
        self.d().patterns.clone()
    }

    /// Members of the effective enumeration `(name, value)`, in declaration order. An unwritten
    /// value is 0 for the first member, then the greatest already assigned plus 1.
    ///
    /// ```no_run
    /// # fn example(t: nos_yang::schema::LeafType<'_>) {
    /// assert_eq!(t.enumerations(), [("active".to_owned(), 1), ("inactive".to_owned(), 2)]);
    /// # }
    /// ```
    pub fn enumerations(&self) -> Vec<(String, i32)> {
        self.d().enums.clone()
    }

    /// Effective bits `(name, position)`, sorted by **increasing position**. An unwritten position
    /// is 0 for the first bit, then the greatest already assigned plus 1.
    ///
    /// ```no_run
    /// # fn example(t: nos_yang::schema::LeafType<'_>) {
    /// assert_eq!(t.bits(), [("a".to_owned(), 0), ("b".to_owned(), 1), ("c".to_owned(), 5)]);
    /// # }
    /// ```
    pub fn bits(&self) -> Vec<(String, u32)> {
        self.d().bits.clone()
    }

    /// Direct members of a `union`, in declaration order (nested
    /// unions are not flattened). Empty for another kind.
    ///
    /// ```no_run
    /// # fn example(t: nos_yang::schema::LeafType<'_>) {
    /// let kinds: Vec<_> = t.union_members().iter().map(|m| m.kind()).collect();
    /// # let _ = kinds; }
    /// ```
    pub fn union_members(&self) -> Vec<LeafType<'c>> {
        self.d()
            .members
            .iter()
            .map(|&m| LeafType {
                ctx: self.ctx,
                idx: m,
                node: None,
            })
            .collect()
    }

    /// Text of the `path` statement of a `leafref`, as written in the model; `None` otherwise.
    ///
    /// ```no_run
    /// # fn example(t: nos_yang::schema::LeafType<'_>) { assert_eq!(t.leafref_path().as_deref(), Some("../../interface/nom")); }
    /// ```
    pub fn leafref_path(&self) -> Option<String> {
        self.d().leafref_path.clone()
    }

    /// Node designated by the `path` of a `leafref` (the direct target); `None` otherwise.
    ///
    /// **Limit**: only the target of a `leafref` of top level of a leaf is returned;
    /// the target of a `leafref` **member of a union** (obtained via `union_members`) is `None`.
    ///
    /// ```no_run
    /// # fn example(t: nos_yang::schema::LeafType<'_>) { let _target = t.leafref_target(); }
    /// ```
    pub fn leafref_target(&self) -> Option<NodeSchema<'c>> {
        let node = self.node?;
        let target = self.ctx.schema().nodes.get(node as usize)?.leafref_target?;
        Some(NodeSchema::new(self.ctx, target))
    }

    /// Bases of a `identityref`, in model order; empty for another kind.
    ///
    /// ```no_run
    /// # fn example(t: nos_yang::schema::LeafType<'_>) {
    /// use nos_yang::context::Identity;
    /// assert_eq!(t.bases_identityref(), [Identity::new_value("ex-types", "type-interface")]);
    /// # }
    /// ```
    pub fn bases_identityref(&self) -> Vec<Identity> {
        self.d().bases.clone()
    }

    /// Value of `require-instance` for a `leafref` or a `instance-identifier` (true
    /// by default); `false` for the other kinds.
    ///
    /// ```no_run
    /// # fn example(t: nos_yang::schema::LeafType<'_>) { let _r = t.requires_instance(); }
    /// ```
    pub fn requires_instance(&self) -> bool {
        self.d().requires_instance
    }
}

// ---------------------------------------------------------------------------------------------
// Model expressions: `must`, `when`, `unique`, patterns (WP224T: skeleton, WP224: body).
// ---------------------------------------------------------------------------------------------

/// An XPath expression of a model, with what is needed to evaluate it.
///
/// The text is returned **as written** in the model. The prefix table is that of the module
/// where the expression is written, not that of the module of the node that carries it: a `grouping`
/// used from another module keeps the prefixes of its original module (RFC 7950 §6.4.2).
///
/// ```no_run
/// # fn example(c: nos_yang::schema::XPathConstraint) {
/// assert_eq!(c.text, "mtu >= 576");
/// assert_eq!(c.module_definition, "ex-ex");
/// assert!(c.prefixes.contains(&("ex".to_owned(), "ex-ex".to_owned())));
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XPathConstraint {
    /// Text of the expression, as written in the model.
    pub text: String,
    /// Prefix table of the module where the expression is written:
    /// (prefix, module name), `import` and its own prefix included.
    pub prefixes: Vec<(String, String)>,
    /// Module that writes the expression (the current module of the prefix table).
    pub module_definition: String,
    /// `error-message` of the `must`; `None` for a `when` or a `must` without message.
    pub error_message: Option<String>,
    /// `error-app-tag` of the `must`; `None` for a `when` or a `must` without label.
    pub application_label: Option<String>,
}

/// A `when` applicable to a node, with the context rule of RFC 7950 §7.21.5.
///
/// ```no_run
/// # fn example(w: nos_yang::schema::ConditionWhen) {
/// assert!(w.parent_context);
/// assert_eq!(w.constraint.text, "mtu > 5");
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConditionWhen {
    /// The text, prefixes and module of the expression (`error_message` and
    /// `application_label` are `None`).
    pub constraint: XPathConstraint,
    /// True if the `when` is a child of a `uses`, a `augment`, a `choice` or a `case`: the context
    /// is then the nearest ancestor that is a data node (the root by default).
    /// False for a `when` written on the node itself: the context is the node.
    pub parent_context: bool,
    /// Schema paths of the top-level data nodes that the statement (`uses`, `augment`,
    /// `choice`, `case`) adds, in declaration order: their instances are removed from
    /// the tree accessible during evaluation. Empty when `parent_context` is false. A node
    /// that `nos-yang` does not extract (unknown kind) is not listed there.
    pub added_nodes: Vec<String>,
}

impl<'c> NodeSchema<'c> {
    /// The `must` of the node, in declaration order (those added by a deviation `add`
    /// included, those removed by `delete` excluded). Empty if the node has none.
    ///
    /// ```no_run
    /// # fn example(n: nos_yang::schema::NodeSchema<'_>) {
    /// let m = n.must_constraints();
    /// assert_eq!(m[0].error_message.as_deref(), Some("mtu too small"));
    /// # }
    /// ```
    pub fn must_constraints(&self) -> Vec<XPathConstraint> {
        self.d().musts.clone()
    }

    /// The `when` of the node, of its `uses`, of its `augment`, of its `choice`
    /// and of its `case` (never those of an ordinary ancestor), in
    /// declaration order. [`a_condition_when`](NodeSchema::a_condition_when)
    /// is true if and only if the list is not empty.
    ///
    /// ```no_run
    /// # fn example(n: nos_yang::schema::NodeSchema<'_>) {
    /// assert_eq!(n.conditions_when().is_empty(), !n.a_condition_when());
    /// # }
    /// ```
    pub fn conditions_when(&self) -> Vec<ConditionWhen> {
        let schema = self.schema();
        self.d()
            .whens
            .iter()
            .map(|w| ConditionWhen {
                constraint: w.constraint.clone(),
                parent_context: w.parent_context,
                added_nodes: w
                    .added_items
                    .iter()
                    .map(|&i| schema.nodes[i as usize].path.clone())
                    .collect(),
            })
            .collect()
    }

    /// For a `List`: one element per `unique` clause (deviations applied), in declaration
    /// order; each clause is the list of the paths of the leaves relative to the
    /// list, in **a single form**: names of the data nodes separated by `/` (`"a/b"`
    /// remains a single path), without module prefix and without name of `choice` nor
    /// of `case`. Empty for another kind or for a list without `unique`.
    ///
    /// ```no_run
    /// # fn example(l: nos_yang::schema::NodeSchema<'_>) {
    /// assert_eq!(l.clauses_unique(), vec![vec!["serial".to_owned(), "site".to_owned()]]);
    /// # }
    /// ```
    pub fn clauses_unique(&self) -> Vec<Vec<String>> {
        self.d().unique_constraints.clone()
    }
}

impl<'c> LeafType<'c> {
    /// Module where the `path` of a `leafref` is written and its prefix table
    /// (prefix, module name); `None` if the type is not a `leafref`. The text
    /// of the `path` is returned by [`leafref_path`](LeafType::leafref_path).
    ///
    /// ```no_run
    /// # fn example(t: nos_yang::schema::LeafType<'_>) {
    /// let (module, prefixes) = t.leafref_context().unwrap_or_default();
    /// assert_eq!(module, "ex-ex");
    /// assert!(prefixes.contains(&("x".to_owned(), "ex-lib".to_owned())));
    /// # }
    /// ```
    pub fn leafref_context(&self) -> Option<(String, Vec<(String, String)>)> {
        self.d().leafref_context.clone()
    }
}

impl YangContext {
    /// Does `text` match **in full** the XSD regular expression
    /// `expression` (anchored at both ends, RFC 7950 §9.4.5)? `inverse` is
    /// YANG's `invert-match`: the result is then inverted. Used to `re-match()`.
    /// An invalid expression returns a [`YangError`], without panic.
    ///
    /// ```no_run
    /// # fn main() -> Result<(), nos_yang::errors::YangError> {
    /// # let ctx = nos_yang::context::ContextBuilder::new().compile()?;
    /// assert!(ctx.pattern_matches("eth[0-9]", false, "eth0")?);
    /// assert!(!ctx.pattern_matches("eth[0-9]", false, "xeth0")?);
    /// # Ok(()) }
    /// ```
    pub fn pattern_matches(
        &self,
        expression: &str,
        inverse: bool,
        text: &str,
    ) -> Result<bool, YangError> {
        let corresponds = self.binding().pattern_matches(expression, text)?;
        Ok(corresponds != inverse)
    }
}

// ---------------------------------------------------------------------------------------------
// Data arena of the schema (copy made once and for all by `binding.rs`).
// ---------------------------------------------------------------------------------------------

/// "No parent" value in the children index (top-level nodes).
const WITHOUT_PARENT: u32 = u32::MAX;

/// Maximum length of a textual schema path.
const PATH_MAX_LENGTH: usize = 4096;

/// Maximum size of a text to canonicalize (1 MiB).
const VALUE_SIZE_MAX: usize = 1024 * 1024;

/// A `when` copied out of libyang (reserved for the crate's implementation).
#[derive(Debug, Clone)]
pub(crate) struct WhenData {
    /// Text, prefixes and module of the expression.
    pub constraint: XPathConstraint,
    /// The context is the nearest ancestor data node, not the node itself.
    pub parent_context: bool,
    /// Ranks of the top-level data nodes added by the
    /// statement (empty if the `when` is written on the node).
    pub added_items: Vec<u32>,
}

/// Data of a schema node (reserved for the crate's implementation).
#[derive(Debug, Clone)]
pub(crate) struct NodeData {
    /// Local name.
    pub name: String,
    /// Name of the module that defines the node.
    pub module: String,
    /// XML namespace of this module.
    pub ns: String,
    /// Kind.
    pub kind: NodeKind,
    /// `config true`.
    pub config: bool,
    /// List key.
    pub key: bool,
    /// Direct parent (rank).
    pub parent: Option<u32>,
    /// Direct children, in canonical order.
    pub children: Vec<u32>,
    /// Keys of a list, in the order of `key`.
    pub keys: Vec<u32>,
    /// `ordered-by user`.
    pub ordered: bool,
    /// Explicit `mandatory true`.
    pub mandatory: bool,
    /// `min-elements`.
    pub min: u32,
    /// `max-elements`.
    pub max: Option<u32>,
    /// Canonical default values.
    pub defaults: Vec<String>,
    /// Default case of a choice.
    pub case_default: Option<u32>,
    /// The `must` of the node (deviations included), in declaration order.
    pub musts: Vec<XPathConstraint>,
    /// The `when` that apply to the node (its own, those of
    /// a `uses`, of a `augment`, of a `choice` or of an enclosing `case`).
    pub whens: Vec<WhenData>,
    /// The `unique` clauses of a list.
    pub unique_constraints: Vec<Vec<String>>,
    /// Type (leaves and lists of leaves).
    pub type_: Option<u32>,
    /// Target of the `leafref` of top level.
    pub leafref_target: Option<u32>,
    /// Textual schema path (computed by [`Schema::finalize`]).
    pub path: String,
    /// Text of the `description` clause of the node, if it has one.
    pub description: Option<String>,
}

/// Data of a type (reserved for the crate's implementation).
#[derive(Debug, Clone)]
pub(crate) struct TypeData {
    /// Declared type.
    pub kind: TypeKind,
    /// Nearest `module:typedef`.
    pub typedef: Option<String>,
    /// Effective ranges.
    pub ranges: Vec<Range>,
    /// Effective lengths.
    pub lengths: Vec<Range>,
    /// Patterns, from oldest to newest.
    pub patterns: Vec<Pattern>,
    /// Opaque token of the patterns compiled by libyang (0: none).
    pub token_patterns: usize,
    /// Enumeration members.
    pub enums: Vec<(String, i32)>,
    /// Bits, sorted by position.
    pub bits: Vec<(String, u32)>,
    /// Direct members of a union.
    pub members: Vec<u32>,
    /// Text of the `path` of a `leafref`.
    pub leafref_path: Option<String>,
    /// Write module and prefix table of the `path` of a `leafref`.
    pub leafref_context: Option<(String, Vec<(String, String)>)>,
    /// Actual type of a `leafref`.
    pub real: Option<u32>,
    /// Bases of a `identityref`.
    pub bases: Vec<Identity>,
    /// `require-instance`.
    pub requires_instance: bool,
}

/// The complete schema of a compiled, immutable context.
#[derive(Debug)]
pub(crate) struct Schema {
    /// Nodes, indexed by rank.
    pub nodes: Vec<NodeData>,
    /// Types.
    pub types: Vec<TypeData>,
    /// Top-level data (neither `rpc` nor `notification`, choices traversed).
    pub roots: Vec<u32>,
    /// Top-level `rpc`, in root order.
    pub rpcs: Vec<u32>,
    /// `(parent, "module\0nom")` to the data child.
    index: HashMap<(u32, String), u32>,
    /// Identities: for each, its directly derived identities.
    identities: BTreeMap<Identity, Vec<Identity>>,
    /// `(module that defines it, local name)` of the extension to the ranks of the nodes that carry it,
    /// in ascending order (built once, by [`Schema::finalize`]).
    index_ext: BTreeMap<(String, String), Vec<u32>>,
    /// Extension instances, sorted by node rank: only the nodes that carry them appear
    /// (a node without an extension costs nothing).
    extensions: Vec<(u32, Box<[UsageExtension]>)>,
    /// `(module, revision)` to the `extension` that the module declares.
    definitions: BTreeMap<(String, Option<String>), Vec<DefinitionExtension>>,
    /// `(module, revision)` to top-level extension instances written directly in the module.
    module_extensions: BTreeMap<(String, Option<String>), Vec<UsageExtension>>,
}

fn index_key(module: &str, name: &str) -> String {
    format!("{module}\u{0}{name}")
}

impl Schema {
    /// Finishes construction: paths, roots, child index.
    ///
    /// `tops` lists the top-level nodes in canonical order (data, `rpc`, then
    /// `notification`, module by module). Parents precede children in `nodes`.
    pub(crate) fn finalize(
        mut nodes: Vec<NodeData>,
        types: Vec<TypeData>,
        tops: &[u32],
        identities: BTreeMap<Identity, Vec<Identity>>,
    ) -> Schema {
        for i in 0..nodes.len() {
            let path = {
                let n = &nodes[i];
                let ancestor = Schema::ancestor_data(&nodes, n.parent);
                if matches!(n.kind, NodeKind::Choice | NodeKind::Case) {
                    match ancestor {
                        Some(a) => nodes[a as usize].path.clone(),
                        None => format!("/{}:{}", n.module, n.name),
                    }
                } else {
                    match ancestor {
                        Some(a) => {
                            let p = &nodes[a as usize];
                            if p.module == n.module {
                                format!("{}/{}", p.path, n.name)
                            } else {
                                format!("{}/{}:{}", p.path, n.module, n.name)
                            }
                        }
                        None => format!("/{}:{}", n.module, n.name),
                    }
                }
            };
            nodes[i].path = path;
        }
        let mut schema = Schema {
            nodes,
            types,
            roots: Vec::new(),
            rpcs: Vec::new(),
            index: HashMap::new(),
            identities,
            index_ext: BTreeMap::new(),
            extensions: Vec::new(),
            definitions: BTreeMap::new(),
            module_extensions: BTreeMap::new(),
        };
        let mut flats = Vec::new();
        schema.flatten(tops, &mut flats);
        for &t in &flats {
            let n = &schema.nodes[t as usize];
            let key = (WITHOUT_PARENT, index_key(&n.module, &n.name));
            schema.index.insert(key, t);
        }
        schema.rpcs = flats
            .iter()
            .copied()
            .filter(|&t| matches!(schema.nodes[t as usize].kind, NodeKind::Rpc))
            .collect();
        schema.roots = flats
            .into_iter()
            .filter(|&t| {
                !matches!(
                    schema.nodes[t as usize].kind,
                    NodeKind::Rpc | NodeKind::Notification
                )
            })
            .collect();
        for i in 0..schema.nodes.len() {
            let children = schema.children_data(i as u32);
            for e in children {
                let n = &schema.nodes[e as usize];
                let key = (i as u32, index_key(&n.module, &n.name));
                schema.index.insert(key, e);
            }
        }
        schema
    }

    /// Sets the extension instances of the nodes (`(rank, instances)` pairs sorted by rank, without
    /// empty lists) and builds the `(module, name) -> ranks` index.
    pub(crate) fn set_extensions(&mut self, extensions: Vec<(u32, Box<[UsageExtension]>)>) {
        self.index_ext.clear();
        for (rank, list) in &extensions {
            for u in list.iter() {
                let ranks = self
                    .index_ext
                    .entry((u.module().to_owned(), u.name().to_owned()))
                    .or_default();
                // A node appears only once, even if it carries the extension twice.
                if ranks.last() != Some(rank) {
                    ranks.push(*rank);
                }
            }
        }
        self.extensions = extensions;
    }

    /// Sets the `extension` declared by each module (copied during `compile()`).
    pub(crate) fn set_definitions(
        &mut self,
        definitions: BTreeMap<(String, Option<String>), Vec<DefinitionExtension>>,
    ) {
        self.definitions = definitions;
    }

    /// Sets top-level extension instances declared directly in each module.
    pub(crate) fn set_module_extensions(
        &mut self,
        module_extensions: BTreeMap<(String, Option<String>), Vec<UsageExtension>>,
    ) {
        self.module_extensions = module_extensions;
    }

    /// Ranks (ascending) of the nodes that carry the extension `name` of the module `module`.
    pub(crate) fn nodes_with_extension(&self, module: &str, name: &str) -> &[u32] {
        self.index_ext
            .get(&(module.to_owned(), name.to_owned()))
            .map_or(&[], Vec::as_slice)
    }

    /// The `extension` declared by the module `(name, revision)`.
    pub(crate) fn definitions(
        &self,
        module: &str,
        revision: Option<&str>,
    ) -> &[DefinitionExtension] {
        self.definitions
            .get(&(module.to_owned(), revision.map(str::to_owned)))
            .map_or(&[], Vec::as_slice)
    }

    /// Top-level extension instances declared in the module `(name, revision)`.
    pub(crate) fn module_extensions(
        &self,
        module: &str,
        revision: Option<&str>,
    ) -> &[UsageExtension] {
        self.module_extensions
            .get(&(module.to_owned(), revision.map(str::to_owned)))
            .map_or(&[], Vec::as_slice)
    }

    /// All top-level extension instances matching `(def_module, def_name)` across all modules.
    pub(crate) fn module_extensions_by_def(
        &self,
        def_module: &str,
        def_name: &str,
    ) -> Vec<(String, UsageExtension)> {
        let mut out = Vec::new();
        for ((module_name, _), exts) in &self.module_extensions {
            for ext in exts {
                if ext.module() == def_module && ext.name() == def_name {
                    out.push((module_name.clone(), ext.clone()));
                }
            }
        }
        out
    }

    fn ancestor_data(nodes: &[NodeData], mut parent: Option<u32>) -> Option<u32> {
        while let Some(p) = parent {
            let n = &nodes[p as usize];
            if n.kind.is_data_node() {
                return Some(p);
            }
            parent = n.parent;
        }
        None
    }

    /// Nearest ancestor that is neither `Choice` nor `Case`.
    pub(crate) fn parent_data(&self, i: u32) -> Option<u32> {
        Schema::ancestor_data(&self.nodes, self.nodes[i as usize].parent)
    }

    /// Adds to `output` the data nodes of `list`, traversing `Choice` and `Case`.
    fn flatten(&self, list: &[u32], output: &mut Vec<u32>) {
        for &e in list {
            let n = &self.nodes[e as usize];
            if n.kind.is_data_node() {
                output.push(e);
            } else {
                self.flatten(&n.children, output);
            }
        }
    }

    /// Data children of `i`.
    pub(crate) fn children_data(&self, i: u32) -> Vec<u32> {
        let mut output = Vec::new();
        self.flatten(&self.nodes[i as usize].children, &mut output);
        output
    }

    /// Data child `module:name` of `parent` (`None`: top level).
    pub(crate) fn lookup_child(
        &self,
        parent: Option<u32>,
        module: &str,
        name: &str,
    ) -> Option<u32> {
        self.index
            .get(&(parent.unwrap_or(WITHOUT_PARENT), index_key(module, name)))
            .copied()
    }

    /// `(choice, case)` that directly contain the node.
    pub(crate) fn parent_choice(&self, i: u32) -> Option<(u32, u32)> {
        let n = &self.nodes[i as usize];
        let parent = n.parent?;
        if n.kind == NodeKind::Case {
            return Some((parent, i));
        }
        let p = &self.nodes[parent as usize];
        if p.kind == NodeKind::Case {
            return Some((p.parent?, parent));
        }
        None
    }

    /// Resolves a text schema path.
    pub(crate) fn resolve(&self, path: &str) -> Result<u32, YangError> {
        let step = analyze_path(path).map_err(|reason| YangError::InvalidSchemaPath {
            path: path.to_owned(),
            reason,
        })?;
        let missing = || YangError::NodeMissing {
            path: path.to_owned(),
        };
        let mut current: Option<u32> = None;
        for (module, name) in step {
            let module = match (module, current) {
                (Some(m), _) => m,
                (None, Some(c)) => self.nodes[c as usize].module.as_str(),
                (None, None) => return Err(missing()),
            };
            current = Some(
                self.lookup_child(current, module, name)
                    .ok_or_else(missing)?,
            );
        }
        current.ok_or_else(missing)
    }

    /// The identity exists.
    pub(crate) fn identity_exists(&self, id: &Identity) -> bool {
        self.identities.contains_key(id)
    }

    /// Sorted transitive closure of the identities derived from `base` (excluding `base`).
    pub(crate) fn derived_all(&self, base: &Identity) -> Vec<Identity> {
        let mut views: BTreeSet<Identity> = BTreeSet::new();
        let mut stack: Vec<&Identity> = vec![base];
        while let Some(current_entry) = stack.pop() {
            if let Some(direct) = self.identities.get(current_entry) {
                for d in direct {
                    if views.insert(d.clone()) {
                        stack.push(d);
                    }
                }
            }
        }
        views.remove(base);
        views.into_iter().collect()
    }

    /// `x` is strictly derived from `base`.
    pub(crate) fn is_derived(&self, base: &Identity, x: &Identity) -> bool {
        self.derived_all(base).contains(x)
    }
}

impl<'c> NodeSchema<'c> {
    pub(crate) fn new(ctx: &'c YangContext, idx: u32) -> NodeSchema<'c> {
        NodeSchema { ctx, idx }
    }

    fn schema(&self) -> &'c Schema {
        self.ctx.schema()
    }

    fn d(&self) -> &'c NodeData {
        &self.schema().nodes[self.idx as usize]
    }

    /// The extension instances of the node (copied during `compile()`).
    pub(crate) fn extensions_data(&self) -> &'c [UsageExtension] {
        let schema = self.schema();
        match schema
            .extensions
            .binary_search_by_key(&self.idx, |(r, _)| *r)
        {
            Ok(i) => &schema.extensions[i].1,
            Err(_) => &[],
        }
    }

    fn neighbor(&self, idx: u32) -> NodeSchema<'c> {
        NodeSchema { ctx: self.ctx, idx }
    }

    fn canonize_internal(&self, text: &str) -> Result<CanonicalValue, YangError> {
        let invalid = |reason: String| YangError::InvalidValue {
            path: self.d().path.clone(),
            value: text.to_owned(),
            reason,
        };
        let Some(t) = self.d().type_ else {
            return Err(invalid(
                "the node is neither a leaf nor a leaf-list".to_owned(),
            ));
        };
        verify_text(text).map_err(invalid)?;
        let r = validate_type(self.ctx, t, self.idx, text).map_err(invalid)?;
        let union_member = if self.schema().types[t as usize].kind == TypeKind::Union {
            r.rank
        } else {
            None
        };
        Ok(CanonicalValue {
            text: r.text,
            kind: r.kind,
            union_member,
        })
    }
}

impl<'c> LeafType<'c> {
    fn d(&self) -> &'c TypeData {
        &self.ctx.schema().types[self.idx as usize]
    }

    /// Effective base type after following any `leafref` chain (`self` when not a `leafref`).
    #[doc(hidden)]
    pub fn resolved_type(&self) -> LeafType<'c> {
        let schema = self.ctx.schema();
        let mut idx = self.idx;
        for _ in 0..64 {
            match schema.types.get(idx as usize).and_then(|dt| dt.real) {
                Some(r) if r != idx => idx = r,
                _ => break,
            }
        }
        LeafType {
            ctx: self.ctx,
            idx,
            node: self.node,
        }
    }

    /// Validates and canonicalizes `text` against this specific `LeafType` in the context of `node`
    /// (for `identityref` module resolution and error path reporting).
    #[doc(hidden)]
    pub fn canonize_for_node(
        &self,
        node: NodeSchema<'c>,
        text: &str,
    ) -> Result<CanonicalValue, YangError> {
        let invalid = |reason: String| YangError::InvalidValue {
            path: node.d().path.clone(),
            value: text.to_owned(),
            reason,
        };
        verify_text(text).map_err(invalid)?;
        let r = validate_type(self.ctx, self.idx, node.idx, text).map_err(invalid)?;
        let union_member = if self.d().kind == TypeKind::Union {
            r.rank
        } else {
            None
        };
        Ok(CanonicalValue {
            text: r.text,
            kind: r.kind,
            union_member,
        })
    }
}

// ---------------------------------------------------------------------------------------------
// Schema path parsing
// ---------------------------------------------------------------------------------------------

/// YANG identifier: `[A-Za-z_][A-Za-z0-9_.-]*`.
pub(crate) fn is_identifier(s: &str) -> bool {
    let mut it = s.chars();
    match it.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    it.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

/// One path step: optional module and name.
type Step<'a> = (Option<&'a str>, &'a str);

/// Splits a text schema path into `(module, name)` steps.
fn analyze_path(path: &str) -> Result<Vec<Step<'_>>, String> {
    if path.len() > PATH_MAX_LENGTH {
        return Err(format!(
            "the path exceeds the maximum length of {PATH_MAX_LENGTH} bytes"
        ));
    }
    if path.is_empty() {
        return Err("the path is empty".to_owned());
    }
    let Some(remains) = path.strip_prefix('/') else {
        return Err("the path must start with « / » (relative path refused)".to_owned());
    };
    if remains.is_empty() {
        return Err("the path « / » designates no node".to_owned());
    }
    let mut step = Vec::new();
    for (rank, segment) in remains.split('/').enumerate() {
        if segment.is_empty() {
            return Err("empty step in the path (« // » or trailing « / »)".to_owned());
        }
        let (module, name) = match segment.split_once(':') {
            Some((m, n)) => (Some(m), n),
            None => (None, segment),
        };
        if rank == 0 && module.is_none() {
            return Err(format!(
                "the first step « {segment} » must carry the module name"
            ));
        }
        if let Some(m) = module
            && !is_identifier(m)
        {
            return Err(format!("malformed module name in step « {segment} »"));
        }
        if !is_identifier(name) {
            return Err(format!(
                "malformed identifier in step « {segment} » (space, predicate, wildcard or dot refused)"
            ));
        }
        step.push((module, name));
    }
    Ok(step)
}

// ---------------------------------------------------------------------------------------------
// Value checking and canonical formatting
// ---------------------------------------------------------------------------------------------

/// Character allowed by XML 1.0.
pub(crate) fn character_xml_valid(c: char) -> bool {
    matches!(
        c,
        '\u{9}' | '\u{A}' | '\u{D}' | '\u{20}'..='\u{D7FF}' | '\u{E000}'..='\u{FFFD}' | '\u{10000}'..='\u{10FFFF}'
    )
}

/// Checks common to all types: size and characters.
fn verify_text(text: &str) -> Result<(), String> {
    if text.len() > VALUE_SIZE_MAX {
        return Err(format!(
            "the value exceeds the maximum size of {VALUE_SIZE_MAX} bytes"
        ));
    }
    if let Some(c) = text.chars().find(|&c| !character_xml_valid(c)) {
        return Err(format!(
            "character not allowed in XML 1.0 (U+{:04X}) in the value",
            u32::from(c)
        ));
    }
    Ok(())
}

/// Internal result of a check.
struct Outcome {
    text: String,
    kind: TypeKind,
    rank: Option<usize>,
}

impl Outcome {
    fn simple(text: String, kind: TypeKind) -> Outcome {
        Outcome {
            text,
            kind,
            rank: None,
        }
    }
}

fn validate_type(ctx: &YangContext, t: u32, node: u32, text: &str) -> Result<Outcome, String> {
    let schema = ctx.schema();
    let dt = &schema.types[t as usize];
    match dt.kind {
        TypeKind::Int8
        | TypeKind::Int16
        | TypeKind::Int32
        | TypeKind::Int64
        | TypeKind::Uint8
        | TypeKind::Uint16
        | TypeKind::Uint32
        | TypeKind::Uint64 => {
            validate_integer(dt.kind, text, &dt.ranges).map(|s| Outcome::simple(s, dt.kind))
        }
        TypeKind::Decimal64 { digits } => {
            validate_decimal(digits, text, &dt.ranges).map(|s| Outcome::simple(s, dt.kind))
        }
        TypeKind::Chain => {
            let length = text.chars().count();
            if !in_ranges(length as i128, &dt.lengths) {
                return Err(format!(
                    "length {length} characters outside the allowed lengths {}",
                    describe_ranges(&dt.lengths)
                ));
            }
            if dt.token_patterns != 0 {
                ctx.binding()
                    .verify_patterns(dt.token_patterns, &dt.patterns, text)?;
            }
            Ok(Outcome::simple(text.to_owned(), dt.kind))
        }
        TypeKind::Boolean => match text {
            "true" | "false" => Ok(Outcome::simple(text.to_owned(), dt.kind)),
            _ => Err("a boolean is exactly « true » or « false »".to_owned()),
        },
        TypeKind::Enumeration => {
            if dt.enums.iter().any(|(name, _)| name == text) {
                Ok(Outcome::simple(text.to_owned(), dt.kind))
            } else {
                Err("unknown enumeration name".to_owned())
            }
        }
        TypeKind::Bits => validate_bits(text, &dt.bits).map(|s| Outcome::simple(s, dt.kind)),
        TypeKind::Binary => validate_binary(text, &dt.lengths).map(|s| Outcome::simple(s, dt.kind)),
        TypeKind::Empty => {
            if text.is_empty() {
                Ok(Outcome::simple(String::new(), dt.kind))
            } else {
                Err("a value of type empty is the empty string".to_owned())
            }
        }
        TypeKind::Identityref => {
            validate_identity(schema, dt, node, text).map(|s| Outcome::simple(s, dt.kind))
        }
        TypeKind::InstanceIdentifier => {
            validate_instance(schema, text)?;
            Ok(Outcome::simple(text.to_owned(), dt.kind))
        }
        TypeKind::Leafref => match dt.real {
            Some(r) => validate_type(ctx, r, node, text),
            None => Err("actual type of the leafref unknown".to_owned()),
        },
        TypeKind::Union => {
            let mut reasons = Vec::new();
            for (rank, &m) in dt.members.iter().enumerate() {
                match validate_type(ctx, m, node, text) {
                    Ok(mut r) => {
                        r.rank = Some(rank);
                        return Ok(r);
                    }
                    Err(e) => reasons.push(format!("member {rank} : {e}")),
                }
            }
            Err(format!(
                "no member of the union accepts the value ({})",
                reasons.join(" ; ")
            ))
        }
    }
}

fn describe_bound(b: &Bound) -> String {
    match *b {
        Bound::Integer(v) => v.to_string(),
        Bound::Decimal { mantissa, digits } => {
            format!("{mantissa}e-{digits}")
        }
    }
}

fn describe_ranges(ranges: &[Range]) -> String {
    let parts: Vec<String> = ranges
        .iter()
        .map(|p| format!("{}..{}", describe_bound(&p.min), describe_bound(&p.max)))
        .collect();
    format!("[{}]", parts.join(" | "))
}

/// The value is within one of the ranges (empty: no restriction). Bounds `Integer` and
/// `Decimal` (mantissa) compared as they are.
fn in_ranges(v: i128, ranges: &[Range]) -> bool {
    if ranges.is_empty() {
        return true;
    }
    let value = |b: &Bound| match *b {
        Bound::Integer(x) => x,
        Bound::Decimal { mantissa, .. } => i128::from(mantissa),
    };
    ranges
        .iter()
        .any(|p| value(&p.min) <= v && v <= value(&p.max))
}

/// Splits an optional sign from the rest.
fn separate_sign(text: &str) -> (bool, &str) {
    match text.as_bytes().first() {
        Some(b'-') => (true, &text[1..]),
        Some(b'+') => (false, &text[1..]),
        _ => (false, text),
    }
}

fn only_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

/// Natural bounds of an integer type.
fn bounds_integer(kind: TypeKind) -> (i128, i128) {
    match kind {
        TypeKind::Int8 => (i128::from(i8::MIN), i128::from(i8::MAX)),
        TypeKind::Int16 => (i128::from(i16::MIN), i128::from(i16::MAX)),
        TypeKind::Int32 => (i128::from(i32::MIN), i128::from(i32::MAX)),
        TypeKind::Int64 => (i128::from(i64::MIN), i128::from(i64::MAX)),
        TypeKind::Uint8 => (0, i128::from(u8::MAX)),
        TypeKind::Uint16 => (0, i128::from(u16::MAX)),
        TypeKind::Uint32 => (0, i128::from(u32::MAX)),
        _ => (0, i128::from(u64::MAX)),
    }
}

/// Integer: `[+-]?[0-9]+`, decimal only, within the type and the ranges.
fn validate_integer(kind: TypeKind, text: &str, ranges: &[Range]) -> Result<String, String> {
    let (negative, digits) = separate_sign(text);
    if !only_digits(digits) {
        return Err("an integer is written [+-]?[0-9]+ (decimal, no spaces)".to_owned());
    }
    let significant = digits.trim_start_matches('0');
    if significant.len() > 39 {
        return Err("integer out of the type's bounds".to_owned());
    }
    let absolute: i128 = if significant.is_empty() {
        0
    } else {
        significant
            .parse()
            .map_err(|_| "integer out of the type's bounds".to_owned())?
    };
    let v = if negative { -absolute } else { absolute };
    let (min, max) = bounds_integer(kind);
    if v < min || v > max {
        return Err(format!("integer out of the type's bounds [{min}..{max}]"));
    }
    if !in_ranges(v, ranges) {
        return Err(format!(
            "integer outside the allowed ranges {}",
            describe_ranges(ranges)
        ));
    }
    Ok(v.to_string())
}

/// `decimal64`: `[+-]?[0-9]+(\.[0-9]+)?`, at most `digits` significant decimal digits.
fn validate_decimal(digits: u8, text: &str, ranges: &[Range]) -> Result<String, String> {
    if digits == 0 || digits > 18 {
        return Err("fraction-digits outside 1..18".to_owned());
    }
    let n = usize::from(digits);
    let (negative, remains) = separate_sign(text);
    let (integer, fraction) = match remains.split_once('.') {
        Some((e, f)) => (e, f),
        None => (remains, ""),
    };
    let form_ok = only_digits(integer) && (!remains.contains('.') || only_digits(fraction));
    if !form_ok {
        return Err("a decimal64 is written [+-]?[0-9]+(\\.[0-9]+)?".to_owned());
    }
    let fraction = fraction.trim_end_matches('0');
    if fraction.len() > n {
        return Err(format!("more than {n} significant decimals"));
    }
    let integer = integer.trim_start_matches('0');
    if integer.len() + n > 38 {
        return Err("decimal64 out of bounds".to_owned());
    }
    let assemble = format!("{integer}{fraction}{}", "0".repeat(n - fraction.len()));
    let absolute: i128 = if assemble.is_empty() {
        0
    } else {
        assemble
            .parse()
            .map_err(|_| "decimal64 out of bounds".to_owned())?
    };
    let v = if negative { -absolute } else { absolute };
    if v < i128::from(i64::MIN) || v > i128::from(i64::MAX) {
        return Err("decimal64 out of the i64 bounds once scaled".to_owned());
    }
    if !in_ranges(v, ranges) {
        return Err(format!(
            "decimal64 outside the allowed ranges {}",
            describe_ranges(ranges)
        ));
    }
    let scale = 10i128.pow(u32::from(digits));
    let integer_part = v.abs() / scale;
    let decimals = format!("{:0width$}", v.abs() % scale, width = n);
    let decimals = decimals.trim_end_matches('0');
    let decimals = if decimals.is_empty() { "0" } else { decimals };
    let signed = if v < 0 { "-" } else { "" };
    Ok(format!("{signed}{integer_part}.{decimals}"))
}

fn is_ascii_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r')
}

/// `bits`: known names separated by spaces, no duplicates, sorted by position.
fn validate_bits(text: &str, bits: &[(String, u32)]) -> Result<String, String> {
    let mut chosen_items: Vec<&(String, u32)> = Vec::new();
    for word in text.split(is_ascii_space).filter(|m| !m.is_empty()) {
        let Some(b) = bits.iter().find(|(name, _)| name == word) else {
            return Err(format!("unknown bit « {word} »"));
        };
        if chosen_items.iter().any(|(name, _)| name == word) {
            return Err(format!("bit « {word} » repeated"));
        }
        chosen_items.push(b);
    }
    chosen_items.sort_by_key(|(_, position)| *position);
    let names: Vec<&str> = chosen_items.iter().map(|(name, _)| name.as_str()).collect();
    Ok(names.join(" "))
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

/// `binary`: standard base64 with padding, zero padding bits, decoded length.
fn validate_binary(text: &str, lengths: &[Range]) -> Result<String, String> {
    let s: String = text.chars().filter(|&c| !is_ascii_space(c)).collect();
    let bytes = s.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return Err("invalid base64: length is not a multiple of 4".to_owned());
    }
    let filling = bytes.iter().rev().take_while(|&&b| b == b'=').count();
    if filling > 2 {
        return Err("invalid base64: too many padding characters".to_owned());
    }
    let data = &bytes[..bytes.len() - filling];
    let mut values = Vec::with_capacity(data.len());
    for &b in data {
        match value_base64(b) {
            Some(v) => values.push(v),
            None => return Err("invalid base64: character outside the alphabet".to_owned()),
        }
    }
    let bits_null = match filling {
        1 => values.last().map(|v| v & 0b11),
        2 => values.last().map(|v| v & 0b1111),
        _ => Some(0),
    };
    if bits_null != Some(0) {
        return Err("invalid base64: padding bits not zero".to_owned());
    }
    let decoded = bytes.len() / 4 * 3 - filling;
    if !in_ranges(decoded as i128, lengths) {
        return Err(format!(
            "decoded length {decoded} bytes outside the allowed lengths {}",
            describe_ranges(lengths)
        ));
    }
    Ok(s)
}

/// `identityref`: `module:identity` strictly derived from all the bases.
fn validate_identity(
    schema: &Schema,
    dt: &TypeData,
    node: u32,
    text: &str,
) -> Result<String, String> {
    let (module, name) = match text.split_once(':') {
        Some((m, n)) => (m, n),
        None => (schema.nodes[node as usize].module.as_str(), text),
    };
    let id = Identity::new_value(module, name);
    if !schema.identity_exists(&id) {
        return Err(format!("unknown identity « {module}:{name} »"));
    }
    for base in &dt.bases {
        if !schema.is_derived(base, &id) {
            return Err(format!(
                "identity {id} is not strictly derived from base {base}"
            ));
        }
    }
    Ok(id.to_string())
}

/// Reads `[module:]name` at the start of `s`; returns the step and the rest.
fn read_step_instance(s: &str) -> Option<(Step<'_>, &str)> {
    let end = s
        .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-' | ':')))
        .unwrap_or(s.len());
    let (word, remains) = s.split_at(end);
    let (module, name) = match word.split_once(':') {
        Some((m, n)) => (Some(m), n),
        None => (None, word),
    };
    if module.is_some_and(|m| !is_identifier(m)) || !is_identifier(name) {
        return None;
    }
    Some(((module, name), remains))
}

/// Skips a `[...]` predicate at the start of `s` (which begins with `[`); returns the rest.
fn skip_predicate(s: &str) -> Result<&str, String> {
    let inner = s.strip_prefix('[').unwrap_or(s);
    let mut quote: Option<char> = None;
    let mut end = None;
    for (i, c) in inner.char_indices() {
        match quote {
            Some(g) if c == g => quote = None,
            Some(_) => {}
            None if c == '\'' || c == '"' => quote = Some(c),
            None if c == ']' => {
                end = Some(i);
                break;
            }
            None => {}
        }
    }
    let Some(end) = end else {
        return Err("unclosed predicate in the instance-identifier".to_owned());
    };
    let content = inner[..end].trim();
    let valid = if only_digits(content) {
        content.bytes().any(|b| b != b'0')
    } else {
        let (left, right) = content
            .split_once('=')
            .map_or(("", ""), |(g, d)| (g.trim(), d.trim()));
        let key_ok = left == "." || read_step_instance(left).is_some_and(|(_, r)| r.is_empty());
        let value_ok = if right.len() >= 2 && right.starts_with('\'') && right.ends_with('\'') {
            !right[1..right.len() - 1].contains('\'')
        } else if right.len() >= 2 && right.starts_with('"') && right.ends_with('"') {
            !right[1..right.len() - 1].contains('"')
        } else {
            false
        };
        key_ok && value_ok
    };
    if !valid {
        return Err(format!("invalid predicate « [{content}] »"));
    }
    Ok(&inner[end + 1..])
}

/// `instance-identifier`: RFC 7950 §9.13 syntax, each step designates a schema node.
fn validate_instance(schema: &Schema, text: &str) -> Result<(), String> {
    if !text.starts_with('/') {
        return Err("an instance-identifier starts with « / »".to_owned());
    }
    let mut remains = text;
    let mut current: Option<u32> = None;
    while let Some(after) = remains.strip_prefix('/') {
        let Some(((module, name), sequence)) = read_step_instance(after) else {
            return Err("malformed step in the instance-identifier".to_owned());
        };
        let module = match (module, current) {
            (Some(m), _) => m,
            (None, Some(c)) => schema.nodes[c as usize].module.as_str(),
            (None, None) => {
                return Err("the first step must carry the module name".to_owned());
            }
        };
        let Some(n) = schema.lookup_child(current, module, name) else {
            return Err(format!("unknown schema node « {module}:{name} »"));
        };
        current = Some(n);
        remains = sequence;
        while remains.starts_with('[') {
            remains = skip_predicate(remains)?;
        }
    }
    if remains.is_empty() && current.is_some() {
        Ok(())
    } else {
        Err("unexpected characters in the instance-identifier".to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(min: i128, max: i128) -> Range {
        Range::integers(min, max)
    }

    #[test]
    fn valid_path_splits_steps() {
        let step = analyze_path("/m:a/b/n:c").unwrap();
        assert_eq!(step, [(Some("m"), "a"), (None, "b"), (Some("n"), "c")]);
    }

    #[test]
    fn invalid_path_rejects_each_case() {
        for bad in [
            "", "/", "a/b", "/a", "//", "/m:a/", "/m:a//b", "/m:a[1]", "/m:a/*", "/m:a/..",
            "/m:a/.", "/m:a/ b", "/m:1a", "/1:a", "/m:a:b",
        ] {
            assert!(analyze_path(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn path_too_long() {
        let limit = format!("/m:{}", "a".repeat(PATH_MAX_LENGTH - 3));
        assert_eq!(limit.len(), PATH_MAX_LENGTH);
        assert!(analyze_path(&limit).is_ok());
        let too_much = format!("{limit}a");
        assert!(analyze_path(&too_much).is_err());
    }

    #[test]
    fn identifier() {
        assert!(is_identifier("a"));
        assert!(is_identifier("_a-b.c9"));
        assert!(!is_identifier(""));
        assert!(!is_identifier("9a"));
        assert!(!is_identifier("a b"));
        assert!(!is_identifier("-a"));
    }

    #[test]
    fn characters_xml() {
        assert!(character_xml_valid('a'));
        assert!(character_xml_valid('\t'));
        assert!(character_xml_valid('é'));
        assert!(character_xml_valid('\u{10000}'));
        assert!(!character_xml_valid('\0'));
        assert!(!character_xml_valid('\u{1}'));
        assert!(!character_xml_valid('\u{FFFE}'));
        assert!(verify_text("ok").is_ok());
        assert!(verify_text("a\0b").is_err());
        assert!(verify_text(&"a".repeat(VALUE_SIZE_MAX)).is_ok());
        assert!(verify_text(&"a".repeat(VALUE_SIZE_MAX + 1)).is_err());
    }

    #[test]
    fn integers() {
        let g = TypeKind::Uint16;
        assert_eq!(validate_integer(g, "+1500", &[]).unwrap(), "1500");
        assert_eq!(validate_integer(g, "0068", &[p(68, 9216)]).unwrap(), "68");
        assert!(validate_integer(g, "67", &[p(68, 9216)]).is_err());
        assert!(validate_integer(g, "9217", &[p(68, 9216)]).is_err());
        assert!(validate_integer(g, "65536", &[]).is_err());
        assert!(validate_integer(g, "-1", &[]).is_err());
        assert_eq!(validate_integer(TypeKind::Int8, "-0", &[]).unwrap(), "0");
        assert_eq!(
            validate_integer(TypeKind::Int8, "-128", &[]).unwrap(),
            "-128"
        );
        assert!(validate_integer(TypeKind::Int8, "-129", &[]).is_err());
        assert_eq!(validate_integer(TypeKind::Int8, "127", &[]).unwrap(), "127");
        assert!(validate_integer(TypeKind::Int8, "128", &[]).is_err());
        assert_eq!(
            validate_integer(TypeKind::Uint64, "18446744073709551615", &[]).unwrap(),
            "18446744073709551615"
        );
        assert!(validate_integer(TypeKind::Uint64, "18446744073709551616", &[]).is_err());
        assert_eq!(
            validate_integer(TypeKind::Int64, "-9223372036854775808", &[]).unwrap(),
            "-9223372036854775808"
        );
        assert!(validate_integer(TypeKind::Int64, &"9".repeat(60), &[]).is_err());
        for bad in ["", "+", "-", "0x10", " 1", "1 ", "1_0", "1.5", "abc"] {
            assert!(validate_integer(g, bad, &[]).is_err(), "{bad:?}");
        }
        let ranges = [p(1, 5), p(10, 20)];
        assert!(validate_integer(g, "7", &ranges).is_err());
        assert!(validate_integer(g, "10", &ranges).is_ok());
        assert!(validate_integer(g, "5", &ranges).is_ok());
    }

    #[test]
    fn decimal() {
        let range = Range {
            min: Bound::Decimal {
                mantissa: 0,
                digits: 2,
            },
            max: Bound::Decimal {
                mantissa: 1_000_000,
                digits: 2,
            },
        };
        let d = |t: &str| validate_decimal(2, t, &[range]);
        assert_eq!(d("1.50").unwrap(), "1.5");
        assert_eq!(d("7").unwrap(), "7.0");
        assert_eq!(d("0").unwrap(), "0.0");
        assert_eq!(d("-0.0").unwrap(), "0.0");
        assert_eq!(d("-0").unwrap(), "0.0");
        assert_eq!(d("+7.25").unwrap(), "7.25");
        assert_eq!(d("10000").unwrap(), "10000.0");
        assert_eq!(d("007.100").unwrap(), "7.1");
        assert_eq!(d("00.5").unwrap(), "0.5");
        assert_eq!(d("12.340").unwrap(), "12.34");
        assert_eq!(d("1.200").unwrap(), "1.2");
        assert_eq!(d("0.05").unwrap(), "0.05");
        for bad in [
            "1.234", "10000.01", "-1", ".5", "5.", "1,5", "", "abc", "1e3", "NaN", " 1.5",
            "1.2345", "+", "-.5",
        ] {
            assert!(d(bad).is_err(), "{bad:?}");
        }
        assert_eq!(validate_decimal(3, "-12.340", &[]).unwrap(), "-12.34");
        assert_eq!(
            validate_decimal(18, "1.000000000000000001", &[]).unwrap(),
            "1.000000000000000001"
        );
        assert!(validate_decimal(18, "99999999999.0", &[]).is_err());
        assert!(validate_decimal(0, "1", &[]).is_err());
        assert!(validate_decimal(19, "1", &[]).is_err());
    }

    #[test]
    fn bits() {
        let b = vec![
            ("zeta".to_owned(), 0),
            ("alpha".to_owned(), 3),
            ("mu".to_owned(), 2),
        ];
        assert_eq!(validate_bits("alpha zeta mu", &b).unwrap(), "zeta mu alpha");
        assert_eq!(validate_bits("mu alpha", &b).unwrap(), "mu alpha");
        assert_eq!(validate_bits("", &b).unwrap(), "");
        assert_eq!(validate_bits(" zeta\tmu\n", &b).unwrap(), "zeta mu");
        assert!(validate_bits("zeta zeta", &b).is_err());
        assert!(validate_bits("inconnu", &b).is_err());
        assert!(validate_bits("zeta unknown", &b).is_err());
    }

    #[test]
    fn binary() {
        assert_eq!(validate_binary("AAEC", &[]).unwrap(), "AAEC");
        assert_eq!(validate_binary("AA EC", &[]).unwrap(), "AAEC");
        assert_eq!(validate_binary("AAE=", &[]).unwrap(), "AAE=");
        assert_eq!(validate_binary("AA==", &[]).unwrap(), "AA==");
        assert_eq!(validate_binary("", &[]).unwrap(), "");
        assert!(validate_binary("AAF=", &[]).is_err());
        assert!(validate_binary("AB==", &[]).is_err());
        assert!(validate_binary("***", &[]).is_err());
        assert!(validate_binary("AAE", &[]).is_err());
        assert!(validate_binary("A===", &[]).is_err());
        assert!(validate_binary("AA=A", &[]).is_err());
        assert!(validate_binary("AAEC", &[p(1, 2)]).is_err());
        assert!(validate_binary("AAEC", &[p(3, 3)]).is_ok());
        assert!(validate_binary("AAE=", &[p(2, 2)]).is_ok());
        assert!(validate_binary("AA==", &[p(1, 1)]).is_ok());
    }

    #[test]
    fn instance_predicates() {
        assert_eq!(skip_predicate("[nom='a']/x").unwrap(), "/x");
        assert_eq!(skip_predicate("[ m:nom = \"a]b\" ]").unwrap(), "");
        assert_eq!(skip_predicate("[.='v']").unwrap(), "");
        assert_eq!(skip_predicate("[12]").unwrap(), "");
        assert!(skip_predicate("[0]").is_err());
        assert!(skip_predicate("[00]").is_err());
        assert!(skip_predicate("[nom='a' and x='b']").is_err());
        assert!(skip_predicate("[nom='a''b']").is_err());
        assert!(skip_predicate("[nom=\"a'\\\"b\\\"c\"]").is_err());
        assert!(skip_predicate("[nom='a'").is_err());
        assert!(skip_predicate("[nom=a]").is_err());
        assert!(skip_predicate("[=\"a\"]").is_err());
        assert!(skip_predicate("[]").is_err());
        assert!(skip_predicate("[nom ou 'a']").is_err());
    }

    #[test]
    fn step_instance() {
        assert_eq!(
            read_step_instance("m:a/b").unwrap(),
            ((Some("m"), "a"), "/b")
        );
        assert_eq!(read_step_instance("a[x]").unwrap(), ((None, "a"), "[x]"));
        assert!(read_step_instance("1a").is_none());
        assert!(read_step_instance("").is_none());
        assert!(read_step_instance("m:").is_none());
    }

    fn node(name: &str, module: &str, kind: NodeKind, parent: Option<u32>) -> NodeData {
        NodeData {
            name: name.to_owned(),
            module: module.to_owned(),
            ns: format!("urn:{module}"),
            kind,
            config: true,
            key: false,
            parent,
            children: Vec::new(),
            keys: Vec::new(),
            ordered: false,
            mandatory: false,
            min: 0,
            max: None,
            defaults: Vec::new(),
            case_default: None,
            musts: Vec::new(),
            whens: Vec::new(),
            unique_constraints: Vec::new(),
            type_: None,
            leafref_target: None,
            path: String::new(),
            description: None,
        }
    }

    /// Toy schema: `/m:c/{choice/{case/f}, n:h}` and a top-level `rpc`.
    fn toy() -> Schema {
        let mut n = vec![
            node("c", "m", NodeKind::Container { presence: false }, None),
            node("choix", "m", NodeKind::Choice, Some(0)),
            node("cas", "m", NodeKind::Case, Some(1)),
            node("f", "m", NodeKind::Leaf, Some(2)),
            node("h", "n", NodeKind::Leaf, Some(0)),
            node("r", "m", NodeKind::Rpc, None),
            node("input", "m", NodeKind::Entry, Some(5)),
            node("x", "m", NodeKind::Leaf, Some(6)),
        ];
        n[0].children = vec![1, 4];
        n[1].children = vec![2];
        n[2].children = vec![3];
        n[5].children = vec![6];
        n[6].children = vec![7];
        let mut ident = BTreeMap::new();
        let a = Identity::new_value("m", "a");
        let b = Identity::new_value("m", "b");
        let c = Identity::new_value("m", "c");
        ident.insert(a.clone(), vec![b.clone()]);
        ident.insert(b.clone(), vec![c.clone()]);
        ident.insert(c, Vec::new());
        Schema::finalize(n, Vec::new(), &[0, 5], ident)
    }

    #[test]
    fn paths_and_toy_schema_index() {
        let s = toy();
        let paths: Vec<&str> = s.nodes.iter().map(|n| n.path.as_str()).collect();
        assert_eq!(
            paths,
            [
                "/m:c",
                "/m:c",
                "/m:c",
                "/m:c/f",
                "/m:c/n:h",
                "/m:r",
                "/m:r/input",
                "/m:r/input/x"
            ]
        );
        assert_eq!(s.roots, [0]);
        assert_eq!(s.resolve("/m:c/f").unwrap(), 3);
        assert_eq!(s.resolve("/m:c/m:f").unwrap(), 3);
        assert_eq!(s.resolve("/m:c/n:h").unwrap(), 4);
        assert_eq!(s.resolve("/m:r/input/x").unwrap(), 7);
        assert!(matches!(
            s.resolve("/m:c/h"),
            Err(YangError::NodeMissing { .. })
        ));
        assert!(matches!(
            s.resolve("/m:c/choix"),
            Err(YangError::NodeMissing { .. })
        ));
        assert!(matches!(
            s.resolve("/z:c"),
            Err(YangError::NodeMissing { .. })
        ));
        assert!(matches!(
            s.resolve("c"),
            Err(YangError::InvalidSchemaPath { .. })
        ));
        assert_eq!(s.children_data(0), [3, 4]);
        assert_eq!(s.parent_data(3), Some(0));
        assert_eq!(s.parent_data(2), Some(0));
        assert_eq!(s.parent_data(0), None);
        assert_eq!(s.parent_choice(3), Some((1, 2)));
        assert_eq!(s.parent_choice(2), Some((1, 2)));
        assert_eq!(s.parent_choice(4), None);
        assert_eq!(s.parent_choice(0), None);
        assert_eq!(s.lookup_child(Some(0), "m", "f"), Some(3));
        assert_eq!(s.lookup_child(None, "m", "r"), Some(5));
        assert_eq!(s.lookup_child(Some(0), "m", "choix"), None);
    }

    #[test]
    fn first_level_choice_has_clean_path() {
        let mut n = vec![
            node("ch", "m", NodeKind::Choice, None),
            node("cas", "m", NodeKind::Case, Some(0)),
            node("f", "m", NodeKind::Leaf, Some(1)),
        ];
        n[0].children = vec![1];
        n[1].children = vec![2];
        let s = Schema::finalize(n, Vec::new(), &[0], BTreeMap::new());
        assert_eq!(s.nodes[0].path, "/m:ch");
        assert_eq!(s.nodes[1].path, "/m:cas");
        assert_eq!(s.nodes[2].path, "/m:f");
        assert_eq!(s.roots, [2]);
        assert_eq!(s.resolve("/m:f").unwrap(), 2);
    }

    #[test]
    fn identities_derived() {
        let s = toy();
        let a = Identity::new_value("m", "a");
        let b = Identity::new_value("m", "b");
        let c = Identity::new_value("m", "c");
        assert_eq!(s.derived_all(&a), [b.clone(), c.clone()]);
        assert_eq!(s.derived_all(&b), std::slice::from_ref(&c));
        assert!(s.derived_all(&c).is_empty());
        assert!(s.derived_all(&Identity::new_value("m", "z")).is_empty());
        assert!(s.is_derived(&a, &c));
        assert!(!s.is_derived(&a, &a));
        assert!(!s.is_derived(&c, &a));
        assert!(s.identity_exists(&a));
        assert!(!s.identity_exists(&Identity::new_value("m", "z")));
    }

    #[test]
    fn instance_identifier_on_toy_schema() {
        let s = toy();
        assert!(validate_instance(&s, "/m:c/f").is_ok());
        assert!(validate_instance(&s, "/m:c[x='1']/f").is_ok());
        assert!(validate_instance(&s, "/m:c/n:h").is_ok());
        assert!(validate_instance(&s, "/m:c/f[1]").is_ok());
        assert!(validate_instance(&s, "/m:c/h").is_err());
        assert!(validate_instance(&s, "/c/f").is_err());
        assert!(validate_instance(&s, "m:c").is_err());
        assert!(validate_instance(&s, "/").is_err());
        assert!(validate_instance(&s, "/m:c/").is_err());
        assert!(validate_instance(&s, "/m:c/inconnu").is_err());
        assert!(validate_instance(&s, "/m:c[").is_err());
        assert!(validate_instance(&s, "/m:c f").is_err());
    }
}
