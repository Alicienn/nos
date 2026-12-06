//! XPath 1.0 evaluation on the data tree (contract of WP201, J2).
//!
//! The evaluator is written in Rust, on the typed tree [`DataTree`] of M2: we do not use the one
//! of libyang at run time. It serves for full validation (`must`, `when`, `leafref`, see
//! [`crate::validation`]) and, in J3, for service templates.
//!
//! The evaluator follows the contract of WP201. The constructors and accessors of [`Prefixes`],
//! [`XPathLimits`] and [`XPathContext`] are also defined here.
//!
//! # Rules
//!
//! - **Accessible tree**: the tree given to [`XPathContext::new`], as is (RFC 7950 §6.4.1).
//!   Nodes marked “default” there are nodes like the others; the evaluator invents no
//!   default (validation gives it `full_form`, see [`crate::validation`]). Exception of
//!   RFC 7950 §6.4.1: a container without `presence` whose parent exists **exists** in the
//!   accessible tree, even empty: a step that designates it finds it (normalized path), `string()` returns `""`.
//!   A **mask** removes nodes from the accessible tree ([`XPathContext::with_masked_nodes`]:
//!   the node and its descendants disappear) or replaces them with a dummy node
//!   ([`XPathContext::with_dummy_nodes`]: with no value or child). They serve to evaluate
//!   a `when` (RFC 7950 §7.21.5: the accessible tree excludes nodes whose `when` is false,
//!   and the tree is “tentatively” modified for the `when` itself).
//! - **Order**: any set of nodes is returned without duplicates, in **document order**, that is
//!   the order of the tree (I5 of WP102: keys, then nodes in schema order, `ordered-by system` entries
//!   sorted by keys, `ordered-by user` entries in the user's order).
//!   No rule must depend on it (RFC 7950 §6.4); the project imposes it anyway.
//! - **Names**: `path_prefix:name` designates the node of that name in the module that the table [`Prefixes`] maps
//!   to the prefix. A name **without prefix** belongs to the namespace of the **current node**
//!   (`current()`, RFC 7950 §6.4.1): it is that node's module; if the current node is the
//!   root, it designates a node of that name in any module. The `attribute` and
//!   `namespace` axes always return the empty set (a data tree has no attribute or namespace
//!   nodes).
//! - **`name()`, `local-name()`, `namespace-uri()`** (first node in document order; without
//!   argument: the context node; empty set or root: `""`): `local-name()` is the name of the
//!   node; `name()` is `module:name` (YANG module name, not its prefix: same form as
//!   the paths of WP102); `namespace-uri()` is the namespace of the node's module.
//! - **String value of a leaf** (`string()`, comparisons): canonical form of the effective type.
//!   `identityref`: `path_prefix:name` with the prefix declared by the module that defines the identity
//!   (`InfoModule::path_prefix`); `instance-identifier`: the text form of the M2 path (module names
//!   as prefixes); `union`: canonical form of the chosen member (the `DataValue` already carries
//!   the effective type); `bits`: the names of the set bits separated by a space, in position order;
//!   `enumeration`: the name; `empty`: `""`.
//! - **Functions**: the 27 base functions of XPath 1.0 (`id()` always returns the empty set,
//!   `lang()` always false), then those of RFC 7950 §10 (`current()`, `re-match()`, `deref()`,
//!   `derived-from()`, `derived-from-or-self()`, `enum-value()`, `bit-is-set()`). The functions
//!   specific to NSO (`sort-by`, `compare`, `max`, `min`) are **not** provided: they are added
//!   by [`XPathContext::with_function`] (J3). An added function never replaces a base function:
//!   the base function wins.
//! - **Limits**: [`XPathLimits`], applied **per expression** (the step counter restarts from
//!   zero at each call of `evaluate`); any overrun returns [`XPathError::LimitExceeded`].
//!   Parentheses and calls are parsed recursively, but bounded by `depth`; setting
//!   an exceptionally high value exposes the parser to the thread stack size. No
//!   expression within the default limits causes `panic!` nor an endless loop.
//!
//! # Table “function → possible errors”
//!
//! | Function | Errors |
//! |---|---|
//! | [`Expression::parse`], [`Expression::parse_with_limits`] | `Syntax` (position in bytes), `UnknownPrefix` (prefix absent from the table), `LimitExceeded` (`TextLength`, `Depth`) |
//! | [`Expression::evaluate`] | `NodeUnknown` (context node absent from the tree), `UnknownPrefix` (the module associated with the prefix is not in the schema), `UnknownFunction`, `AbsentVariable`, `Type` (wrong number or type of arguments, node set expected), `LimitExceeded` (`Depth`, `Steps`, `SetSize`, `TextLength`) |
//! | [`Expression::evaluate_boolean`] | those of `evaluate` |
//! | [`Expression::evaluate_nodes`] | those of `evaluate`, and `Type` if the result is not a node set |
//! | [`XPathValue::as_chain`], [`XPathValue::in_count`] | `NodeUnknown` (a path of the set is no longer in the context's tree) |
//! | [`XPathValue::as_boolean`] | none |
//!
//! # Invariants
//!
//! - **X1** determinism: same expression, tree,
//!   context and limits, same result (and same error).
//! - **X2** a node set is without duplicates and in document order.
//! - **X3** no panic and no endless loop, whatever the expression (BRIEF-TEST-7);
//!   any limit gives `LimitExceeded`.
//! - **X4** evaluation does not modify the tree (it cannot: it only has a `&DataTree`).
//! - **X5** `parse` is pure: it reads no tree; its errors depend only on the text, of the
//!   prefix table and the limits.
//! - **X6** `evaluate_boolean(e, c)` equals `evaluate(e, c)?.as_boolean()`.
//! - **X7** for an expression that uses neither variable nor added function, the result does not depend
//!   on the order in which sub-expressions are computed.
//!
//! # Decided edge cases
//!
//! | Case | Result |
//! |---|---|
//! | path that finds nothing (`/a/b`, `b` absent) | `Nodes(vec![])`, never an error |
//! | context node absent from the tree | `NodeUnknown` (the root always exists, even for an empty tree) |
//! | name absent from the schema | empty set (as XPath 1.0: a name test finds nothing) |
//! | prefix absent from the table | `UnknownPrefix` at parse time |
//! | prefix whose module is not in the schema | `UnknownPrefix` at evaluation |
//! | `count()` of an empty set | `Count(0.0)` |
//! | `string()` of an empty set | `Chain("")` |
//! | `string()` of a set of several nodes | the string value of the first, in document order |
//! | `string()` of a leaf | its canonical form; `true` / `false` for a boolean; `""` for `empty` |
//! | `string()` of a container, a list or a list entry | concatenation, in document order, of the canonical forms of the descendant leaves (as XPath 1.0 on text); `""` if there are none |
//! | `number()` of a string that is not a number | `Count(NaN)` |
//! | `boolean()` of an empty set, of `""`, of `0`, of `NaN` | `false` |
//! | `1 div 0` | `Count(+infini)`, never an error |
//! | `derived-from(n, 'x')`: no node of `n` is a `identityref` derived from `x` (RFC 7950 §10.4.1: “any node”) | `false` |
//! | `derived-from(n, 'x')` with `n` empty set | `false` |
//! | `derived-from()` or `derived-from-or-self()` whose identity (`'path_prefix:name'`, prefix of the table, or module where the expression is written without prefix) is unknown to the schema, including a prefix computed at evaluation | `Type` |
//! | `derived-from-or-self(n, 'x')` with `n` = `x` | `true` |
//! | `deref(n)`: the first node of `n` is neither `leafref` nor `instance-identifier` (RFC 7950 §10.3.1) | empty set (not an error) |
//! | `deref(n)`: `leafref` | the nodes designated by the `path` that have the same value as the first node |
//! | `deref(n)`: `instance-identifier` | the designated node, if it exists, otherwise empty set |
//! | `deref(n)`: `n` empty set | empty set |
//! | `re-match(s, pattern)` | the pattern must match the whole string (anchored); invalid pattern: `Type` |
//! | `enum-value(n)`: the first node of `n` is not a `enumeration` leaf, or `n` is empty (RFC 7950 §10.5.1) | `Count(NaN)` |
//! | `bit-is-set(n, 'b')`: the first node of `n` is not a `bits` leaf, or `n` is empty (§10.6.1) | `false` |
//! | `name()` of an empty set, of the root | `Chain("")` |
//! | masked node ([`XPathContext::with_masked_nodes`]) | absent from every set, from `count()` and from the axes |
//! | dummy node ([`XPathContext::with_dummy_nodes`]) | present, `string()` is `""`, no children |
//! | container without `presence` empty whose parent exists | present in the accessible tree (RFC 7950 §6.4.1) |
//! | virtual container absent from the stored tree | sorted after the stored nodes; its `following` and `preceding` axes find no rank |
//! | `current()` | the context node given to `XPathContext::new`, even in a predicate |
//! | undefined variable `$x` | `AbsentVariable` |

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::Arc;

use nos_yang::context::Identity;
use nos_yang::schema::{NodeKind, TypeKind};

use crate::errors::XPathError;
use crate::errors::XPathLimit;
use crate::path::{DataPath, Predicate, Step};
use crate::tree::DataTree;
use crate::value::DataValue;

/// Prefix table of an expression: prefix → module name (RFC 7950 §6.4.1).
///
/// A YANG model expression is written in a module; M1 gives the table of this module (its
/// `import` plus its own prefix, see the request to M1 in the contract proposal). An
/// unknown prefix in the table is an error ([`XPathError::UnknownPrefix`], RFC 7950 §6.4,
/// `RFC7950-6.4-MUST-2`). The **current module** is the one where the expression is written: it serves
/// only to resolve an unprefixed identity in `derived-from()` and `derived-from-or-self()` (RFC
/// 7950 §10.4.1). It is **not** used for node names: an unprefixed node name belongs to the
/// module of the current node (RFC 7950 §6.4.1, see the module doc).
///
/// ```
/// use nos_data::xpath::Prefixes;
///
/// let p = Prefixes::new().with("ex", "ex-reseau").with_current_module("ex-reseau");
/// assert_eq!(p.module("ex"), Some("ex-reseau"));
/// assert_eq!(p.module("autre"), None);
/// assert_eq!(p.current_module(), Some("ex-reseau"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Prefixes {
    table: BTreeMap<String, String>,
    current: Option<String>,
}

impl Prefixes {
    /// Empty table, no current module.
    ///
    /// ```
    /// use nos_data::xpath::Prefixes;
    ///
    /// assert_eq!(Prefixes::new().module("x"), None);
    /// ```
    pub fn new() -> Prefixes {
        Prefixes::default()
    }

    /// Adds `path_prefix` → `module` (an already present prefix is replaced).
    ///
    /// ```
    /// use nos_data::xpath::Prefixes;
    ///
    /// let p = Prefixes::new().with("t", "ex-types");
    /// assert_eq!(p.module("t"), Some("ex-types"));
    /// ```
    pub fn with(mut self, path_prefix: &str, module: &str) -> Prefixes {
        self.table.insert(path_prefix.to_owned(), module.to_owned());
        self
    }

    /// Sets the current module (the one where the expression is written).
    ///
    /// ```
    /// use nos_data::xpath::Prefixes;
    ///
    /// let p = Prefixes::new().with_current_module("ex-reseau");
    /// assert_eq!(p.current_module(), Some("ex-reseau"));
    /// ```
    pub fn with_current_module(mut self, module: &str) -> Prefixes {
        self.current = Some(module.to_owned());
        self
    }

    /// Module associated with `path_prefix`, if there is one.
    ///
    /// ```
    /// use nos_data::xpath::Prefixes;
    ///
    /// assert_eq!(Prefixes::new().with("a", "m").module("a"), Some("m"));
    /// ```
    pub fn module(&self, path_prefix: &str) -> Option<&str> {
        self.table.get(path_prefix).map(String::as_str)
    }

    /// Current module, if there is one.
    ///
    /// ```
    /// use nos_data::xpath::Prefixes;
    ///
    /// assert_eq!(Prefixes::new().current_module(), None);
    /// ```
    pub fn current_module(&self) -> Option<&str> {
        self.current.as_deref()
    }
}

/// Limits of a parse and an evaluation (no expression loops or eats all the memory).
///
/// The limits apply **per expression**: each call of `Expression::evaluate` (so each
/// `must`, each `when`, each `path` of the validation) has its own counters; they do not
/// bound the total of a validation.
///
/// Default values (provisional, revised after the fuzzing of WP220): `depth` 64,
/// `steps` 10,000,000, `set_size` 1,000,000, `text_length` 65,536. An overrun gives
/// [`XPathError::LimitExceeded`].
///
/// ```
/// use nos_data::xpath::XPathLimits;
///
/// let l = XPathLimits::default();
/// assert_eq!(l.depth, 64);
/// assert_eq!(l.text_length, 65_536);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct XPathLimits {
    /// Maximum nesting of sub-expressions, checked at parse and at evaluation. Each
    /// group parenthesis `( ... )`, each predicate `[ ... ]` and each argument list of a
    /// function call opens **one level**; an expression without nesting is at level 0; a
    /// flat sequence (`a/b/c`, `1 + 2 + 3`) does not count. Boundary: the limit N accepts the
    /// depth N and refuses N + 1 (with 64: 64 nested parentheses pass, 65 give
    /// `LimitExceeded`). The same boundary applies to the three other limits.
    pub depth: usize,
    /// Maximum number of evaluation steps (one node examined by a step, one operation, one function
    /// call each count for one step): N steps pass, the N + 1-th gives
    /// `LimitExceeded`.
    pub steps: u64,
    /// Maximum number of nodes in a node set, intermediate result included: a
    /// set of N nodes passes, N + 1 gives `LimitExceeded`.
    pub set_size: usize,
    /// Maximum length, in bytes: N bytes pass, N + 1 give `LimitExceeded`. **At parse**
    /// (`Expression::parse_with_limits`, or `parse` with the default limits), it bounds the text of the
    /// expression. **At evaluation**, it only bounds computed strings
    /// (results of `concat`, `substring`, `string`, etc.) and never the text of the expression
    /// already parsed, even if the evaluation context has lower limits.
    pub text_length: usize,
}

impl Default for XPathLimits {
    /// The default values described above.
    ///
    /// ```
    /// use nos_data::xpath::XPathLimits;
    ///
    /// assert_eq!(XPathLimits::default().steps, 10_000_000);
    /// ```
    fn default() -> XPathLimits {
        XPathLimits {
            depth: 64,
            steps: 10_000_000,
            set_size: 1_000_000,
            text_length: 65_536,
        }
    }
}

/// Result of an evaluation: one of the four XPath 1.0 types.
///
/// ```
/// use nos_data::xpath::XPathValue;
///
/// assert_eq!(XPathValue::Count(2.0), XPathValue::Count(2.0));
/// assert_ne!(XPathValue::Chain("a".to_owned()), XPathValue::Boolean(true));
/// ```
#[derive(Debug, Clone, PartialEq)]
pub enum XPathValue {
    /// Node set: normalized paths of the tree's nodes, without duplicates, in
    /// document order. The root is the empty path.
    Nodes(Vec<DataPath>),
    /// String.
    Chain(String),
    /// Number (64-bit IEEE 754 float, as in XPath 1.0).
    Count(f64),
    /// Boolean.
    Boolean(bool),
}

impl XPathValue {
    /// XPath 1.0 `string()` conversion. A node set gives the string value of its
    /// first node (see the edge cases of the module); an integer number is written without a
    /// decimal part (`2`, not `2.0`), `NaN` is written `NaN`, infinity `Infinity` / `-Infinity`; a
    /// boolean `true` / `false`.
    ///
    /// Error: [`XPathError::NodeUnknown`] if a path of the set is
    /// not in the context's tree.
    ///
    /// ```no_run
    /// use nos_data::xpath::{XPathContext, XPathValue};
    /// # fn example(c: &XPathContext<'_>) -> Result<(), nos_data::errors::XPathError> {
    /// assert_eq!(XPathValue::Count(2.0).as_chain(c)?, "2");
    /// assert_eq!(XPathValue::Boolean(true).as_chain(c)?, "true");
    /// # Ok(()) }
    /// ```
    pub fn as_chain(&self, context: &XPathContext<'_>) -> Result<String, XPathError> {
        match self {
            XPathValue::Chain(s) => Ok(s.clone()),
            XPathValue::Boolean(b) => Ok(if *b { "true" } else { "false" }.to_owned()),
            XPathValue::Count(n) if n.is_nan() => Ok("NaN".to_owned()),
            XPathValue::Count(n) if *n == f64::INFINITY => Ok("Infinity".to_owned()),
            XPathValue::Count(n) if *n == f64::NEG_INFINITY => Ok("-Infinity".to_owned()),
            XPathValue::Count(n) if *n == 0.0 => Ok("0".to_owned()),
            XPathValue::Count(n) if n.fract() == 0.0 => Ok(format!("{n:.0}")),
            XPathValue::Count(n) => Ok(n.to_string()),
            XPathValue::Nodes(nodes) => match nodes.first() {
                None => Ok(String::new()),
                Some(path) if path.is_root() => Ok(String::new()),
                Some(path) => value_node_impl(context, path, None),
            },
        }
    }

    /// XPath 1.0 `number()` conversion: a string that is not a number gives `NaN`; a
    /// boolean gives 1 or 0; a node set goes through `as_chain`.
    ///
    /// Error: [`XPathError::NodeUnknown`] as `as_chain`.
    ///
    /// ```no_run
    /// use nos_data::xpath::{XPathContext, XPathValue};
    /// # fn example(c: &XPathContext<'_>) -> Result<(), nos_data::errors::XPathError> {
    /// assert_eq!(XPathValue::Chain(" 12 ".to_owned()).in_count(c)?, 12.0);
    /// assert!(XPathValue::Chain("abc".to_owned()).in_count(c)?.is_nan());
    /// # Ok(()) }
    /// ```
    pub fn in_count(&self, context: &XPathContext<'_>) -> Result<f64, XPathError> {
        match self {
            XPathValue::Count(n) => Ok(*n),
            XPathValue::Boolean(b) => Ok(if *b { 1.0 } else { 0.0 }),
            _ => {
                let s = self.as_chain(context)?;
                Ok(count_from_string(&s))
            }
        }
    }

    /// XPath 1.0 `boolean()` conversion: non-empty set, non-empty string, number neither 0 nor
    /// `NaN`. Reads no tree.
    ///
    /// ```no_run
    /// use nos_data::xpath::XPathValue;
    ///
    /// assert!(XPathValue::Chain("a".to_owned()).as_boolean());
    /// assert!(!XPathValue::Nodes(Vec::new()).as_boolean());
    /// assert!(!XPathValue::Count(f64::NAN).as_boolean());
    /// ```
    pub fn as_boolean(&self) -> bool {
        match self {
            XPathValue::Nodes(n) => !n.is_empty(),
            XPathValue::Chain(s) => !s.is_empty(),
            XPathValue::Count(n) => *n != 0.0 && !n.is_nan(),
            XPathValue::Boolean(b) => *b,
        }
    }
}

/// Function added by the caller (extension point for NSO functions of J3:
/// `sort-by`, `compare`, `max`, `min`, `NSO-TEMPLATE-FONCTION-03`, `-04`). J2 provides none.
///
/// `call` receives the context of the call (without modifying the tree) and the already evaluated arguments;
/// it returns a value or a [`XPathError`] (`Type` for a bad argument). It must be
/// deterministic and not panic.
///
/// ```no_run
/// use nos_data::errors::XPathError;
/// use nos_data::xpath::{XPathContext, XPathFunction, XPathValue};
///
/// /// Returns always `true`.
/// #[derive(Debug)]
/// struct Always;
///
/// impl XPathFunction for Always {
///     fn call(
///         &self,
///         _context: &XPathContext<'_>,
///         _arguments: &[XPathValue],
///     ) -> Result<XPathValue, XPathError> {
///         Ok(XPathValue::Boolean(true))
///     }
/// }
/// ```
pub trait XPathFunction: fmt::Debug + Send + Sync {
    /// Calls the function with its arguments.
    ///
    /// ```no_run
    /// use nos_data::xpath::{XPathContext, XPathFunction, XPathValue};
    /// # fn example(f: &dyn XPathFunction, c: &XPathContext<'_>) {
    /// let _r = f.call(c, &[XPathValue::Count(1.0)]);
    /// # }
    /// ```
    fn call(
        &self,
        context: &XPathContext<'_>,
        arguments: &[XPathValue],
    ) -> Result<XPathValue, XPathError>;
}

/// Parsed XPath 1.0 expression: the text, the prefix table and its compiled form (private).
///
/// ```no_run
/// use nos_data::xpath::{Expression, Prefixes};
/// # fn example() -> Result<(), nos_data::errors::XPathError> {
/// let e = Expression::parse("../mtu > 1000", &Prefixes::new())?;
/// assert_eq!(e.text(), "../mtu > 1000");
/// # Ok(()) }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expression {
    text: String,
    prefixes: Prefixes,
    tree: Expr,
    parse_depth: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Expr {
    Count(String),
    Chain(String),
    Variable(String),
    Call(String, Vec<Expr>),
    Filter(Box<Expr>, Vec<Expr>),
    Unary(usize, Box<Expr>),
    Binary(&'static str, Vec<Expr>),
    Path {
        absolute: bool,
        base: Option<Box<Expr>>,
        step: Vec<XPathStep>,
    },
}
#[derive(Debug, Clone, PartialEq, Eq)]
struct XPathStep {
    axis: XPathAxis,
    test: TestXPath,
    predicates: Vec<Expr>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
enum XPathAxis {
    Child,
    Descendant,
    Parent,
    Ancestor,
    FollowingSibling,
    PrecedingSibling,
    Following,
    Preceding,
    SelfAxis,
    DescendantOrSelf,
    AncestorOrSelf,
    Attribute,
    Namespace,
}
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum TestXPath {
    Name(Option<String>, String),
    AllOfModule(String),
    All,
    Node,
    Text,
    Comment,
    ProcessingInstruction,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Token {
    kind: TokenKind,
    start: usize,
}
#[derive(Debug, Clone, PartialEq, Eq)]
enum TokenKind {
    Name(String),
    Count(String),
    Chain(String),
    Sym(char),
    DoubleSlash,
    Axis,
    Equal,
    Different,
    Less,
    LessEqual,
    Greater,
    GreaterEqual,
    End,
}

fn blank(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n')
}
fn start_name(c: char) -> bool {
    c == '_' || c.is_alphabetic()
}
fn sequence_name(c: char) -> bool {
    start_name(c) || c.is_ascii_digit() || c == '-' || c == '.'
}

fn can_start_step(g: &TokenKind) -> bool {
    match g {
        // After `/` or `//` (and at the start of a path) a name is always a node test, even
        // `and` / `or` (XPath 1.0 §3.7: the operator names only follow an operand).
        TokenKind::Name(_) => true,
        TokenKind::Sym('.') | TokenKind::Sym('@') | TokenKind::Sym('*') => true,
        _ => false,
    }
}

fn lex(text: &str) -> Result<Vec<Token>, XPathError> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < text.len() {
        let c = match text[i..].chars().next() {
            Some(c) => c,
            None => break,
        };
        if blank(c) {
            i += c.len_utf8();
            continue;
        }
        let start = i;
        if c.is_control() {
            return Err(xpath_syntax(start, "forbidden control character"));
        }
        let push = |out: &mut Vec<Token>, kind| out.push(Token { kind, start });
        if c == '\'' || c == '"' {
            i += 1;
            let mut s = String::new();
            let mut closed = false;
            while i < text.len() {
                let cur_path = match text[i..].chars().next() {
                    Some(cur_path) => cur_path,
                    None => break,
                };
                i += cur_path.len_utf8();
                if cur_path == c {
                    closed = true;
                    break;
                }
                s.push(cur_path);
            }
            if !closed {
                return Err(xpath_syntax(start, "unclosed literal"));
            }
            push(&mut out, TokenKind::Chain(s));
            continue;
        }
        if text[i..].starts_with("..") {
            i += 2;
            push(&mut out, TokenKind::Name("..".to_owned()));
            continue;
        }
        if c.is_ascii_digit()
            || (c == '.'
                && text[i + 1..]
                    .chars()
                    .next()
                    .is_some_and(|x| x.is_ascii_digit()))
        {
            i += c.len_utf8();
            while i < text.len() && text.as_bytes()[i].is_ascii_digit() {
                i += 1;
            }
            if i < text.len() && text.as_bytes()[i] == b'.' {
                i += 1;
                while i < text.len() && text.as_bytes()[i].is_ascii_digit() {
                    i += 1;
                }
            }
            push(&mut out, TokenKind::Count(text[start..i].to_owned()));
            continue;
        }
        if start_name(c) {
            i += c.len_utf8();
            while i < text.len() {
                let cur_path = match text[i..].chars().next() {
                    Some(cur_path) => cur_path,
                    None => break,
                };
                if !sequence_name(cur_path) {
                    break;
                }
                i += cur_path.len_utf8();
            }
            if text[i..].starts_with(':') && !text[i..].starts_with("::") {
                i += 1;
                if i < text.len() {
                    let cur_path = match text[i..].chars().next() {
                        Some(cur_path) => cur_path,
                        None => break,
                    };
                    if cur_path == '*' {
                        i += 1;
                    } else if start_name(cur_path) {
                        i += cur_path.len_utf8();
                        while i < text.len() {
                            let cur_path = match text[i..].chars().next() {
                                Some(cur_path) => cur_path,
                                None => break,
                            };
                            if !sequence_name(cur_path) {
                                break;
                            }
                            i += cur_path.len_utf8();
                        }
                    } else {
                        return Err(xpath_syntax(i, "local name expected"));
                    }
                } else {
                    return Err(xpath_syntax(start, "local name expected"));
                }
            }
            push(&mut out, TokenKind::Name(text[start..i].to_owned()));
            continue;
        }
        let (n, kind) = if text[i..].starts_with("//") {
            (2, TokenKind::DoubleSlash)
        } else if text[i..].starts_with("::") {
            (2, TokenKind::Axis)
        } else if text[i..].starts_with("!=") {
            (2, TokenKind::Different)
        } else if text[i..].starts_with("<=") {
            (2, TokenKind::LessEqual)
        } else if text[i..].starts_with(">=") {
            (2, TokenKind::GreaterEqual)
        } else {
            (
                c.len_utf8(),
                match c {
                    '=' => TokenKind::Equal,
                    '<' => TokenKind::Less,
                    '>' => TokenKind::Greater,
                    _ => TokenKind::Sym(c),
                },
            )
        };
        i += n;
        push(&mut out, kind);
    }
    out.push(Token {
        kind: TokenKind::End,
        start: text.len(),
    });
    Ok(out)
}

type TokenPredicate = fn(&TokenKind) -> bool;
type XPathOperator = (&'static str, TokenPredicate);

struct Parser<'a> {
    text: &'a str,
    ts: Vec<Token>,
    i: usize,
    depth: usize,
    max_depth: usize,
    max: usize,
    prefixes: &'a Prefixes,
}
impl<'a> Parser<'a> {
    fn current(&self) -> &TokenKind {
        &self.ts[self.i].kind
    }
    fn takes(&mut self) -> TokenKind {
        let g = self.ts[self.i].kind.clone();
        if !matches!(g, TokenKind::End) {
            self.i += 1;
        }
        g
    }
    fn sym(&mut self, c: char) -> bool {
        if self.current() == &TokenKind::Sym(c) {
            self.takes();
            true
        } else {
            false
        }
    }
    fn level(
        &mut self,
        f: impl FnOnce(&mut Self) -> Result<Expr, XPathError>,
    ) -> Result<Expr, XPathError> {
        self.depth += 1;
        self.max_depth = self.max_depth.max(self.depth);
        if self.depth > self.max {
            return Err(XPathError::LimitExceeded {
                limit: XPathLimit::Depth,
            });
        }
        let r = f(self);
        self.depth -= 1;
        r
    }
    fn parse(&mut self) -> Result<Expr, XPathError> {
        let e = self.or()?;
        if !matches!(self.current(), TokenKind::End) {
            return Err(xpath_syntax(self.ts[self.i].start, "unexpected token"));
        }
        Ok(e)
    }
    fn binary(
        &mut self,
        lower: fn(&mut Self) -> Result<Expr, XPathError>,
        ops: &[XPathOperator],
    ) -> Result<Expr, XPathError> {
        let mut e = lower(self)?;
        loop {
            let found = ops
                .iter()
                .find(|(s, p)| p(self.current()).then_some(*s).is_some())
                .map(|(s, _)| *s);
            let Some(op) = found else { break };
            self.takes();
            let r = lower(self)?;
            match &mut e {
                Expr::Binary(previous, operands) if *previous == op => operands.push(r),
                _ => e = Expr::Binary(op, vec![e, r]),
            }
        }
        Ok(e)
    }
    fn or(&mut self) -> Result<Expr, XPathError> {
        self.binary(
            Self::and,
            &[("or", |g| matches!(g,TokenKind::Name(n) if n=="or"))],
        )
    }
    fn and(&mut self) -> Result<Expr, XPathError> {
        self.binary(
            Self::equal,
            &[("and", |g| matches!(g,TokenKind::Name(n) if n=="and"))],
        )
    }
    fn equal(&mut self) -> Result<Expr, XPathError> {
        self.binary(
            Self::relation,
            &[
                ("=", |g| matches!(g, TokenKind::Equal)),
                ("!=", |g| matches!(g, TokenKind::Different)),
            ],
        )
    }
    fn relation(&mut self) -> Result<Expr, XPathError> {
        self.binary(
            Self::add,
            &[
                ("<", |g| matches!(g, TokenKind::Less)),
                ("<=", |g| matches!(g, TokenKind::LessEqual)),
                (">", |g| matches!(g, TokenKind::Greater)),
                (">=", |g| matches!(g, TokenKind::GreaterEqual)),
            ],
        )
    }
    fn add(&mut self) -> Result<Expr, XPathError> {
        self.binary(
            Self::mul,
            &[
                ("+", |g| g == &TokenKind::Sym('+')),
                ("-", |g| g == &TokenKind::Sym('-')),
            ],
        )
    }
    fn mul(&mut self) -> Result<Expr, XPathError> {
        self.binary(
            Self::unary,
            &[
                ("*", |g| g == &TokenKind::Sym('*')),
                ("div", |g| matches!(g,TokenKind::Name(n) if n=="div")),
                ("mod", |g| matches!(g,TokenKind::Name(n) if n=="mod")),
            ],
        )
    }
    fn unary(&mut self) -> Result<Expr, XPathError> {
        let mut signs = 0usize;
        while self.sym('-') {
            signs = signs.saturating_add(1);
        }
        let e = self.union()?;
        Ok(if signs == 0 {
            e
        } else {
            Expr::Unary(signs, Box::new(e))
        })
    }
    fn union(&mut self) -> Result<Expr, XPathError> {
        self.binary(Self::expr_path, &[("|", |g| g == &TokenKind::Sym('|'))])
    }
    fn expr_path(&mut self) -> Result<Expr, XPathError> {
        if self.sym('/') || matches!(self.current(), TokenKind::DoubleSlash) {
            let descendant = matches!(self.current(), TokenKind::DoubleSlash);
            if descendant {
                self.takes();
            }
            if descendant && matches!(self.current(), TokenKind::End) {
                return Err(xpath_syntax(self.text.len(), "step expected after //"));
            }
            let mut ps = Vec::new();
            if can_start_step(self.current()) && !self.root_operator_follows() {
                let mut p = self.step(XPathAxis::Child)?;
                if descendant {
                    ps.push(XPathStep {
                        axis: XPathAxis::DescendantOrSelf,
                        test: TestXPath::Node,
                        predicates: vec![],
                    });
                }
                ps.append(&mut p);
                self.path_sequence(&mut ps)?;
            } else if descendant {
                let pos = self.ts.get(self.i).map_or(self.text.len(), |t| t.start);
                return Err(xpath_syntax(pos, "step expected after //"));
            }
            return Ok(Expr::Path {
                absolute: true,
                base: None,
                step: ps,
            });
        }
        if matches!(
            self.current(),
            TokenKind::Sym('.') | TokenKind::Sym('@') | TokenKind::Sym('*')
        ) || matches!(self.current(),TokenKind::Name(n) if n==".." || matches!(n.as_str(), "node" | "text" | "comment" | "processing-instruction") && self.ts.get(self.i + 1).is_some_and(|x| x.kind == TokenKind::Sym('(')))
            || (matches!(self.current(), TokenKind::Name(_))
                && !matches!(
                    self.ts.get(self.i + 1).map(|t| &t.kind),
                    Some(TokenKind::Sym('('))
                ))
        {
            let mut ps = self.step(XPathAxis::Child)?;
            self.path_sequence(&mut ps)?;
            return Ok(Expr::Path {
                absolute: false,
                base: None,
                step: ps,
            });
        }
        let mut prim = self.primary()?;
        let filters = self.predicates()?;
        if !filters.is_empty() {
            prim = Expr::Filter(Box::new(prim), filters);
        }
        let mut ps = Vec::new();
        if self.sym('/') {
            let mut p = self.step(XPathAxis::Child)?;
            ps.append(&mut p);
            self.path_sequence(&mut ps)?;
            return Ok(Expr::Path {
                absolute: false,
                base: Some(Box::new(prim)),
                step: ps,
            });
        }
        if matches!(self.current(), TokenKind::DoubleSlash) {
            self.takes();
            ps.push(XPathStep {
                axis: XPathAxis::DescendantOrSelf,
                test: TestXPath::Node,
                predicates: vec![],
            });
            let mut p = self.step(XPathAxis::Child)?;
            ps.append(&mut p);
            self.path_sequence(&mut ps)?;
            return Ok(Expr::Path {
                absolute: false,
                base: Some(Box::new(prim)),
                step: ps,
            });
        }
        Ok(prim)
    }
    /// After the root `/` alone: `and` / `or` followed by an operand (`/ and true()`) is the
    /// operator applied to the root; otherwise (`/and`, `/and = 1`) it is a node name.
    fn root_operator_follows(&self) -> bool {
        matches!(self.current(), TokenKind::Name(n) if n == "and" || n == "or")
            && matches!(
                self.ts.get(self.i + 1).map(|t| &t.kind),
                Some(
                    TokenKind::Name(_)
                        | TokenKind::Chain(_)
                        | TokenKind::Count(_)
                        | TokenKind::Sym('(' | '/' | '$' | '.' | '@' | '*')
                        | TokenKind::DoubleSlash
                )
            )
    }
    fn path_sequence(&mut self, ps: &mut Vec<XPathStep>) -> Result<(), XPathError> {
        loop {
            if self.sym('/') {
                if !can_start_step(self.current()) {
                    return Err(xpath_syntax(
                        if matches!(self.current(), TokenKind::End) {
                            self.text.len()
                        } else {
                            self.ts[self.i].start
                        },
                        "step expected after /",
                    ));
                }
                let mut p = self.step(XPathAxis::Child)?;
                ps.append(&mut p);
            } else if matches!(self.current(), TokenKind::DoubleSlash) {
                self.takes();
                ps.push(XPathStep {
                    axis: XPathAxis::DescendantOrSelf,
                    test: TestXPath::Node,
                    predicates: vec![],
                });
                if !can_start_step(self.current()) {
                    return Err(xpath_syntax(self.text.len(), "step expected after //"));
                }
                let mut p = self.step(XPathAxis::Child)?;
                ps.append(&mut p);
            } else {
                break;
            }
        }
        Ok(())
    }
    fn step(&mut self, def: XPathAxis) -> Result<Vec<XPathStep>, XPathError> {
        let mut axis = def;
        if matches!(self.current(),TokenKind::Name(n) if n=="..") {
            self.takes();
            return Ok(vec![XPathStep {
                axis: XPathAxis::Parent,
                test: TestXPath::Node,
                predicates: self.predicates()?,
            }]);
        }
        if matches!(self.current(), TokenKind::Sym('.')) {
            self.takes();
            return Ok(vec![XPathStep {
                axis: XPathAxis::SelfAxis,
                test: TestXPath::Node,
                predicates: self.predicates()?,
            }]);
        }
        if self.sym('@') {
            axis = XPathAxis::Attribute;
        } else if let TokenKind::Name(n) = self.current().clone()
            && matches!(
                self.ts.get(self.i + 1).map(|x| &x.kind),
                Some(TokenKind::Axis)
            )
        {
            self.takes();
            self.takes();
            axis = match n.as_str() {
                "child" => XPathAxis::Child,
                "descendant" => XPathAxis::Descendant,
                "parent" => XPathAxis::Parent,
                "ancestor" => XPathAxis::Ancestor,
                "following-sibling" => XPathAxis::FollowingSibling,
                "preceding-sibling" => XPathAxis::PrecedingSibling,
                "following" => XPathAxis::Following,
                "preceding" => XPathAxis::Preceding,
                "self" => XPathAxis::SelfAxis,
                "descendant-or-self" => XPathAxis::DescendantOrSelf,
                "ancestor-or-self" => XPathAxis::AncestorOrSelf,
                "attribute" => XPathAxis::Attribute,
                "namespace" => XPathAxis::Namespace,
                _ => {
                    return Err(xpath_syntax(
                        self.ts[self.i - 2].start,
                        "unknown XPath axis",
                    ));
                }
            };
        }
        let test = match self.takes() {
            TokenKind::Sym('*') => TestXPath::All,
            TokenKind::Sym('.') => TestXPath::Node,
            TokenKind::Name(n) if n == "node" && self.sym('(') => {
                if !self.sym(')') {
                    return Err(xpath_syntax(self.ts[self.i].start, "')' expected"));
                }
                TestXPath::Node
            }
            TokenKind::Name(n) if n == "text" && self.sym('(') => {
                if !self.sym(')') {
                    return Err(xpath_syntax(self.ts[self.i].start, "')' expected"));
                }
                TestXPath::Text
            }
            TokenKind::Name(n) if n == "comment" && self.sym('(') => {
                if !self.sym(')') {
                    return Err(xpath_syntax(self.ts[self.i].start, "')' expected"));
                }
                TestXPath::Comment
            }
            TokenKind::Name(n) if n == "processing-instruction" && self.sym('(') => {
                if !self.sym(')') {
                    if !matches!(self.takes(), TokenKind::Chain(_)) {
                        return Err(xpath_syntax(self.ts[self.i].start, "target expected"));
                    }
                    if !self.sym(')') {
                        return Err(xpath_syntax(self.ts[self.i].start, "')' expected"));
                    }
                }
                TestXPath::ProcessingInstruction
            }
            TokenKind::Name(n) => {
                let (p, l) = n
                    .split_once(':')
                    .map_or((None, n.as_str()), |(p, l)| (Some(p.to_owned()), l));
                if l == "*" {
                    let path_prefix = p.clone().unwrap_or_else(String::new);
                    if self.prefixes.module(&path_prefix).is_none() {
                        return Err(XPathError::UnknownPrefix { path_prefix });
                    }
                    return Ok(vec![XPathStep {
                        axis,
                        test: TestXPath::AllOfModule(path_prefix),
                        predicates: self.predicates()?,
                    }]);
                }
                if let Some(ref prefix) = p
                    && self.prefixes.module(prefix).is_none()
                {
                    return Err(XPathError::UnknownPrefix {
                        path_prefix: prefix.clone(),
                    });
                }
                TestXPath::Name(p, l.to_owned())
            }
            _ => {
                return Err(xpath_syntax(
                    if matches!(self.current(), TokenKind::End) {
                        self.text.len()
                    } else {
                        self.ts[self.i.saturating_sub(1)].start
                    },
                    "node test expected",
                ));
            }
        };
        Ok(vec![XPathStep {
            axis,
            test,
            predicates: self.predicates()?,
        }])
    }
    fn predicates(&mut self) -> Result<Vec<Expr>, XPathError> {
        let mut p = Vec::new();
        while self.sym('[') {
            if matches!(self.current(), TokenKind::End) {
                return Err(xpath_syntax(
                    self.text.len(),
                    "predicate expression expected",
                ));
            }
            let e = self.level(|s| s.or())?;
            if !self.sym(']') {
                let position = if matches!(self.current(), TokenKind::End) {
                    self.text.len()
                } else {
                    self.ts[self.i].start
                };
                return Err(xpath_syntax(position, "']' expected"));
            }
            p.push(e);
        }
        Ok(p)
    }
    fn arguments(&mut self) -> Result<Vec<Expr>, XPathError> {
        self.depth += 1;
        self.max_depth = self.max_depth.max(self.depth);
        if self.depth > self.max {
            return Err(XPathError::LimitExceeded {
                limit: XPathLimit::Depth,
            });
        }
        let r = (|| {
            let mut a = Vec::new();
            if !self.sym(')') {
                loop {
                    a.push(self.or()?);
                    if self.sym(')') {
                        break;
                    }
                    if !self.sym(',') {
                        return Err(xpath_syntax(self.ts[self.i].start, "',' expected"));
                    }
                }
            }
            Ok(a)
        })();
        self.depth -= 1;
        r
    }
    fn primary(&mut self) -> Result<Expr, XPathError> {
        match self.takes() {
            TokenKind::Count(n) => Ok(Expr::Count(n)),
            TokenKind::Chain(s) => Ok(Expr::Chain(s)),
            TokenKind::Sym('$') => match self.takes() {
                TokenKind::Name(n) => Ok(Expr::Variable(n)),
                _ => Err(xpath_syntax(
                    self.ts[self.i].start,
                    "variable name expected",
                )),
            },
            TokenKind::Sym('(') => {
                let e = self.level(|s| s.or())?;
                if !self.sym(')') {
                    return Err(xpath_syntax(self.ts[self.i].start, "')' expected"));
                }
                let predicates = self.predicates()?;
                if predicates.is_empty() {
                    Ok(e)
                } else {
                    Ok(Expr::Filter(Box::new(e), predicates))
                }
            }
            TokenKind::Name(n) if self.sym('(') => {
                let args = self.arguments()?;
                Ok(Expr::Call(n, args))
            }
            TokenKind::Name(n) => {
                let (p, l) = n
                    .split_once(':')
                    .map_or((None, n.as_str()), |(p, l)| (Some(p.to_owned()), l));
                if let Some(ref prefix) = p
                    && self.prefixes.module(prefix).is_none()
                {
                    return Err(XPathError::UnknownPrefix {
                        path_prefix: prefix.clone(),
                    });
                }
                Ok(Expr::Path {
                    absolute: false,
                    base: None,
                    step: vec![XPathStep {
                        axis: XPathAxis::Child,
                        test: TestXPath::Name(p, l.to_owned()),
                        predicates: self.predicates()?,
                    }],
                })
            }
            _ => Err(xpath_syntax(
                if matches!(self.current(), TokenKind::End) {
                    self.text.len()
                } else {
                    self.ts[self.i.saturating_sub(1)].start
                },
                "expression expected",
            )),
        }
    }
}

impl Expression {
    /// Parses `text` with the default limits ([`XPathLimits::default`]).
    ///
    /// Full XPath 1.0: the 13 axes, predicates, operators (`or`, `and`, `=`, `!=`, `<`,
    /// `<=`, `>`, `>=`, `+`, `-`, `*`, `div`, `mod`, `|`, `-` unary), literals, variables
    /// `$name`, function calls. Prefixes come from `prefixes`; an unknown prefix is
    /// an error (`RFC7950-6.4-MUST-2`, `RFC7950-6.4-MUST-3`). Function names are
    /// **not** checked here (a function added by `with_function` is only known
    /// at evaluation): `UnknownFunction` comes only from `evaluate`.
    ///
    /// Errors: `Syntax { position, reason }` (position = byte offset in UTF-8 of the first
    /// faulty character, equal to the text length if the expression ends too early; empty text
    /// is an error at position 0), `UnknownPrefix`,
    /// `LimitExceeded { Depth | TextLength }`. Complexity O(text length).
    ///
    /// ```no_run
    /// use nos_data::xpath::{Expression, Prefixes};
    /// # fn example() -> Result<(), nos_data::errors::XPathError> {
    /// let p = Prefixes::new().with("ex", "ex-reseau");
    /// let e = Expression::parse("count(/ex:reseau/interface) > 0", &p)?;
    /// assert_eq!(e.text(), "count(/ex:reseau/interface) > 0");
    /// assert!(Expression::parse("autre:x", &p).is_err()); // unknown prefix
    /// # Ok(()) }
    /// ```
    pub fn parse(text: &str, prefixes: &Prefixes) -> Result<Expression, XPathError> {
        Self::parse_with_limits(text, prefixes, &XPathLimits::default())
    }

    /// Like [`Expression::parse`], with chosen limits (`text_length` bounds the text,
    /// `depth` the nesting).
    ///
    /// ```no_run
    /// use nos_data::xpath::{Expression, XPathLimits, Prefixes};
    /// # fn example() {
    /// let l = XPathLimits { text_length: 8, ..XPathLimits::default() };
    /// assert!(Expression::parse_with_limits("a/b/c/d/e/f", &Prefixes::new(), &l).is_err());
    /// # }
    /// ```
    pub fn parse_with_limits(
        text: &str,
        prefixes: &Prefixes,
        limits: &XPathLimits,
    ) -> Result<Expression, XPathError> {
        if text.len() > limits.text_length {
            return Err(XPathError::LimitExceeded {
                limit: XPathLimit::TextLength,
            });
        }
        let ts = lex(text)?;
        let mut parser = Parser {
            text,
            ts,
            i: 0,
            depth: 0,
            max_depth: 0,
            max: limits.depth,
            prefixes,
        };
        let tree = parser.parse()?;
        let parse_depth = parser.max_depth;
        Ok(Expression {
            text: text.to_owned(),
            prefixes: prefixes.clone(),
            tree,
            parse_depth,
        })
    }

    /// Text of the expression, as received.
    ///
    /// ```no_run
    /// # fn example(e: &nos_data::xpath::Expression) { let _t: &str = e.text(); }
    /// ```
    pub fn text(&self) -> &str {
        &self.text
    }

    /// Prefix table of the expression.
    ///
    /// ```no_run
    /// # fn example(e: &nos_data::xpath::Expression) { let _p = e.prefixes(); }
    /// ```
    pub fn prefixes(&self) -> &Prefixes {
        &self.prefixes
    }

    /// Evaluates the expression: the context node is that of the context (position 1, size 1).
    ///
    /// Errors: see the module table. Complexity: bounded by `limits.steps`.
    ///
    /// ```no_run
    /// use nos_data::xpath::{XPathContext, Expression, XPathValue};
    /// # fn example(e: &Expression, c: &XPathContext<'_>) -> Result<(), nos_data::errors::XPathError> {
    /// match e.evaluate(c)? {
    ///     XPathValue::Nodes(n) => println!("{} node(s)", n.len()),
    ///     other => println!("{other:?}"),
    /// }
    /// # Ok(()) }
    /// ```
    pub fn evaluate(&self, context: &XPathContext<'_>) -> Result<XPathValue, XPathError> {
        if !context.node.is_root()
            && context.tree.obtain(&context.node).is_none()
            && !(context.absent_context && schema_of_node(context, &context.node).is_some())
        {
            return Err(XPathError::NodeUnknown {
                path: context.node.clone(),
            });
        }
        verify_schema_prefixes(context, &self.prefixes, &self.tree)?;
        if self.parse_depth.max(expr_depth(&self.tree, 0)) > context.limits.depth {
            return Err(XPathError::LimitExceeded {
                limit: XPathLimit::Depth,
            });
        }
        {
            let focus = Focus {
                node: &context.node,
                position: context.position,
                last: context.context_size,
            };
            evaluate_expr(
                &self.tree,
                context,
                &self.prefixes,
                &mut EvalState::new(context),
                &focus,
            )
        }
    }

    /// Evaluates then converts by `boolean()`: this is the result of a `must` or a `when`.
    ///
    /// ```no_run
    /// # fn example(e: &nos_data::xpath::Expression, c: &nos_data::xpath::XPathContext<'_>) {
    /// let _vrai: Result<bool, _> = e.evaluate_boolean(c);
    /// # }
    /// ```
    pub fn evaluate_boolean(&self, context: &XPathContext<'_>) -> Result<bool, XPathError> {
        Ok(self.evaluate(context)?.as_boolean())
    }

    /// Evaluates and returns the node set (without duplicates, in document order). `Type` if the
    /// result is not a node set.
    ///
    /// ```no_run
    /// # fn example(e: &nos_data::xpath::Expression, c: &nos_data::xpath::XPathContext<'_>) {
    /// let _noeuds: Result<Vec<nos_data::path::DataPath>, _> = e.evaluate_nodes(c);
    /// # }
    /// ```
    pub fn evaluate_nodes(&self, context: &XPathContext<'_>) -> Result<Vec<DataPath>, XPathError> {
        match self.evaluate(context)? {
            XPathValue::Nodes(n) => Ok(n),
            _ => Err(xpath_type("a node set was expected")),
        }
    }
}

/// Evaluation context: the accessible tree, the context node, the variables, the added
/// functions and the limits.
///
/// ```no_run
/// use nos_data::path::DataPath;
/// use nos_data::xpath::{XPathContext, XPathValue};
/// # fn example(a: &nos_data::tree::DataTree) {
/// let c = XPathContext::new(a, &DataPath::root())
///     .with_variable("seuil", XPathValue::Count(10.0));
/// assert!(c.variable("seuil").is_some());
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct XPathContext<'a> {
    tree: &'a DataTree,
    node: DataPath,
    current: DataPath,
    position: usize,
    context_size: usize,
    variables: BTreeMap<String, XPathValue>,
    functions: BTreeMap<String, Arc<dyn XPathFunction>>,
    limits: XPathLimits,
    masks: Vec<DataPath>,
    dummies: Vec<DataPath>,
    absent_context: bool,
    string_comparison: bool,
}

impl<'a> XPathContext<'a> {
    /// Context on `tree` with `context_node` as context node (the root: empty path),
    /// without added variable or function, with the default limits. No check here: a context
    /// node absent from the tree is reported at evaluation (`NodeUnknown`).
    ///
    /// ```no_run
    /// use nos_data::path::DataPath;
    /// use nos_data::xpath::XPathContext;
    /// # fn example(a: &nos_data::tree::DataTree) {
    /// let c = XPathContext::new(a, &DataPath::root());
    /// assert!(c.context_node().is_root());
    /// # }
    /// ```
    pub fn new(tree: &'a DataTree, context_node: &DataPath) -> XPathContext<'a> {
        XPathContext {
            tree,
            node: context_node.clone(),
            current: context_node.clone(),
            position: 1,
            context_size: 1,
            variables: BTreeMap::new(),
            functions: BTreeMap::new(),
            limits: XPathLimits::default(),
            masks: Vec::new(),
            dummies: Vec::new(),
            absent_context: false,
            string_comparison: false,
        }
    }

    /// Enables NSO string-order relational comparisons (`<`, `<=`, `>`, `>=`) when both operands
    /// are strings (so `'9' > '11'` is `true`; use `number()` for numeric comparison).
    pub fn with_string_comparison(mut self, active: bool) -> XPathContext<'a> {
        self.string_comparison = active;
        self
    }

    /// `true` if string-order relational comparison is enabled.
    pub fn string_comparison(&self) -> bool {
        self.string_comparison
    }

    /// Registers the project's XPath compatibility extensions (`string-compare`, `compare`, `min`, `max`,
    /// `avg`, `band`, `bor`, `bxor`, `bnot`, `sort-by`) and enables NSO string-order relational
    /// comparisons.
    pub fn with_nso_extensions(mut self) -> XPathContext<'a> {
        self.string_comparison = true;
        for (name, function) in nso_extension_functions() {
            self.functions.insert(name.to_owned(), function);
        }
        self
    }

    /// Accepts a context node that is **absent** from the tree (its path must still resolve in
    /// the schema): the relative steps (`..`, siblings by name) work from where the node would
    /// be. Used to evaluate the `when` of a node that does not exist yet (RFC 7950 §7.21.5:
    /// the context node of a `when` on a node being created). The value of the absent node
    /// itself stays unavailable.
    ///
    /// ```no_run
    /// use nos_data::path::DataPath;
    /// # fn example(c: nos_data::xpath::XPathContext<'_>) {
    /// let c = c.with_absent_context();
    /// # let _ = c;
    /// # }
    /// ```
    pub fn with_absent_context(mut self) -> XPathContext<'a> {
        self.absent_context = true;
        self
    }

    /// Defines the variable `$name` (without the `$`); an already defined variable is replaced. Usage:
    /// J3 templates.
    ///
    /// ```no_run
    /// use nos_data::xpath::XPathValue;
    /// # fn example(c: nos_data::xpath::XPathContext<'_>) {
    /// let c = c.with_variable("nom", XPathValue::Chain("eth0".to_owned()));
    /// assert!(c.variable("nom").is_some());
    /// # }
    /// ```
    pub fn with_variable(mut self, name: &str, value: XPathValue) -> XPathContext<'a> {
        self.variables.insert(name.to_owned(), value);
        self
    }

    /// Replaces the limits.
    ///
    /// ```no_run
    /// use nos_data::xpath::XPathLimits;
    /// # fn example(c: nos_data::xpath::XPathContext<'_>) {
    /// let c = c.with_limits(XPathLimits { steps: 1000, ..XPathLimits::default() });
    /// assert_eq!(c.limits().steps, 1000);
    /// # }
    /// ```
    pub fn with_limits(mut self, limits: XPathLimits) -> XPathContext<'a> {
        self.limits = limits;
        self
    }

    /// Adds the function `name` (without prefix); a function of the same name is replaced. It never
    /// replaces a base function nor one of RFC 7950 §10.
    ///
    /// ```no_run
    /// use std::sync::Arc;
    /// use nos_data::xpath::XPathFunction;
    /// # fn example(c: nos_data::xpath::XPathContext<'_>, f: Arc<dyn XPathFunction>) {
    /// let c = c.with_function("compare", f);
    /// assert!(c.function("compare").is_some());
    /// # }
    /// ```
    pub fn with_function(
        mut self,
        name: &str,
        function: Arc<dyn XPathFunction>,
    ) -> XPathContext<'a> {
        self.functions.insert(name.to_owned(), function);
        self
    }

    /// Removes from the accessible tree the nodes of `paths` **and their descendants** (they are no longer
    /// found by any step, any axis, any function). A path absent from the tree is ignored.
    /// Rule of RFC 7950 §7.21.5: the accessible tree excludes nodes whose `when` is false; for
    /// a `when` of a `uses`, `augment`, `choice` or `case`, the tree is also modified "tentatively"
    /// by removing the instances of the nodes added by this statement. Repeated calls: the masks
    /// add up.
    ///
    /// ```no_run
    /// use nos_data::path::DataPath;
    /// # fn example(c: nos_data::xpath::XPathContext<'_>, bogus: Vec<DataPath>) {
    /// let c = c.with_masked_nodes(bogus);
    /// assert!(c.masked_nodes().len() <= 1_000_000);
    /// # }
    /// ```
    pub fn with_masked_nodes(mut self, paths: Vec<DataPath>) -> XPathContext<'a> {
        self.masks.extend(paths);
        self
    }

    /// Replaces in the accessible tree each node of `paths` with a **dummy node**: same name,
    /// no value or child. Rule of RFC 7950 §7.21.5 for the `when` of a data node:
    /// the context node is a dummy node. An **absent** path is **ignored** (nothing
    /// is created): the validation of J2 only evaluates nodes that are present. A mask takes precedence over a
    /// dummy node.
    ///
    /// ```no_run
    /// use nos_data::path::DataPath;
    /// # fn example(c: nos_data::xpath::XPathContext<'_>, node: DataPath) {
    /// let c = c.with_dummy_nodes(vec![node]);
    /// assert_eq!(c.dummy_nodes().len(), 1);
    /// # }
    /// ```
    pub fn with_dummy_nodes(mut self, paths: Vec<DataPath>) -> XPathContext<'a> {
        self.dummies.extend(paths);
        self
    }

    /// The masked paths.
    ///
    /// ```no_run
    /// # fn example(c: &nos_data::xpath::XPathContext<'_>) { let _m = c.masked_nodes(); }
    /// ```
    pub fn masked_nodes(&self) -> &[DataPath] {
        &self.masks
    }

    /// The paths replaced by a dummy node.
    ///
    /// ```no_run
    /// # fn example(c: &nos_data::xpath::XPathContext<'_>) { let _f = c.dummy_nodes(); }
    /// ```
    pub fn dummy_nodes(&self) -> &[DataPath] {
        &self.dummies
    }

    /// The accessible tree.
    ///
    /// ```no_run
    /// # fn example(c: &nos_data::xpath::XPathContext<'_>) { let _a = c.tree(); }
    /// ```
    pub fn tree(&self) -> &'a DataTree {
        self.tree
    }

    /// The context node (also the value of `current()`).
    ///
    /// ```no_run
    /// # fn example(c: &nos_data::xpath::XPathContext<'_>) { let _n = c.context_node(); }
    /// ```
    pub fn context_node(&self) -> &DataPath {
        &self.node
    }

    /// The limits in force.
    ///
    /// ```no_run
    /// # fn example(c: &nos_data::xpath::XPathContext<'_>) { let _l = c.limits(); }
    /// ```
    pub fn limits(&self) -> &XPathLimits {
        &self.limits
    }

    /// Value of the variable `$name`, if it is defined.
    ///
    /// ```no_run
    /// # fn example(c: &nos_data::xpath::XPathContext<'_>) { assert!(c.variable("absente").is_none()); }
    /// ```
    pub fn variable(&self, name: &str) -> Option<&XPathValue> {
        self.variables.get(name)
    }

    /// Added function of this name, if it exists.
    ///
    /// ```no_run
    /// # fn example(c: &nos_data::xpath::XPathContext<'_>) { assert!(c.function("absente").is_none()); }
    /// ```
    pub fn function(&self, name: &str) -> Option<&Arc<dyn XPathFunction>> {
        self.functions.get(name)
    }
}

fn xpath_type(reason: &str) -> XPathError {
    XPathError::Type {
        reason: reason.to_owned(),
    }
}
fn xpath_syntax(position: usize, reason: &str) -> XPathError {
    XPathError::Syntax {
        position,
        reason: reason.to_owned(),
    }
}

fn expr_depth(expr: &Expr, level: usize) -> usize {
    let mut max = level;
    let mut pending = vec![(expr, level)];
    while let Some((e, depth)) = pending.pop() {
        max = max.max(depth);
        match e {
            Expr::Call(_, args) => pending.extend(args.iter().map(|x| (x, depth + 1))),
            Expr::Path { base, step, .. } => {
                pending.extend(base.iter().map(|x| (x.as_ref(), depth)));
                pending.extend(
                    step.iter()
                        .flat_map(|step| step.predicates.iter().map(|x| (x, depth + 1))),
                );
            }
            Expr::Filter(base, predicates) => {
                pending.push((base, depth));
                pending.extend(predicates.iter().map(|x| (x, depth + 1)));
            }
            Expr::Unary(_, x) => pending.push((x, depth)),
            Expr::Binary(_, xs) => pending.extend(xs.iter().map(|x| (x, depth))),
            _ => {}
        }
    }
    max
}

fn verify_schema_prefixes(
    c: &XPathContext<'_>,
    p: &Prefixes,
    expr: &Expr,
) -> Result<(), XPathError> {
    let mut prefixes = Vec::new();
    let mut pending = vec![expr];
    while let Some(expr) = pending.pop() {
        match expr {
            Expr::Path { base, step, .. } => {
                if let Some(base) = base {
                    pending.push(base);
                }
                for step in step {
                    match &step.test {
                        TestXPath::Name(Some(pre), _) | TestXPath::AllOfModule(pre) => {
                            prefixes.push(pre.clone())
                        }
                        _ => {}
                    }
                    pending.extend(step.predicates.iter());
                }
            }
            Expr::Filter(base, predicates) => {
                pending.push(base);
                pending.extend(predicates.iter());
            }
            Expr::Call(_, args) => pending.extend(args.iter()),
            Expr::Unary(_, e) => pending.push(e),
            Expr::Binary(_, xs) => pending.extend(xs.iter()),
            _ => {}
        }
    }
    for prefix in prefixes {
        let Some(module) = p.module(&prefix) else {
            continue;
        };
        if c.tree.schema().module(module).is_none() {
            return Err(XPathError::UnknownPrefix {
                path_prefix: prefix,
            });
        }
    }
    Ok(())
}
fn chain_xpath(text: String, c: &XPathContext<'_>) -> Result<XPathValue, XPathError> {
    if text.len() > c.limits.text_length {
        return Err(XPathError::LimitExceeded {
            limit: XPathLimit::TextLength,
        });
    }
    Ok(XPathValue::Chain(text))
}

fn evaluate_expr(
    expr: &Expr,
    c: &XPathContext<'_>,
    p: &Prefixes,
    st: &mut EvalState,
    focus: &Focus,
) -> Result<XPathValue, XPathError> {
    st.step(c)?;
    match expr {
        Expr::Count(n) => Ok(XPathValue::Count(count_from_string(n))),
        Expr::Chain(s) => Ok(XPathValue::Chain(s.clone())),
        Expr::Variable(n) => c
            .variable(n)
            .cloned()
            .ok_or_else(|| XPathError::AbsentVariable { name: n.clone() }),
        Expr::Unary(n, e) => {
            let v = evaluate_expr(e, c, p, st, focus)?.in_count(c)?;
            Ok(XPathValue::Count(if n % 2 == 0 { v } else { -v }))
        }
        Expr::Binary(op, operands) => {
            let mut values = operands.iter();
            let mut result = evaluate_expr(
                values.next().ok_or_else(|| xpath_type("empty sequence"))?,
                c,
                p,
                st,
                focus,
            )?;
            for operand in values {
                if *op == "and" && !result.as_boolean() {
                    return Ok(XPathValue::Boolean(false));
                }
                if *op == "or" && result.as_boolean() {
                    return Ok(XPathValue::Boolean(true));
                }
                let y = evaluate_expr(operand, c, p, st, focus)?;
                result = match *op {
                    "and" => Ok(XPathValue::Boolean(y.as_boolean())),
                    "or" => Ok(XPathValue::Boolean(y.as_boolean())),
                    "|" => {
                        let (XPathValue::Nodes(mut l), XPathValue::Nodes(r)) = (result, y) else {
                            return Err(xpath_type("union requires node sets"));
                        };
                        l.extend(r);
                        sort_set(&mut l, c, st)?;
                        check_size(c, l.len())?;
                        Ok(XPathValue::Nodes(l))
                    }
                    "=" | "!=" | "<" | "<=" | ">" | ">=" => {
                        Ok(XPathValue::Boolean(compare_xpath(&result, &y, op, c, st)?))
                    }
                    "+" | "-" | "*" | "div" | "mod" => {
                        let (a, b) = (result.in_count(c)?, y.in_count(c)?);
                        Ok(XPathValue::Count(match *op {
                            "+" => a + b,
                            "-" => a - b,
                            "*" => a * b,
                            "div" => a / b,
                            _ => a % b,
                        }))
                    }
                    _ => Err(xpath_type("unknown operator")),
                }?;
            }
            Ok(result)
        }
        Expr::Path {
            absolute,
            base,
            step,
        } => {
            let seeds = if let Some(b) = base {
                match evaluate_expr(b, c, p, st, focus)? {
                    XPathValue::Nodes(v) => v,
                    _ => return Err(xpath_type("path requires a node set")),
                }
            } else if *absolute {
                vec![DataPath::root()]
            } else {
                vec![focus.node.clone()]
            };
            evaluate_step(seeds, step, c, p, st)
        }
        Expr::Filter(base, predicates) => {
            let mut nodes = match evaluate_expr(base, c, p, st, focus)? {
                XPathValue::Nodes(nodes) => nodes,
                _ => return Err(xpath_type("filter requires a node set")),
            };
            for pred in predicates {
                let size = nodes.len();
                let mut kept = Vec::new();
                for (i, node) in nodes.into_iter().enumerate() {
                    let local_focus = Focus {
                        node: &node,
                        position: i + 1,
                        last: size,
                    };
                    st.depth += 1;
                    if st.depth > c.limits.depth {
                        st.depth -= 1;
                        return Err(XPathError::LimitExceeded {
                            limit: XPathLimit::Depth,
                        });
                    }
                    let shortcut = predicate_sibling(pred, &local_focus, c, p, st)?;
                    let value = match shortcut {
                        Some(b) => XPathValue::Boolean(b),
                        None => evaluate_expr(pred, c, p, st, &local_focus)?,
                    };
                    st.depth -= 1;
                    if matches!(value, XPathValue::Count(n) if n == local_focus.position as f64)
                        || (!matches!(value, XPathValue::Count(_)) && value.as_boolean())
                    {
                        kept.push(node);
                    }
                }
                nodes = kept;
            }
            check_size(c, nodes.len())?;
            Ok(XPathValue::Nodes(nodes))
        }
        Expr::Call(n, args) => {
            st.depth += 1;
            if st.depth > c.limits.depth {
                st.depth -= 1;
                return Err(XPathError::LimitExceeded {
                    limit: XPathLimit::Depth,
                });
            }
            let mut vals = Vec::with_capacity(args.len());
            for a in args {
                vals.push(evaluate_expr(a, c, p, st, focus)?);
            }
            let result = call(n, &vals, c, p, st, focus);
            st.depth -= 1;
            result
        }
    }
}

#[derive(Clone)]
struct Focus<'a> {
    node: &'a DataPath,
    position: usize,
    last: usize,
}
struct EvalState {
    rank: std::sync::OnceLock<HashMap<DataPath, usize>>,
    sibling_groups: HashMap<DataPath, Vec<DataPath>>,
    index_siblings: HashMap<DataPath, HashMap<DataPath, usize>>,
    steps: u64,
    depth: usize,
}
impl EvalState {
    fn new(_: &XPathContext<'_>) -> Self {
        Self {
            rank: std::sync::OnceLock::new(),
            sibling_groups: HashMap::new(),
            index_siblings: HashMap::new(),
            steps: 0,
            depth: 0,
        }
    }
    fn step(&mut self, c: &XPathContext<'_>) -> Result<(), XPathError> {
        self.steps = self.steps.saturating_add(1);
        if self.steps > c.limits.steps {
            Err(XPathError::LimitExceeded {
                limit: XPathLimit::Steps,
            })
        } else {
            Ok(())
        }
    }
    fn rank(&mut self, c: &XPathContext<'_>, p: &DataPath) -> Result<usize, XPathError> {
        if self.rank.get().is_none() {
            let mut rank = HashMap::new();
            rank.insert(DataPath::root(), 0);
            for (i, (path, _)) in c.tree.browse().enumerate() {
                self.step(c)?;
                rank.insert(path, i + 1);
            }
            let _ = self.rank.set(rank);
        }
        Ok(match self.rank.get().and_then(|r| r.get(p)) {
            Some(rank) => *rank,
            None => usize::MAX,
        })
    }
    fn sibling_group(
        &mut self,
        c: &XPathContext<'_>,
        parent: &DataPath,
    ) -> Result<Vec<DataPath>, XPathError> {
        if let Some(nodes) = self.sibling_groups.get(parent) {
            return Ok(nodes.clone());
        }
        let nodes = tested_children(parent, &TestXPath::Node, c, &Prefixes::new(), self)?;
        let positions = nodes
            .iter()
            .enumerate()
            .map(|(i, node)| (node.clone(), i))
            .collect();
        self.index_siblings.insert(parent.clone(), positions);
        self.sibling_groups.insert(parent.clone(), nodes.clone());
        Ok(nodes)
    }
    fn sibling_position(
        &mut self,
        c: &XPathContext<'_>,
        node: &DataPath,
    ) -> Result<Option<(usize, usize)>, XPathError> {
        let Some(parent) = node.parent() else {
            return Ok(None);
        };
        if !self.sibling_groups.contains_key(&parent) {
            let _ = self.sibling_group(c, &parent)?;
        }
        let len = self.sibling_groups.get(&parent).map_or(0, Vec::len);
        let position = self
            .index_siblings
            .get(&parent)
            .and_then(|index| index.get(node))
            .copied();
        Ok(position.map(|i| (i, len)))
    }
}
fn check_size(c: &XPathContext<'_>, n: usize) -> Result<(), XPathError> {
    if n > c.limits.set_size {
        Err(XPathError::LimitExceeded {
            limit: XPathLimit::SetSize,
        })
    } else {
        Ok(())
    }
}

fn descendants(
    c: &XPathContext<'_>,
    from: &DataPath,
    include: bool,
    st: &mut EvalState,
) -> Result<Vec<DataPath>, XPathError> {
    let mut out = Vec::new();
    let mut stack = vec![from.clone()];
    while let Some(path) = stack.pop() {
        st.step(c)?;
        if (include || path != *from) && accessible(c, &path) {
            out.push(path.clone());
        }
        let mut kids = tested_children(&path, &TestXPath::Node, c, &Prefixes::new(), st)?;
        kids.reverse();
        stack.extend(kids);
    }
    Ok(out)
}
fn accessible(c: &XPathContext<'_>, p: &DataPath) -> bool {
    !c.masks.iter().any(|m| p.steps().starts_with(m.steps()))
}
fn evaluate_step(
    mut nodes: Vec<DataPath>,
    step: &[XPathStep],
    c: &XPathContext<'_>,
    prefixes: &Prefixes,
    st: &mut EvalState,
) -> Result<XPathValue, XPathError> {
    for step in step {
        if step.predicates.is_empty()
            && matches!(
                step.axis,
                XPathAxis::FollowingSibling | XPathAxis::PrecedingSibling
            )
        {
            nodes = union_siblings(&nodes, step, c, prefixes, st)?;
            check_size(c, nodes.len())?;
            continue;
        }
        let only = nodes.len() <= 1;
        let inverse_axis = matches!(
            step.axis,
            XPathAxis::Ancestor
                | XPathAxis::AncestorOrSelf
                | XPathAxis::Preceding
                | XPathAxis::PrecedingSibling
        );
        let mut next = Vec::new();
        for n in nodes {
            st.step(c)?;
            let mut axis_nodes: Vec<DataPath> = if matches!(step.axis, XPathAxis::Child) {
                tested_children(&n, &step.test, c, prefixes, st)?
            } else {
                axis(&n, &step.axis, c, st)?
                    .into_iter()
                    .filter(|q| node_test(q, &step.test, c, prefixes))
                    .collect()
            };
            if matches!(
                step.axis,
                XPathAxis::Preceding | XPathAxis::PrecedingSibling
            ) {
                axis_nodes.reverse();
            }
            for pred in &step.predicates {
                let size = axis_nodes.len();
                let mut kept = Vec::new();
                for (i, q) in axis_nodes.into_iter().enumerate() {
                    let f = Focus {
                        node: &q,
                        position: i + 1,
                        last: size,
                    };
                    st.depth += 1;
                    if st.depth > c.limits.depth {
                        st.depth -= 1;
                        return Err(XPathError::LimitExceeded {
                            limit: XPathLimit::Depth,
                        });
                    }
                    let shortcut = predicate_sibling(pred, &f, c, prefixes, st)?;
                    let v = match shortcut {
                        Some(b) => XPathValue::Boolean(b),
                        None => evaluate_expr(pred, c, prefixes, st, &f)?,
                    };
                    st.depth -= 1;
                    let yes = match v {
                        XPathValue::Count(x) => x == f.position as f64,
                        _ => v.as_boolean(),
                    };
                    if yes {
                        kept.push(q);
                    }
                }
                axis_nodes = kept;
            }
            next.extend(axis_nodes);
        }
        if only && !inverse_axis {
            // A single starting point and a forward axis: already in document order, without duplicates.
        } else {
            sort_set(&mut next, c, st)?;
        }
        check_size(c, next.len())?;
        nodes = next;
    }
    Ok(XPathValue::Nodes(nodes))
}

fn union_siblings(
    sources: &[DataPath],
    step: &XPathStep,
    c: &XPathContext<'_>,
    prefixes: &Prefixes,
    st: &mut EvalState,
) -> Result<Vec<DataPath>, XPathError> {
    let mut groups: HashMap<DataPath, Vec<usize>> = HashMap::new();
    for source in sources {
        st.step(c)?;
        let Some(parent) = source.parent() else {
            continue;
        };
        if let Some((position, _)) = st.sibling_position(c, source)? {
            groups.entry(parent).or_default().push(position);
        }
    }
    let mut outcome = Vec::new();
    for (parent, positions) in groups {
        if positions.is_empty() {
            continue;
        }
        let children = st.sibling_group(c, &parent)?;
        let minimum = positions.iter().copied().min().unwrap_or(usize::MAX);
        let maximum = positions.iter().copied().max().unwrap_or(0);
        let start = if matches!(step.axis, XPathAxis::FollowingSibling) {
            minimum.saturating_add(1)
        } else {
            0
        };
        let end = if matches!(step.axis, XPathAxis::PrecedingSibling) {
            maximum
        } else {
            children.len()
        };
        outcome.extend(
            children
                .into_iter()
                .skip(start)
                .take(end.saturating_sub(start))
                .filter(|child| node_test(child, &step.test, c, prefixes)),
        );
    }
    sort_set(&mut outcome, c, st)?;
    Ok(outcome)
}

fn predicate_sibling(
    expr: &Expr,
    focus: &Focus,
    c: &XPathContext<'_>,
    prefixes: &Prefixes,
    st: &mut EvalState,
) -> Result<Option<bool>, XPathError> {
    let Expr::Path {
        absolute: false,
        base: None,
        step,
    } = expr
    else {
        return Ok(None);
    };
    let [step] = step.as_slice() else {
        return Ok(None);
    };
    if !step.predicates.is_empty()
        || !matches!(
            step.axis,
            XPathAxis::FollowingSibling | XPathAxis::PrecedingSibling
        )
    {
        return Ok(None);
    }
    let Some((position, len)) = st.sibling_position(c, focus.node)? else {
        return Ok(Some(false));
    };
    let Some(parent) = focus.node.parent() else {
        return Ok(Some(false));
    };
    let (start, end) = if matches!(step.axis, XPathAxis::FollowingSibling) {
        (position + 1, len)
    } else {
        (0, position)
    };
    for i in start..end {
        st.step(c)?;
        if st
            .sibling_groups
            .get(&parent)
            .and_then(|siblings| siblings.get(i))
            .is_some_and(|node| node_test(node, &step.test, c, prefixes))
        {
            return Ok(Some(true));
        }
    }
    Ok(Some(false))
}
fn axis(
    n: &DataPath,
    a: &XPathAxis,
    c: &XPathContext<'_>,
    st: &mut EvalState,
) -> Result<Vec<DataPath>, XPathError> {
    let one = |q: Option<DataPath>| q.into_iter().collect();
    Ok(match a {
        XPathAxis::Child => tested_children(n, &TestXPath::Node, c, &Prefixes::new(), st)?,
        XPathAxis::Parent => one(n.parent()),
        XPathAxis::SelfAxis => one(Some(n.clone())),
        XPathAxis::Descendant => descendants(c, n, false, st)?,
        XPathAxis::DescendantOrSelf => descendants(c, n, true, st)?,
        XPathAxis::Ancestor | XPathAxis::AncestorOrSelf => {
            let mut o = Vec::new();
            let mut x = if matches!(a, XPathAxis::AncestorOrSelf) {
                Some(n.clone())
            } else {
                n.parent()
            };
            while let Some(q) = x {
                st.step(c)?;
                if accessible(c, &q) {
                    o.push(q.clone());
                }
                x = q.parent();
            }
            o
        }
        XPathAxis::FollowingSibling | XPathAxis::PrecedingSibling => {
            let Some(parent) = n.parent() else {
                return Ok(vec![]);
            };
            let all = st.sibling_group(c, &parent)?;
            let Some(pos) = all.iter().position(|q| q == n) else {
                return Ok(vec![]);
            };
            if matches!(a, XPathAxis::FollowingSibling) {
                all.into_iter().skip(pos + 1).collect()
            } else {
                all.into_iter().take(pos).collect()
            }
        }
        XPathAxis::Following | XPathAxis::Preceding => {
            let rank = st.rank(c, n)?;
            let next = matches!(a, XPathAxis::Following);
            let mut o = Vec::new();
            for (q, _) in c.tree.browse() {
                st.step(c)?;
                let r = st.rank(c, &q)?;
                let ok = if next {
                    r > rank && !q.steps().starts_with(n.steps())
                } else {
                    r < rank && !n.steps().starts_with(q.steps())
                };
                if ok && accessible(c, &q) {
                    o.push(q);
                }
            }
            o
        }
        XPathAxis::Attribute | XPathAxis::Namespace => Vec::new(),
    })
}
fn node_test(path: &DataPath, t: &TestXPath, c: &XPathContext<'_>, p: &Prefixes) -> bool {
    if path.is_root() {
        return matches!(t, TestXPath::Node);
    }
    let Some(v) = c.tree.obtain(path) else {
        let Some(schema) = schema_of_node(c, path) else {
            return false;
        };
        if !matches!(schema.kind(), NodeKind::Container { presence: false }) || !accessible(c, path)
        {
            return false;
        }
        return match t {
            TestXPath::All | TestXPath::Node => true,
            TestXPath::AllOfModule(pre) => p.module(pre) == Some(schema.module()),
            TestXPath::Text | TestXPath::Comment | TestXPath::ProcessingInstruction => false,
            TestXPath::Name(pre, name) => {
                schema.name() == name
                    && match pre {
                        Some(prefix) => p.module(prefix) == Some(schema.module()),
                        None => context_module(c).is_none_or(|m| m == schema.module()),
                    }
            }
        };
    };
    match t {
        TestXPath::All | TestXPath::Node => true,
        TestXPath::AllOfModule(pre) => p.module(pre) == Some(v.module()),
        // Leaf values are not standalone text nodes in the YANG tree.
        TestXPath::Text | TestXPath::Comment | TestXPath::ProcessingInstruction => false,
        TestXPath::Name(pre, name) => {
            if v.name() != name {
                return false;
            }
            match pre {
                Some(x) => p.module(x) == Some(v.module()),
                None => context_module(c).is_none_or(|m| m == v.module()),
            }
        }
    }
}

/// Accessible children of `n` that pass the `t` test, in tree order (then the presence-less containers
/// absent from the tree). No path is built for a discarded child.
fn tested_children(
    n: &DataPath,
    t: &TestXPath,
    c: &XPathContext<'_>,
    p: &Prefixes,
    st: &mut EvalState,
) -> Result<Vec<DataPath>, XPathError> {
    let mut out = Vec::new();
    if c.dummies.iter().any(|f| n.steps().starts_with(f.steps())) {
        return Ok(out);
    }
    let root = n.is_root();
    let parent = if root { None } else { c.tree.obtain(n) };
    let views = if root {
        c.tree.roots()
    } else {
        parent.map_or_else(Vec::new, |v| v.children())
    };
    let module_context = context_module(c);
    for v in views {
        st.step(c)?;
        if !name_matches(t, v.name(), v.module(), p, module_context) {
            continue;
        }
        let path = if root { v.path() } else { n.join(v.step()) };
        if accessible(c, &path) {
            out.push(path);
        }
    }
    let schemas = if root {
        c.tree.schema().roots()
    } else if let Some(v) = parent {
        v.schema().children_data()
    } else {
        schema_of_node(c, n).map_or_else(Vec::new, |s| s.children_data())
    };
    for schema in schemas {
        if matches!(schema.kind(), NodeKind::Container { presence: false })
            && in_active_cases(c.tree, schema, n)
        {
            let mut steps = n.steps().to_vec();
            steps.push(Step::new_value(
                Some(schema.module()),
                schema.name(),
                Predicate::NoneValue,
            ));
            let path = DataPath::from_steps(steps);
            if c.tree.obtain(&path).is_none() && accessible(c, &path) && node_test(&path, t, c, p) {
                out.push(path);
            }
        }
    }
    Ok(out)
}

/// True if every `case` that encloses `schema` (up to its data parent) is in use under the data
/// node `parent`: a container of a case that is not in use does not exist (RFC 7950 §7.9).
fn in_active_cases(
    tree: &DataTree,
    schema: nos_yang::schema::NodeSchema<'_>,
    parent: &DataPath,
) -> bool {
    let mut cursor = schema.parent();
    while let Some(p) = cursor {
        match p.kind() {
            NodeKind::Case => {
                if !crate::defaults::case_in_use(tree, p, parent) {
                    return false;
                }
                cursor = p.parent();
            }
            NodeKind::Choice => cursor = p.parent(),
            _ => break,
        }
    }
    true
}

/// Does the name test `t` accept a node with local name `name` and module `module`?
fn name_matches(
    t: &TestXPath,
    name: &str,
    module: &str,
    p: &Prefixes,
    module_context: Option<&str>,
) -> bool {
    match t {
        TestXPath::All | TestXPath::Node => true,
        TestXPath::AllOfModule(prefix) => p.module(prefix) == Some(module),
        TestXPath::Text | TestXPath::Comment | TestXPath::ProcessingInstruction => false,
        TestXPath::Name(pre, n) => {
            n == name
                && match pre {
                    Some(prefix) => p.module(prefix) == Some(module),
                    None => module_context.is_none_or(|m| m == module),
                }
        }
    }
}

fn context_module<'a>(c: &XPathContext<'a>) -> Option<&'a str> {
    let current = &c.current;
    if current.is_root() {
        None
    } else {
        c.tree
            .obtain(current)
            .map(|n| n.module())
            .or_else(|| schema_of_path(c.tree, current).map(|s| s.module()))
    }
}

/// Sorts a set in document order and removes duplicates.
fn sort_set(
    l: &mut Vec<DataPath>,
    c: &XPathContext<'_>,
    st: &mut EvalState,
) -> Result<(), XPathError> {
    if l.len() < 2 {
        return Ok(());
    }
    let mut keys = Vec::with_capacity(l.len());
    for q in std::mem::take(l) {
        keys.push((st.rank(c, &q)?, q));
    }
    keys.sort();
    keys.dedup();
    l.extend(keys.into_iter().map(|(_, q)| q));
    Ok(())
}
fn compare_xpath(
    a: &XPathValue,
    b: &XPathValue,
    op: &str,
    c: &XPathContext<'_>,
    st: &mut EvalState,
) -> Result<bool, XPathError> {
    if (op == "=" || op == "!=")
        && (matches!(a, XPathValue::Boolean(_)) || matches!(b, XPathValue::Boolean(_)))
    {
        let equal = a.as_boolean() == b.as_boolean();
        return Ok(if op == "=" { equal } else { !equal });
    }
    let cmp = |x: f64, y: f64| match op {
        "=" => x == y,
        "!=" => x != y,
        "<" => x < y,
        "<=" => x <= y,
        ">" => x > y,
        _ => x >= y,
    };
    if let (XPathValue::Nodes(xs), XPathValue::Nodes(ys)) = (a, b) {
        let left = xs
            .iter()
            .map(|x| value_node(c, x, st))
            .collect::<Result<Vec<_>, _>>()?;
        let right = ys
            .iter()
            .map(|y| value_node(c, y, st))
            .collect::<Result<Vec<_>, _>>()?;
        for sx in &left {
            for sy in &right {
                st.step(c)?;
                let ok = if op == "=" || op == "!=" {
                    if op == "=" { sx == sy } else { sx != sy }
                } else if c.string_comparison {
                    match op {
                        "<" => sx < sy,
                        "<=" => sx <= sy,
                        ">" => sx > sy,
                        _ => sx >= sy,
                    }
                } else {
                    cmp(count_from_string(sx), count_from_string(sy))
                };
                if ok {
                    return Ok(true);
                }
            }
        }
        return Ok(false);
    }
    if let XPathValue::Nodes(xs) = a {
        for x in xs {
            let sx = value_node(c, x, st)?;
            st.step(c)?;
            let left = XPathValue::Chain(sx);
            let ok = compare_scalars(&left, b, op, c)?;
            if ok {
                return Ok(true);
            }
        }
        return Ok(false);
    }
    if let XPathValue::Nodes(ys) = b {
        for y in ys {
            let sy = value_node(c, y, st)?;
            st.step(c)?;
            let right = XPathValue::Chain(sy);
            if compare_scalars(a, &right, op, c)? {
                return Ok(true);
            }
        }
        return Ok(false);
    }
    compare_scalars(a, b, op, c)
}

fn compare_scalars(
    a: &XPathValue,
    b: &XPathValue,
    op: &str,
    c: &XPathContext<'_>,
) -> Result<bool, XPathError> {
    let cmp = |x: f64, y: f64| match op {
        "=" => x == y,
        "!=" => x != y,
        "<" => x < y,
        "<=" => x <= y,
        ">" => x > y,
        _ => x >= y,
    };
    if op == "=" || op == "!=" {
        let eq = match (a, b) {
            (XPathValue::Boolean(_), _) | (_, XPathValue::Boolean(_)) => {
                a.as_boolean() == b.as_boolean()
            }
            (XPathValue::Count(_), _) | (_, XPathValue::Count(_)) => {
                a.in_count(c)? == b.in_count(c)?
            }
            _ => a.as_chain(c)? == b.as_chain(c)?,
        };
        return Ok(if op == "=" { eq } else { !eq });
    }
    if c.string_comparison
        && let (XPathValue::Chain(sa), XPathValue::Chain(sb)) = (a, b)
    {
        return Ok(match op {
            "<" => sa < sb,
            "<=" => sa <= sb,
            ">" => sa > sb,
            _ => sa >= sb,
        });
    }
    Ok(cmp(a.in_count(c)?, b.in_count(c)?))
}
fn count_from_string(s: &str) -> f64 {
    let t = s.trim_matches(blank);
    if t.is_empty() || t.starts_with('+') || t.contains(['e', 'E']) {
        return f64::NAN;
    }
    let b = t.as_bytes();
    let mut i = usize::from(b.first() == Some(&b'-'));
    let start = i;
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
    }
    let mut digits = i > start;
    if i < b.len() && b[i] == b'.' {
        i += 1;
        let d = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        digits |= i > d;
    }
    if i != b.len() || !digits {
        return f64::NAN;
    }
    t.parse().unwrap_or(f64::NAN)
}

fn call(
    n: &str,
    args: &[XPathValue],
    c: &XPathContext<'_>,
    p: &Prefixes,
    st: &mut EvalState,
    f: &Focus,
) -> Result<XPathValue, XPathError> {
    let arity = |min, max| {
        if args.len() < min || args.len() > max {
            Err(xpath_type("invalid function arity"))
        } else {
            Ok(())
        }
    };
    match n {
        "true" | "false" => {
            arity(0, 0)?;
            Ok(XPathValue::Boolean(n == "true"))
        }
        "position" => {
            arity(0, 0)?;
            Ok(XPathValue::Count(f.position as f64))
        }
        "last" => {
            arity(0, 0)?;
            Ok(XPathValue::Count(f.last as f64))
        }
        "current" => {
            arity(0, 0)?;
            Ok(XPathValue::Nodes(vec![c.current.clone()]))
        }
        "not" | "boolean" => {
            arity(1, 1)?;
            Ok(XPathValue::Boolean(if n == "not" {
                !args[0].as_boolean()
            } else {
                args[0].as_boolean()
            }))
        }
        "string" | "number" => {
            arity(0, 1)?;
            let v = args
                .first()
                .cloned()
                .unwrap_or_else(|| XPathValue::Nodes(vec![f.node.clone()]));
            if n == "string" {
                chain_xpath(value_string_counted(&v, c, st)?, c)
            } else {
                Ok(XPathValue::Count(v.in_count(c)?))
            }
        }
        "count" => {
            arity(1, 1)?;
            if let XPathValue::Nodes(v) = &args[0] {
                Ok(XPathValue::Count(v.len() as f64))
            } else {
                Err(xpath_type("count requires a node set"))
            }
        }
        "concat" => {
            arity(2, usize::MAX)?;
            chain_xpath(
                args.iter()
                    .map(|v| v.as_chain(c))
                    .collect::<Result<Vec<_>, _>>()?
                    .concat(),
                c,
            )
        }
        "contains" | "starts-with" => {
            arity(2, 2)?;
            let (a, b) = (args[0].as_chain(c)?, args[1].as_chain(c)?);
            Ok(XPathValue::Boolean(if n == "contains" {
                a.contains(&b)
            } else {
                a.starts_with(&b)
            }))
        }
        "string-length" => {
            arity(0, 1)?;
            let s = match args.first() {
                Some(v) => value_string_counted(v, c, st)?,
                None => value_node(c, f.node, st)?,
            };
            Ok(XPathValue::Count(s.chars().count() as f64))
        }
        "normalize-space" => {
            arity(0, 1)?;
            let s = match args.first() {
                Some(v) => value_string_counted(v, c, st)?,
                None => value_node(c, f.node, st)?,
            };
            Ok(XPathValue::Chain(
                s.split(blank)
                    .filter(|x| !x.is_empty())
                    .collect::<Vec<_>>()
                    .join(" "),
            ))
        }
        "substring-before" | "substring-after" => {
            arity(2, 2)?;
            let (s, needle) = (args[0].as_chain(c)?, args[1].as_chain(c)?);
            let value = match s.find(&needle) {
                Some(i) if n == "substring-before" => s[..i].to_owned(),
                Some(i) => s[i + needle.len()..].to_owned(),
                None => String::new(),
            };
            Ok(XPathValue::Chain(value))
        }
        "substring" => {
            arity(2, 3)?;
            let s = args[0].as_chain(c)?;
            let start = xpath_round(args[1].in_count(c)?);
            let end = if args.len() == 3 {
                start + xpath_round(args[2].in_count(c)?)
            } else {
                f64::INFINITY
            };
            let chars: Vec<char> = s.chars().collect();
            let value: String = chars
                .iter()
                .enumerate()
                .filter_map(|(i, cur_path)| {
                    let pos = (i + 1) as f64;
                    (pos >= start && pos < end).then_some(*cur_path)
                })
                .collect();
            Ok(XPathValue::Chain(value))
        }
        "translate" => {
            arity(3, 3)?;
            let (s, from, to) = (
                args[0].as_chain(c)?,
                args[1].as_chain(c)?,
                args[2].as_chain(c)?,
            );
            let from: Vec<char> = from.chars().collect();
            let to: Vec<char> = to.chars().collect();
            let mut out = String::new();
            for cur_path in s.chars() {
                if let Some(i) = from.iter().position(|x| *x == cur_path) {
                    if let Some(replacement) = to.get(i) {
                        out.push(*replacement);
                    }
                } else {
                    out.push(cur_path);
                }
            }
            Ok(XPathValue::Chain(out))
        }
        "floor" | "ceiling" | "round" => {
            arity(1, 1)?;
            let x = args[0].in_count(c)?;
            let value = match n {
                "floor" => x.floor(),
                "ceiling" => x.ceil(),
                _ => (x + 0.5).floor(),
            };
            Ok(XPathValue::Count(value))
        }
        "sum" => {
            arity(1, 1)?;
            if let XPathValue::Nodes(v) = &args[0] {
                let mut z = 0.0;
                for q in v {
                    z += count_from_string(&value_node(c, q, st)?);
                }
                Ok(XPathValue::Count(z))
            } else {
                Err(xpath_type("sum requires a node set"))
            }
        }
        "name" | "local-name" | "namespace-uri" => {
            arity(0, 1)?;
            let q = match args.first() {
                Some(XPathValue::Nodes(v)) => v.first().cloned(),
                Some(_) => return Err(xpath_type("node set expected")),
                None => Some(f.node.clone()),
            };
            let out =
                q.and_then(|q| q.steps().last().cloned())
                    .map_or_else(String::new, |e| match n {
                        "local-name" => e.name,
                        "namespace-uri" => c
                            .tree
                            .schema()
                            .module(e.module.as_deref().unwrap_or(""))
                            .map_or_else(String::new, |m| m.namespace),
                        _ => format!("{}:{}", e.module.unwrap_or_default(), e.name),
                    });
            Ok(XPathValue::Chain(out))
        }
        "id" => {
            arity(1, 1)?;
            Ok(XPathValue::Nodes(vec![]))
        }
        "lang" => {
            arity(1, 1)?;
            Ok(XPathValue::Boolean(false))
        }
        "re-match" => {
            arity(2, 2)?;
            let s = args[0].as_chain(c)?;
            let m = args[1].as_chain(c)?;
            Ok(XPathValue::Boolean(
                c.tree
                    .schema()
                    .pattern_matches(&m, false, &s)
                    .map_err(|_| xpath_type("invalid pattern"))?,
            ))
        }
        "derived-from" | "derived-from-or-self" => {
            arity(2, 2)?;
            let XPathValue::Nodes(nodes) = &args[0] else {
                return Err(xpath_type("node set expected"));
            };
            let identity_text = args[1].as_chain(c)?;
            let identity = identity_from_text(&identity_text, c, p)?
                .ok_or_else(|| xpath_type("unknown YANG identity"))?;
            let mut matched = false;
            for path in nodes {
                let Some(value) = c.tree.obtain(path).and_then(|v| v.value()) else {
                    continue;
                };
                let DataValue::Identityref(value) = value else {
                    continue;
                };
                if (n == "derived-from-or-self" && value == &identity)
                    || c.tree
                        .schema()
                        .identities_derived(&identity)
                        .contains(value)
                {
                    matched = true;
                }
            }
            Ok(XPathValue::Boolean(matched))
        }
        "enum-value" => {
            arity(1, 1)?;
            let XPathValue::Nodes(nodes) = &args[0] else {
                return Err(xpath_type("node set expected"));
            };
            let Some(path) = nodes.first() else {
                return Ok(XPathValue::Count(f64::NAN));
            };
            let Some(value) = c.tree.obtain(path).and_then(|v| v.value()) else {
                return Ok(XPathValue::Count(f64::NAN));
            };
            let (Some(schema), DataValue::Enumeration(name)) = (schema_of_node(c, path), value)
            else {
                return Ok(XPathValue::Count(f64::NAN));
            };
            if schema
                .leaf_type()
                .is_none_or(|t| t.kind() != TypeKind::Enumeration)
            {
                return Ok(XPathValue::Count(f64::NAN));
            }
            let value = schema.leaf_type().and_then(|t| {
                t.enumerations()
                    .into_iter()
                    .find(|(n, _)| n == name)
                    .map(|(_, v)| v)
            });
            Ok(XPathValue::Count(value.map_or(f64::NAN, f64::from)))
        }
        "bit-is-set" => {
            arity(2, 2)?;
            let XPathValue::Nodes(nodes) = &args[0] else {
                return Err(xpath_type("node set expected"));
            };
            let bit = args[1].as_chain(c)?;
            let Some(path) = nodes.first() else {
                return Ok(XPathValue::Boolean(false));
            };
            let Some(value) = c.tree.obtain(path).and_then(|v| v.value()) else {
                return Ok(XPathValue::Boolean(false));
            };
            let (Some(schema), DataValue::Bits(bits)) = (schema_of_node(c, path), value) else {
                return Ok(XPathValue::Boolean(false));
            };
            let is_bits = schema
                .leaf_type()
                .is_some_and(|t| t.kind() == TypeKind::Bits);
            Ok(XPathValue::Boolean(
                is_bits && bits.iter().any(|b| b == &bit),
            ))
        }
        "deref" => {
            arity(1, 1)?;
            let XPathValue::Nodes(nodes) = &args[0] else {
                return Err(xpath_type("node set expected"));
            };
            let Some(source) = nodes.first() else {
                return Ok(XPathValue::Nodes(Vec::new()));
            };
            let Some(node) = c.tree.obtain(source) else {
                return Ok(XPathValue::Nodes(Vec::new()));
            };
            let Some(value) = node.value() else {
                return Ok(XPathValue::Nodes(Vec::new()));
            };
            let Some(schema) = schema_of_node(c, source) else {
                return Ok(XPathValue::Nodes(Vec::new()));
            };
            let Some(ty) = schema.leaf_type() else {
                return Ok(XPathValue::Nodes(Vec::new()));
            };
            if let DataValue::InstanceIdentifier(path) = value {
                return Ok(XPathValue::Nodes(
                    c.tree
                        .obtain(path)
                        .filter(|_| accessible(c, path))
                        .map(|_| vec![path.clone()])
                        .unwrap_or_default(),
                ));
            }
            if ty.kind() != TypeKind::Leafref {
                return Ok(XPathValue::Nodes(Vec::new()));
            }
            let Some(target) = ty.leafref_target() else {
                return Ok(XPathValue::Nodes(Vec::new()));
            };
            let Some(target_path) = ty.leafref_path() else {
                return Ok(XPathValue::Nodes(Vec::new()));
            };
            let (module, imports) = ty.leafref_context().unwrap_or_default();
            let mut prefixes = Prefixes::new().with_current_module(&module);
            for (prefix, imported) in imports {
                prefixes = prefixes.with(&prefix, &imported);
            }
            if let Some(info) = c.tree.schema().module(&module) {
                prefixes = prefixes.with(&info.path_prefix, &module);
            }
            let expr = Expression::parse(&target_path, &prefixes)?;
            let mut context = c.clone();
            context.node = source.clone();
            context.current = source.clone();
            let focus = Focus {
                node: source,
                position: 1,
                last: 1,
            };
            let targets = match evaluate_expr(&expr.tree, &context, &expr.prefixes, st, &focus)? {
                XPathValue::Nodes(v) => v,
                _ => Vec::new(),
            };
            let wanted = value_node(c, source, st)?;
            let target_module = target.module().to_owned();
            let target_name = target.name().to_owned();
            let mut out = Vec::new();
            for path in targets {
                st.step(c)?;
                if {
                    path.steps().last().is_some_and(|e| {
                        e.module.as_deref() == Some(&target_module) && e.name == target_name
                    }) && value_node(c, &path, st)? == wanted
                } {
                    out.push(path);
                }
            }
            Ok(XPathValue::Nodes(out))
        }
        _ => c
            .function(n)
            .ok_or_else(|| XPathError::UnknownFunction { name: n.to_owned() })?
            .call(c, args),
    }
}

fn value_string_counted(
    v: &XPathValue,
    c: &XPathContext<'_>,
    st: &mut EvalState,
) -> Result<String, XPathError> {
    match v {
        XPathValue::Nodes(nodes) => match nodes.first() {
            Some(path) => value_node(c, path, st),
            None => Ok(String::new()),
        },
        _ => v.as_chain(c),
    }
}

fn xpath_round(value: f64) -> f64 {
    if value.is_nan() || value.is_infinite() {
        value
    } else {
        (value + 0.5).floor()
    }
}

fn value_node(
    c: &XPathContext<'_>,
    path: &DataPath,
    st: &mut EvalState,
) -> Result<String, XPathError> {
    value_node_impl(c, path, Some(st))
}

fn value_node_impl(
    c: &XPathContext<'_>,
    path: &DataPath,
    mut st: Option<&mut EvalState>,
) -> Result<String, XPathError> {
    let Some(v) = c.tree.obtain(path) else {
        return Ok(String::new());
    };
    if c.dummies
        .iter()
        .any(|f| path.steps().starts_with(f.steps()))
    {
        return Ok(String::new());
    }
    if let Some(x) = v.value() {
        return Ok(match x {
            DataValue::Boolean(b) => b.to_string(),
            DataValue::Enumeration(s) => s.clone(),
            DataValue::Bits(bs) => bs.join(" "),
            DataValue::Identityref(id) => {
                let prefix = c
                    .tree
                    .schema()
                    .module(&id.module)
                    .map_or_else(|| id.module.clone(), |m| m.path_prefix);
                format!("{prefix}:{}", id.name)
            }
            DataValue::Empty => String::new(),
            _ => x.canonical_form(),
        });
    }
    let mut out = String::new();
    let mut pending = vec![path.clone()];
    while let Some(current) = pending.pop() {
        if let Some(state) = st.as_deref_mut() {
            state.step(c)?;
        }
        if !accessible(c, &current)
            || c.dummies
                .iter()
                .any(|f| current.steps().starts_with(f.steps()))
        {
            continue;
        }
        if let Some(node) = c.tree.obtain(&current) {
            if current != *path
                && let Some(value) = node.value()
            {
                out.push_str(&value.canonical_form());
            } else {
                let mut children = node
                    .children()
                    .into_iter()
                    .map(|child| current.join(child.step()))
                    .collect::<Vec<_>>();
                children.reverse();
                pending.extend(children);
            }
        }
    }
    Ok(out)
}

fn schema_of_path<'a>(
    tree: &'a DataTree,
    path: &DataPath,
) -> Option<nos_yang::schema::NodeSchema<'a>> {
    if path.is_root() {
        return None;
    }
    let mut text = String::new();
    let mut prev_mod: Option<&str> = None;
    for step in path.steps() {
        text.push('/');
        if let Some(m) = step.module.as_deref().or(prev_mod) {
            text.push_str(m);
            text.push(':');
            prev_mod = Some(m);
        }
        text.push_str(&step.name);
    }
    tree.schema().node(&text).ok()
}

fn schema_of_node<'a>(
    c: &'a XPathContext<'_>,
    path: &DataPath,
) -> Option<nos_yang::schema::NodeSchema<'a>> {
    schema_of_path(c.tree, path)
}

fn identity_from_text(
    text: &str,
    c: &XPathContext<'_>,
    p: &Prefixes,
) -> Result<Option<Identity>, XPathError> {
    let (module, name) = if let Some((prefix, name)) = text.split_once(':') {
        let module = p.module(prefix).ok_or_else(|| {
            xpath_type(&format!(
                "unknown identity prefix at evaluation: '{prefix}'"
            ))
        })?;
        (module, name)
    } else {
        let Some(module) = p.current_module() else {
            return Ok(None);
        };
        (module, text)
    };
    Ok(c.tree.schema().identity(module, name))
}

// ---------------------------------------------------------------------------------------------
// Project XPath compatibility extension functions
// ---------------------------------------------------------------------------------------------

/// The 4 core NSO XPath functions (`sort-by`, `compare`, `max`, `min`), exposed separately for
/// compatibility with J3 callers expecting this exact set.
pub fn nso_core_functions() -> Vec<(&'static str, Arc<dyn XPathFunction>)> {
    vec![
        ("sort-by", Arc::new(NsoExtensionFunction::SortBy)),
        ("compare", Arc::new(NsoExtensionFunction::Compare)),
        ("max", Arc::new(NsoExtensionFunction::Max)),
        ("min", Arc::new(NsoExtensionFunction::Min)),
    ]
}

/// Project XPath compatibility extensions: `string-compare`, `compare`, `min`, `max`, `avg`,
/// `band`, `bor`, `bxor`, `bnot`, `sort-by`.
pub fn nso_extension_functions() -> Vec<(&'static str, Arc<dyn XPathFunction>)> {
    vec![
        (
            "string-compare",
            Arc::new(NsoExtensionFunction::StringCompare),
        ),
        ("compare", Arc::new(NsoExtensionFunction::Compare)),
        ("min", Arc::new(NsoExtensionFunction::Min)),
        ("max", Arc::new(NsoExtensionFunction::Max)),
        ("avg", Arc::new(NsoExtensionFunction::Avg)),
        ("band", Arc::new(NsoExtensionFunction::Band)),
        ("bor", Arc::new(NsoExtensionFunction::Bor)),
        ("bxor", Arc::new(NsoExtensionFunction::Bxor)),
        ("bnot", Arc::new(NsoExtensionFunction::Bnot)),
        ("sort-by", Arc::new(NsoExtensionFunction::SortBy)),
    ]
}

#[derive(Clone, Copy)]
enum NsoExtensionFunction {
    StringCompare,
    Compare,
    Min,
    Max,
    Avg,
    Band,
    Bor,
    Bxor,
    Bnot,
    SortBy,
}

impl fmt::Debug for NsoExtensionFunction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NsoExtensionFunction")
    }
}

fn ordering_to_count(ord: std::cmp::Ordering) -> XPathValue {
    XPathValue::Count(match ord {
        std::cmp::Ordering::Less => -1.0,
        std::cmp::Ordering::Equal => 0.0,
        std::cmp::Ordering::Greater => 1.0,
    })
}

fn to_exact_i64(n: f64) -> Option<i64> {
    if n.is_finite() && n.fract() == 0.0 && n >= (i64::MIN as f64) && n < (i64::MAX as f64) {
        Some(n as i64)
    } else {
        None
    }
}

fn resolve_leaf_value<'a>(
    ctx: &'a XPathContext<'_>,
    nodes: &[DataPath],
) -> Option<(nos_yang::schema::NodeSchema<'a>, DataValue)> {
    let path = nodes.first()?;
    if path.is_root()
        || !accessible(ctx, path)
        || ctx
            .dummies
            .iter()
            .any(|f| path.steps().starts_with(f.steps()))
    {
        return None;
    }
    let schema = schema_of_node(ctx, path)?;
    if !matches!(schema.kind(), NodeKind::Leaf | NodeKind::LeavesList) {
        return None;
    }
    let value = ctx.tree.obtain(path)?.value()?.clone();
    Some((schema, value))
}

fn convert_to_leaf_schema(
    ctx: &XPathContext<'_>,
    schema: nos_yang::schema::NodeSchema<'_>,
    text: &str,
) -> Option<DataValue> {
    if let Ok(value) = DataValue::from_lexical(schema, text) {
        return Some(value);
    }
    // For identityref with a module prefix rather than module name, resolve prefix -> module name.
    if let Some((prefix, local)) = text.split_once(':')
        && let Some(module) = ctx
            .tree
            .schema()
            .modules()
            .into_iter()
            .find(|m| m.path_prefix == prefix)
    {
        let qualified = format!("{}:{local}", module.name);
        if let Ok(value) = DataValue::from_lexical(schema, &qualified) {
            return Some(value);
        }
    }
    None
}

fn enum_declaration_order(schema: nos_yang::schema::NodeSchema<'_>) -> Vec<String> {
    fn collect_from_type(t: &nos_yang::schema::LeafType<'_>, out: &mut Vec<String>) {
        match t.kind() {
            TypeKind::Enumeration => {
                for (name, _) in t.enumerations() {
                    if !out.contains(&name) {
                        out.push(name);
                    }
                }
            }
            TypeKind::Leafref => {
                if let Some(target) = t.leafref_target()
                    && let Some(target_type) = target.leaf_type()
                {
                    collect_from_type(&target_type, out);
                }
            }
            TypeKind::Union => {
                for member in t.union_members() {
                    collect_from_type(&member, out);
                }
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    if let Some(leaf_type) = schema.leaf_type() {
        collect_from_type(&leaf_type, &mut out);
    }
    out
}

fn scale_decimal(mantissa: i64, from_digits: u8, to_digits: u8) -> i128 {
    let diff = u32::from(to_digits.saturating_sub(from_digits));
    let factor = 10i128.saturating_pow(diff);
    i128::from(mantissa).saturating_mul(factor)
}

fn integer_as_i128(v: &DataValue) -> Option<i128> {
    match v {
        DataValue::Int8(x) => Some(i128::from(*x)),
        DataValue::Int16(x) => Some(i128::from(*x)),
        DataValue::Int32(x) => Some(i128::from(*x)),
        DataValue::Int64(x) => Some(i128::from(*x)),
        DataValue::Uint8(x) => Some(i128::from(*x)),
        DataValue::Uint16(x) => Some(i128::from(*x)),
        DataValue::Uint32(x) => Some(i128::from(*x)),
        DataValue::Uint64(x) => Some(i128::from(*x)),
        _ => None,
    }
}

fn compare_typed_values(
    schema: nos_yang::schema::NodeSchema<'_>,
    a: &DataValue,
    b: &DataValue,
) -> Option<std::cmp::Ordering> {
    use std::cmp::Ordering;
    match (a, b) {
        (DataValue::Enumeration(ea), DataValue::Enumeration(eb)) => {
            let order = enum_declaration_order(schema);
            let pos_a = order.iter().position(|n| n == ea)?;
            let pos_b = order.iter().position(|n| n == eb)?;
            Some(pos_a.cmp(&pos_b))
        }
        (
            DataValue::Decimal64 {
                mantissa: ma,
                digits: da,
            },
            DataValue::Decimal64 {
                mantissa: mb,
                digits: db,
            },
        ) => {
            let target = (*da).max(*db);
            Some(scale_decimal(*ma, *da, target).cmp(&scale_decimal(*mb, *db, target)))
        }
        (DataValue::Int8(x), DataValue::Int8(y)) => Some(x.cmp(y)),
        (DataValue::Int16(x), DataValue::Int16(y)) => Some(x.cmp(y)),
        (DataValue::Int32(x), DataValue::Int32(y)) => Some(x.cmp(y)),
        (DataValue::Int64(x), DataValue::Int64(y)) => Some(x.cmp(y)),
        (DataValue::Uint8(x), DataValue::Uint8(y)) => Some(x.cmp(y)),
        (DataValue::Uint16(x), DataValue::Uint16(y)) => Some(x.cmp(y)),
        (DataValue::Uint32(x), DataValue::Uint32(y)) => Some(x.cmp(y)),
        (DataValue::Uint64(x), DataValue::Uint64(y)) => Some(x.cmp(y)),
        (DataValue::Boolean(x), DataValue::Boolean(y)) => Some(x.cmp(y)),
        (DataValue::Chain(x), DataValue::Chain(y)) => Some(x.cmp(y)),
        (DataValue::Bits(x), DataValue::Bits(y)) => Some(x.join(" ").cmp(&y.join(" "))),
        (DataValue::Binary(x), DataValue::Binary(y)) => Some(x.cmp(y)),
        (DataValue::Identityref(x), DataValue::Identityref(y)) => Some(x.cmp(y)),
        (DataValue::InstanceIdentifier(x), DataValue::InstanceIdentifier(y)) => {
            Some(x.to_string().cmp(&y.to_string()))
        }
        (DataValue::Empty, DataValue::Empty) => Some(Ordering::Equal),
        _ => {
            if let (Some(ia), Some(ib)) = (integer_as_i128(a), integer_as_i128(b)) {
                return Some(ia.cmp(&ib));
            }
            Some(a.canonical_form().cmp(&b.canonical_form()))
        }
    }
}

fn find_secondary_index_leafs(
    schema: nos_yang::schema::NodeSchema<'_>,
    index_name: &str,
) -> Option<Vec<String>> {
    for ext in schema.extensions() {
        if ext.name() == "secondary-index" && ext.argument() == Some(index_name) {
            for sub in ext.sub_instructions() {
                if sub.name() == "index-leafs"
                    && let Some(arg) = sub.argument()
                {
                    let leafs: Vec<String> = arg.split_whitespace().map(str::to_owned).collect();
                    if !leafs.is_empty() {
                        return Some(leafs);
                    }
                }
            }
            return Some(Vec::new());
        }
    }
    None
}

impl XPathFunction for NsoExtensionFunction {
    fn call(&self, ctx: &XPathContext<'_>, args: &[XPathValue]) -> Result<XPathValue, XPathError> {
        let error = || xpath_type("invalid number or type of arguments");
        match self {
            Self::StringCompare if args.len() == 2 => {
                let a = args[0].as_chain(ctx)?;
                let b = args[1].as_chain(ctx)?;
                Ok(ordering_to_count(a.cmp(&b)))
            }
            Self::Compare if args.len() == 2 => match (&args[0], &args[1]) {
                (XPathValue::Nodes(left_nodes), XPathValue::Nodes(right_nodes)) => {
                    let Some((schema_a, val_a)) = resolve_leaf_value(ctx, left_nodes) else {
                        return Ok(XPathValue::Count(f64::NAN));
                    };
                    let Some((_, val_b)) = resolve_leaf_value(ctx, right_nodes) else {
                        return Ok(XPathValue::Count(f64::NAN));
                    };
                    let Some(val_b_conv) =
                        convert_to_leaf_schema(ctx, schema_a, &val_b.canonical_form())
                    else {
                        return Ok(XPathValue::Count(f64::NAN));
                    };
                    Ok(compare_typed_values(schema_a, &val_a, &val_b_conv)
                        .map_or(XPathValue::Count(f64::NAN), ordering_to_count))
                }
                (XPathValue::Nodes(left_nodes), right_scalar) => {
                    let Some((schema_a, val_a)) = resolve_leaf_value(ctx, left_nodes) else {
                        return Ok(XPathValue::Count(f64::NAN));
                    };
                    let right_text = right_scalar.as_chain(ctx)?;
                    let Some(val_b) = convert_to_leaf_schema(ctx, schema_a, &right_text) else {
                        return Ok(XPathValue::Count(f64::NAN));
                    };
                    Ok(compare_typed_values(schema_a, &val_a, &val_b)
                        .map_or(XPathValue::Count(f64::NAN), ordering_to_count))
                }
                (left_scalar, XPathValue::Nodes(right_nodes)) => {
                    let Some((schema_b, val_b)) = resolve_leaf_value(ctx, right_nodes) else {
                        return Ok(XPathValue::Count(f64::NAN));
                    };
                    let left_text = left_scalar.as_chain(ctx)?;
                    let Some(val_a) = convert_to_leaf_schema(ctx, schema_b, &left_text) else {
                        return Ok(XPathValue::Count(f64::NAN));
                    };
                    Ok(compare_typed_values(schema_b, &val_a, &val_b)
                        .map_or(XPathValue::Count(f64::NAN), ordering_to_count))
                }
                (left_scalar, right_scalar) => {
                    let a = left_scalar.as_chain(ctx)?;
                    let b = right_scalar.as_chain(ctx)?;
                    Ok(ordering_to_count(a.cmp(&b)))
                }
            },
            Self::Min | Self::Max | Self::Avg if args.len() == 1 => {
                let XPathValue::Nodes(nodes) = &args[0] else {
                    return Err(error());
                };
                if nodes.is_empty() {
                    return Ok(XPathValue::Count(f64::NAN));
                }
                let mut numbers = Vec::with_capacity(nodes.len());
                for node in nodes {
                    let local = XPathContext::new(ctx.tree(), node);
                    let value = XPathValue::Nodes(vec![node.clone()]).in_count(&local)?;
                    if value.is_nan() {
                        return Ok(XPathValue::Count(f64::NAN));
                    }
                    numbers.push(value);
                }
                let result = match self {
                    Self::Max => numbers.into_iter().reduce(f64::max).unwrap_or(f64::NAN),
                    Self::Min => numbers.into_iter().reduce(f64::min).unwrap_or(f64::NAN),
                    Self::Avg => {
                        let count = numbers.len() as f64;
                        let sum: f64 = numbers.into_iter().sum();
                        sum / count
                    }
                    _ => f64::NAN,
                };
                Ok(XPathValue::Count(result))
            }
            Self::Band | Self::Bor | Self::Bxor if args.len() == 2 => {
                let a = args[0].in_count(ctx)?;
                let b = args[1].in_count(ctx)?;
                let (Some(ia), Some(ib)) = (to_exact_i64(a), to_exact_i64(b)) else {
                    return Ok(XPathValue::Count(f64::NAN));
                };
                let res = match self {
                    Self::Band => ia & ib,
                    Self::Bor => ia | ib,
                    Self::Bxor => ia ^ ib,
                    _ => 0,
                };
                Ok(XPathValue::Count(res as f64))
            }
            Self::Bnot if args.len() == 1 => {
                let a = args[0].in_count(ctx)?;
                let Some(ia) = to_exact_i64(a) else {
                    return Ok(XPathValue::Count(f64::NAN));
                };
                Ok(XPathValue::Count((!ia) as f64))
            }
            Self::SortBy if args.len() == 2 => {
                let (XPathValue::Nodes(nodes), XPathValue::Chain(key)) = (&args[0], &args[1])
                else {
                    return Err(error());
                };
                if nodes.is_empty() {
                    return Ok(XPathValue::Nodes(Vec::new()));
                }
                if let Some(list_schema) = schema_of_node(ctx, &nodes[0])
                    && let Some(index_leafs) = find_secondary_index_leafs(list_schema, key)
                {
                    type IndexKeyCell<'a> = Option<(nos_yang::schema::NodeSchema<'a>, DataValue)>;
                    struct IndexedNode<'a> {
                        order: usize,
                        keys: Vec<IndexKeyCell<'a>>,
                        path: DataPath,
                    }
                    let mut keyed: Vec<IndexedNode<'_>> = Vec::with_capacity(nodes.len());
                    for (order, node) in nodes.iter().enumerate() {
                        let mut keys = Vec::with_capacity(index_leafs.len());
                        let view = ctx.tree().obtain(node);
                        let children = view.map(|v| v.children()).unwrap_or_default();
                        for leaf_name in &index_leafs {
                            let found = children
                                .iter()
                                .find(|c| c.name() == leaf_name.as_str())
                                .and_then(|c| c.value().map(|val| (c.schema(), val.clone())));
                            keys.push(found);
                        }
                        keyed.push(IndexedNode {
                            order,
                            keys,
                            path: node.clone(),
                        });
                    }
                    keyed.sort_by(|a, b| {
                        for (ka, kb) in a.keys.iter().zip(b.keys.iter()) {
                            let ord = match (ka, kb) {
                                (None, None) => std::cmp::Ordering::Equal,
                                (None, Some(_)) => std::cmp::Ordering::Less,
                                (Some(_), None) => std::cmp::Ordering::Greater,
                                (Some((sa, va)), Some((_, vb))) => {
                                    compare_typed_values(*sa, va, vb)
                                        .unwrap_or(std::cmp::Ordering::Equal)
                                }
                            };
                            if ord != std::cmp::Ordering::Equal {
                                return ord;
                            }
                        }
                        a.order.cmp(&b.order)
                    });
                    return Ok(XPathValue::Nodes(
                        keyed.into_iter().map(|x| x.path).collect(),
                    ));
                }
                let expression = Expression::parse(key, &Prefixes::new())?;
                let mut keyed = Vec::with_capacity(nodes.len());
                for (index, node) in nodes.iter().enumerate() {
                    let local = XPathContext::new(ctx.tree(), node);
                    let value = expression.evaluate(&local)?.as_chain(&local)?;
                    keyed.push((index, value, node.clone()));
                }
                keyed.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
                Ok(XPathValue::Nodes(keyed.into_iter().map(|x| x.2).collect()))
            }
            _ => Err(error()),
        }
    }
}

// Compile-time assertions: these types pass from one thread to another (parallel validation
// per device, concurrent reading).
const _: fn() = || {
    fn sendable<T: Send + Sync>() {}
    sendable::<Expression>();
    sendable::<Prefixes>();
    sendable::<XPathLimits>();
    sendable::<XPathValue>();
    sendable::<XPathContext<'static>>();
};

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use nos_yang::context::{ContextBuilder, FormatSource};

    use super::{Expression, Prefixes, XPathContext};
    use crate::errors::XPathError;
    use crate::path::DataPath;
    use crate::tree::DataTree;

    #[test]
    fn derived_from_prefix_computed_unknown() {
        let module = r#"
            module ex-xp {
              yang-version 1.1;
              namespace "urn:example:xp";
              prefix xp;
              identity lien;
              container interfaces { presence "activation"; }
            }
        "#;
        let yang_context = ContextBuilder::new()
            .add_module_text(module, FormatSource::Yang)
            .unwrap()
            .compile()
            .unwrap();
        let mut tree = DataTree::new(Arc::new(yang_context));
        let path = DataPath::parse("/ex-xp:interfaces").unwrap();
        tree.create(&path).unwrap();

        let context = XPathContext::new(&tree, &DataPath::root());
        let prefixes = Prefixes::new()
            .with("xp", "ex-xp")
            .with_current_module("ex-xp");
        let expression = Expression::parse("derived-from(/, name(//*))", &prefixes).unwrap();

        assert!(matches!(
            expression.evaluate(&context),
            Err(XPathError::Type { .. })
        ));
    }

    #[test]
    fn sibling_axes_string_comparison_absent_context_and_double_slash_syntax() {
        let mod_a = r#"
            module mod-a {
              yang-version 1.1;
              namespace "urn:test:xp-a";
              prefix ma;
              container box {
                leaf a { type string; }
                leaf b { type string; }
                leaf num { type uint16; }
                leaf absent-leaf { type string; }
              }
            }
        "#;
        let mod_b = r#"
            module mod-b {
              yang-version 1.1;
              namespace "urn:test:xp-b";
              prefix mb;
              import mod-a { prefix ma; }
              augment "/ma:box" {
                leaf b { type string; }
              }
            }
        "#;
        let Ok(b1) = ContextBuilder::new().add_module_text(mod_a, FormatSource::Yang) else {
            panic!("mod_a");
        };
        let Ok(b2) = b1.add_module_text(mod_b, FormatSource::Yang) else {
            panic!("mod_b");
        };
        let Ok(compiled) = b2.compile() else {
            panic!("compile");
        };
        let mut tree = DataTree::new(Arc::new(compiled));
        let Ok(pa) = DataPath::parse("/mod-a:box/a") else {
            panic!("pa");
        };
        let Ok(pb) = DataPath::parse("/mod-a:box/b") else {
            panic!("pb");
        };
        let Ok(pmb) = DataPath::parse("/mod-a:box/mod-b:b") else {
            panic!("pmb");
        };
        let Ok(pnum) = DataPath::parse("/mod-a:box/num") else {
            panic!("pnum");
        };
        assert!(tree.define_text(&pa, "1").is_ok());
        assert!(tree.define_text(&pb, "2").is_ok());
        assert!(tree.define_text(&pmb, "foreign").is_ok());
        assert!(tree.define_text(&pnum, "9").is_ok());

        let prefixes = Prefixes::new()
            .with("ma", "mod-a")
            .with("mb", "mod-b")
            .with_current_module("mod-a");

        // CORE-05: following-sibling / preceding-sibling when source does not match step.test
        let ctx_root = XPathContext::new(&tree, &DataPath::root());
        let Ok(e_follow) = Expression::parse("/ma:box/ma:a/following-sibling::ma:b", &prefixes)
        else {
            panic!("parse follow");
        };
        assert_eq!(e_follow.evaluate_nodes(&ctx_root), Ok(vec![pb.clone()]));
        let Ok(e_prec) = Expression::parse("/ma:box/ma:b/preceding-sibling::ma:a", &prefixes)
        else {
            panic!("parse prec");
        };
        assert_eq!(e_prec.evaluate_nodes(&ctx_root), Ok(vec![pa.clone()]));

        // CORE-24(a): string_comparison on Nodes > Chain
        let ctx_str = XPathContext::new(&tree, &DataPath::root()).with_string_comparison(true);
        let Ok(e_cmp) = Expression::parse("/ma:box/ma:num > '11'", &prefixes) else {
            panic!("parse cmp");
        };
        assert_eq!(e_cmp.evaluate_boolean(&ctx_str), Ok(true));

        // CORE-24(b): absent context resolves current module (unprefixed `../b` must NOT match `mod-b:b`)
        let Ok(p_absent) = DataPath::parse("/mod-a:box/absent-leaf") else {
            panic!("p_absent");
        };
        assert!(tree.delete(&pb).is_ok());
        let ctx_abs = XPathContext::new(&tree, &p_absent).with_absent_context();
        let unprefixed = Prefixes::new();
        let Ok(e_rel) = Expression::parse("../b", &unprefixed) else {
            panic!("parse ../b");
        };
        assert_eq!(e_rel.evaluate_nodes(&ctx_abs), Ok(vec![]));

        // CORE-24(c): masked source on following-sibling with predicate returns empty
        let ctx_masked = XPathContext::new(&tree, &pa).with_masked_nodes(vec![pa]);
        let Ok(e_masked_sib) = Expression::parse("following-sibling::*[true()]", &prefixes) else {
            panic!("parse masked sib");
        };
        assert_eq!(e_masked_sib.evaluate_nodes(&ctx_masked), Ok(vec![]));

        // CORE-32(e): `(//)` and `count(//)` rejected as Syntax error
        assert!(matches!(
            Expression::parse("(//)", &prefixes),
            Err(XPathError::Syntax { .. })
        ));
        assert!(matches!(
            Expression::parse("count(//)", &prefixes),
            Err(XPathError::Syntax { .. })
        ));
    }
}
