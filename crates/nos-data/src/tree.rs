//! Typed data tree (WP102 contract).
//!
//! [`DataTree`] is a configuration (or state data) validated against a schema: it keeps a
//! `Arc<YangContext>` and contains only nodes of the schema. The files
//! `diff.rs`, `defaults.rs`, `validation.rs` and `codec_xml.rs` use only the public API
//! below (reading by [`NodeView`], writing by the methods `definir_*`, `create`,
//! `delete`, `place`, `graft`).
//!
//! # Invariants
//!
//! - **I1** every value conforms to the type of its leaf and is in canonical form;
//! - **I2** every list entry has all its keys; a key never changes (`ImmutableKey`) and is not
//!   removed on its own;
//! - **I3** at most one case of each choice is present; writing a node of another case removes
//!   the nodes of the previous case (RFC 7950 §8.2);
//! - **I4** no container without `presence` is empty: it disappears with its last child and is
//!   never created empty;
//! - **I5** child order of a node: keys (order of `key`), then the other nodes in the order of
//!   `NodeSchema::children_data`; the entries of a list or of a leaf-list `ordered-by
//!   system` are sorted by key values (order of `value`, key by key), those of a list
//!   `ordered-by user` are in user order;
//! - **I6** `==` is semantic: same nodes, same values, same order for the only
//!   `ordered-by user` lists; the "default value" mark is ignored; two trees with schemas
//!   of different fingerprints are never equal.
//!
//! Writes are **atomic**: on error, the tree is unchanged.
//!
//! # Contexts
//!
//! Two trees may have distinct `Arc<YangContext>` with equal fingerprint. Since the correction of WP101, a
//! `SchemaNodeId` is the rank of the node in canonical order and is valid between two contexts of
//! **same fingerprint**: the implementation may compare it and pass it from one tree to the
//! other only under that condition (any operation that combines two trees first checks equality
//! of fingerprints: `SchemaDifferent`).
//!
//! # "Default value" mark
//!
//! A node (leaf or leaf-list entry) may carry `is_default() == true`: it was added by
//! `define_default` (default computation, `wd:default` attribute). For `apply_edition`,
//! a marked node is **absent** (RFC 6243 §2.3.3, explicit mode); for `==`, `diff` and
//! `apply` (of `diff.rs`), it counts as an ordinary node.

use std::borrow::Borrow;
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::sync::Arc;

use nos_yang::context::{SchemaFingerprint, SchemaNodeId, YangContext};
use nos_yang::schema::{NodeKind, NodeSchema, TypeKind};

use crate::errors::DataError;
use crate::path::{
    DataPath, Predicate, ResolvedStep, Step, predicate_text, resolve_from_context, resolve_step,
    with_path,
};
use crate::value::{DataValue, equal_for_node};

/// Conventional datastore (RFC 8342 §5.1).
///
/// ```
/// use nos_data::tree::IdDatastore;
///
/// assert_eq!(IdDatastore::Running.identity(), "ietf-datastores:running");
/// assert_eq!(IdDatastore::Running.name(), "running");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum IdDatastore {
    /// `running`.
    Running,
    /// `candidate`.
    Candidate,
    /// `startup`.
    Startup,
    /// `intended`.
    Intended,
    /// `operational`.
    Operational,
}

impl IdDatastore {
    /// YANG identity `ietf-datastores:<name>` (RFC 8342 §5).
    ///
    /// ```
    /// use nos_data::tree::IdDatastore;
    ///
    /// assert_eq!(IdDatastore::Operational.identity(), "ietf-datastores:operational");
    /// ```
    pub fn identity(&self) -> &'static str {
        match self {
            IdDatastore::Running => "ietf-datastores:running",
            IdDatastore::Candidate => "ietf-datastores:candidate",
            IdDatastore::Startup => "ietf-datastores:startup",
            IdDatastore::Intended => "ietf-datastores:intended",
            IdDatastore::Operational => "ietf-datastores:operational",
        }
    }

    /// Short name (`running`, `candidate`, `startup`, `intended`, `operational`), that of the
    /// NETCONF element `<running/>`.
    ///
    /// ```
    /// use nos_data::tree::IdDatastore;
    ///
    /// assert_eq!(IdDatastore::Candidate.name(), "candidate");
    /// ```
    pub fn name(&self) -> &'static str {
        match self {
            IdDatastore::Running => "running",
            IdDatastore::Candidate => "candidate",
            IdDatastore::Startup => "startup",
            IdDatastore::Intended => "intended",
            IdDatastore::Operational => "operational",
        }
    }
}

/// Where to place an entry of a list or of a leaf-list `ordered-by user`.
///
/// `Before` and `After` carry the predicate of a **sibling** entry: `Predicate::Keys` (all keys,
/// names without prefix) for a list, `Predicate::DataValue` for a leaf-list. `Predicate::NoneValue`
/// is invalid (`InvalidAttribute`).
///
/// ```
/// use nos_data::tree::Position;
/// use nos_data::path::Predicate;
///
/// let p = Position::Before(Predicate::Keys(vec![("id".to_owned(), "2".to_owned())]));
/// assert_ne!(p, Position::Last);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Position {
    /// Head (`insert="first"`).
    First,
    /// Tail (`insert="last"`).
    Last,
    /// Just before the designated entry (`insert="before"`).
    Before(Predicate),
    /// Just after the designated entry (`insert="after"`).
    After(Predicate),
}

/// Read-only view of a tree node. `Copy`, borrowed from the tree (or from the `Subtree`).
///
/// ```no_run
/// # fn example(tree: &nos_data::tree::DataTree) {
/// for r in tree.roots() {
///     println!("{} {}", r.module(), r.name());
/// }
/// # }
/// ```
#[derive(Debug, Clone, Copy)]
pub struct NodeView<'a> {
    arena: &'a Arena,
    ctx: &'a YangContext,
    base: &'a [Step],
    id: Id,
    schema: NodeSchema<'a>,
}

impl<'a> NodeView<'a> {
    /// View of node `id`; `None` if the schema does not know its schema node
    /// (impossible for a node inserted by this library).
    fn new_value(
        arena: &'a Arena,
        ctx: &'a YangContext,
        base: &'a [Step],
        id: Id,
    ) -> Option<NodeView<'a>> {
        let schema = ctx.node_by_id(arena.node(id).schema)?;
        Some(NodeView {
            arena,
            ctx,
            base,
            id,
            schema,
        })
    }

    /// Local name of the node.
    ///
    /// ```no_run
    /// # fn example(v: nos_data::tree::NodeView<'_>) { assert_eq!(v.name(), "interface"); }
    /// ```
    pub fn name(&self) -> &'a str {
        self.schema.name()
    }

    /// Name of the module that defines the node.
    ///
    /// ```no_run
    /// # fn example(v: nos_data::tree::NodeView<'_>) { assert_eq!(v.module(), "ex-reseau"); }
    /// ```
    pub fn module(&self) -> &'a str {
        self.schema.module()
    }

    /// Corresponding schema node (never `Choice` nor `Case`).
    ///
    /// ```no_run
    /// # fn example(v: nos_data::tree::NodeView<'_>) { let _g = v.schema().kind(); }
    /// ```
    pub fn schema(&self) -> NodeSchema<'a> {
        self.schema
    }

    /// Normalized path of the node from the root of the tree. For a view taken within a
    /// `Subtree`, the path is extended from the original path of the subtree.
    /// Complexity O(depth).
    ///
    /// ```no_run
    /// # fn example(v: nos_data::tree::NodeView<'_>) { println!("{}", v.path()); }
    /// ```
    pub fn path(&self) -> DataPath {
        let mut steps = Vec::new();
        let mut current = Some(*self);
        while let Some(view) = current {
            steps.push(view.step());
            let parent = self.arena.node(view.id).parent;
            current = if parent == NONE {
                None
            } else {
                NodeView::new_value(self.arena, self.ctx, self.base, parent)
            };
        }
        steps.reverse();
        let mut everything = self.base.to_vec();
        everything.extend(steps);
        DataPath::from_steps(everything)
    }

    /// The step that designates this node from its parent: module `Some`, predicate `Keys` (order of `key`,
    /// canonical values) for a list entry, `DataValue` for a leaf-list entry, `NoneValue` otherwise.
    /// Complexity O(number of keys).
    ///
    /// ```no_run
    /// # fn example(v: nos_data::tree::NodeView<'_>) { let _e = v.step(); }
    /// ```
    pub fn step(&self) -> Step {
        let predicate = match self.schema.kind() {
            NodeKind::List => Predicate::Keys(
                self.schema
                    .keys()
                    .iter()
                    .zip(self.arena.key_values(self.id))
                    .map(|(key, value)| (key.name().to_owned(), value.canonical_form()))
                    .collect(),
            ),
            NodeKind::LeavesList => Predicate::DataValue(
                self.value()
                    .map(DataValue::canonical_form)
                    .unwrap_or_default(),
            ),
            _ => Predicate::NoneValue,
        };
        Step {
            module: Some(self.schema.module().to_owned()),
            name: self.schema.name().to_owned(),
            predicate,
        }
    }

    /// Value of a leaf or leaf-list entry; `None` for the other kinds.
    /// A leaf `empty` returns `Some(&DataValue::Empty)`.
    ///
    /// ```no_run
    /// # fn example(v: nos_data::tree::NodeView<'_>) { let _x = v.value(); }
    /// ```
    pub fn value(&self) -> Option<&'a DataValue> {
        self.arena.node(self.id).value.as_ref()
    }

    /// Children in I5 order (keys first). Empty for a leaf or a leaf-list entry.
    /// Complexity O(number of children).
    ///
    /// ```no_run
    /// # fn example(v: nos_data::tree::NodeView<'_>) {
    /// let names: Vec<&str> = v.children().iter().map(|e| e.name()).collect();
    /// # let _ = names; }
    /// ```
    pub fn children(&self) -> Vec<NodeView<'a>> {
        self.arena
            .child_ids(self.id)
            .into_iter()
            .filter_map(|child| NodeView::new_value(self.arena, self.ctx, self.base, child))
            .collect()
    }

    /// The child designated by `step`. The step may be non-normalized (module `None`, keys out of
    /// order, non-canonical values): it is normalized before the lookup; an invalid step gives `None`.
    /// Complexity O(log n) at most on the node's width.
    ///
    /// ```no_run
    /// # fn example(v: nos_data::tree::NodeView<'_>) {
    /// use nos_data::path::Step;
    /// let _mtu = v.child(&Step::simple(None, "mtu"));
    /// # }
    /// ```
    pub fn child(&self, step: &Step) -> Option<NodeView<'a>> {
        let root = |_: &str, _: &str| -> Option<NodeSchema<'a>> { None };
        let path_prefix = Vec::<Step>::new;
        let step = resolve_step(Some(self.schema), step, &root, &path_prefix).ok()?;
        let child = self.arena.find_it(self.id, step.node, &step.keys)?;
        NodeView::new_value(self.arena, self.ctx, self.base, child)
    }

    /// `true` if the node carries the "default" mark (see `define_default`).
    ///
    /// ```no_run
    /// # fn example(v: nos_data::tree::NodeView<'_>) { assert!(!v.is_default()); }
    /// ```
    pub fn is_default(&self) -> bool {
        self.arena.node(self.id).default_value
    }
}

/// Depth-first (prefix) traversal of a tree, in I5 order. See [`DataTree::browse`].
///
/// ```no_run
/// # fn example(tree: &nos_data::tree::DataTree) {
/// let n = tree.browse().count();
/// assert_eq!(n, tree.size());
/// # }
/// ```
#[derive(Debug)]
pub struct TreeTraversal<'a> {
    arena: &'a Arena,
    ctx: &'a YangContext,
    /// One level per ancestor: its children still to yield, the next one last.
    stack: Vec<Vec<Id>>,
    path: Vec<Step>,
}

impl<'a> Iterator for TreeTraversal<'a> {
    type Item = (DataPath, NodeView<'a>);

    /// Next node; each node is yielded before its children.
    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let child = match self.stack.last_mut()?.pop() {
                Some(child) => child,
                None => {
                    self.stack.pop();
                    if !self.stack.is_empty() {
                        self.path.pop();
                    }
                    continue;
                }
            };
            let view = NodeView::new_value(self.arena, self.ctx, &[], child)?;
            self.path.push(view.step());
            let mut son = self.arena.child_ids(child);
            son.reverse();
            self.stack.push(son);
            return Some((DataPath::from_steps(self.path.clone()), view));
        }
    }
}

/// A node and its descendants, detached from the tree. `Clone`, `Debug`, `Send + Sync`.
///
/// `==` is semantic (I6): same schema (fingerprint), same root step, same descendants,
/// marks ignored.
///
/// ```no_run
/// # fn example(tree: &nos_data::tree::DataTree, c: &nos_data::path::DataPath) {
/// if let Some(s) = tree.sub_tree(c) {
///     assert_eq!(s.view().path(), *c);
/// }
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct Subtree {
    schema: Arc<YangContext>,
    arena: Arena,
    origin: DataPath,
}

impl Subtree {
    /// View of the root of the subtree; navigation is that of a tree. `view().path()` starts
    /// from the original path of the subtree.
    ///
    /// ```no_run
    /// # fn example(s: &nos_data::tree::Subtree) { let _n = s.view().name(); }
    /// ```
    pub fn view(&self) -> NodeView<'_> {
        match self.view_if_possible() {
            Some(view) => view,
            // Safety: `view_if_possible` returns `None` only if the context does not know the
            // schema identifier of the root or if the arena is empty. Now a `Subtree`
            // is built only by `DataTree::sub_tree`, which copies an existing node of the tree
            // (hence an identifier coming from this same context, shared by `Arc`
            // and immutable); the context never changes and the arena of the
            // subtree is modified by no public API. The branch is therefore
            // impossible; the signature of `view` offers no fallback value.
            None => unreachable_state(),
        }
    }

    /// Original path of the root node of the subtree.
    ///
    /// ```no_run
    /// # fn example(s: &nos_data::tree::Subtree) { let _c = s.path(); }
    /// ```
    pub fn path(&self) -> DataPath {
        self.origin.clone()
    }

    /// Number of nodes (same definition as `DataTree::size`).
    ///
    /// ```no_run
    /// # fn example(s: &nos_data::tree::Subtree) { assert!(s.size() >= 1); }
    /// ```
    pub fn size(&self) -> usize {
        self.arena.alive
    }

    /// Fingerprint of the schema of the subtree.
    ///
    /// ```no_run
    /// # fn example(s: &nos_data::tree::Subtree) { let _e = s.fingerprint_schema(); }
    /// ```
    pub fn fingerprint_schema(&self) -> SchemaFingerprint {
        self.schema.fingerprint()
    }

    /// Identifier of the root node of the subtree.
    fn root_id(&self) -> Option<Id> {
        self.arena.child_ids(NONE).first().copied()
    }

    /// Path of the parent of the root node (the extension of the view paths).
    fn base(&self) -> &[Step] {
        self.origin
            .steps()
            .split_last()
            .map_or(&[][..], |(_, base)| base)
    }

    /// View of the root, `None` if the schema does not know
    /// its node (impossible for a subtree built by `DataTree::sub_tree`).
    fn view_if_possible(&self) -> Option<NodeView<'_>> {
        NodeView::new_value(&self.arena, &self.schema, self.base(), self.root_id()?)
    }
}

impl PartialEq for Subtree {
    /// Semantic equality (I6).
    fn eq(&self, other: &Subtree) -> bool {
        self.schema.fingerprint() == other.schema.fingerprint()
            && match (self.root_id(), other.root_id()) {
                (Some(a), Some(b)) => equal_nodes(&self.arena, a, &other.arena, b),
                (None, None) => true,
                _ => false,
            }
    }
}

impl Eq for Subtree {}

/// Data tree validated against a schema. `Send + Sync + Clone + Debug`.
///
/// `clone` is O(n). `==` is O(n) and semantic (I6).
///
/// ```no_run
/// use std::sync::Arc;
/// use nos_data::tree::DataTree;
/// use nos_data::path::DataPath;
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// # let ctx = Arc::new(nos_yang::context::ContextBuilder::new().compile()?);
/// let mut a = DataTree::new(ctx);
/// a.define_text(&DataPath::parse("/ex-reseau:reseau/interface[name='eth0']/mtu")?, "1500")?;
/// assert_eq!(a.size(), 4); // network, interface, name (key), mtu
/// # Ok(()) }
/// ```
#[derive(Debug, Clone)]
pub struct DataTree {
    schema: Arc<YangContext>,
    arena: Arena,
}

impl DataTree {
    /// Empty tree for this schema.
    ///
    /// ```no_run
    /// # fn example(ctx: std::sync::Arc<nos_yang::context::YangContext>) {
    /// let a = nos_data::tree::DataTree::new(ctx);
    /// assert!(a.is_empty());
    /// # }
    /// ```
    pub fn new(schema: Arc<YangContext>) -> DataTree {
        DataTree {
            schema,
            arena: Arena::default(),
        }
    }

    /// Reserve capacity for at least `capability` additional nodes in the internal arena.
    ///
    /// ```no_run
    /// # fn example(a: &mut nos_data::tree::DataTree) { a.reserve(1024); }
    /// ```
    #[doc(hidden)]
    pub fn reserve(&mut self, capability: usize) {
        self.arena.nodes.reserve(capability);
    }

    /// Creates a bulk builder reusing the path prefixes and the schema cache.
    ///
    /// ```no_run
    /// # fn example(a: &mut nos_data::tree::DataTree) -> Result<(), nos_data::errors::DataError> {
    /// let mut c = a.builder();
    /// c.insert("/ex-reseau:reseau/description", Some("coeur"))?;
    /// # Ok(()) }
    /// ```
    #[doc(hidden)]
    pub fn builder(&mut self) -> TreeBuilder<'_> {
        TreeBuilder::new(self)
    }

    /// The schema context of the tree.
    ///
    /// ```no_run
    /// # fn example(a: &nos_data::tree::DataTree) { let _ctx = a.schema(); }
    /// ```
    pub fn schema(&self) -> &Arc<YangContext> {
        &self.schema
    }

    /// Fingerprint of the schema (`schema().fingerprint()`).
    ///
    /// ```no_run
    /// # fn example(a: &nos_data::tree::DataTree) { println!("{}", a.fingerprint_schema()); }
    /// ```
    pub fn fingerprint_schema(&self) -> SchemaFingerprint {
        self.schema.fingerprint()
    }

    /// `true` if the tree has no node.
    ///
    /// ```no_run
    /// # fn example(a: &nos_data::tree::DataTree) { assert!(a.is_empty() == (a.size() == 0)); }
    /// ```
    pub fn is_empty(&self) -> bool {
        self.arena.alive == 0
    }

    /// Number of nodes: each container, list entry, leaf (keys
    /// included) and leaf-list entry counts as 1. Nodes marked
    /// "default" count. **O(1)** (the tree keeps the count).
    ///
    /// ```no_run
    /// # fn example(a: &nos_data::tree::DataTree) { let _n = a.size(); }
    /// ```
    pub fn size(&self) -> usize {
        self.arena.alive
    }

    /// The node designated by `path`, or `None` if it does not exist or if the path is invalid. The
    /// path may be non-normalized (it is resolved first). The root (empty path) is not a node: `None`.
    /// Complexity O(depth × log width).
    ///
    /// ```no_run
    /// # fn example(a: &nos_data::tree::DataTree) -> Result<(), nos_data::errors::DataError> {
    /// use nos_data::path::DataPath;
    /// let c = DataPath::parse("/ex-reseau:reseau/interface[name='eth0']")?;
    /// if let Some(v) = a.obtain(&c) { println!("{}", v.name()); }
    /// # Ok(()) }
    /// ```
    pub fn obtain(&self, path: &DataPath) -> Option<NodeView<'_>> {
        let step = resolve_node(&self.schema, path).ok()?;
        let ids = self.arena.existing_path(&step);
        if ids.len() != step.len() {
            return None;
        }
        NodeView::new_value(&self.arena, &self.schema, &[], *ids.last()?)
    }

    /// First-level nodes, in I5 order (module order then schema order).
    ///
    /// ```no_run
    /// # fn example(a: &nos_data::tree::DataTree) { let _r = a.roots(); }
    /// ```
    pub fn roots(&self) -> Vec<NodeView<'_>> {
        self.arena
            .child_ids(NONE)
            .into_iter()
            .filter_map(|id| NodeView::new_value(&self.arena, &self.schema, &[], id))
            .collect()
    }

    /// Prefix traversal of all nodes with their normalized path, in I5 order. O(n) (plus
    /// O(depth) per path built).
    ///
    /// ```no_run
    /// # fn example(a: &nos_data::tree::DataTree) {
    /// for (path, view) in a.browse() { println!("{path} {}", view.name()); }
    /// # }
    /// ```
    pub fn browse(&self) -> TreeTraversal<'_> {
        let mut roots = self.arena.child_ids(NONE);
        roots.reverse();
        TreeTraversal {
            arena: &self.arena,
            ctx: &self.schema,
            stack: vec![roots],
            path: Vec::new(),
        }
    }

    /// Sets the leaf (or adds the leaf-list entry) designated by `path`.
    ///
    /// Creates the parents: containers, list entries (keys included, taken from the
    /// predicate). The value is checked by `DataValue::conforms_to`. For a `LeavesList`, the predicate `[.='v']` must equal
    /// `value`; the entry is added last if the list is `ordered-by user` (no effect if it already
    /// exists). Writing a key with its current value is a no-op. Removes the "default"
    /// mark from the node. Applies I3 (removal of the nodes of another case).
    ///
    /// Errors: path resolution (`UnknownPath`, `MissingKeys`, `InvalidPredicate`,
    /// `InvalidValue`, `IncompatibleKind` if the node is neither a leaf nor a leaf-list entry),
    /// `InvalidValue` (value not conforming, or `instance-identifier` which is not already in its normalized form or whose path does not
    /// resolve), `InvalidPredicate` (`[.='v']`
    /// different from the value),
    /// `ImmutableKey` (the path designates the key leaf of an entry, for example
    /// `/interface[name='eth0']/name`, with a value different from that of the predicate). Atomic.
    ///
    /// ```no_run
    /// # fn example(a: &mut nos_data::tree::DataTree) -> Result<(), nos_data::errors::DataError> {
    /// use nos_data::path::DataPath;
    /// use nos_data::value::DataValue;
    /// let c = DataPath::parse("/ex-reseau:reseau/interface[name='eth0']/mtu")?;
    /// a.define_leaf(&c, DataValue::Uint16(1500))?;
    /// # Ok(()) }
    /// ```
    pub fn define_leaf(&mut self, path: &DataPath, value: DataValue) -> Result<(), DataError> {
        let step = resolve_node(&self.schema, path)?;
        self.arena.write_leaf(&self.schema, &step, value)
    }

    /// Like `define_leaf`, with the value read by `DataValue::from_lexical` according to the type of
    /// the designated leaf. Error `InvalidValue` with `path` = instance path. A `instance-identifier`
    /// is **normalized** against the full schema of the tree (`DataPath::resolve`:
    /// keys in the order of `key`, canonical values, missing keys
    /// refused), whichever first-level node is targeted.
    ///
    /// ```no_run
    /// # fn example(a: &mut nos_data::tree::DataTree) -> Result<(), nos_data::errors::DataError> {
    /// use nos_data::path::DataPath;
    /// a.define_text(&DataPath::parse("/ex-reseau:reseau/description")?, "coeur")?;
    /// # Ok(()) }
    /// ```
    pub fn define_text(&mut self, path: &DataPath, text: &str) -> Result<(), DataError> {
        define_text_internal(&self.schema, &mut self.arena, path, text)
    }

    /// Creates the valueless node designated by `path`: container **with**
    /// `presence`, list entry (with its keys), leaf-list entry, leaf of type `empty`.
    /// Returns `Ok(true)` if created, `Ok(false)` if it already existed (a node marked
    /// "default" is replaced by an explicit node: `Ok(true)`). Creates the
    /// parents; adds last in a list `ordered-by user`; applies I3; removes the mark.
    ///
    /// Errors: path resolution; `IncompatibleKind` for a container without `presence` (I4),
    /// a leaf of a type other than `empty` or any other kind. Atomic.
    ///
    /// ```no_run
    /// # fn example(a: &mut nos_data::tree::DataTree) -> Result<(), nos_data::errors::DataError> {
    /// use nos_data::path::DataPath;
    /// let new_value = a.create(&DataPath::parse("/ex-reseau:reseau/interface[name='eth1']")?)?;
    /// assert!(new_value);
    /// # Ok(()) }
    /// ```
    pub fn create(&mut self, path: &DataPath) -> Result<bool, DataError> {
        let step = resolve_node(&self.schema, path)?;
        self.arena.create_path(&step)
    }

    /// Removes the node and its whole subtree (marked "default" or not). `Ok(false)` if
    /// it did not exist (valid path). The container ancestors without `presence` that became empty are
    /// removed (I4); those with `presence` and list entries remain.
    ///
    /// Errors: path resolution; `ImmutableKey` for a key leaf designated alone;
    /// `IncompatibleKind` for the root. Atomic.
    ///
    /// ```no_run
    /// # fn example(a: &mut nos_data::tree::DataTree) -> Result<(), nos_data::errors::DataError> {
    /// use nos_data::path::DataPath;
    /// let existed = a.delete(&DataPath::parse("/ex-reseau:reseau/interface[name='eth1']")?)?;
    /// # let _ = existed; Ok(()) }
    /// ```
    pub fn delete(&mut self, path: &DataPath) -> Result<bool, DataError> {
        let step = resolve_node(&self.schema, path)?;
        self.arena.delete_path(&step)
    }

    /// Creates or moves an entry of a list (or leaf-list) `ordered-by user`.
    ///
    /// The entry is created (with no content other than its keys, or with its value) if it does not exist,
    /// otherwise moved without changing its content. `First` / `Last`: first / last;
    /// `Before(p)` / `After(p)`: before / after the sibling entry designated by `p` (RFC 7950 §7.7.9, §7.8.6).
    /// Placing an entry at its current place is a no-op.
    ///
    /// Errors: path resolution; `IncompatibleKind` if the list is not `ordered-by user`
    /// (or if the node is neither a list nor a leaf-list); `InvalidAttribute` (`attribute` `"key"` or
    /// `"value"`) if `p` is not of the right kind, does not have exactly the keys of the list, has an
    /// invalid value for its type, or designates the entry itself; `InstanceMissing` if
    /// the reference entry does not exist. Atomic.
    ///
    /// ```no_run
    /// # fn example(a: &mut nos_data::tree::DataTree) -> Result<(), nos_data::errors::DataError> {
    /// use nos_data::tree::Position;
    /// use nos_data::path::{DataPath, Predicate};
    /// let c = DataPath::parse("/ex-reseau:reseau/regle[id='3']")?;
    /// a.place(&c, Position::Before(Predicate::Keys(vec![("id".to_owned(), "1".to_owned())])))?;
    /// # Ok(()) }
    /// ```
    pub fn place(&mut self, path: &DataPath, position: Position) -> Result<(), DataError> {
        let step = resolve_node(&self.schema, path)?;
        self.arena.place_path(&step, position)
    }

    /// Detached copy of the designated node and its descendants, or `None` if it does not exist.
    /// Complexity O(subtree size).
    ///
    /// ```no_run
    /// # fn example(a: &nos_data::tree::DataTree, c: &nos_data::path::DataPath) {
    /// let _s = a.sub_tree(c);
    /// # }
    /// ```
    pub fn sub_tree(&self, path: &DataPath) -> Option<Subtree> {
        let step = resolve_node(&self.schema, path).ok()?;
        let ids = self.arena.existing_path(&step);
        if ids.len() != step.len() {
            return None;
        }
        let mut arena = Arena::default();
        let last = step.last()?;
        let id = *ids.last()?;
        let stored_keys = self.arena.keys_of(id);
        arena.import(
            &self.arena,
            id,
            NONE,
            (
                ordering(last.node),
                kind_of(last.node),
                &stored_keys,
                union_keys_can_have_alias(last.node, &stored_keys),
            ),
            Place::Sort,
            Selection::All,
        );
        Some(Subtree {
            schema: Arc::clone(&self.schema),
            arena,
            origin: path_of(&step),
        })
    }

    /// Replaces with `sub_tree` the node designated by `path` (or creates it,
    /// with its parents, if it does not exist). An existing entry of a
    /// list `ordered-by user` keeps its place; a new one is added last. Applies I3
    /// and I4. The "default" marks of the subtree are kept.
    ///
    /// Errors: `SchemaDifferent` if the fingerprints differ (checked before anything else);
    /// path resolution;
    /// `InvalidPredicate` if the last step of `path` is not that of the subtree (same module,
    /// same name, same keys); `IncompatibleKind` for the root. Atomic.
    ///
    /// ```no_run
    /// # fn example(a: &mut nos_data::tree::DataTree, b: &nos_data::tree::DataTree) -> Result<(), nos_data::errors::DataError> {
    /// use nos_data::path::DataPath;
    /// let c = DataPath::parse("/ex-reseau:reseau/interface[name='eth0']")?;
    /// if let Some(s) = b.sub_tree(&c) { a.graft(&c, s)?; }
    /// # Ok(()) }
    /// ```
    pub fn graft(&mut self, path: &DataPath, sub_tree: Subtree) -> Result<(), DataError> {
        if sub_tree.schema.fingerprint() != self.schema.fingerprint() {
            return Err(DataError::SchemaDifferent {
                expected: self.schema.fingerprint(),
                found: sub_tree.schema.fingerprint(),
            });
        }
        let step = resolve_node(&self.schema, path)?;
        let path = path_of(&step);
        let (last, ancestors) = step.split_last().ok_or_else(root_not_node)?;
        let root = sub_tree.root_id();
        let step_sub = sub_tree.view_if_possible().map(|v| v.step());
        let root = match (root, step_sub) {
            (Some(root), Some(step)) if step == last.step => root,
            _ => {
                return Err(DataError::InvalidPredicate {
                    path,
                    reason: "the last step of the path does not designate the root of the subtree"
                        .to_owned(),
                });
            }
        };
        if last.node.is_key() {
            let expected_value = ancestors
                .last()
                .zip(rank_of_key(last.node))
                .and_then(|(parent, rank)| parent.keys.get(rank));
            if !sub_tree
                .arena
                .node(root)
                .value
                .as_ref()
                .zip(expected_value)
                .is_some_and(|(present, expected_value)| {
                    equal_for_node(last.node, present, expected_value)
                })
            {
                return Err(DataError::ImmutableKey { path });
            }
        }
        self.arena
            .graft_path(ancestors, last, &sub_tree.arena, root);
        Ok(())
    }

    /// New tree that contains the requested subtrees, with their ancestors and, for each
    /// list-entry ancestor, its keys (and nothing else). Absent or invalid paths are
    /// ignored. If one path designates an ancestor of another, the higher one wins (its
    /// whole subtree). The order of paths has no effect. Marks are kept. For a list `ordered-by user`,
    /// the relative order of the retained entries is that of the source tree.
    ///
    /// ```no_run
    /// # fn example(a: &nos_data::tree::DataTree) -> Result<(), nos_data::errors::DataError> {
    /// use nos_data::path::DataPath;
    /// let small = a.extract(&[DataPath::parse("/example-network:network/interface[name='eth0']/mtu")?]);
    /// assert!(small.size() <= a.size());
    /// # Ok(()) }
    /// ```
    pub fn extract(&self, paths: &[DataPath]) -> DataTree {
        let mut chosen_items: HashSet<Id> = HashSet::new();
        for path in paths {
            let Ok(step) = resolve_node(&self.schema, path) else {
                continue;
            };
            let ids = self.arena.existing_path(&step);
            if ids.len() == step.len() {
                chosen_items.extend(ids.last().copied());
            }
        }
        let mut ancestors: HashSet<Id> = HashSet::new();
        for &id in &chosen_items {
            let mut parent = self.arena.node(id).parent;
            while parent != NONE && ancestors.insert(parent) {
                parent = self.arena.node(parent).parent;
            }
        }
        let filter = Filter {
            chosen_items: &chosen_items,
            ancestors: &ancestors,
        };
        let mut arena = Arena::default();
        arena.import_children(&self.arena, NONE, NONE, Selection::Filter(&filter));
        DataTree {
            schema: Arc::clone(&self.schema),
            arena,
        }
    }

    /// Creates a leaf (or a leaf-list entry)
    /// marked `is_default() == true`, with its parents (unmarked).
    ///
    /// `value` must be one of the effective defaults of the node (`NodeSchema::defaults`,
    /// read by `DataValue::from_lexical`). This function does not check that the default is
    /// "in use" (that is the role of `full_form`). If the node already exists
    /// marked: no effect; if it exists explicit: `ExistingData`.
    ///
    /// Errors: path resolution; `InvalidValue` if `value` is not an effective default
    /// (or not conforming); `IncompatibleKind` for a node that is neither a leaf nor a leaf-list;
    /// `ExistingData`; `MultipleCases` (another case of the same choice is present: nothing
    /// is erased); `InvalidPredicate` (the predicate `[.='v']` of a leaf-list differs from
    /// the value). A value `instance-identifier` must already be normalized (`InvalidValue`
    /// otherwise). Atomic.
    ///
    /// ```no_run
    /// # fn example(a: &mut nos_data::tree::DataTree) -> Result<(), nos_data::errors::DataError> {
    /// use nos_data::path::DataPath;
    /// use nos_data::value::DataValue;
    /// let c = DataPath::parse("/ex-reseau:reseau/interface[name='eth0']/mtu")?;
    /// a.define_default(&c, DataValue::Uint16(1500))?;
    /// assert!(a.obtain(&c).is_some_and(|v| v.is_default()));
    /// # Ok(()) }
    /// ```
    pub fn define_default(&mut self, path: &DataPath, value: DataValue) -> Result<(), DataError> {
        let step = resolve_node(&self.schema, path)?;
        self.arena.define_default_path(&self.schema, &step, value)
    }

    /// Removes the "default" mark from the node (it becomes explicit). Returns `true` if a mark was
    /// removed, `false` otherwise (node absent, invalid or unmarked).
    ///
    /// ```no_run
    /// # fn example(a: &mut nos_data::tree::DataTree, c: &nos_data::path::DataPath) {
    /// let _retiree = a.remove_brand(c);
    /// # }
    /// ```
    pub fn remove_brand(&mut self, path: &DataPath) -> bool {
        let Ok(step) = resolve_node(&self.schema, path) else {
            return false;
        };
        let ids = self.arena.existing_path(&step);
        match ids.last() {
            Some(&id) if ids.len() == step.len() => {
                let node = self.arena.node_mut(id);
                std::mem::replace(&mut node.default_value, false)
            }
            _ => false,
        }
    }
}

impl PartialEq for DataTree {
    /// Semantic equality (I6). Two trees with different schema fingerprints are not equal.
    fn eq(&self, other: &DataTree) -> bool {
        self.fingerprint_schema() == other.fingerprint_schema()
            && self.arena.alive == other.arena.alive
            && children_equal(&self.arena, NONE, &other.arena, NONE)
    }
}

impl Eq for DataTree {}

// ---------------------------------------------------------------------------------------------
// Internal representation
//
// Nodes live in an arena (`Vec<Node>`) addressed by index. The children of a node are stored in groups, one per
// schema node, sorted by `order` (keys first, in the order of `key`, then the rank of the schema node,
// which follows `children_data`): I5. A group is
// - `One`: a container or a leaf (at most one instance);
// - `System`: a list or leaf-list `ordered-by system`, in a `BTreeMap` sorted by
//   identification values (key by key, in the order of `DataValue`);
// - `User`: a `ordered-by user` list, chained (`prev` / `next_one` in each node) with
//   a hash table from identification values to node.
//
// Complexities (the "width" is that of the data): search, insertion and
// removal of an entry in O(log width) for a system list, in O(1) for a user
// list (including `place` before, after, first or last); each step of a path
// adds a binary search in the groups of the node (at most the width of the
// *schema* of this node, a small number). `size` O(1) (counter); `clone`, `==`
// and `browse` O(n). A removed node frees its slot, reused afterwards.
// ---------------------------------------------------------------------------------------------

/// Index of a node in the arena.
type Id = usize;

/// Parent of the first-level nodes; "no neighbour" in the chain of a user list.
const NONE: Id = usize::MAX;

/// The `order` lower ones are the keys of a list (their value is the rank in `key`).
const LIMIT_KEYS: u64 = 1 << 32;

/// Way of storing the instances of a schema node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    One,
    System,
    User,
}

/// Where to place a new instance in a `User` group (no effect for the others).
#[derive(Debug, Clone, Copy)]
enum Place {
    /// At the tail for a user list; irrelevant otherwise.
    Sort,
    First,
    Last,
    Before(Id),
    After(Id),
}

/// Identification key(s) of a list or leaf-list entry, avoiding a `Vec<DataValue>` heap allocation
/// when there are zero or one key.
#[derive(Debug, Clone, Default)]
enum EntryKey {
    #[default]
    NoneEntry,
    Single(DataValue),
    Multiple(Box<[DataValue]>),
}

impl EntryKey {
    fn from_slice(keys: &[DataValue]) -> Self {
        match keys {
            [] => EntryKey::NoneEntry,
            [item] => EntryKey::Single(item.clone()),
            several => EntryKey::Multiple(several.into()),
        }
    }

    fn as_slice(&self) -> &[DataValue] {
        match self {
            EntryKey::NoneEntry => &[],
            EntryKey::Single(v) => std::slice::from_ref(v),
            EntryKey::Multiple(s) => s,
        }
    }
}

impl Borrow<[DataValue]> for EntryKey {
    fn borrow(&self) -> &[DataValue] {
        self.as_slice()
    }
}

impl PartialEq for EntryKey {
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl Eq for EntryKey {}

impl PartialOrd for EntryKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for EntryKey {
    fn cmp(&self, other: &Self) -> Ordering {
        self.as_slice().cmp(other.as_slice())
    }
}

impl Hash for EntryKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_slice().hash(state);
    }
}

/// Chain of a `ordered-by user` list.
#[derive(Debug, Clone)]
struct UserList {
    head: Id,
    queue: Id,
    index: HashMap<EntryKey, Id>,
}

#[derive(Debug, Clone)]
enum Group {
    One(Id),
    System(BTreeMap<EntryKey, Id>),
    User(Box<UserList>),
}

/// Children of a node (or first-level nodes), grouped by `order`.
#[derive(Debug, Clone, Default)]
struct Siblings {
    groups: Vec<(u64, Group)>,
    alias_union: Option<Box<IndexAlias>>,
}

type IndexAlias = HashMap<(u64, Vec<String>), Id>;

impl Siblings {
    fn with_capability(capability: usize) -> Self {
        Siblings {
            groups: if capability == 0 {
                Vec::new()
            } else {
                Vec::with_capacity(capability)
            },
            alias_union: None,
        }
    }

    fn rank(&self, order: u64) -> Result<usize, usize> {
        self.groups.binary_search_by_key(&order, |(o, _)| *o)
    }

    fn group(&self, order: u64) -> Option<&Group> {
        self.rank(order)
            .ok()
            .and_then(|r| self.groups.get(r))
            .map(|(_, g)| g)
    }

    fn is_empty(&self) -> bool {
        self.groups.is_empty()
    }
}

#[derive(Debug, Clone)]
struct Node {
    schema: SchemaNodeId,
    parent: Id,
    order: u64,
    default_value: bool,
    value: Option<DataValue>,
    /// Neighbours in the chain of a `ordered-by user` list (`NONE` elsewhere).
    prev: Id,
    next_one: Id,
    children: Siblings,
}

#[derive(Debug, Clone, Default)]
struct Arena {
    nodes: Vec<Node>,
    free_list: Vec<Id>,
    root: Siblings,
    alive: usize,
}

/// Selection of the nodes to copy by `Arena::import`.
#[derive(Clone, Copy)]
enum Selection<'a> {
    /// The whole subtree.
    All,
    /// The chosen nodes (with their subtree), their ancestors and the keys of the ancestor entries.
    Filter(&'a Filter<'a>),
}

struct Filter<'a> {
    chosen_items: &'a HashSet<Id>,
    ancestors: &'a HashSet<Id>,
}

/// Branch that cannot be reached: a node in the arena whose schema is unknown to the context.
fn unreachable_state() -> ! {
    unreachable!("schema identifier unknown to the tree context")
}

fn root_not_node() -> DataError {
    DataError::IncompatibleKind {
        path: DataPath::root(),
        reason: "the root is not a node".to_owned(),
    }
}

/// Resolves a path against the schema; the root (empty path) is refused.
fn resolve_node<'c>(
    schema: &'c YangContext,
    path: &DataPath,
) -> Result<Vec<ResolvedStep<'c>>, DataError> {
    let step = resolve_from_context(path.steps(), schema)?;
    if step.is_empty() {
        Err(root_not_node())
    } else {
        Ok(step)
    }
}

fn path_of(step: &[ResolvedStep<'_>]) -> DataPath {
    DataPath::from_steps(step.iter().map(|p| p.step.clone()).collect())
}

/// Rank of a key leaf in the `key` statement of its list.
fn rank_of_key(node: NodeSchema<'_>) -> Option<usize> {
    if !node.is_key() {
        return None;
    }
    node.parent_data()?
        .keys()
        .iter()
        .position(|key| *key == node)
}

/// Sort key of the children of a node (see the description of the representation).
fn ordering(node: NodeSchema<'_>) -> u64 {
    match rank_of_key(node) {
        Some(rank) => rank as u64,
        None => LIMIT_KEYS + u64::from(node.id().rank()),
    }
}

fn is_list(node: NodeSchema<'_>) -> bool {
    matches!(node.kind(), NodeKind::List | NodeKind::LeavesList)
}

fn kind_of(node: NodeSchema<'_>) -> Kind {
    if !is_list(node) {
        Kind::One
    } else if node.ordered_by_user() {
        Kind::User
    } else {
        Kind::System
    }
}

/// The data nodes of the cases **other** than the one
/// containing `node`, for all the choices surrounding it (I3).
fn nodes_of_other_cases<'c>(node: NodeSchema<'c>) -> Vec<NodeSchema<'c>> {
    fn collect<'c>(case: NodeSchema<'c>, output: &mut Vec<NodeSchema<'c>>) {
        for child in case.children() {
            if child.kind().is_data_node() {
                output.push(child);
            } else {
                collect(child, output);
            }
        }
    }
    let mut output = Vec::new();
    let mut current = node;
    while let Some(parent) = current.parent() {
        if parent.kind() != NodeKind::Case {
            break;
        }
        let Some(choice) = parent.parent() else {
            break;
        };
        for case in choice.children() {
            if case != parent {
                collect(case, &mut output);
            }
        }
        current = choice;
    }
    output
}

/// Checks that the last step designates a leaf or a leaf-list.
fn verify_leaf(step: &[ResolvedStep<'_>]) -> Result<(), DataError> {
    let last = step.last().ok_or_else(root_not_node)?;
    if matches!(last.node.kind(), NodeKind::Leaf | NodeKind::LeavesList) {
        Ok(())
    } else {
        Err(DataError::IncompatibleKind {
            path: path_of(step),
            reason: "this node carries no value".to_owned(),
        })
    }
}

/// Resolves a `instance-identifier` against the full schema (that of the tree): returns its normalized form
/// (keys in the order of `key`, canonical values, all keys present).
fn normalize_instance(
    schema: &YangContext,
    path: &DataPath,
    value: &DataValue,
    leaf_path: &DataPath,
) -> Result<DataPath, DataError> {
    path.resolve(schema)
        .map(|(normalized, _)| normalized)
        .map_err(|e| DataError::InvalidValue {
            path: leaf_path.clone(),
            value: value.canonical_form(),
            reason: format!("invalid instance-identifier: {e}"),
            label_app: None,
        })
}

/// `define_text`: a `instance-identifier` is normalized against the full schema.
fn define_text_internal(
    schema: &YangContext,
    arena: &mut Arena,
    path: &DataPath,
    text: &str,
) -> Result<(), DataError> {
    let step = resolve_node(schema, path)?;
    verify_leaf(&step)?;
    let node = step.last().map(|p| p.node).ok_or_else(root_not_node)?;
    let value = DataValue::from_lexical(node, text).map_err(|e| with_path(e, path_of(&step)))?;
    if node
        .leaf_type()
        .is_some_and(|t| t.resolved_type().kind() == TypeKind::Union)
    {
        let canonical = value.canonical_form();
        let reread =
            DataValue::from_lexical(node, &canonical).map_err(|e| with_path(e, path_of(&step)))?;
        if reread != value {
            return Err(DataError::InvalidValue {
                path: path_of(&step),
                value: canonical,
                reason: format!(
                    "the variant {:?} is not that of the effective type of the leaf ({:?})",
                    value.kind(),
                    reread.kind()
                ),
                label_app: None,
            });
        }
    }
    if let DataValue::InstanceIdentifier(c) = &value {
        let leaf_path = path_of(&step);
        let normalized_value =
            DataValue::InstanceIdentifier(normalize_instance(schema, c, &value, &leaf_path)?);
        return arena.write_leaf(schema, &step, normalized_value);
    }
    arena.write_leaf(schema, &step, value)
}

/// `define_leaf` and `define_default`: a `instance-identifier` must already be normalized.
fn verify_instance(
    schema: &YangContext,
    value: &DataValue,
    leaf_path: &DataPath,
) -> Result<(), DataError> {
    if let DataValue::InstanceIdentifier(c) = value {
        let normalized = normalize_instance(schema, c, value, leaf_path)?;
        if normalized != *c {
            return Err(DataError::InvalidValue {
                path: leaf_path.clone(),
                value: value.canonical_form(),
                reason: format!("instance-identifier not normalized (expected form: {normalized})"),
                label_app: None,
            });
        }
    }
    Ok(())
}

/// Identification values of the reference of a `Position::Before` or `Position::After`.
fn reference_keys(
    node: NodeSchema<'_>,
    predicate: &Predicate,
    path: &DataPath,
) -> Result<Vec<DataValue>, DataError> {
    let invalid = |attribute: &str| DataError::InvalidAttribute {
        path: path.clone(),
        attribute: attribute.to_owned(),
        value: predicate_text(predicate),
    };
    match (node.kind(), predicate) {
        (NodeKind::LeavesList, Predicate::DataValue(text)) => DataValue::from_lexical(node, text)
            .map(|value| vec![value])
            .map_err(|_| invalid("value")),
        (NodeKind::LeavesList, _) => Err(invalid("value")),
        (NodeKind::List, Predicate::Keys(pairs)) => {
            let keys = node.keys();
            if pairs.len() != keys.len() {
                return Err(invalid("key"));
            }
            keys.iter()
                .map(|key| {
                    let (_, text) = pairs
                        .iter()
                        .find(|(name, _)| name == key.name())
                        .ok_or_else(|| invalid("key"))?;
                    DataValue::from_lexical(*key, text).map_err(|_| invalid("key"))
                })
                .collect()
        }
        _ => Err(invalid("key")),
    }
}

/// Text (`[k='v']` or `[.='v']`) of an entry designated by its identification values.
fn reference_text(node: NodeSchema<'_>, values: &[DataValue]) -> String {
    let predicate = if node.kind() == NodeKind::List {
        Predicate::Keys(
            node.keys()
                .iter()
                .zip(values)
                .map(|(key, value)| (key.name().to_owned(), value.canonical_form()))
                .collect(),
        )
    } else {
        Predicate::DataValue(
            values
                .first()
                .map(DataValue::canonical_form)
                .unwrap_or_default(),
        )
    };
    predicate_text(&predicate)
}

fn decide<'a>(source: &Arena, selection: Selection<'a>, child: Id) -> Option<Selection<'a>> {
    match selection {
        Selection::All => Some(Selection::All),
        Selection::Filter(filter) => {
            if filter.chosen_items.contains(&child) {
                Some(Selection::All)
            } else if filter.ancestors.contains(&child) {
                Some(selection)
            } else if source.node(child).order < LIMIT_KEYS {
                Some(Selection::All)
            } else {
                None
            }
        }
    }
}

fn equal_nodes(a: &Arena, x: Id, b: &Arena, y: Id) -> bool {
    let (nx, ny) = (a.node(x), b.node(y));
    nx.schema == ny.schema && nx.value == ny.value && children_equal(a, x, b, y)
}

/// Same children, in the same order, pairwise equal (without allocating an intermediate vector).
fn children_equal(a: &Arena, x: Id, b: &Arena, y: Id) -> bool {
    let (fx, fy) = (&a.sibling_group(x).groups, &b.sibling_group(y).groups);
    if fx.len() != fy.len() {
        return false;
    }
    for ((ox, gx), (oy, gy)) in fx.iter().zip(fy) {
        if ox != oy {
            return false;
        }
        let ok = match (gx, gy) {
            (Group::One(ix), Group::One(iy)) => equal_nodes(a, *ix, b, *iy),
            (Group::System(tx), Group::System(ty)) => {
                tx.len() == ty.len()
                    && tx
                        .values()
                        .zip(ty.values())
                        .all(|(&ix, &iy)| equal_nodes(a, ix, b, iy))
            }
            (Group::User(lx), Group::User(ly)) => {
                if lx.index.len() != ly.index.len() {
                    false
                } else {
                    let (mut cx, mut cy) = (lx.head, ly.head);
                    let mut all_equal = true;
                    while cx != NONE && cy != NONE {
                        if !equal_nodes(a, cx, b, cy) {
                            all_equal = false;
                            break;
                        }
                        cx = a.node(cx).next_one;
                        cy = b.node(cy).next_one;
                    }
                    all_equal && cx == NONE && cy == NONE
                }
            }
            _ => false,
        };
        if !ok {
            return false;
        }
    }
    true
}

impl Arena {
    // The indexes come from the arena itself (or from `find_it`): they are always valid.
    fn node(&self, id: Id) -> &Node {
        &self.nodes[id]
    }

    fn node_mut(&mut self, id: Id) -> &mut Node {
        &mut self.nodes[id]
    }

    fn sibling_group(&self, parent: Id) -> &Siblings {
        if parent == NONE {
            &self.root
        } else {
            &self.node(parent).children
        }
    }

    fn sibling_group_mut(&mut self, parent: Id) -> &mut Siblings {
        if parent == NONE {
            &mut self.root
        } else {
            &mut self.node_mut(parent).children
        }
    }

    fn children_count(&self, parent: Id) -> usize {
        self.sibling_group(parent)
            .groups
            .iter()
            .map(|(_, group)| match group {
                Group::One(_) => 1,
                Group::System(table) => table.len(),
                Group::User(list) => list.index.len(),
            })
            .sum()
    }

    /// The children of the parent (`NONE`: the first-level nodes) in I5 order.
    fn child_ids(&self, parent: Id) -> Vec<Id> {
        let mut ids = Vec::with_capacity(self.children_count(parent));
        for (_, group) in &self.sibling_group(parent).groups {
            match group {
                Group::One(id) => ids.push(*id),
                Group::System(table) => ids.extend(table.values().copied()),
                Group::User(list) => {
                    let mut current = list.head;
                    while current != NONE {
                        ids.push(current);
                        current = self.node(current).next_one;
                    }
                }
            }
        }
        ids
    }

    /// Values of the keys of a list entry (its first groups), in the order of `key`.
    fn key_values(&self, entry: Id) -> impl Iterator<Item = &DataValue> {
        self.node(entry)
            .children
            .groups
            .iter()
            .take_while(|(order, _)| *order < LIMIT_KEYS)
            .filter_map(|(_, group)| match group {
                Group::One(id) => self.node(*id).value.as_ref(),
                _ => None,
            })
    }

    /// Identification values of an entry: those of its keys, or its value (leaf-list).
    fn keys_of(&self, entry: Id) -> Vec<DataValue> {
        match &self.node(entry).value {
            Some(value) => vec![value.clone()],
            None => self.key_values(entry).cloned().collect(),
        }
    }

    /// The child of the parent that matches the schema node and the identification values.
    fn find_it(&self, parent: Id, node: NodeSchema<'_>, keys: &[DataValue]) -> Option<Id> {
        match self.sibling_group(parent).group(ordering(node))? {
            Group::One(id) => Some(*id),
            Group::System(table) => table.get(keys).copied().or_else(|| {
                union_keys_can_have_alias(node, keys)
                    .then(|| self.find_alias(parent, node, keys))
                    .flatten()
            }),
            Group::User(list) => list.index.get(keys).copied().or_else(|| {
                union_keys_can_have_alias(node, keys)
                    .then(|| self.find_alias(parent, node, keys))
                    .flatten()
            }),
        }
    }

    fn find_alias(&self, parent: Id, node: NodeSchema<'_>, keys: &[DataValue]) -> Option<Id> {
        let key = keys
            .iter()
            .map(DataValue::canonical_form)
            .collect::<Vec<_>>();
        self.sibling_group(parent)
            .alias_union
            .as_ref()?
            .get(&(ordering(node), key))
            .copied()
    }

    fn index_alias(&mut self, parent: Id, order: u64, keys: &[DataValue], id: Id) {
        let key = keys
            .iter()
            .map(DataValue::canonical_form)
            .collect::<Vec<_>>();
        let index = self
            .sibling_group_mut(parent)
            .alias_union
            .get_or_insert_with(Box::default);
        index.insert((order, key), id);
    }

    /// The existing nodes along the steps: the longest prefix present.
    fn existing_path(&self, step: &[ResolvedStep<'_>]) -> Vec<Id> {
        let mut ids = Vec::with_capacity(step.len());
        let mut parent = NONE;
        for step in step {
            match self.find_it(parent, step.node, &step.keys) {
                Some(id) => {
                    ids.push(id);
                    parent = id;
                }
                None => break,
            }
        }
        ids
    }

    fn allocate(&mut self, node: Node) -> Id {
        self.alive += 1;
        if let Some(id) = self.free_list.pop() {
            *self.node_mut(id) = node;
            id
        } else {
            self.nodes.push(node);
            self.nodes.len() - 1
        }
    }

    /// Places the node `id` in the group of `order` given, among the parent's siblings.
    fn insert(
        &mut self,
        parent: Id,
        order: u64,
        kind: Kind,
        keys: &[DataValue],
        id: Id,
        place_and_alias: (Place, bool),
    ) {
        self.insert_key(
            parent,
            order,
            kind,
            EntryKey::from_slice(keys),
            id,
            place_and_alias,
        );
    }

    fn insert_key(
        &mut self,
        parent: Id,
        order: u64,
        kind: Kind,
        keys: EntryKey,
        id: Id,
        place_and_alias: (Place, bool),
    ) {
        let (place, index_alias) = place_and_alias;
        let rank = match self.sibling_group(parent).groups.last() {
            Some((dernier_ordre, _)) if order > *dernier_ordre => {
                if kind == Kind::One {
                    self.sibling_group_mut(parent)
                        .groups
                        .push((order, Group::One(id)));
                    if index_alias {
                        self.index_alias(parent, order, keys.as_slice(), id);
                    }
                    return;
                }
                let sibling_group = self.sibling_group_mut(parent);
                let rank = sibling_group.groups.len();
                let group = match kind {
                    Kind::One => Group::One(id),
                    Kind::System => Group::System(BTreeMap::new()),
                    Kind::User => Group::User(Box::new(UserList {
                        head: NONE,
                        queue: NONE,
                        index: HashMap::new(),
                    })),
                };
                sibling_group.groups.push((order, group));
                rank
            }
            _ => match self.sibling_group(parent).rank(order) {
                Ok(rank) => rank,
                Err(rank) => {
                    if kind == Kind::One {
                        self.sibling_group_mut(parent)
                            .groups
                            .insert(rank, (order, Group::One(id)));
                        if index_alias {
                            self.index_alias(parent, order, keys.as_slice(), id);
                        }
                        return;
                    }
                    let group = match kind {
                        Kind::One => Group::One(id),
                        Kind::System => Group::System(BTreeMap::new()),
                        Kind::User => Group::User(Box::new(UserList {
                            head: NONE,
                            queue: NONE,
                            index: HashMap::new(),
                        })),
                    };
                    self.sibling_group_mut(parent)
                        .groups
                        .insert(rank, (order, group));
                    rank
                }
            },
        };
        let (head, queue) = match self.sibling_group(parent).groups.get(rank) {
            Some((_, Group::User(list))) => (list.head, list.queue),
            Some((_, Group::System(_))) => {
                if let Some((_, Group::System(table))) =
                    self.sibling_group_mut(parent).groups.get_mut(rank)
                {
                    table.insert(keys.clone(), id);
                }
                if index_alias {
                    self.index_alias(parent, order, keys.as_slice(), id);
                }
                return;
            }
            _ => {
                if let Some((_, group)) = self.sibling_group_mut(parent).groups.get_mut(rank) {
                    *group = Group::One(id);
                }
                if index_alias {
                    self.index_alias(parent, order, keys.as_slice(), id);
                }
                return;
            }
        };
        let (prev, next_one) = match place {
            Place::First => (NONE, head),
            Place::Sort | Place::Last => (queue, NONE),
            Place::Before(r) => (self.node(r).prev, r),
            Place::After(r) => (r, self.node(r).next_one),
        };
        let node = self.node_mut(id);
        node.prev = prev;
        node.next_one = next_one;
        if prev != NONE {
            self.node_mut(prev).next_one = id;
        }
        if next_one != NONE {
            self.node_mut(next_one).prev = id;
        }
        if let Some((_, Group::User(list))) = self.sibling_group_mut(parent).groups.get_mut(rank) {
            if prev == NONE {
                list.head = id;
            }
            if next_one == NONE {
                list.queue = id;
            }
            list.index.insert(keys.clone(), id);
        }
        if index_alias {
            self.index_alias(parent, order, keys.as_slice(), id);
        }
    }

    /// Removes the node from its parent's siblings (without freeing it): it can be placed elsewhere.
    fn detach(&mut self, parent: Id, order: u64, _request_keys: &[DataValue], id: Id) {
        let keys = self.keys_of(id);
        let alias_key = keys
            .iter()
            .map(DataValue::canonical_form)
            .collect::<Vec<_>>();
        if let Some(index) = self.sibling_group_mut(parent).alias_union.as_mut() {
            index.remove(&(order, alias_key));
        }
        let Ok(rank) = self.sibling_group(parent).rank(order) else {
            return;
        };
        let (prev, next_one) = (self.node(id).prev, self.node(id).next_one);
        let empty = match self.sibling_group_mut(parent).groups.get_mut(rank) {
            Some((_, Group::One(_))) => true,
            Some((_, Group::System(table))) => {
                table.remove(EntryKey::from_slice(&keys).as_slice());
                table.is_empty()
            }
            Some((_, Group::User(list))) => {
                list.index.remove(EntryKey::from_slice(&keys).as_slice());
                if prev == NONE {
                    list.head = next_one;
                }
                if next_one == NONE {
                    list.queue = prev;
                }
                list.index.is_empty()
            }
            None => false,
        };
        if prev != NONE {
            self.node_mut(prev).next_one = next_one;
        }
        if next_one != NONE {
            self.node_mut(next_one).prev = prev;
        }
        let node = self.node_mut(id);
        node.prev = NONE;
        node.next_one = NONE;
        if empty {
            self.sibling_group_mut(parent).groups.remove(rank);
        }
    }

    /// Creates the node (and, for a list entry, its key leaves) among the parent's siblings.
    fn create_node(
        &mut self,
        parent: Id,
        node: NodeSchema<'_>,
        keys: &[DataValue],
        value: Option<DataValue>,
        default_value: bool,
        place: Place,
    ) -> Id {
        let order = ordering(node);
        let id = self.allocate(Node {
            schema: node.id(),
            parent,
            order,
            default_value,
            value,
            prev: NONE,
            next_one: NONE,
            children: Siblings::with_capability(if node.kind() == NodeKind::List {
                keys.len()
            } else {
                0
            }),
        });
        self.insert(
            parent,
            order,
            kind_of(node),
            keys,
            id,
            (place, union_keys_can_have_alias(node, keys)),
        );
        if node.kind() == NodeKind::List {
            for (rang_cle, (key, value)) in node.keys().into_iter().zip(keys).enumerate() {
                let order_key = rang_cle as u64;
                let id_key = self.allocate(Node {
                    schema: key.id(),
                    parent: id,
                    order: order_key,
                    default_value: false,
                    value: Some(value.clone()),
                    prev: NONE,
                    next_one: NONE,
                    children: Siblings::default(),
                });
                self.node_mut(id)
                    .children
                    .groups
                    .push((order_key, Group::One(id_key)));
            }
        }
        id
    }

    /// Frees the node and its whole subtree (without detaching it from its parent).
    fn release(&mut self, id: Id) {
        let mut stack = vec![id];
        while let Some(current) = stack.pop() {
            stack.extend(self.child_ids(current));
            let node = self.node_mut(current);
            node.children = Siblings::default();
            node.value = None;
            self.free_list.push(current);
            self.alive = self.alive.saturating_sub(1);
        }
    }

    /// Detaches the node from its parent, then frees it.
    fn remove(&mut self, parent: Id, order: u64, request_keys: &[DataValue], id: Id) {
        self.detach(parent, order, request_keys, id);
        self.release(id);
    }

    /// Removes all the instances of the schema node under the parent.
    fn delete_group(&mut self, parent: Id, node: NodeSchema<'_>) {
        let order = ordering(node);
        let Ok(rank) = self.sibling_group(parent).rank(ordering(node)) else {
            return;
        };
        let (_, group) = self.sibling_group_mut(parent).groups.remove(rank);
        if let Some(index) = self.sibling_group_mut(parent).alias_union.as_mut() {
            index.retain(|(groupe_ordre, _), _| *groupe_ordre != order);
        }
        let removed_entries: Vec<Id> = match group {
            Group::One(id) => vec![id],
            Group::System(table) => table.values().copied().collect(),
            Group::User(list) => {
                let mut ids = Vec::new();
                let mut current = list.head;
                while current != NONE {
                    ids.push(current);
                    current = self.node(current).next_one;
                }
                ids
            }
        };
        for id in removed_entries {
            self.release(id);
        }
    }

    /// I3: removes the nodes of the other cases of the choices that contain `node`.
    fn discard_other_cases(&mut self, parent: Id, node: NodeSchema<'_>) {
        for other in nodes_of_other_cases(node) {
            self.delete_group(parent, other);
        }
    }

    fn other_cases_present(&self, parent: Id, node: NodeSchema<'_>) -> bool {
        nodes_of_other_cases(node)
            .into_iter()
            .any(|other| self.sibling_group(parent).group(ordering(other)).is_some())
    }

    /// Creates, if missing, all the nodes of the steps (containers
    /// and list entries) and returns the last one (`NONE` for no step).
    fn ensure(&mut self, step: &[ResolvedStep<'_>]) -> Id {
        let mut parent = NONE;
        for step in step {
            parent = match self.find_it(parent, step.node, &step.keys) {
                Some(id) => id,
                None => {
                    self.discard_other_cases(parent, step.node);
                    self.create_node(parent, step.node, &step.keys, None, false, Place::Sort)
                }
            };
        }
        parent
    }

    fn write_leaf(
        &mut self,
        schema: &YangContext,
        step: &[ResolvedStep<'_>],
        value: DataValue,
    ) -> Result<(), DataError> {
        verify_leaf(step)?;
        let (last, ancestors) = step.split_last().ok_or_else(root_not_node)?;
        value
            .conforms_to(last.node)
            .map_err(|e| with_path(e, path_of(step)))?;
        if matches!(value, DataValue::InstanceIdentifier(_)) {
            verify_instance(schema, &value, &path_of(step))?;
        }
        if last.node.kind() == NodeKind::LeavesList
            && !last
                .keys
                .first()
                .is_some_and(|k| equal_for_node(last.node, k, &value))
        {
            return Err(DataError::InvalidPredicate {
                path: path_of(step),
                reason: "the value of predicate [.='…'] differs from the written value".to_owned(),
            });
        }
        if let Some(rank) = rank_of_key(last.node)
            && !ancestors
                .last()
                .and_then(|parent| parent.keys.get(rank))
                .is_some_and(|existing_entry| equal_for_node(last.node, existing_entry, &value))
        {
            return Err(DataError::ImmutableKey {
                path: path_of(step),
            });
        }
        let parent = self.ensure(ancestors);
        match self.find_it(parent, last.node, &last.keys) {
            Some(id) => {
                if last.node.kind() == NodeKind::LeavesList {
                    if self.node(id).value.as_ref() != Some(&value) {
                        let next = self.node(id).next_one;
                        let order = ordering(last.node);
                        self.detach(parent, order, &last.keys, id);
                        let existing = self.node_mut(id);
                        existing.default_value = false;
                        existing.value = Some(value.clone());
                        let place = if last.node.ordered_by_user() {
                            if next == NONE {
                                Place::Last
                            } else {
                                Place::Before(next)
                            }
                        } else {
                            Place::Sort
                        };
                        let keys_slice = std::slice::from_ref(&value);
                        self.insert(
                            parent,
                            order,
                            kind_of(last.node),
                            keys_slice,
                            id,
                            (place, union_keys_can_have_alias(last.node, keys_slice)),
                        );
                    } else {
                        self.node_mut(id).default_value = false;
                    }
                } else {
                    let existing = self.node_mut(id);
                    existing.default_value = false;
                    if last.node.kind() == NodeKind::Leaf && !last.node.is_key() {
                        existing.value = Some(value);
                    }
                }
            }
            None => {
                self.discard_other_cases(parent, last.node);
                if last.node.kind() == NodeKind::LeavesList {
                    let key_val = value.clone();
                    self.create_node(
                        parent,
                        last.node,
                        std::slice::from_ref(&key_val),
                        Some(value),
                        false,
                        Place::Sort,
                    );
                } else {
                    self.create_node(
                        parent,
                        last.node,
                        &last.keys,
                        Some(value),
                        false,
                        Place::Sort,
                    );
                }
            }
        }
        Ok(())
    }

    fn create_path(&mut self, step: &[ResolvedStep<'_>]) -> Result<bool, DataError> {
        let (last, ancestors) = step.split_last().ok_or_else(root_not_node)?;
        let incompatible = |reason: &str| DataError::IncompatibleKind {
            path: path_of(step),
            reason: reason.to_owned(),
        };
        let value = match last.node.kind() {
            NodeKind::Container { presence: true } | NodeKind::List => None,
            NodeKind::Container { presence: false } => {
                return Err(incompatible(
                    "a container without presence exists only through its children",
                ));
            }
            NodeKind::LeavesList => last.keys.first().cloned(),
            NodeKind::Leaf => match DataValue::from_lexical(last.node, "") {
                Ok(DataValue::Empty) => Some(DataValue::Empty),
                _ => {
                    return Err(incompatible(
                        "only a leaf of type empty can be created without a value",
                    ));
                }
            },
            _ => return Err(incompatible("this node cannot be created without a value")),
        };
        let parent = self.ensure(ancestors);
        if let Some(id) = self.find_it(parent, last.node, &last.keys) {
            let existing = self.node_mut(id);
            return Ok(std::mem::replace(&mut existing.default_value, false));
        }
        self.discard_other_cases(parent, last.node);
        self.create_node(parent, last.node, &last.keys, value, false, Place::Sort);
        Ok(true)
    }

    fn delete_path(&mut self, step: &[ResolvedStep<'_>]) -> Result<bool, DataError> {
        let last = step.last().ok_or_else(root_not_node)?;
        if last.node.is_key() {
            return Err(DataError::ImmutableKey {
                path: path_of(step),
            });
        }
        let ids = self.existing_path(step);
        if ids.len() != step.len() {
            return Ok(false);
        }
        let parents: Vec<Id> = std::iter::once(NONE).chain(ids.iter().copied()).collect();
        for (rank, ((&id, step), &parent)) in ids.iter().zip(step).zip(&parents).enumerate().rev() {
            let ancestor_to_prune =
                matches!(step.node.kind(), NodeKind::Container { presence: false })
                    && self.node(id).children.is_empty();
            if rank + 1 != ids.len() && !ancestor_to_prune {
                break;
            }
            self.remove(parent, ordering(step.node), &step.keys, id);
        }
        Ok(true)
    }

    fn place_path(
        &mut self,
        step: &[ResolvedStep<'_>],
        position: Position,
    ) -> Result<(), DataError> {
        let (last, ancestors) = step.split_last().ok_or_else(root_not_node)?;
        let path = path_of(step);
        let node = last.node;
        if !is_list(node) || !node.ordered_by_user() {
            return Err(DataError::IncompatibleKind {
                path,
                reason: "only a list or leaf-list ordered-by user can be placed".to_owned(),
            });
        }
        let reference = match &position {
            Position::First | Position::Last => None,
            Position::Before(p) | Position::After(p) => Some(reference_keys(node, p, &path)?),
        };
        let existing_nodes = self.existing_path(ancestors);
        let mut id_reference = None;
        if let Some(keys) = &reference {
            if *keys == last.keys {
                let attribute = if node.kind() == NodeKind::List {
                    "key"
                } else {
                    "value"
                };
                return Err(DataError::InvalidAttribute {
                    path,
                    attribute: attribute.to_owned(),
                    value: reference_text(node, keys),
                });
            }
            let parent = if existing_nodes.len() == ancestors.len() {
                Some(existing_nodes.last().copied().unwrap_or(NONE))
            } else {
                None
            };
            id_reference = parent.and_then(|parent| self.find_it(parent, node, keys));
            if id_reference.is_none() {
                return Err(DataError::InstanceMissing {
                    path,
                    reference: reference_text(node, keys),
                });
            }
        }
        let place = match (&position, id_reference) {
            (Position::First, _) => Place::First,
            (Position::Before(_), Some(r)) => Place::Before(r),
            (Position::After(_), Some(r)) => Place::After(r),
            _ => Place::Last,
        };
        let parent = self.ensure(ancestors);
        let order = ordering(node);
        match self.find_it(parent, node, &last.keys) {
            Some(id) => {
                self.detach(parent, order, &last.keys, id);
                let stored_keys = self.keys_of(id);
                self.insert(
                    parent,
                    order,
                    Kind::User,
                    &stored_keys,
                    id,
                    (place, union_keys_can_have_alias(node, &stored_keys)),
                );
                self.node_mut(id).default_value = false;
            }
            None => {
                self.discard_other_cases(parent, node);
                let value = (node.kind() == NodeKind::LeavesList)
                    .then(|| last.keys.first().cloned())
                    .flatten();
                self.create_node(parent, node, &last.keys, value, false, place);
            }
        }
        Ok(())
    }

    fn define_default_path(
        &mut self,
        schema: &YangContext,
        step: &[ResolvedStep<'_>],
        value: DataValue,
    ) -> Result<(), DataError> {
        verify_leaf(step)?;
        let (last, ancestors) = step.split_last().ok_or_else(root_not_node)?;
        let path = path_of(step);
        let node = last.node;
        value
            .conforms_to(node)
            .map_err(|e| with_path(e, path.clone()))?;
        verify_instance(schema, &value, &path)?;
        let is_defect = node
            .defaults()
            .iter()
            .filter_map(|text| DataValue::from_lexical(node, text).ok())
            .any(|default_value| default_value == value);
        if !is_defect {
            return Err(DataError::InvalidValue {
                path,
                value: value.canonical_form(),
                reason: "this value is not a default value of the leaf".to_owned(),
                label_app: None,
            });
        }
        if node.kind() == NodeKind::LeavesList
            && !last
                .keys
                .first()
                .is_some_and(|k| equal_for_node(node, k, &value))
        {
            return Err(DataError::InvalidPredicate {
                path,
                reason: "the value of predicate [.='…'] differs from the written value".to_owned(),
            });
        }
        let existing_nodes = self.existing_path(step);
        if existing_nodes.len() == step.len() {
            let brand = existing_nodes
                .last()
                .is_some_and(|&id| self.node(id).default_value);
            return if brand {
                Ok(())
            } else {
                Err(DataError::ExistingData { path })
            };
        }
        // The first missing node is the only one whose creation can meet another case (I3):
        // we refuse rather than erase explicit data.
        let parent_existing = existing_nodes.last().copied().unwrap_or(NONE);
        let first_absent = step.get(existing_nodes.len()).map(|p| p.node);
        if first_absent.is_some_and(|n| self.other_cases_present(parent_existing, n)) {
            return Err(DataError::MultipleCases {
                path: path_of(&step[..existing_nodes.len()]),
            });
        }
        let parent = self.ensure(ancestors);
        if node.kind() == NodeKind::LeavesList {
            let key_val = value.clone();
            self.create_node(
                parent,
                node,
                std::slice::from_ref(&key_val),
                Some(value),
                true,
                Place::Sort,
            );
        } else {
            self.create_node(parent, node, &last.keys, Some(value), true, Place::Sort);
        }
        Ok(())
    }

    /// Replaces (or creates) the node designated by `last` (preceded by `ancestors`) with the subtree of
    /// `source` whose root is `root`. An existing entry keeps its place.
    fn graft_path(
        &mut self,
        ancestors: &[ResolvedStep<'_>],
        last: &ResolvedStep<'_>,
        source: &Arena,
        root: Id,
    ) {
        let parent = self.ensure(ancestors);
        if last.node.is_key() {
            return;
        }
        let order = ordering(last.node);
        let place = match self.find_it(parent, last.node, &last.keys) {
            Some(id) => {
                let next = self.node(id).next_one;
                self.remove(parent, order, &last.keys, id);
                if next == NONE {
                    Place::Sort
                } else {
                    Place::Before(next)
                }
            }
            None => {
                self.discard_other_cases(parent, last.node);
                Place::Sort
            }
        };
        self.import(
            source,
            root,
            parent,
            (
                order,
                kind_of(last.node),
                &last.keys,
                union_keys_can_have_alias(last.node, &last.keys),
            ),
            place,
            Selection::All,
        );
    }

    /// Copies into this arena the node `id` of `source` and its descendants retained by `selection`.
    /// `storage`: order of the group, kind and identification values of this node.
    fn import(
        &mut self,
        source: &Arena,
        id: Id,
        parent: Id,
        storage: (u64, Kind, &[DataValue], bool),
        place: Place,
        selection: Selection<'_>,
    ) -> Id {
        let model = source.node(id);
        let new = self.allocate(Node {
            schema: model.schema,
            parent,
            order: model.order,
            default_value: model.default_value,
            value: model.value.clone(),
            prev: NONE,
            next_one: NONE,
            children: Siblings::default(),
        });
        let (order, kind, keys, index_alias) = storage;
        self.insert(parent, order, kind, keys, new, (place, index_alias));
        self.import_children(source, id, new, selection);
        new
    }

    /// Copies the children of `source_parent` (`NONE`: the first-level nodes) retained by
    /// `selection` under `parent`, in the same order.
    fn import_children(
        &mut self,
        source: &Arena,
        source_parent: Id,
        parent: Id,
        selection: Selection<'_>,
    ) {
        for (order, group) in &source.sibling_group(source_parent).groups {
            let (kind, members): (Kind, Vec<Id>) = match group {
                Group::One(id) => (Kind::One, vec![*id]),
                Group::System(table) => (Kind::System, table.values().copied().collect()),
                Group::User(list) => {
                    let mut ids = Vec::new();
                    let mut current = list.head;
                    while current != NONE {
                        ids.push(current);
                        current = source.node(current).next_one;
                    }
                    (Kind::User, ids)
                }
            };
            for child in members {
                if let Some(kept) = decide(source, selection, child) {
                    let keys = if kind == Kind::One {
                        Vec::new()
                    } else {
                        source.keys_of(child)
                    };
                    let alias_key = keys
                        .iter()
                        .map(DataValue::canonical_form)
                        .collect::<Vec<_>>();
                    let index_alias = source
                        .sibling_group(source_parent)
                        .alias_union
                        .as_ref()
                        .is_some_and(|index| index.contains_key(&(*order, alias_key)));
                    self.import(
                        source,
                        child,
                        parent,
                        (*order, kind, &keys, index_alias),
                        Place::Sort,
                        kept,
                    );
                }
            }
        }
    }
}

/// Compile-time check: the tree and its views are shareable between threads.
const fn requires_send_sync<T: Send + Sync>() {}
const _: () = requires_send_sync::<DataTree>();
const _: () = requires_send_sync::<Subtree>();
const _: () = requires_send_sync::<NodeView<'static>>();

// ---------------------------------------------------------------------------------------------
// Bulk construction (speeding up the decoding of snapshots and subtrees)
// ---------------------------------------------------------------------------------------------

const DATA_PATH_MAX_LENGTH: usize = 4_096;
const YANG_VALUE_SIZE_MAX: usize = 1_048_576;

#[derive(Clone, Copy)]
struct SchemaChild<'a> {
    module: &'a str,
    name: &'a str,
    node: NodeSchema<'a>,
}

enum FastType {
    FreeChain,
    Uint8Free,
    Uint16Free,
    Uint32Free,
    Uint64Free,
    Int8Free,
    Int16Free,
    Int32Free,
    Int64Free,
    Boolean,
    Empty,
    Enumeration(Box<[String]>),
    Other,
}

struct InfoSchema<'a> {
    node: NodeSchema<'a>,
    schema_id: SchemaNodeId,
    module: &'a str,
    name: &'a str,
    kind: NodeKind,
    order: u64,
    group_kind: Kind,
    is_key: bool,
    children_count: usize,
    children: Box<[SchemaChild<'a>]>,
    keys_idx: Box<[usize]>,
    schema_keys: Box<[SchemaNodeId]>,
    other_cases: Box<[NodeSchema<'a>]>,
    fast_type: FastType,
}

fn union_keys_can_have_alias(node: NodeSchema<'_>, keys: &[DataValue]) -> bool {
    fn text_can_change_branch(leaf_type: &nos_yang::schema::LeafType<'_>, text: &str) -> bool {
        match leaf_type.kind() {
            TypeKind::Union => leaf_type
                .union_members()
                .iter()
                .any(|member| text_can_change_branch(member, text)),
            TypeKind::Int8
            | TypeKind::Int16
            | TypeKind::Int32
            | TypeKind::Int64
            | TypeKind::Uint8
            | TypeKind::Uint16
            | TypeKind::Uint32
            | TypeKind::Uint64 => text.parse::<i128>().is_ok() || text.parse::<u128>().is_ok(),
            TypeKind::Decimal64 { .. } => text.parse::<f64>().is_ok(),
            TypeKind::Boolean => matches!(text, "true" | "false"),
            TypeKind::Enumeration => leaf_type
                .enumerations()
                .iter()
                .any(|(name, _)| name == text),
            TypeKind::Bits => {
                text.is_empty()
                    || text
                        .split(' ')
                        .all(|name| leaf_type.bits().iter().any(|(bit, _)| bit == name))
            }
            TypeKind::Binary
            | TypeKind::Identityref
            | TypeKind::InstanceIdentifier
            | TypeKind::Leafref => true,
            TypeKind::Chain | TypeKind::Empty => false,
        }
    }

    let schemas = match node.kind() {
        NodeKind::List => node.keys(),
        NodeKind::LeavesList => vec![node],
        _ => return false,
    };
    schemas.iter().zip(keys).any(|(schema_cle, value)| {
        let Some(leaf_type) = schema_cle.leaf_type().map(|t| t.resolved_type()) else {
            return false;
        };
        if leaf_type.kind() != TypeKind::Union {
            return false;
        }
        match value {
            DataValue::Chain(text) => leaf_type
                .union_members()
                .iter()
                .any(|member| text_can_change_branch(&member.resolved_type(), text)),
            _ => true,
        }
    })
}

fn determine_fast_type(node: NodeSchema<'_>) -> FastType {
    let Some(t) = node.leaf_type() else {
        return FastType::Other;
    };
    match t.kind() {
        TypeKind::Chain if t.lengths().is_empty() && t.patterns().is_empty() => FastType::FreeChain,
        TypeKind::Uint8 if t.ranges().is_empty() => FastType::Uint8Free,
        TypeKind::Uint16 if t.ranges().is_empty() => FastType::Uint16Free,
        TypeKind::Uint32 if t.ranges().is_empty() => FastType::Uint32Free,
        TypeKind::Uint64 if t.ranges().is_empty() => FastType::Uint64Free,
        TypeKind::Int8 if t.ranges().is_empty() => FastType::Int8Free,
        TypeKind::Int16 if t.ranges().is_empty() => FastType::Int16Free,
        TypeKind::Int32 if t.ranges().is_empty() => FastType::Int32Free,
        TypeKind::Int64 if t.ranges().is_empty() => FastType::Int64Free,
        TypeKind::Boolean => FastType::Boolean,
        TypeKind::Empty => FastType::Empty,
        TypeKind::Enumeration => {
            let names: Vec<String> = t.enumerations().into_iter().map(|(name, _)| name).collect();
            FastType::Enumeration(names.into_boxed_slice())
        }
        _ => FastType::Other,
    }
}

fn xml_text_valid_fast(text: &str) -> bool {
    if text.len() > YANG_VALUE_SIZE_MAX {
        return false;
    }
    if text.is_ascii() {
        text.bytes()
            .all(|b| b >= 0x20 || matches!(b, b'\t' | b'\n' | b'\r'))
    } else {
        text.chars().all(|c| {
            matches!(
                c,
                '\u{9}'
                    | '\u{A}'
                    | '\u{D}'
                    | '\u{20}'..='\u{D7FF}'
                    | '\u{E000}'..='\u{FFFD}'
                    | '\u{10000}'..='\u{10FFFF}'
            )
        })
    }
}

fn is_canonical_decimal(text: &str, signed: bool) -> bool {
    let bytes = text.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    if bytes == b"0" {
        return true;
    }
    let remains = if signed && bytes[0] == b'-' {
        &bytes[1..]
    } else {
        bytes
    };
    match remains.split_first() {
        Some((&first, sequence)) => {
            (b'1'..=b'9').contains(&first) && sequence.iter().all(u8::is_ascii_digit)
        }
        None => false,
    }
}

impl InfoSchema<'_> {
    fn read_value(&self, text: &str) -> Option<DataValue> {
        match &self.fast_type {
            FastType::FreeChain => {
                if xml_text_valid_fast(text) {
                    Some(DataValue::Chain(text.to_owned()))
                } else {
                    None
                }
            }
            FastType::Uint8Free => {
                if is_canonical_decimal(text, false) {
                    text.parse::<u8>().ok().map(DataValue::Uint8)
                } else {
                    None
                }
            }
            FastType::Uint16Free => {
                if is_canonical_decimal(text, false) {
                    text.parse::<u16>().ok().map(DataValue::Uint16)
                } else {
                    None
                }
            }
            FastType::Uint32Free => {
                if is_canonical_decimal(text, false) {
                    text.parse::<u32>().ok().map(DataValue::Uint32)
                } else {
                    None
                }
            }
            FastType::Uint64Free => {
                if is_canonical_decimal(text, false) {
                    text.parse::<u64>().ok().map(DataValue::Uint64)
                } else {
                    None
                }
            }
            FastType::Int8Free => {
                if is_canonical_decimal(text, true) {
                    text.parse::<i8>().ok().map(DataValue::Int8)
                } else {
                    None
                }
            }
            FastType::Int16Free => {
                if is_canonical_decimal(text, true) {
                    text.parse::<i16>().ok().map(DataValue::Int16)
                } else {
                    None
                }
            }
            FastType::Int32Free => {
                if is_canonical_decimal(text, true) {
                    text.parse::<i32>().ok().map(DataValue::Int32)
                } else {
                    None
                }
            }
            FastType::Int64Free => {
                if is_canonical_decimal(text, true) {
                    text.parse::<i64>().ok().map(DataValue::Int64)
                } else {
                    None
                }
            }
            FastType::Boolean => match text {
                "true" => Some(DataValue::Boolean(true)),
                "false" => Some(DataValue::Boolean(false)),
                _ => None,
            },
            FastType::Empty => {
                if text.is_empty() {
                    Some(DataValue::Empty)
                } else {
                    None
                }
            }
            FastType::Enumeration(names) => {
                if text.len() <= YANG_VALUE_SIZE_MAX && names.iter().any(|n| n == text) {
                    Some(DataValue::Enumeration(text.to_owned()))
                } else {
                    None
                }
            }
            FastType::Other => {
                let val = DataValue::from_lexical(self.node, text).ok()?;
                if matches!(val, DataValue::InstanceIdentifier(_)) {
                    None
                } else {
                    if self
                        .node
                        .leaf_type()
                        .is_some_and(|t| t.resolved_type().kind() == TypeKind::Union)
                    {
                        let reread =
                            DataValue::from_lexical(self.node, &val.canonical_form()).ok()?;
                        if reread != val {
                            return None;
                        }
                    }
                    val.conforms_to(self.node).ok()?;
                    Some(val)
                }
            }
        }
    }
}

#[derive(Clone, Copy)]
struct ActiveLevel {
    id_arena: Id,
    idx_info: usize,
    path_end: usize,
}

#[derive(Clone)]
struct FastStep {
    idx_info: usize,
    keys: EntryKey,
    path_end: usize,
}

enum FinalOperation {
    WriteLeaf(DataValue),
    CreateNode {
        value: Option<DataValue>,
        push_active: bool,
    },
}

enum ResolvedAncestors<'p, 'i, 'a> {
    NoneValue,
    One(&'p mut FastStep, &'i InfoSchema<'a>),
    Multiple(Vec<(&'p mut FastStep, &'i InfoSchema<'a>)>),
}

/// Tree builder optimized for sequential insertion of nodes (prefix traversal).
///
/// Reuses the common path prefix with the previous node as well as
/// the schema metadata cached by `SchemaNodeId`. Any path or value that falls
/// outside the nominal case (error, predicate escape, `instance-identifier`, key leaf)
/// goes through the full path (`DataPath::parse` then `define_text` / `create`), strictly
/// preserving all the invariants and all the errors of [`DataTree`].
#[doc(hidden)]
pub struct TreeBuilder<'a> {
    schema: &'a YangContext,
    arena: &'a mut Arena,
    info: Vec<Option<InfoSchema<'a>>>,
    roots: Vec<SchemaChild<'a>>,
    stack: Vec<ActiveLevel>,
    active_path: String,
    buffer_step: Vec<FastStep>,
}

impl<'a> TreeBuilder<'a> {
    fn new(tree: &'a mut DataTree) -> Self {
        TreeBuilder {
            schema: &tree.schema,
            arena: &mut tree.arena,
            info: Vec::with_capacity(32),
            roots: Vec::with_capacity(8),
            stack: Vec::with_capacity(8),
            active_path: String::with_capacity(128),
            buffer_step: Vec::with_capacity(8),
        }
    }

    /// Inserts a node designated by `text_path` with its optional lexical value `value_text`
    /// (`Some(v)` for `define_text`, `None` for `create`).
    ///
    /// ```no_run
    /// # fn example(a: &mut nos_data::tree::DataTree) -> Result<(), nos_data::errors::DataError> {
    /// let mut c = a.builder();
    /// c.insert("/ex-reseau:reseau/interface[name='eth0']", None)?;
    /// c.insert("/ex-reseau:reseau/interface[name='eth0']/mtu", Some("1500"))?;
    /// # Ok(()) }
    /// ```
    pub fn insert(&mut self, text_path: &str, value_text: Option<&str>) -> Result<(), DataError> {
        if self.try_insert_fast(text_path, value_text).is_some() {
            return Ok(());
        }
        self.insert_fallback(text_path, value_text)
    }

    fn insert_fallback(
        &mut self,
        text_path: &str,
        value_text: Option<&str>,
    ) -> Result<(), DataError> {
        self.stack.clear();
        self.active_path.clear();
        let path = DataPath::parse(text_path)?;
        match value_text {
            Some(text) => define_text_internal(self.schema, self.arena, &path, text),
            None => {
                let step = resolve_node(self.schema, &path)?;
                self.arena.create_path(&step).map(|_| ())
            }
        }
    }

    fn ensure_info(&mut self, node: NodeSchema<'a>) -> usize {
        let idx = node.id().rank() as usize;
        if idx >= self.info.len() {
            self.info.resize_with(idx + 1, || None);
        }
        if self.info.get(idx).and_then(Option::as_ref).is_some() {
            return idx;
        }
        let node_keys: Box<[NodeSchema<'a>]> = if node.kind() == NodeKind::List {
            node.keys().into_boxed_slice()
        } else {
            Box::new([])
        };
        let mut keys_idx = Vec::with_capacity(node_keys.len());
        let mut schema_keys = Vec::with_capacity(node_keys.len());
        for &key in &node_keys {
            keys_idx.push(self.ensure_info(key));
            schema_keys.push(key.id());
        }
        let children_vec = node.children_data();
        let children_count = children_vec.len();
        let children = children_vec
            .into_iter()
            .map(|e| SchemaChild {
                module: e.module(),
                name: e.name(),
                node: e,
            })
            .collect();
        let info = InfoSchema {
            node,
            schema_id: node.id(),
            module: node.module(),
            name: node.name(),
            kind: node.kind(),
            order: ordering(node),
            group_kind: kind_of(node),
            is_key: node.is_key(),
            children_count,
            children,
            keys_idx: keys_idx.into_boxed_slice(),
            schema_keys: schema_keys.into_boxed_slice(),
            other_cases: nodes_of_other_cases(node).into_boxed_slice(),
            fast_type: determine_fast_type(node),
        };
        if idx >= self.info.len() {
            self.info.resize_with(idx + 1, || None);
        }
        if let Some(slot) = self.info.get_mut(idx) {
            *slot = Some(info);
        }
        idx
    }

    fn find_child(
        &mut self,
        parent_idx: Option<usize>,
        module_opt: Option<&str>,
        name: &str,
    ) -> Option<usize> {
        let child_node = match parent_idx {
            Some(p_idx) => {
                let p_info = self.info.get(p_idx)?.as_ref()?;
                let module_lookup = module_opt.unwrap_or(p_info.module);
                p_info
                    .children
                    .iter()
                    .find(|e| e.name == name && e.module == module_lookup)?
                    .node
            }
            None => {
                let module_lookup = module_opt?;
                if let Some(found) = self
                    .roots
                    .iter()
                    .find(|r| r.name == name && r.module == module_lookup)
                {
                    found.node
                } else {
                    let node = self.schema.node(&format!("/{module_lookup}:{name}")).ok()?;
                    if !node.kind().is_data_node() {
                        return None;
                    }
                    self.roots.push(SchemaChild {
                        module: node.module(),
                        name: node.name(),
                        node,
                    });
                    node
                }
            }
        };
        Some(self.ensure_info(child_node))
    }

    fn read_list_predicate(
        &self,
        idx_child: usize,
        text_path: &str,
        pos_bracket: usize,
    ) -> Option<(EntryKey, usize)> {
        let bytes = text_path.as_bytes();
        let info_child = self.info.get(idx_child)?.as_ref()?;
        match &*info_child.keys_idx {
            [] => None,
            &[idx_cle] => {
                let info_key = self.info.get(idx_cle)?.as_ref()?;
                let key_name = info_key.name;
                let after_bracket = pos_bracket + 1;
                let after_name = after_bracket.checked_add(key_name.len())?;
                if after_name + 2 > bytes.len()
                    || text_path.get(after_bracket..after_name)? != key_name
                    || bytes.get(after_name..after_name + 2)? != b"='"
                {
                    return None;
                }
                let val_start = after_name + 2;
                let long_val = bytes.get(val_start..)?.iter().position(|&b| b == b'\'')?;
                let value_end = val_start + long_val;
                let after_pred = value_end + 1;
                if bytes.get(after_pred) != Some(&b']') {
                    return None;
                }
                let step_end = after_pred + 1;
                if step_end < bytes.len() && bytes.get(step_end) != Some(&b'/') {
                    return None;
                }
                let val_str = text_path.get(val_start..value_end)?;
                let val_key = info_key.read_value(val_str)?;
                Some((EntryKey::Single(val_key), step_end))
            }
            keys_idx => {
                let mut pos = pos_bracket;
                let mut values = Vec::with_capacity(keys_idx.len());
                for &idx_cle in keys_idx {
                    if bytes.get(pos) != Some(&b'[') {
                        return None;
                    }
                    let info_key = self.info.get(idx_cle)?.as_ref()?;
                    let key_name = info_key.name;
                    let after_bracket = pos + 1;
                    let after_name = after_bracket.checked_add(key_name.len())?;
                    if after_name + 2 > bytes.len()
                        || text_path.get(after_bracket..after_name)? != key_name
                        || bytes.get(after_name..after_name + 2)? != b"='"
                    {
                        return None;
                    }
                    let val_start = after_name + 2;
                    let long_val = bytes.get(val_start..)?.iter().position(|&b| b == b'\'')?;
                    let value_end = val_start + long_val;
                    let after_pred = value_end + 1;
                    if bytes.get(after_pred) != Some(&b']') {
                        return None;
                    }
                    let val_str = text_path.get(val_start..value_end)?;
                    let val_key = info_key.read_value(val_str)?;
                    values.push(val_key);
                    pos = after_pred + 1;
                }
                if pos < bytes.len() && bytes.get(pos) != Some(&b'/') {
                    return None;
                }
                Some((EntryKey::Multiple(values.into_boxed_slice()), pos))
            }
        }
    }

    fn read_list_predicate_leaves(
        &self,
        idx_child: usize,
        text_path: &str,
        pos_bracket: usize,
    ) -> Option<(EntryKey, usize)> {
        let bytes = text_path.as_bytes();
        if bytes.get(pos_bracket..pos_bracket + 4)? != b"[.='" {
            return None;
        }
        let val_start = pos_bracket + 4;
        let long_val = bytes.get(val_start..)?.iter().position(|&b| b == b'\'')?;
        let value_end = val_start + long_val;
        let after_pred = value_end + 1;
        if bytes.get(after_pred) != Some(&b']') {
            return None;
        }
        let step_end = after_pred + 1;
        if step_end < bytes.len() && bytes.get(step_end) != Some(&b'/') {
            return None;
        }
        let val_str = text_path.get(val_start..value_end)?;
        let info_child = self.info.get(idx_child)?.as_ref()?;
        let val = info_child.read_value(val_str)?;
        Some((EntryKey::Single(val), step_end))
    }

    fn try_insert_fast(&mut self, text_path: &str, value_text: Option<&str>) -> Option<()> {
        let bytes = text_path.as_bytes();
        if bytes.len() <= 1 || bytes.len() > DATA_PATH_MAX_LENGTH || bytes.first() != Some(&b'/') {
            return None;
        }

        let mut common_count = self.stack.len();
        while common_count > 0 {
            let vertex = self.stack.get(common_count - 1)?;
            let end = vertex.path_end;
            if bytes.len() > end
                && bytes.get(end) == Some(&b'/')
                && bytes.get(..end) == self.active_path.as_bytes().get(..end)
            {
                break;
            }
            common_count -= 1;
        }
        let common_vertex = if common_count > 0 {
            Some(*self.stack.get(common_count - 1)?)
        } else {
            None
        };
        let pos_departure = common_vertex.map_or(0, |n| n.path_end);
        if pos_departure > self.active_path.len() {
            return None;
        }

        self.buffer_step.clear();
        let mut pos = pos_departure;
        let mut parent_info = common_vertex.map(|n| n.idx_info);

        while pos < bytes.len() {
            if bytes.get(pos) != Some(&b'/') {
                return None;
            }
            let step_start = pos + 1;
            if step_start >= bytes.len() {
                return None;
            }
            let mut i = step_start;
            let mut pos_colon = None;
            while let Some(&b) = bytes.get(i) {
                if b == b'/' || b == b'[' {
                    break;
                }
                if b == b':' {
                    if pos_colon.is_some() {
                        return None;
                    }
                    pos_colon = Some(i);
                }
                i += 1;
            }
            let identifier_end = i;
            let (module_opt, name) = match pos_colon {
                Some(p) => {
                    let m = text_path.get(step_start..p)?;
                    let n = text_path.get(p + 1..identifier_end)?;
                    if m.is_empty() || n.is_empty() {
                        return None;
                    }
                    (Some(m), n)
                }
                None => {
                    let n = text_path.get(step_start..identifier_end)?;
                    if n.is_empty() {
                        return None;
                    }
                    (None, n)
                }
            };

            let idx_child = self.find_child(parent_info, module_opt, name)?;
            let child_kind = self.info.get(idx_child)?.as_ref()?.kind;

            let (keys, step_end) = match bytes.get(identifier_end) {
                None | Some(&b'/') => {
                    if matches!(child_kind, NodeKind::List | NodeKind::LeavesList) {
                        return None;
                    }
                    (EntryKey::NoneEntry, identifier_end)
                }
                Some(&b'[') => match child_kind {
                    NodeKind::List => {
                        self.read_list_predicate(idx_child, text_path, identifier_end)?
                    }
                    NodeKind::LeavesList => {
                        self.read_list_predicate_leaves(idx_child, text_path, identifier_end)?
                    }
                    _ => return None,
                },
                Some(_) => return None,
            };

            if step_end < bytes.len()
                && !matches!(child_kind, NodeKind::Container { .. } | NodeKind::List)
            {
                return None;
            }

            self.buffer_step.push(FastStep {
                idx_info: idx_child,
                keys,
                path_end: step_end,
            });
            parent_info = Some(idx_child);
            pos = step_end;
        }

        let info = &self.info;
        let (last_step, ancetres_pas) = self.buffer_step.split_last_mut()?;
        let info_last = info.get(last_step.idx_info)?.as_ref()?;
        if info_last.kind == NodeKind::List
            && last_step.keys.as_slice().len() != info_last.schema_keys.len()
        {
            return None;
        }
        let op_final = match value_text {
            Some(text) => {
                if !matches!(info_last.kind, NodeKind::Leaf | NodeKind::LeavesList)
                    || info_last.is_key
                {
                    return None;
                }
                let val = info_last.read_value(text)?;
                if info_last.kind == NodeKind::LeavesList
                    && last_step.keys.as_slice().first() != Some(&val)
                {
                    return None;
                }
                FinalOperation::WriteLeaf(val)
            }
            None => match info_last.kind {
                NodeKind::Container { presence: true } | NodeKind::List => {
                    FinalOperation::CreateNode {
                        value: None,
                        push_active: true,
                    }
                }
                NodeKind::LeavesList => FinalOperation::CreateNode {
                    value: Some(last_step.keys.as_slice().first()?.clone()),
                    push_active: false,
                },
                NodeKind::Leaf
                    if matches!(info_last.fast_type, FastType::Empty) && !info_last.is_key =>
                {
                    FinalOperation::CreateNode {
                        value: Some(DataValue::Empty),
                        push_active: false,
                    }
                }
                _ => return None,
            },
        };

        let push_last = matches!(
            op_final,
            FinalOperation::CreateNode {
                push_active: true,
                ..
            }
        );
        let active_end = if push_last {
            last_step.path_end
        } else {
            ancetres_pas.last().map_or(pos_departure, |p| p.path_end)
        };
        let active_suffix = text_path.get(pos_departure..active_end)?;

        let ancestors_resolved = match ancetres_pas {
            [] => ResolvedAncestors::NoneValue,
            [pas0] => {
                let info0 = info.get(pas0.idx_info)?.as_ref()?;
                if info0.kind == NodeKind::List
                    && pas0.keys.as_slice().len() != info0.schema_keys.len()
                {
                    return None;
                }
                ResolvedAncestors::One(pas0, info0)
            }
            several => {
                let mut vec = Vec::with_capacity(several.len());
                for step in several {
                    let info = info.get(step.idx_info)?.as_ref()?;
                    if info.kind == NodeKind::List
                        && step.keys.as_slice().len() != info.schema_keys.len()
                    {
                        return None;
                    }
                    vec.push((step, info));
                }
                ResolvedAncestors::Multiple(vec)
            }
        };

        // All checks and reads that could fail have succeeded:
        // no operation below is fallible, the arena mutation is atomic.
        self.stack.truncate(common_count);
        self.active_path.truncate(pos_departure);
        self.active_path.push_str(active_suffix);

        let mut parent_id = common_vertex.map_or(NONE, |n| n.id_arena);
        match ancestors_resolved {
            ResolvedAncestors::NoneValue => {}
            ResolvedAncestors::One(step, info_pas) => {
                let keys = std::mem::take(&mut step.keys);
                let id = self.arena.ensure_not_fast(parent_id, info_pas, keys);
                self.stack.push(ActiveLevel {
                    id_arena: id,
                    idx_info: step.idx_info,
                    path_end: step.path_end,
                });
                parent_id = id;
            }
            ResolvedAncestors::Multiple(list) => {
                for (step, info_pas) in list {
                    let keys = std::mem::take(&mut step.keys);
                    let id = self.arena.ensure_not_fast(parent_id, info_pas, keys);
                    self.stack.push(ActiveLevel {
                        id_arena: id,
                        idx_info: step.idx_info,
                        path_end: step.path_end,
                    });
                    parent_id = id;
                }
            }
        }

        let last_keys = std::mem::take(&mut last_step.keys);
        match op_final {
            FinalOperation::WriteLeaf(value) => {
                self.arena
                    .write_leaf_not_fast(parent_id, info_last, last_keys, value);
            }
            FinalOperation::CreateNode { value, push_active } => {
                let id = self
                    .arena
                    .create_node_not_fast(parent_id, info_last, last_keys, value);
                if push_active {
                    self.stack.push(ActiveLevel {
                        id_arena: id,
                        idx_info: last_step.idx_info,
                        path_end: last_step.path_end,
                    });
                }
            }
        }
        self.buffer_step.clear();
        Some(())
    }
}

impl Arena {
    fn find_by_order(&self, parent: Id, node: NodeSchema<'_>, keys: &[DataValue]) -> Option<Id> {
        let order = ordering(node);
        let groups = &self.sibling_group(parent).groups;
        let group = match groups.last() {
            Some((dernier_ordre, _)) if order > *dernier_ordre => return None,
            Some((dernier_ordre, g)) if order == *dernier_ordre => g,
            _ => {
                let rank = groups.binary_search_by_key(&order, |(o, _)| *o).ok()?;
                &groups.get(rank)?.1
            }
        };
        match group {
            Group::One(id) => Some(*id),
            Group::System(table) => {
                if let Some((derniere_cle, _)) = table.last_key_value()
                    && keys > derniere_cle.as_slice()
                {
                    return None;
                }
                table.get(keys).copied().or_else(|| {
                    union_keys_can_have_alias(node, keys)
                        .then(|| self.find_alias(parent, node, keys))
                        .flatten()
                })
            }
            Group::User(list) => list.index.get(keys).copied().or_else(|| {
                union_keys_can_have_alias(node, keys)
                    .then(|| self.find_alias(parent, node, keys))
                    .flatten()
            }),
        }
    }

    fn allocate_and_insert_fast(
        &mut self,
        parent: Id,
        info: &InfoSchema<'_>,
        keys: EntryKey,
        value: Option<DataValue>,
    ) -> Id {
        let id = self.allocate(Node {
            schema: info.schema_id,
            parent,
            order: info.order,
            default_value: false,
            value,
            prev: NONE,
            next_one: NONE,
            children: Siblings::with_capability(info.children_count),
        });
        if info.kind == NodeKind::List {
            for (rang_cle, (&schema_cle, val_key)) in
                info.schema_keys.iter().zip(keys.as_slice()).enumerate()
            {
                let order_key = rang_cle as u64;
                let id_key = self.allocate(Node {
                    schema: schema_cle,
                    parent: id,
                    order: order_key,
                    default_value: false,
                    value: Some(val_key.clone()),
                    prev: NONE,
                    next_one: NONE,
                    children: Siblings::default(),
                });
                self.node_mut(id)
                    .children
                    .groups
                    .push((order_key, Group::One(id_key)));
            }
        }
        let index_alias = union_keys_can_have_alias(info.node, keys.as_slice());
        self.insert_key(
            parent,
            info.order,
            info.group_kind,
            keys,
            id,
            (Place::Sort, index_alias),
        );
        id
    }

    fn ensure_not_fast(&mut self, parent: Id, info: &InfoSchema<'_>, keys: EntryKey) -> Id {
        if let Some(id) = self.find_by_order(parent, info.node, keys.as_slice()) {
            return id;
        }
        for &other in &info.other_cases {
            self.delete_group(parent, other);
        }
        self.allocate_and_insert_fast(parent, info, keys, None)
    }

    fn create_node_not_fast(
        &mut self,
        parent: Id,
        info: &InfoSchema<'_>,
        keys: EntryKey,
        value: Option<DataValue>,
    ) -> Id {
        if let Some(id) = self.find_by_order(parent, info.node, keys.as_slice()) {
            self.node_mut(id).default_value = false;
            return id;
        }
        for &other in &info.other_cases {
            self.delete_group(parent, other);
        }
        self.allocate_and_insert_fast(parent, info, keys, value)
    }

    fn write_leaf_not_fast(
        &mut self,
        parent: Id,
        info: &InfoSchema<'_>,
        keys: EntryKey,
        value: DataValue,
    ) {
        if let Some(id) = self.find_by_order(parent, info.node, keys.as_slice()) {
            let existing = self.node_mut(id);
            existing.default_value = false;
            if info.kind == NodeKind::Leaf {
                existing.value = Some(value);
            }
            return;
        }
        for &other in &info.other_cases {
            self.delete_group(parent, other);
        }
        self.allocate_and_insert_fast(parent, info, keys, Some(value));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::value::attempts::context;

    const R: &str = "/t-unite:racine";

    fn tree() -> DataTree {
        DataTree::new(context())
    }

    fn cur_path(text: &str) -> DataPath {
        DataPath::parse(text).expect("valid path")
    }

    fn i(name: &str) -> String {
        format!("{R}/interface[nom='{name}']")
    }

    fn rule(n: u32) -> String {
        format!("{R}/regle[seq='{n}']")
    }

    fn txt(a: &mut DataTree, path: &str, text: &str) {
        a.define_text(&cur_path(path), text).expect(path);
    }

    fn created(a: &mut DataTree, path: &str) -> bool {
        a.create(&cur_path(path)).expect(path)
    }

    fn exists(a: &DataTree, path: &str) -> bool {
        a.obtain(&cur_path(path)).is_some()
    }

    fn brand(a: &DataTree, path: &str) -> Option<bool> {
        a.obtain(&cur_path(path)).map(|v| v.is_default())
    }

    /// Identification values (text) of the children of `parent` named `name`, in order.
    fn entries(a: &DataTree, parent: &str, name: &str) -> Vec<String> {
        a.obtain(&cur_path(parent))
            .expect("parent")
            .children()
            .iter()
            .filter(|e| e.name() == name)
            .map(|e| match e.step().predicate {
                Predicate::Keys(c) => c.into_iter().map(|(_, v)| v).collect::<Vec<_>>().join("|"),
                Predicate::DataValue(v) => v,
                Predicate::NoneValue => String::new(),
            })
            .collect()
    }

    fn coherent(a: &DataTree) {
        assert_eq!(a.size(), a.browse().count());
        assert_eq!(a.is_empty(), a.size() == 0);
    }

    #[test]
    fn remove_and_detach_alias_removes_stored_key_in_both_orders() {
        let context = context();
        let key_stored = [DataValue::Uint8(42)];
        let request = [DataValue::Chain("42".to_owned())];
        let schema_system = context
            .node("/t-unite:autre/union_systeme")
            .expect("system list");
        let mut system = Arena::default();
        let id = system.create_node(NONE, schema_system, &key_stored, None, false, Place::Sort);
        system.remove(NONE, ordering(schema_system), &request, id);
        assert!(system.child_ids(NONE).is_empty());

        let schema_user = context
            .node("/t-unite:autre/union_utilisateur")
            .expect("user list");
        let mut user = Arena::default();
        let id_target = user.create_node(NONE, schema_user, &key_stored, None, false, Place::Sort);
        let id_other = user.create_node(
            NONE,
            schema_user,
            &[DataValue::Uint8(7)],
            None,
            false,
            Place::Sort,
        );
        user.detach(NONE, ordering(schema_user), &request, id_target);
        user.insert(
            NONE,
            ordering(schema_user),
            Kind::User,
            &key_stored,
            id_target,
            (Place::First, true),
        );
        assert_eq!(user.child_ids(NONE), vec![id_target, id_other]);
        assert_eq!(
            match user.sibling_group(NONE).group(ordering(schema_user)) {
                Some(Group::User(list)) => list.index.len(),
                _ => 0,
            },
            2
        );
        user.remove(NONE, ordering(schema_user), &request, id_target);
        assert_eq!(user.child_ids(NONE), vec![id_other]);
    }

    // exigence: RFC7950-7.6.1-MUST-4
    #[test]
    fn define_default_marks_node_not_parents() {
        let mut a = tree();
        let mtu = format!("{}/mtu", i("a"));
        a.define_default(&cur_path(&mtu), DataValue::Uint16(1500))
            .expect("default");
        assert_eq!(brand(&a, &mtu), Some(true));
        assert_eq!(brand(&a, &i("a")), Some(false));
        assert_eq!(brand(&a, R), Some(false));
        assert_eq!(brand(&a, &format!("{}/nom", i("a"))), Some(false));
        assert_eq!(a.size(), 4);
        // Already marked: no effect.
        a.define_default(&cur_path(&mtu), DataValue::Uint16(1500))
            .expect("repeated");
        assert_eq!(a.size(), 4);
        // Value that is not the default, invalid value: rejected, tree unchanged.
        let prior = a.clone();
        for v in [DataValue::Uint16(1400), DataValue::Chain("x".to_owned())] {
            assert!(matches!(
                a.define_default(&cur_path(&format!("{}/mtu", i("b"))), v),
                Err(DataError::InvalidValue { .. })
            ));
            assert_eq!(a, prior);
            assert_eq!(a.size(), 4);
        }
        // A public write removes the mark.
        txt(&mut a, &mtu, "1500");
        assert_eq!(brand(&a, &mtu), Some(false));
        // Explicit: DonneesExistantes.
        assert!(matches!(
            a.define_default(&cur_path(&mtu), DataValue::Uint16(1500)),
            Err(DataError::ExistingData { path }) if path == cur_path(&mtu)
        ));
        // Incompatible kind and root.
        assert!(matches!(
            a.define_default(&cur_path(R), DataValue::Uint16(1)),
            Err(DataError::IncompatibleKind { .. })
        ));
        assert!(matches!(
            a.define_default(&DataPath::root(), DataValue::Uint16(1)),
            Err(DataError::IncompatibleKind { .. })
        ));
    }

    // exigence: RFC7950-7.7.2-MUST-1
    #[test]
    fn defaults_list_leaves() {
        let mut a = tree();
        let e1 = format!("{}/etiquettes[.='e1']", i("a"));
        a.define_default(&cur_path(&e1), DataValue::Chain("e1".to_owned()))
            .expect("e1");
        assert_eq!(brand(&a, &e1), Some(true));
        // Different value and predicate; value that is not a default.
        assert!(matches!(
            a.define_default(&cur_path(&e1), DataValue::Chain("e2".to_owned())),
            Err(DataError::InvalidPredicate { .. })
        ));
        let e3 = format!("{}/etiquettes[.='e3']", i("a"));
        assert!(matches!(
            a.define_default(&cur_path(&e3), DataValue::Chain("e3".to_owned())),
            Err(DataError::InvalidValue { .. })
        ));
        assert_eq!(entries(&a, &i("a"), "etiquettes"), vec!["e1".to_owned()]);
        // `create` on a marked node returns true and removes the mark; then false.
        assert!(created(&mut a, &e1));
        assert_eq!(brand(&a, &e1), Some(false));
        assert!(!created(&mut a, &e1));
        // Writing a marked default with `define_leaf` removes the mark.
        let e2 = format!("{}/etiquettes[.='e2']", i("a"));
        a.define_default(&cur_path(&e2), DataValue::Chain("e2".to_owned()))
            .expect("e2");
        a.define_leaf(&cur_path(&e2), DataValue::Chain("e2".to_owned()))
            .expect("write");
        assert_eq!(brand(&a, &e2), Some(false));
    }

    // exigence: RFC7950-8.1-MUST-8
    #[test]
    fn default_refused_if_another_case_present() {
        let mut a = tree();
        created(&mut a, &format!("{}/vlans[.='5']", i("a")));
        let prior = a.clone();
        let vlan = format!("{}/vlan", i("a"));
        match a.define_default(&cur_path(&vlan), DataValue::Uint16(1)) {
            Err(DataError::MultipleCases { path }) => assert_eq!(path, cur_path(&i("a"))),
            other => panic!("MultipleCases expected, got {other:?}"),
        }
        assert_eq!(a, prior);
        // Without conflict, a default of the default case is created.
        let mut b = tree();
        b.define_default(&cur_path(&vlan), DataValue::Uint16(1))
            .expect("vlan");
        assert_eq!(brand(&b, &vlan), Some(true));
        // Marks are preserved by sous_arbre, greffer and extraire.
        let s = b.sub_tree(&cur_path(&i("a"))).expect("sous-arbre");
        assert_eq!(
            s.view()
                .child(&Step::simple(None, "vlan"))
                .map(|v| v.is_default()),
            Some(true)
        );
        let mut c = tree();
        c.graft(&cur_path(&i("a")), s).expect("graft");
        assert_eq!(brand(&c, &vlan), Some(true));
        assert_eq!(brand(&b.extract(&[cur_path(&vlan)]), &vlan), Some(true));
        // Writing a node of the other case erases the marked default (I3).
        created(&mut c, &format!("{}/vlans[.='9']", i("a")));
        assert!(!exists(&c, &vlan));
    }

    // exigence: RFC6243-2.3.3-MUST-2
    #[test]
    fn remove_brand() {
        let mut a = tree();
        let mtu = format!("{}/mtu", i("a"));
        a.define_default(&cur_path(&mtu), DataValue::Uint16(1500))
            .expect("default");
        assert!(a.remove_brand(&cur_path(&mtu)));
        assert_eq!(brand(&a, &mtu), Some(false));
        assert!(!a.remove_brand(&cur_path(&mtu)));
        assert!(!a.remove_brand(&cur_path(&i("a"))));
        assert!(!a.remove_brand(&cur_path(&format!("{}/mtu", i("zz")))));
        assert!(!a.remove_brand(&cur_path(&format!("{R}/absent"))));
        assert!(!a.remove_brand(&DataPath::root()));
        // A marked leaf is deleted like any other.
        a.define_default(
            &cur_path(&format!("{}/mtu", i("b"))),
            DataValue::Uint16(1500),
        )
        .expect("b");
        assert_eq!(a.delete(&cur_path(&format!("{}/mtu", i("b")))), Ok(true));
        coherent(&a);
    }

    // exigence: RFC7950-7.8.6-MUST-1
    #[test]
    fn place_reference_errors() {
        let mut a = tree();
        for n in [1, 2] {
            created(&mut a, &rule(n));
        }
        let prior = a.clone();
        let target = cur_path(&rule(3));
        let bad_items = [
            Predicate::NoneValue,
            Predicate::DataValue("1".to_owned()),
            Predicate::Keys(vec![]),
            Predicate::Keys(vec![("x".to_owned(), "1".to_owned())]),
            Predicate::Keys(vec![("seq".to_owned(), "abc".to_owned())]),
            Predicate::Keys(vec![
                ("seq".to_owned(), "1".to_owned()),
                ("seq".to_owned(), "2".to_owned()),
            ]),
        ];
        for p in bad_items {
            for pos in [Position::Before(p.clone()), Position::After(p.clone())] {
                match a.place(&target, pos) {
                    Err(DataError::InvalidAttribute {
                        path, attribute, ..
                    }) => {
                        assert_eq!(path, target);
                        assert_eq!(attribute, "key");
                    }
                    other => panic!("InvalidAttribute expected for {p:?}, got {other:?}"),
                }
                assert_eq!(a, prior);
            }
        }
        // Leaf-list: "value" attribute.
        let g = cur_path(&format!("{}/groupes[.='x']", i("a")));
        for p in [Predicate::NoneValue, key_seq(1)] {
            assert!(matches!(
                a.place(&g, Position::Before(p)),
                Err(DataError::InvalidAttribute { attribute, .. }) if attribute == "value"
            ));
        }
        // Missing reference while the parent does not exist: InstanceManquante.
        let mut b = tree();
        assert!(matches!(
            b.place(&cur_path(&rule(3)), Position::After(key_seq(1))),
            Err(DataError::InstanceMissing { .. })
        ));
        assert!(b.is_empty());
        // Self-reference for a leaf-list.
        created(&mut b, &format!("{}/groupes[.='x']", i("a")));
        assert!(matches!(
            b.place(&g, Position::Before(Predicate::DataValue("x".to_owned()))),
            Err(DataError::InvalidAttribute { attribute, .. }) if attribute == "value"
        ));
        // Incompatible kinds.
        assert!(matches!(
            b.place(&cur_path(R), Position::First),
            Err(DataError::IncompatibleKind { .. })
        ));
        assert!(matches!(
            b.place(&DataPath::root(), Position::First),
            Err(DataError::IncompatibleKind { .. })
        ));
    }

    fn key_seq(n: u32) -> Predicate {
        Predicate::Keys(vec![("seq".to_owned(), n.to_string())])
    }

    // exigence: RFC7950-7.8.6-MUST-1
    #[test]
    fn place_creates_parents_and_moves_to_all_positions() {
        let mut a = tree();
        a.place(&cur_path(&rule(1)), Position::First).expect("1");
        assert_eq!(a.size(), 3);
        for (n, pos) in [
            (2, Position::Last),
            (3, Position::Last),
            (4, Position::Last),
        ] {
            a.place(&cur_path(&rule(n)), pos).expect("add");
        }
        let read = |a: &DataTree| entries(a, R, "regle");
        assert_eq!(read(&a), ["1", "2", "3", "4"]);
        // Before / After, forward and backward, and at its current place.
        a.place(&cur_path(&rule(4)), Position::Before(key_seq(2)))
            .expect("4 before 2");
        assert_eq!(read(&a), ["1", "4", "2", "3"]);
        a.place(&cur_path(&rule(1)), Position::After(key_seq(3)))
            .expect("1 after 3");
        assert_eq!(read(&a), ["4", "2", "3", "1"]);
        a.place(&cur_path(&rule(2)), Position::After(key_seq(4)))
            .expect("2 after 4");
        assert_eq!(read(&a), ["4", "2", "3", "1"]);
        a.place(&cur_path(&rule(3)), Position::Before(key_seq(1)))
            .expect("3 before 1");
        assert_eq!(read(&a), ["4", "2", "3", "1"]);
        a.place(&cur_path(&rule(3)), Position::First)
            .expect("3 first");
        assert_eq!(read(&a), ["3", "4", "2", "1"]);
        a.place(&cur_path(&rule(3)), Position::Last)
            .expect("3 last");
        assert_eq!(read(&a), ["4", "2", "1", "3"]);
        // Moved entries remain findable through the index.
        for n in 1..=4 {
            assert!(exists(&a, &rule(n)));
        }
        // ordered-by user list of another container, adjacent to a system list.
        let mut b = tree();
        b.place(&cur_path("/t-unite:autre/ordonnee[id='7']"), Position::Last)
            .expect("other");
        b.place(
            &cur_path("/t-unite:autre/ordonnee[id='3']"),
            Position::First,
        )
        .expect("other");
        assert_eq!(entries(&b, "/t-unite:autre", "ordonnee"), ["3", "7"]);
        // Placing a marked entry makes it explicit.
        let mut c = tree();
        let e = format!("{}/etiquettes[.='e1']", i("a"));
        c.define_default(&cur_path(&e), DataValue::Chain("e1".to_owned()))
            .expect("default");
        assert_eq!(brand(&c, &e), Some(true));
        coherent(&a);
        coherent(&b);
    }

    // exigence: RFC7950-8.1-MUST-7
    #[test]
    fn delete_within_lists_and_slot_reuse() {
        let mut a = tree();
        for n in 0..50u32 {
            created(&mut a, &rule((n * 7) % 50));
        }
        let order: Vec<String> = entries(&a, R, "regle");
        assert_eq!(order.len(), 50);
        for n in (0..50).step_by(2) {
            assert_eq!(a.delete(&cur_path(&rule(n))), Ok(true));
        }
        assert_eq!(a.delete(&cur_path(&rule(0))), Ok(false));
        let remaining: Vec<String> = order
            .iter()
            .filter(|v| v.parse::<u32>().map(|n| n % 2 == 1).unwrap_or(false))
            .cloned()
            .collect();
        assert_eq!(entries(&a, R, "regle"), remaining);
        for n in 0..50 {
            assert_eq!(exists(&a, &rule(n)), n % 2 == 1);
        }
        coherent(&a);
        // Freed slots are reused without changing the observable tree.
        let places = a.arena.nodes.len();
        for n in (0..50).step_by(2) {
            created(&mut a, &rule(n));
        }
        assert_eq!(a.arena.nodes.len(), places);
        assert_eq!(entries(&a, R, "regle").len(), 50);
        // System list: deletion in the middle, at the start, at the end.
        let mut b = tree();
        for n in ["d", "b", "a", "c", "e"] {
            created(&mut b, &i(n));
        }
        for n in ["c", "a", "e"] {
            assert_eq!(b.delete(&cur_path(&i(n))), Ok(true));
        }
        assert_eq!(entries(&b, R, "interface"), ["b", "d"]);
        assert_eq!(b.delete(&cur_path(&i("c"))), Ok(false));
        // ordered-by user leaf-list, then deletion of the last entry: the container without presence
        // disappears only when it is empty.
        let mut c = tree();
        for v in ["x", "y", "z"] {
            created(&mut c, &format!("/t-unite:autre/chaines[.='{v}']"));
        }
        assert_eq!(
            c.delete(&cur_path("/t-unite:autre/chaines[.='y']")),
            Ok(true)
        );
        assert_eq!(entries(&c, "/t-unite:autre", "chaines"), ["x", "z"]);
        assert!(!exists(&c, "/t-unite:autre/chaines[.='y']"));
        assert_eq!(
            c.delete(&cur_path("/t-unite:autre/chaines[.='x']")),
            Ok(true)
        );
        assert!(exists(&c, "/t-unite:autre"));
        assert_eq!(
            c.delete(&cur_path("/t-unite:autre/chaines[.='z']")),
            Ok(true)
        );
        assert!(c.is_empty());
        // Invalid path and root.
        assert!(c.delete(&cur_path(&format!("{R}/absent"))).is_err());
        assert!(matches!(
            c.delete(&DataPath::root()),
            Err(DataError::IncompatibleKind { .. })
        ));
    }

    // exigence: RFC7950-8.1-MUST-7
    #[test]
    fn pruning_empty_containers_stops_at_first_non_empty() {
        let mut a = tree();
        txt(&mut a, &format!("{}/compteurs/entrees", i("a")), "3");
        txt(&mut a, &format!("{}/description", i("a")), "d");
        assert_eq!(
            a.delete(&cur_path(&format!("{}/compteurs/entrees", i("a")))),
            Ok(true)
        );
        assert!(!exists(&a, &format!("{}/compteurs", i("a"))));
        assert!(exists(&a, &format!("{}/description", i("a"))));
        // Several levels: the root container disappears with the last entry.
        let mut b = tree();
        txt(&mut b, &format!("{R}/nom-hote"), "h");
        txt(&mut b, "/t-unite:autre/texte", "t");
        assert_eq!(b.delete(&cur_path("/t-unite:autre/texte")), Ok(true));
        assert!(!exists(&b, "/t-unite:autre"));
        assert!(exists(&b, R));
        // A container with empty presence remains.
        let mut c = tree();
        created(&mut c, &format!("{}/surveillance", i("a")));
        txt(&mut c, &format!("{}/surveillance/seuil", i("a")), "1");
        c.delete(&cur_path(&format!("{}/surveillance/seuil", i("a"))))
            .expect("seuil");
        assert!(exists(&c, &format!("{}/surveillance", i("a"))));
        coherent(&c);
    }

    // exigence: RFC7950-8.1-MUST-8
    #[test]
    fn first_level_choice_and_ids_in_trunk_case() {
        let mut a = tree();
        txt(&mut a, "/t-unite:h1", "x");
        assert!(exists(&a, "/t-unite:h1"));
        txt(&mut a, "/t-unite:h2", "y");
        assert!(!exists(&a, "/t-unite:h1"));
        assert_eq!(a.size(), 1);
        // The case `trunk` has two nodes: vlan erases both of them.
        txt(&mut a, &format!("{}/ids", i("a")), "3");
        created(&mut a, &format!("{}/vlans[.='4']", i("a")));
        created(&mut a, &format!("{}/vlans[.='5']", i("a")));
        assert_eq!(a.size(), 1 + 6);
        txt(&mut a, &format!("{}/vlan", i("a")), "9");
        assert_eq!(a.size(), 1 + 4);
        coherent(&a);
        // place and greffer also apply I3.
        let mut b = tree();
        txt(&mut b, &format!("{}/vlan", i("a")), "9");
        let mut source = tree();
        created(&mut source, &format!("{}/vlans[.='1']", i("a")));
        let s = source
            .sub_tree(&cur_path(&format!("{}/vlans[.='1']", i("a"))))
            .expect("leaf");
        b.graft(&cur_path(&format!("{}/vlans[.='1']", i("a"))), s)
            .expect("graft");
        assert!(!exists(&b, &format!("{}/vlan", i("a"))));
        assert!(exists(&b, &format!("{}/vlans[.='1']", i("a"))));
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn graft_special_subtrees() {
        let mut source = tree();
        txt(
            &mut source,
            &format!("{}/v", "/t-unite:autre/ordonnee[id='2']"),
            "two",
        );
        txt(&mut source, "/t-unite:autre/ordonnee[id='1']/v", "one");
        let mut target = tree();
        target
            .place(&cur_path("/t-unite:autre/ordonnee[id='9']"), Position::Last)
            .expect("9");
        target
            .place(&cur_path("/t-unite:autre/ordonnee[id='2']"), Position::Last)
            .expect("2");
        target
            .place(&cur_path("/t-unite:autre/ordonnee[id='8']"), Position::Last)
            .expect("8");
        let s = source
            .sub_tree(&cur_path("/t-unite:autre/ordonnee[id='2']"))
            .expect("sous-arbre");
        // `view()`: original path, base and name.
        assert_eq!(s.view().path(), cur_path("/t-unite:autre/ordonnee[id='2']"));
        assert_eq!(s.path(), cur_path("/t-unite:autre/ordonnee[id='2']"));
        let children = s.view().children();
        assert_eq!(
            children[1].path(),
            cur_path("/t-unite:autre/ordonnee[id='2']/v")
        );
        assert_eq!(s.size(), 3);
        assert_eq!(s.fingerprint_schema(), source.fingerprint_schema());
        // Replacement: the entry keeps its place in the user list.
        target
            .graft(&cur_path("/t-unite:autre/ordonnee[id='2']"), s.clone())
            .expect("replacement");
        assert_eq!(
            entries(&target, "/t-unite:autre", "ordonnee"),
            ["9", "2", "8"]
        );
        assert!(exists(&target, "/t-unite:autre/ordonnee[id='2']/v"));
        // New entry: last.
        let mut empty = tree();
        empty
            .place(&cur_path("/t-unite:autre/ordonnee[id='5']"), Position::Last)
            .expect("5");
        empty
            .graft(&cur_path("/t-unite:autre/ordonnee[id='2']"), s.clone())
            .expect("add");
        assert_eq!(entries(&empty, "/t-unite:autre", "ordonnee"), ["5", "2"]);
        assert!(exists(&empty, "/t-unite:autre/ordonnee[id='2']"));
        coherent(&empty);
        // Equality of subtrees: same content, different content, different schemas.
        let other = source
            .sub_tree(&cur_path("/t-unite:autre/ordonnee[id='1']"))
            .expect("other");
        assert_ne!(s, other);
        assert_eq!(s, s.clone());
        // Grafting the root is refused; invalid path too.
        assert!(matches!(
            empty.graft(&DataPath::root(), s.clone()),
            Err(DataError::IncompatibleKind { .. })
        ));
        assert!(
            empty
                .graft(&cur_path("/t-unite:autre/absent"), s.clone())
                .is_err()
        );
        // Key: grafting the key leaf with the same value has no effect, otherwise CleImmuable.
        let key = source
            .sub_tree(&cur_path("/t-unite:autre/ordonnee[id='2']/id"))
            .expect("key");
        let prior = empty.clone();
        empty
            .graft(&cur_path("/t-unite:autre/ordonnee[id='2']/id"), key)
            .expect("same key");
        assert_eq!(empty, prior);
        let other_key = source
            .sub_tree(&cur_path("/t-unite:autre/ordonnee[id='1']/id"))
            .expect("other key");
        assert!(matches!(
            empty.graft(&cur_path("/t-unite:autre/ordonnee[id='2']/id"), other_key),
            Err(DataError::InvalidPredicate { .. }) | Err(DataError::ImmutableKey { .. })
        ));
        assert_eq!(empty, prior);
        // ordered-by user leaf-list: grafting an existing entry keeps its place.
        let mut l = tree();
        for v in ["a", "b", "c"] {
            created(&mut l, &format!("/t-unite:autre/chaines[.='{v}']"));
        }
        let e = l
            .sub_tree(&cur_path("/t-unite:autre/chaines[.='b']"))
            .expect("b");
        l.graft(&cur_path("/t-unite:autre/chaines[.='b']"), e)
            .expect("regreffe");
        assert_eq!(entries(&l, "/t-unite:autre", "chaines"), ["a", "b", "c"]);
        assert!(exists(&l, "/t-unite:autre/chaines[.='b']"));
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn extract_preserves_user_order_and_ancestors() {
        let mut a = tree();
        for n in [5, 3, 9, 1] {
            txt(&mut a, &format!("{}/action", rule(n)), "accepter");
        }
        for v in ["z", "m", "a"] {
            created(&mut a, &format!("{}/groupes[.='{v}']", i("a")));
        }
        txt(&mut a, &format!("{}/description", i("a")), "d");
        let small = a.extract(&[
            cur_path(&rule(1)),
            cur_path(&rule(5)),
            cur_path(&format!("{}/groupes[.='a']", i("a"))),
            cur_path(&format!("{}/groupes[.='z']", i("a"))),
        ]);
        assert_eq!(entries(&small, R, "regle"), ["5", "1"]);
        assert_eq!(entries(&small, &i("a"), "groupes"), ["z", "a"]);
        assert!(!exists(&small, &format!("{}/description", i("a"))));
        // Retained entries remain findable; the others are absent.
        assert!(exists(&small, &rule(5)) && exists(&small, &rule(1)));
        assert!(!exists(&small, &rule(3)) && !exists(&small, &rule(9)));
        coherent(&small);
        // A path to a key leaf: the entry keeps only its key.
        let keys = a.extract(&[cur_path(&format!("{}/nom", i("a")))]);
        assert_eq!(keys.size(), 3);
        // An ancestor and a descendant: the ancestor wins.
        let everything = a.extract(&[
            cur_path(&format!("{}/description", i("a"))),
            cur_path(&i("a")),
        ]);
        assert_eq!(
            everything.sub_tree(&cur_path(&i("a"))),
            a.sub_tree(&cur_path(&i("a")))
        );
        // Invalid paths and root: ignored.
        assert!(a.extract(&[DataPath::root(), cur_path("/x:y")]).is_empty());
    }

    // exigence: RFC7950-7.8.5-MUST-1
    #[test]
    fn equality_and_views() {
        let mut a = tree();
        txt(&mut a, &format!("{}/mtu", i("a")), "1400");
        let b = a.clone();
        assert_eq!(a, b);
        // Same number of nodes, different contents.
        let mut c = tree();
        txt(&mut c, &format!("{}/mtu", i("a")), "1401");
        assert_ne!(a, c);
        let mut d = tree();
        txt(&mut d, &format!("{}/description", i("a")), "1400");
        assert_eq!(a.size(), d.size());
        assert_ne!(a, d);
        // An empty tree is equal only to an empty tree.
        assert_eq!(tree(), tree());
        // The clone is independent.
        let mut e = a.clone();
        txt(&mut e, &format!("{}/mtu", i("a")), "1500");
        assert_eq!(
            a.obtain(&cur_path(&format!("{}/mtu", i("a"))))
                .and_then(|v| v.value().cloned()),
            Some(DataValue::Uint16(1400))
        );
        // View: child with an invalid step; path of a deep view; children of a leaf.
        let r = a.obtain(&cur_path(R)).expect("root");
        assert!(r.child(&Step::simple(None, "inconnu")).is_none());
        assert!(r.child(&Step::simple(None, "interface")).is_none());
        let entry = r.child(&Step::new_value(
            None,
            "interface",
            Predicate::Keys(vec![("nom".to_owned(), "a".to_owned())]),
        ));
        assert_eq!(entry.map(|v| v.path()), Some(cur_path(&i("a"))));
        assert_eq!(r.schema().name(), "racine");
        assert_eq!(r.module(), "t-unite");
        assert_eq!(a.roots().len(), 1);
        assert_eq!(a.browse().count(), 4);
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn write_resolution_errors() {
        let mut a = tree();
        let prior = a.clone();
        assert!(matches!(
            a.define_text(&cur_path(&format!("{R}/absent")), "1"),
            Err(DataError::UnknownPath { .. })
        ));
        assert!(matches!(
            a.define_text(&DataPath::root(), "1"),
            Err(DataError::IncompatibleKind { .. })
        ));
        assert!(matches!(
            a.define_leaf(&DataPath::root(), DataValue::Empty),
            Err(DataError::IncompatibleKind { .. })
        ));
        assert!(matches!(
            a.create(&DataPath::root()),
            Err(DataError::IncompatibleKind { .. })
        ));
        // create: container with presence, anydata, empty leaf, leaf-list.
        assert!(matches!(
            a.create(&cur_path(&format!("{R}/donnees"))),
            Err(DataError::IncompatibleKind { .. })
        ));
        assert_eq!(a, prior);
        assert!(created(&mut a, "/t-unite:autre/vide"));
        assert!(!created(&mut a, "/t-unite:autre/vide"));
        assert_eq!(
            a.obtain(&cur_path("/t-unite:autre/vide"))
                .and_then(|v| v.value().cloned()),
            Some(DataValue::Empty)
        );
        // Writing a non-existent key: the entry is created with its key.
        let mut b = tree();
        b.define_leaf(
            &cur_path(&format!("{}/nom", i("k"))),
            DataValue::Chain("k".to_owned()),
        )
        .expect("key");
        assert_eq!(b.size(), 3);
        // Invalid value for a key of another type.
        assert!(matches!(
            b.define_text(&cur_path(&format!("{}/nom", i("k"))), "other"),
            Err(DataError::ImmutableKey { .. })
        ));
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn order_system_multi_keys_and_numeric() {
        let mut a = tree();
        for (ad, vrf) in [(10, "a"), (9, "b"), (9, "a"), (100, "a")] {
            created(&mut a, &format!("{R}/voisin[adresse='{ad}'][vrf='{vrf}']"));
        }
        assert_eq!(entries(&a, R, "voisin"), ["9|a", "9|b", "10|a", "100|a"]);
        // Exact search in the sorted list, entry absent between two present ones.
        assert!(exists(&a, &format!("{R}/voisin[adresse='9'][vrf='b']")));
        assert!(!exists(&a, &format!("{R}/voisin[adresse='9'][vrf='c']")));
        assert!(!exists(&a, &format!("{R}/voisin[adresse='11'][vrf='a']")));
        // Several adjacent leaf-lists in the same parent.
        for v in [3, 1, 2] {
            created(&mut a, &format!("{R}/libres[.='{v}']"));
        }
        assert_eq!(entries(&a, R, "libres"), ["1", "2", "3"]);
        assert!(exists(&a, &format!("{R}/libres[.='2']")));
        assert!(!exists(&a, &format!("{R}/libres[.='4']")));
        // I5 order between groups: nom-hote, interface, voisin, regle, libres.
        txt(&mut a, &format!("{R}/nom-hote"), "h");
        created(&mut a, &i("a"));
        created(&mut a, &rule(1));
        let names: Vec<String> = a
            .obtain(&cur_path(R))
            .expect("root")
            .children()
            .iter()
            .map(|e| e.name().to_owned())
            .collect();
        let mut seen_items: Vec<&str> = Vec::new();
        for n in &names {
            if seen_items.last() != Some(&n.as_str()) {
                seen_items.push(n);
            }
        }
        assert_eq!(
            seen_items,
            ["nom-hote", "interface", "voisin", "regle", "libres"]
        );
        coherent(&a);
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn memory_50000_leaves() {
        fn resident() -> Option<u64> {
            let text = std::fs::read_to_string("/proc/self/statm").ok()?;
            let pages: u64 = text.split_whitespace().nth(1)?.parse().ok()?;
            Some(pages * 4096)
        }
        let prior = resident();
        let mut a = tree();
        for n in 0..50_000u32 {
            created(&mut a, &rule(n));
        }
        // 50,000 entries: one per configuration line, each with its key.
        assert_eq!(a.size(), 1 + 2 * 50_000);
        let after = resident();
        if let (Some(prior), Some(after)) = (prior, after) {
            let bytes = after.saturating_sub(prior);
            println!("50,000 entries of ordered-by user list: {bytes} resident bytes");
            assert!(bytes < 200 * 1024 * 1024, "{bytes} octets");
        }
        assert!(exists(&a, &rule(49_999)));
        assert_eq!(a.delete(&cur_path(&rule(25_000))), Ok(true));
        assert!(!exists(&a, &rule(25_000)));
    }

    // exigence: RFC7950-9.13-MUST-1
    #[test]
    fn instance_identifier_normalized_by_tree() {
        let mut a = tree();
        let target = format!("{R}/ref");
        let canonical_form = |a: &DataTree| {
            a.obtain(&cur_path(&target))
                .and_then(|v| v.value().map(DataValue::canonical_form))
        };
        // Path to another top-level node: keys out of order, non-canonical value.
        txt(&mut a, &target, "/t-unite:autre/paire[b='2'][a='+1']");
        assert_eq!(
            canonical_form(&a).as_deref(),
            Some("/t-unite:autre/paire[a='1'][b='2']")
        );
        let prior = a.clone();
        // Missing key: rejected by resolution.
        assert!(matches!(
            a.define_text(&cur_path(&target), "/t-unite:autre/paire[a='1']"),
            Err(DataError::InvalidValue { .. })
        ));
        // Value already built but not normalized: rejected by definir_feuille and definir_defaut.
        let unnormalized = DataValue::InstanceIdentifier(DataPath::from_steps(vec![
            Step::simple(Some("t-unite"), "autre"),
            Step::new_value(
                Some("t-unite"),
                "paire",
                Predicate::Keys(vec![
                    ("b".to_owned(), "2".to_owned()),
                    ("a".to_owned(), "1".to_owned()),
                ]),
            ),
        ]));
        assert!(matches!(
            a.define_leaf(&cur_path(&target), unnormalized.clone()),
            Err(DataError::InvalidValue { reason, .. }) if reason.contains("normalized")
        ));
        assert!(matches!(
            a.define_default(&cur_path(&target), unnormalized),
            Err(DataError::InvalidValue { .. })
        ));
        // Missing key in a value built by hand.
        let incomplete = DataValue::InstanceIdentifier(cur_path("/t-unite:autre/paire[a='1']"));
        assert!(matches!(
            a.define_leaf(&cur_path(&target), incomplete),
            Err(DataError::InvalidValue { .. })
        ));
        assert_eq!(a, prior);
        // A normalized value is accepted.
        let correct = DataValue::InstanceIdentifier(cur_path("/t-unite:autre/paire[a='3'][b='4']"));
        a.define_leaf(&cur_path(&target), correct)
            .expect("normalized");
        assert_eq!(
            canonical_form(&a).as_deref(),
            Some("/t-unite:autre/paire[a='3'][b='4']")
        );
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn big_lists_out_of_order_and_at_head() {
        let start = std::time::Instant::now();
        let mut a = tree();
        // 50,000 distinct values from 0 to 50,020, in any order (7919 is prime with 50,021).
        for n in 0..50_000u32 {
            created(&mut a, &format!("{R}/libres[.='{}']", (n * 7919) % 50_021));
        }
        let values: Vec<u16> = a
            .obtain(&cur_path(R))
            .expect("root")
            .children()
            .iter()
            .filter_map(|e| match e.value() {
                Some(DataValue::Uint16(v)) => Some(*v),
                _ => None,
            })
            .collect();
        assert_eq!(values.len(), 50_000);
        assert!(values.windows(2).all(|w| w[0] < w[1]));
        // 50,000 entries placed at the head of an ordered-by user list.
        let mut b = tree();
        for n in 0..50_000u32 {
            b.place(&cur_path(&rule(n)), Position::First).expect("head");
        }
        let order = entries(&b, R, "regle");
        assert_eq!(order.len(), 50_000);
        assert_eq!(order.first().map(String::as_str), Some("49999"));
        assert_eq!(order.last().map(String::as_str), Some("0"));
        assert_eq!(b.size(), 1 + 2 * 50_000);
        // Deletions in the middle of both lists.
        for n in (0..50_000u32).step_by(3) {
            assert_eq!(b.delete(&cur_path(&rule(n))), Ok(true));
            assert_eq!(
                a.delete(&cur_path(&format!(
                    "{R}/libres[.='{}']",
                    (n * 7919) % 50_021
                ))),
                Ok(true)
            );
        }
        assert_eq!(a.size(), 1 + 50_000 - 16_667);
        assert_eq!(entries(&b, R, "regle").len(), 50_000 - 16_667);
        assert!(
            start.elapsed() < std::time::Duration::from_secs(20),
            "too slow: {:?}",
            start.elapsed()
        );
    }

    // exigence: BRIEF-TECH-6
    #[test]
    fn builder_reproduces_tree_and_verifies_errors() {
        let mut expected = tree();
        txt(&mut expected, &format!("{}/mtu", i("eth0")), "1500");
        created(&mut expected, &format!("{}/etiquettes[.='e1']", i("eth0")));
        created(&mut expected, &format!("{}/etiquettes[.='e2']", i("eth0")));
        created(&mut expected, "/t-unite:autre/paire[a='1'][b='2']");
        txt(&mut expected, &format!("{}/vlan", i("eth0")), "42");

        let mut built = tree();
        built.reserve(32);
        {
            let mut c = built.builder();
            c.insert(&i("eth0"), None).expect("interface eth0");
            c.insert(&format!("{}/mtu", i("eth0")), Some("1500"))
                .expect("mtu");
            c.insert(&format!("{}/etiquettes[.='e1']", i("eth0")), None)
                .expect("label e1");
            c.insert(&format!("{}/etiquettes[.='e2']", i("eth0")), Some("e2"))
                .expect("label e2");
            c.insert("/t-unite:autre/paire[a='1'][b='2']", None)
                .expect("multi-key pair");
            // Change of choice case via the constructor (I3):
            c.insert(&format!("{}/vlans[.='9']", i("eth0")), None)
                .expect("vlans case");
            c.insert(&format!("{}/vlan", i("eth0")), Some("42"))
                .expect("vlan case replaces vlans");
        }
        coherent(&built);
        assert_eq!(built, expected);
        assert!(!exists(&built, &format!("{}/vlans[.='9']", i("eth0"))));

        // Verification of atomicity and of the rejection of invalid paths/values:
        let backup = built.clone();
        {
            let mut c = built.builder();
            assert!(matches!(
                c.insert("/t-unite:racine/inconnu", Some("x")),
                Err(DataError::UnknownPath { .. })
            ));
            assert!(matches!(
                c.insert(&format!("{}/mtu", i("eth0")), Some("99999")),
                Err(DataError::InvalidValue { .. })
            ));
            assert!(matches!(
                c.insert(&format!("{}/nom", i("eth0")), Some("eth1")),
                Err(DataError::ImmutableKey { .. })
            ));
            assert!(matches!(
                c.insert("/", None),
                Err(DataError::IncompatibleKind { .. })
            ));
        }
        assert_eq!(built, backup);
    }

    fn equivalence_context() -> Arc<YangContext> {
        use nos_yang::context::{ContextBuilder, FormatSource};
        let yang_extra = r#"
module t-equiv {
  yang-version 1.1;
  namespace "urn:nos:test:equiv";
  prefix te;
  container bloc {
    leaf u {
      type union {
        type string { length "1"; }
        type uint64;
      }
    }
    leaf entier-u8 { type uint8; }
    leaf entier-i8 { type int8; }
    leaf texte { type string; }
    list element {
      key "code";
      leaf code {
        type uint16 { range "10..100"; }
      }
      leaf label { type string; }
    }
    choice mode {
      case cas-a {
        container ca {
          presence "ca";
          leaf x { type uint8; }
        }
      }
      case cas-b {
        container cb {
          presence "cb";
          leaf y { type uint8; }
        }
      }
    }
  }
}
"#;
        let b = ContextBuilder::new()
            .add_module_text(crate::value::attempts::MODULE, FormatSource::Yang)
            .expect("module t-unite")
            .add_module_text(yang_extra, FormatSource::Yang)
            .expect("module t-equiv");
        Arc::new(b.compile().expect("compilation contexte_equivalence"))
    }

    fn apply_normal_path(
        tree: &mut DataTree,
        text_path: &str,
        value_text: Option<&str>,
    ) -> Result<(), DataError> {
        let path = DataPath::parse(text_path)?;
        match value_text {
            Some(text) => tree.define_text(&path, text),
            None => tree.create(&path).map(|_| ()),
        }
    }

    // exigence: RFC7950-8.1-MUST-6
    #[test]
    fn define_text_and_builder_refuse_union_canonical_form_unstable() {
        let ctx = equivalence_context();
        let node_u = ctx.node("/t-equiv:bloc/u").expect("leaf union u");
        // "+5" is accepted by depuis_lexical (uint64 member, canonicalized to "5"), but its canonical form "5" is captured
        // by the 1st member (string), so conforme_a rejects it (I1/I14).
        let v_lex = DataValue::from_lexical(node_u, "+5").expect("depuis_lexical accepts +5");
        assert_eq!(v_lex, DataValue::Uint64(5));
        assert!(matches!(
            v_lex.conforms_to(node_u),
            Err(DataError::InvalidValue { .. })
        ));

        for invalid in ["+5", "007"] {
            let mut a_norm = DataTree::new(Arc::clone(&ctx));
            let mut has_report = DataTree::new(Arc::clone(&ctx));
            let err_norm = apply_normal_path(&mut a_norm, "/t-equiv:bloc/u", Some(invalid))
                .expect_err("definir_texte must refuse the unstable union value");
            let err_report = has_report
                .builder()
                .insert("/t-equiv:bloc/u", Some(invalid))
                .expect_err("constructor must refuse the unstable union value");
            assert_eq!(err_report, err_norm);
            assert!(matches!(err_norm, DataError::InvalidValue { .. }));
            assert!(a_norm.is_empty());
            assert_eq!(has_report, a_norm);
        }

        // A stable value ("5" retained by the 1st string member) is accepted on both sides.
        let mut a_norm = DataTree::new(Arc::clone(&ctx));
        let mut has_report = DataTree::new(Arc::clone(&ctx));
        apply_normal_path(&mut a_norm, "/t-equiv:bloc/u", Some("5")).expect("normal 5");
        has_report
            .builder()
            .insert("/t-equiv:bloc/u", Some("5"))
            .expect("fast 5");
        assert_eq!(has_report, a_norm);
        assert_eq!(
            has_report
                .obtain(&cur_path("/t-equiv:bloc/u"))
                .and_then(|v| v.value()),
            Some(&DataValue::Chain("5".to_owned()))
        );
    }

    // exigence: RFC7950-8.1-MUST-6
    #[test]
    fn equivalence_fast_path_and_normal_path() {
        let ctx = equivalence_context();
        let case: Vec<(&str, Option<&str>)> = vec![
            // 1. Integers: +5, 007, -0 (signed accepted, unsigned refused), out of range
            ("/t-equiv:bloc/entier-u8", Some("+5")),
            ("/t-equiv:bloc/entier-u8", Some("007")),
            ("/t-equiv:bloc/entier-u8", Some("-0")),
            ("/t-equiv:bloc/entier-i8", Some("+5")),
            ("/t-equiv:bloc/entier-i8", Some("007")),
            ("/t-equiv:bloc/entier-i8", Some("-0")),
            ("/t-equiv:bloc/entier-u8", Some("256")),
            ("/t-equiv:bloc/entier-i8", Some("-129")),
            ("/t-unite:racine/interface[nom='eth0']/mtu", Some("+1500")),
            ("/t-unite:racine/interface[nom='eth0']/mtu", Some("00700")),
            ("/t-unite:racine/interface[nom='eth0']/mtu", Some("-0")),
            ("/t-unite:racine/interface[nom='eth0']/mtu", Some("67")),
            ("/t-unite:racine/interface[nom='eth0']/mtu", Some("9217")),
            // 2. String with a forbidden character (\u{1})
            ("/t-equiv:bloc/texte", Some("a\u{1}b")),
            (
                "/t-unite:racine/interface[nom='eth0']/description",
                Some("\u{1}"),
            ),
            // 3. Union of point 1
            ("/t-equiv:bloc/u", Some("+5")),
            ("/t-equiv:bloc/u", Some("007")),
            ("/t-equiv:bloc/u", Some("42")),
            ("/t-equiv:bloc/u", Some("invalide")),
            // 4. Key with an apostrophe (valid between double quotes, invalid between single quotes)
            ("/t-unite:racine/interface[nom=\"eth'0\"]", None),
            (
                "/t-unite:racine/interface[nom=\"eth'0\"]/description",
                Some("apostrophe"),
            ),
            (
                "/t-unite:racine/interface[nom='eth'0']/description",
                Some("x"),
            ),
            // 5. Multiple keys out of order (and non-canonical values)
            (
                "/t-unite:racine/voisin[vrf='bleu'][adresse='10']/poids",
                Some("5"),
            ),
            ("/t-unite:autre/paire[b='2'][a='1']", None),
            ("/t-unite:autre/paire[b='004'][a='+3']", None),
            // 6. Key of a non-fast type (uint16 with range "10..100")
            (
                "/t-equiv:bloc/element[code='42']/label",
                Some("quarante-deux"),
            ),
            ("/t-equiv:bloc/element[code='+50']/label", Some("fifty")),
            (
                "/t-equiv:bloc/element[code='5']/label",
                Some("hors-plage-bas"),
            ),
            (
                "/t-equiv:bloc/element[code='200']/label",
                Some("hors-plage-haut"),
            ),
            // 7. Duplicates (reinsertion of entries, leaf overwrite, duplicate key in predicate)
            ("/t-unite:racine/interface[nom='eth0']", None),
            ("/t-unite:racine/interface[nom='eth0']", None),
            ("/t-unite:racine/interface[nom='eth0']/mtu", Some("1500")),
            ("/t-unite:racine/interface[nom='eth0']/mtu", Some("9000")),
            (
                "/t-unite:racine/interface[nom='eth0']/groupes[.='g1']",
                None,
            ),
            (
                "/t-unite:racine/interface[nom='eth0']/groupes[.='g2']",
                None,
            ),
            (
                "/t-unite:racine/interface[nom='eth0']/groupes[.='g1']",
                None,
            ),
            ("/t-unite:racine/interface[nom='eth0'][nom='eth0']", None),
            ("/t-unite:autre/paire[a='1'][a='1'][b='2']", None),
            // 8. Unknown path
            ("/inconnu:racine", None),
            ("/t-unite:inconnu", None),
            ("/t-unite:racine/inconnu", Some("x")),
            ("/t-unite:racine/interface[nom='eth0']/inconnu", Some("x")),
            // 9. Leaf-list whose value differs from the predicate (and the equal case)
            (
                "/t-unite:racine/interface[nom='eth0']/etiquettes[.='e1']",
                Some("e2"),
            ),
            (
                "/t-unite:racine/interface[nom='eth0']/etiquettes[.='e1']",
                Some("e1"),
            ),
            ("/t-unite:racine/libres[.='10']", Some("20")),
            ("/t-unite:racine/libres[.='10']", Some("+10")),
            // 10. instance-identifier (canonical, to be normalized, and invalid)
            (
                "/t-unite:racine/ref",
                Some("/t-unite:autre/paire[a='1'][b='2']"),
            ),
            (
                "/t-unite:racine/ref",
                Some("/t-unite:autre/paire[b='002'][a='+1']"),
            ),
            ("/t-unite:racine/ref", Some("/t-unite:autre/paire[a='1']")),
            ("/t-unite:racine/ref", Some("/t-unite:autre/inconnu")),
        ];

        // A. Step-by-step verification in continuous sequence (with reuse of the active prefix)
        let mut seq_norm = DataTree::new(Arc::clone(&ctx));
        let mut seq_report = DataTree::new(Arc::clone(&ctx));
        {
            let mut builder = seq_report.builder();
            for &(chemin_txt, val_opt) in &case {
                let res_norm = apply_normal_path(&mut seq_norm, chemin_txt, val_opt);
                let report_result = builder.insert(chemin_txt, val_opt);
                assert_eq!(
                    report_result, res_norm,
                    "gap in sequence on ({chemin_txt:?}, {val_opt:?})"
                );
            }
        }
        coherent(&seq_norm);
        coherent(&seq_report);
        assert_eq!(seq_report, seq_norm);

        // B. Isolated verification of each operation (tree state and error after each case),
        //    with warm-up applied in the same order on both sides.
        for &(chemin_txt, val_opt) in &case {
            let mut iso_norm = seq_norm.clone();
            let mut iso_report = seq_report.clone();
            let _ = apply_normal_path(&mut iso_norm, "/t-unite:racine/interface[nom='eth0']", None);
            let res_norm = apply_normal_path(&mut iso_norm, chemin_txt, val_opt);
            let report_result = {
                let mut c = iso_report.builder();
                let _ = c.insert("/t-unite:racine/interface[nom='eth0']", None);
                c.insert(chemin_txt, val_opt)
            };
            assert_eq!(
                report_result, res_norm,
                "isolated gap on ({chemin_txt:?}, {val_opt:?})"
            );
            coherent(&iso_report);
            assert_eq!(
                iso_report, iso_norm,
                "tree differs after ({chemin_txt:?}, {val_opt:?})"
            );
        }
    }

    // exigence: RFC7950-8.1-MUST-6
    #[test]
    fn try_insert_fast_and_insert_without_partial_mutation() {
        let ctx = equivalence_context();
        let mut a = DataTree::new(Arc::clone(&ctx));
        {
            let mut c = a.builder();
            c.insert("/t-equiv:bloc/ca/x", Some("10"))
                .expect("initialization cas-a");
            c.insert("/t-unite:racine/interface[nom='eth0']/mtu", Some("1500"))
                .expect("initialization eth0");

            let active_path_before = c.active_path.clone();
            let len_stack_before = c.stack.len();
            let alive_before = c.arena.alive;

            // 1. Failure on a multi-step path that would switch the choice case (`ca` -> `cb`)
            //    or create a new list entry (`eth99`): `try_insert_fast`
            //    must return `None` without modifying the arena, `stack`, or `active_path`.
            for (chemin_echec, val_echec) in [
                ("/t-equiv:bloc/cb/y", Some("999")),
                ("/t-equiv:bloc/cb/y", Some("+7")),
                ("/t-equiv:bloc/cb/inconnu", Some("1")),
                ("/t-unite:racine/interface[nom='eth99']/mtu", Some("99999")),
                ("/t-unite:racine/interface[nom=\"eth99\"]/mtu", Some("1500")),
                ("/t-unite:racine/interface[nom='eth99']/nom", Some("eth99")),
            ] {
                assert_eq!(
                    c.try_insert_fast(chemin_echec, val_echec),
                    None,
                    "essayer_inserer_rapide should refuse ({chemin_echec}, {val_echec:?})"
                );
                assert_eq!(c.arena.alive, alive_before);
                assert_eq!(c.stack.len(), len_stack_before);
                assert_eq!(c.active_path, active_path_before);
            }
        }
        coherent(&a);
        assert!(exists(&a, "/t-equiv:bloc/ca/x"));
        assert!(!exists(&a, "/t-equiv:bloc/cb"));
        assert!(!exists(&a, "/t-unite:racine/interface[nom='eth99']"));

        // 2. Via `insert`, an error on the final leaf must neither delete the old choice case `ca`,
        //    nor create the container `cb` or the entry `eth99`.
        let backup = a.clone();
        {
            let mut c = a.builder();
            c.insert("/t-equiv:bloc/ca/x", Some("10"))
                .expect("warm-up on ca");
            assert!(matches!(
                c.insert("/t-equiv:bloc/cb/y", Some("999")),
                Err(DataError::InvalidValue { .. })
            ));
            assert!(matches!(
                c.insert("/t-unite:racine/interface[nom='eth99']/mtu", Some("99999")),
                Err(DataError::InvalidValue { .. })
            ));
        }
        coherent(&a);
        assert_eq!(a, backup);
    }

    #[test]
    fn union_leaflist_accepts_string_branch_for_numeric_text() {
        let yang = r#"
        module t-ll-union {
          yang-version 1.1;
          namespace "urn:test:ll:union";
          prefix tlu;
          container c {
            leaf-list sys { type union { type uint8; type string; } }
            leaf-list usr { type union { type uint8; type string; } ordered-by user; }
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
        let mut tree = DataTree::new(Arc::clone(&ctx));
        let Ok(sys_p) = DataPath::parse("/t-ll-union:c/sys[.='42']") else {
            panic!("sys path");
        };
        let Ok(usr_p) = DataPath::parse("/t-ll-union:c/usr[.='42']") else {
            panic!("usr path");
        };
        assert_eq!(
            tree.define_leaf(&sys_p, DataValue::Chain("42".to_owned())),
            Ok(())
        );
        assert_eq!(
            tree.obtain(&sys_p).and_then(|v| v.value()).cloned(),
            Some(DataValue::Chain("42".to_owned()))
        );
        assert_eq!(tree.define_leaf(&usr_p, DataValue::Uint8(42)), Ok(()));
        assert_eq!(
            tree.define_leaf(&usr_p, DataValue::Chain("42".to_owned())),
            Ok(())
        );
        assert_eq!(
            tree.obtain(&usr_p).and_then(|v| v.value()).cloned(),
            Some(DataValue::Chain("42".to_owned()))
        );
        assert_eq!(tree.delete(&sys_p), Ok(true));
        assert_eq!(tree.delete(&usr_p), Ok(true));
    }
}
