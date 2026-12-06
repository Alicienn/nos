//! Configuration edit in the sense of `<edit-config>` (contract of WP102).
//!
//! An [`Edition`] is the content of a `<config>`: a tree of [`NodeEdition`] carrying
//! operations (RFC 6241 §7.2) and `insert` / `key` / `value` attributes (RFC 7950 §7.7.9, §7.8.6).
//! It is what the XML codec reads and writes, what `Difference::in_revision` produces, and what
//! [`apply_edition`] applies to a [`DataTree`].
//!
//! # Canonical form of an edit
//!
//! The types are **plain data with public fields**. For the codec, the diff and
//! the application to agree, an edit is said to be *canonical* if:
//!
//! - **E1** the `path` of a node is its normalized absolute path; the path of each child is
//!   that of its parent extended by one step;
//! - **E2** a list node has as its first children its key leaves, in the order of `key`, each
//!   with `operation: None`, `insertion: None`, `value: Some(..)` and the same content as the predicate
//!   of the path; the other children follow, in the order of the edit;
//! - **E3** `value` is `None` for a container and for a list; for a leaf-list
//!   entry, `Some(v)` with `v` equal to the value of the path's predicate; for a
//!   leaf, `Some(v)`, unless the operation carried by the node itself is `delete` or
//!   `remove`: then `None` is allowed (`None` means "whatever its value");
//! - **E4** the children of a node have pairwise distinct paths.
//!
//! `Edition::add` and the XML decoder produce canonical edits; `apply_edition`
//! rejects the others (`IncompatibleKind`, `InvalidPredicate`, `DuplicatedItem`).
//!
//! # Rules of `apply_edition`
//!
//! See the documentation of the function.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use nos_yang::context::{SchemaFingerprint, YangContext};
use nos_yang::schema::{NodeKind, NodeSchema};

use crate::errors::DataError;
use crate::path::{
    DataPath, Predicate, ResolvedStep, Step, predicate_text, resolve_from_context, with_path,
};
use crate::tree::{DataTree, NodeView, Position, Subtree};
use crate::value::DataValue;

/// Operation carried by a node (`nc:operation`, RFC 6241 §7.2).
///
/// ```
/// use nos_data::merge::OperationKind;
///
/// assert_eq!(OperationKind::Merge.xml_name(), "merge");
/// assert_eq!(OperationKind::from_xml("remove"), Some(OperationKind::Removal));
/// assert_eq!(OperationKind::from_xml("none"), None);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OperationKind {
    /// `merge`.
    Merge,
    /// `replace`.
    Replacement,
    /// `create`.
    Creation,
    /// `delete`.
    Erasure,
    /// `remove`.
    Removal,
}

impl OperationKind {
    /// Value of the XML attribute: `merge`, `replace`, `create`, `delete`, `remove`.
    ///
    /// ```
    /// use nos_data::merge::OperationKind;
    ///
    /// assert_eq!(OperationKind::Erasure.xml_name(), "delete");
    /// ```
    pub fn xml_name(&self) -> &'static str {
        match self {
            OperationKind::Merge => "merge",
            OperationKind::Replacement => "replace",
            OperationKind::Creation => "create",
            OperationKind::Erasure => "delete",
            OperationKind::Removal => "remove",
        }
    }

    /// Reads the value of the XML attribute (case-sensitive); `None` if it is not one of the five
    /// operations (`none` is not a node operation).
    ///
    /// ```
    /// use nos_data::merge::OperationKind;
    ///
    /// assert_eq!(OperationKind::from_xml("create"), Some(OperationKind::Creation));
    /// assert_eq!(OperationKind::from_xml("Merge"), None);
    /// ```
    pub fn from_xml(text: &str) -> Option<OperationKind> {
        match text {
            "merge" => Some(OperationKind::Merge),
            "replace" => Some(OperationKind::Replacement),
            "create" => Some(OperationKind::Creation),
            "delete" => Some(OperationKind::Erasure),
            "remove" => Some(OperationKind::Removal),
            _ => None,
        }
    }
}

/// Default operation of a `<edit-config>` (`default-operation`, RFC 6241 §7.2).
///
/// ```
/// use nos_data::merge::DefaultOperation;
///
/// assert_eq!(DefaultOperation::NoneEntry.xml_name(), "none");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum DefaultOperation {
    /// `merge` (protocol default value).
    #[default]
    Merge,
    /// `replace`.
    Replacement,
    /// `none`.
    NoneEntry,
}

impl DefaultOperation {
    /// Value of the XML parameter: `merge`, `replace`, `none`.
    ///
    /// ```
    /// use nos_data::merge::DefaultOperation;
    ///
    /// assert_eq!(DefaultOperation::default().xml_name(), "merge");
    /// ```
    pub fn xml_name(&self) -> &'static str {
        match self {
            DefaultOperation::Merge => "merge",
            DefaultOperation::Replacement => "replace",
            DefaultOperation::NoneEntry => "none",
        }
    }
}

/// Operation used for deletions sent to a device.
///
/// `Delete` (default): a drift on the device (node already absent) makes the send fail instead
/// of being masked. `Remove`: tolerates the absence.
///
/// ```
/// use nos_data::merge::{OperationKind, Deletion};
///
/// assert_eq!(Deletion::default(), Deletion::Delete);
/// assert_eq!(OperationKind::from(Deletion::Remove), OperationKind::Removal);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Deletion {
    /// `delete`.
    #[default]
    Delete,
    /// `remove`.
    Remove,
}

impl From<Deletion> for OperationKind {
    /// `Delete` gives `Erasure`, `Remove` gives `Removal`.
    fn from(s: Deletion) -> OperationKind {
        match s {
            Deletion::Delete => OperationKind::Erasure,
            Deletion::Remove => OperationKind::Removal,
        }
    }
}

/// Attributes `yang:insert` and `yang:key` / `yang:value` of a node.
///
/// `Position::First` is written `insert="first"`, `Last` `insert="last"`, `Before` `before`, `After`
/// `after` ; `Before` and `After` carry `yang:key` (list: `Predicate::Keys`) or `yang:value` (leaf-list
/// : `Predicate::DataValue`).
///
/// ```
/// use nos_data::tree::Position;
/// use nos_data::merge::Insertion;
///
/// let i = Insertion { position: Position::Last };
/// assert_eq!(i.position, Position::Last);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Insertion {
    /// Where to place the entry.
    pub position: Position,
}

/// A node of an edit (see the canonical form in the module documentation).
///
/// ```
/// use nos_data::path::{DataPath, Step};
/// use nos_data::merge::{OperationKind, NodeEdition};
/// use nos_data::value::DataValue;
///
/// let n = NodeEdition {
///     path: DataPath::root().join(Step::simple(Some("ex-reseau"), "reseau")),
///     value: None,
///     operation: Some(OperationKind::Replacement),
///     insertion: None,
///     children: Vec::new(),
/// };
/// assert!(n.children.is_empty());
/// let _ = DataValue::Empty;
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeEdition {
    /// Normalized absolute path of the node (E1).
    pub path: DataPath,
    /// Value of a leaf or of a leaf-list entry (E3).
    pub value: Option<DataValue>,
    /// Operation carried by this node (`nc:operation`); `None`: inherits from the nearest ancestor
    /// that carries one, otherwise from the default operation.
    pub operation: Option<OperationKind>,
    /// `yang:insert` and `yang:key` / `yang:value`, for an entry of a list or of a leaf-list
    /// `ordered-by user` only.
    pub insertion: Option<Insertion>,
    /// Children, in the order of the XML elements (it counts for lists `ordered-by user`).
    pub children: Vec<NodeEdition>,
}

/// Edit: the content of a `<config>`.
///
/// Two edits are equal if their `roots` are equal (the schema is not part of the
/// comparison).
///
/// ```no_run
/// use nos_data::merge::Edition;
/// # fn example(ctx: std::sync::Arc<nos_yang::context::YangContext>) {
/// let e = Edition::new_value(ctx);
/// assert!(e.is_empty());
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct Edition {
    /// Schema against which the edit was built.
    pub schema: Arc<YangContext>,
    /// Top-level nodes, in the order of the XML elements.
    pub roots: Vec<NodeEdition>,
}

impl PartialEq for Edition {
    /// Compares the `roots` fields.
    fn eq(&self, other: &Edition) -> bool {
        self.roots == other.roots
    }
}

impl Eq for Edition {}

impl Edition {
    /// Empty edit.
    ///
    /// ```no_run
    /// # fn example(ctx: std::sync::Arc<nos_yang::context::YangContext>) {
    /// let e = nos_data::merge::Edition::new_value(ctx);
    /// assert!(e.roots.is_empty());
    /// # }
    /// ```
    pub fn new_value(schema: Arc<YangContext>) -> Edition {
        Edition {
            schema,
            roots: Vec::new(),
        }
    }

    /// `true` if there is no root.
    ///
    /// ```no_run
    /// # fn example(e: &nos_data::merge::Edition) { assert_eq!(e.is_empty(), e.roots.is_empty()); }
    /// ```
    pub fn is_empty(&self) -> bool {
        self.roots.is_empty()
    }

    /// Fingerprint of the edit's schema.
    ///
    /// ```no_run
    /// # fn example(e: &nos_data::merge::Edition) { let _x = e.fingerprint_schema(); }
    /// ```
    pub fn fingerprint_schema(&self) -> SchemaFingerprint {
        self.schema.fingerprint()
    }

    /// Adds the node designated by `path` with the given operation, value and insertion.
    ///
    /// `path` is resolved (`DataPath::resolve`) then the missing intermediate nodes are
    /// created **without operation**; the ancestor nodes already present are reused. Each list node
    /// created receives its key leaves as first children (E2). The new node is added
    /// **last** among its parent's children (after the keys). If the node is a list
    /// entry, its keys are created too (the node is then canonical without any other call).
    ///
    /// Errors: path resolution; `DuplicatedItem` if a node already exists at
    /// this path; `InvalidValue` (value not conforming to the type); `IncompatibleKind`
    /// (value on a container or a list; `value: None` on a leaf with an
    /// operation other than `Erasure` / `Removal`; value different from the
    /// predicate for a leaf-list entry); `UnknownAttribute { attribute: "insert" }` if the node is not
    /// an entry of a list or leaf-list `ordered-by user`; `InvalidAttribute` for a position
    /// whose predicate does not suit. Atomic.
    ///
    /// ```no_run
    /// # fn example(e: &mut nos_data::merge::Edition) -> Result<(), nos_data::errors::DataError> {
    /// use nos_data::path::DataPath;
    /// use nos_data::merge::OperationKind;
    /// use nos_data::value::DataValue;
    /// let c = DataPath::parse("/ex-reseau:reseau/interface[name='eth0']/mtu")?;
    /// e.add(&c, Some(OperationKind::Replacement), Some(DataValue::Uint16(1500)), None)?;
    /// # Ok(()) }
    /// ```
    pub fn add(
        &mut self,
        path: &DataPath,
        operation: Option<OperationKind>,
        value: Option<DataValue>,
        insertion: Option<Insertion>,
    ) -> Result<(), DataError> {
        let step = resolve_from_context(path.steps(), &self.schema)?;
        let Some(last) = step.last() else {
            return Err(DataError::IncompatibleKind {
                path: DataPath::root(),
                reason: "the root is not a node".to_owned(),
            });
        };
        let normalized_path = DataPath::from_steps(step.iter().map(|p| p.step.clone()).collect());
        let node = last.node;

        match node.kind() {
            NodeKind::Container { .. } | NodeKind::List => {
                if value.is_some() {
                    return Err(DataError::IncompatibleKind {
                        path: normalized_path,
                        reason: "a container or a list carries no value".to_owned(),
                    });
                }
            }
            NodeKind::Leaf => match &value {
                None => {
                    if !matches!(
                        operation,
                        Some(OperationKind::Erasure | OperationKind::Removal)
                    ) {
                        return Err(DataError::IncompatibleKind {
                            path: normalized_path,
                            reason: "value required for a leaf".to_owned(),
                        });
                    }
                }
                Some(v) => {
                    v.conforms_to(node)
                        .map_err(|e| with_path(e, normalized_path.clone()))?;
                    verify_instance(&self.schema, v, &normalized_path)?;
                }
            },
            NodeKind::LeavesList => match &value {
                None => {
                    return Err(DataError::IncompatibleKind {
                        path: normalized_path,
                        reason: "value required for a leaf-list entry".to_owned(),
                    });
                }
                Some(v) => {
                    v.conforms_to(node)
                        .map_err(|e| with_path(e, normalized_path.clone()))?;
                    verify_instance(&self.schema, v, &normalized_path)?;
                    if last.keys.first() != Some(v) {
                        return Err(DataError::IncompatibleKind {
                            path: normalized_path,
                            reason: "the value differs from the entry predicate".to_owned(),
                        });
                    }
                }
            },
            _ => {
                return Err(DataError::IncompatibleKind {
                    path: normalized_path,
                    reason: "unsupported kind of node".to_owned(),
                });
            }
        }

        if let Some(ins) = &insertion {
            if !matches!(node.kind(), NodeKind::List | NodeKind::LeavesList)
                || !node.ordered_by_user()
            {
                return Err(DataError::UnknownAttribute {
                    path: normalized_path,
                    attribute: "insert".to_owned(),
                });
            }
            validate_position(node, &ins.position, &normalized_path, &last.keys)?;
        }

        if find_node_edition(&self.roots, &normalized_path).is_some() {
            return Err(DataError::DuplicatedItem {
                path: normalized_path,
            });
        }

        insert_into_roots(&mut self.roots, &step, operation, value, insertion);
        Ok(())
    }
}

/// Recursively searches for a node with the same path in an edit subtree.
fn find_node_edition<'a>(nodes: &'a [NodeEdition], path: &DataPath) -> Option<&'a NodeEdition> {
    for n in nodes {
        if n.path == *path {
            return Some(n);
        }
        if path.steps().starts_with(n.path.steps())
            && let Some(found) = find_node_edition(&n.children, path)
        {
            return Some(found);
        }
    }
    None
}

/// Inserts the missing steps into the roots of the edit.
fn insert_into_roots(
    roots: &mut Vec<NodeEdition>,
    step: &[ResolvedStep<'_>],
    operation: Option<OperationKind>,
    value: Option<DataValue>,
    insertion: Option<Insertion>,
) {
    let mut current_list = roots;
    let mut accumulated_steps = Vec::with_capacity(step.len());

    for (i, p) in step.iter().enumerate() {
        accumulated_steps.push(p.step.clone());
        let current_path = DataPath::from_steps(accumulated_steps.clone());
        let is_last = i + 1 == step.len();

        let pos = current_list.iter().position(|n| n.path == current_path);
        match pos {
            Some(idx) => {
                current_list = &mut current_list[idx].children;
            }
            None => {
                let op = if is_last { operation } else { None };
                let val = if is_last { value.clone() } else { None };
                let ins = if is_last { insertion.clone() } else { None };

                let mut children = Vec::new();
                if p.node.kind() == NodeKind::List {
                    for (cle_noeud, cle_valeur) in p.node.keys().into_iter().zip(&p.keys) {
                        let child_key = current_path
                            .join(Step::simple(Some(cle_noeud.module()), cle_noeud.name()));
                        children.push(NodeEdition {
                            path: child_key,
                            value: Some(cle_valeur.clone()),
                            operation: None,
                            insertion: None,
                            children: Vec::new(),
                        });
                    }
                }

                let new = NodeEdition {
                    path: current_path,
                    value: val,
                    operation: op,
                    insertion: ins,
                    children,
                };
                current_list.push(new);
                let last_idx = current_list.len() - 1;
                current_list = &mut current_list[last_idx].children;
            }
        }
    }
}

/// Validates a position for the attribute `insert` and extracts its reference keys.
fn keys_of_predicate(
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

/// Validates an insertion position for a list entry or leaf-list entry.
fn validate_position(
    node: NodeSchema<'_>,
    position: &Position,
    path: &DataPath,
    current_keys: &[DataValue],
) -> Result<(), DataError> {
    match position {
        Position::First | Position::Last => Ok(()),
        Position::Before(p) | Position::After(p) => {
            let ref_keys = keys_of_predicate(node, p, path)?;
            if ref_keys == current_keys {
                let attr = if node.kind() == NodeKind::List {
                    "key"
                } else {
                    "value"
                };
                return Err(DataError::InvalidAttribute {
                    path: path.clone(),
                    attribute: attr.to_owned(),
                    value: predicate_text(p),
                });
            }
            Ok(())
        }
    }
}

/// Checks that a `instance-identifier` value is in its normalized form.
fn verify_instance(
    schema: &YangContext,
    value: &DataValue,
    leaf_path: &DataPath,
) -> Result<(), DataError> {
    if let DataValue::InstanceIdentifier(c) = value {
        let (normalized, _) = c.resolve(schema).map_err(|e| DataError::InvalidValue {
            path: leaf_path.clone(),
            value: value.canonical_form(),
            reason: format!("invalid instance-identifier: {e}"),
            label_app: None,
        })?;
        if normalized != *c {
            return Err(DataError::InvalidValue {
                path: leaf_path.clone(),
                value: value.canonical_form(),
                reason: format!("non-normalized instance-identifier (expected form: {normalized})"),
                label_app: None,
            });
        }
    }
    Ok(())
}

// -------------------------------------------------------------------------------------------------
// Undo journal (I11), shared with `diff::apply`.
//
// Each write goes through `LoggedTree`, which records how to undo it **before** doing it:
//
// - content: the actual subtree of a removed or replaced node (default marks included), the
//   value and mark of a rewritten leaf, the highest node created (to remove), the nodes of the
//   other cases of a choice that a creation is going to erase (I3);
// - order: for each list `ordered-by user` whose order may change (move, removal of an entry,
//   entry of another case erased), the complete order of the entries is recorded
//   **only once**, at first contact. On failure, the content is restored first (in
//   reverse order), then each recorded list is put back in its original order.
//
// Cost without failure: O(depth × log width) per write, plus O(width) once per
// user list touched and once per parent whose choice changes active case. Cost of
// the undo: O(size of the journal + width of the recorded lists).
// -------------------------------------------------------------------------------------------------

/// A write to undo.
enum OperationInverse {
    /// Delete the (topmost) node that was created.
    Delete(DataPath),
    /// Rewrite the explicit value of a leaf.
    RestoreLeaf { path: DataPath, value: DataValue },
    /// Restore the node's "default" mark (and its value): delete then `define_default`.
    RestoreDefault { path: DataPath, value: DataValue },
    /// Re-graft the subtree as it was (marks included).
    RestoreSubtree { path: DataPath, sub_tree: Subtree },
}

/// Original order of list `ordered-by user`.
struct ListOrder {
    parent: DataPath,
    module: String,
    name: String,
    entries: Vec<Predicate>,
}

/// Reports (in test profile) a cancellation that could not be done; the cancellation cannot
/// return an error (the error returned to the caller is the one that caused the abort).
fn verify_cancel<T: std::fmt::Debug>(r: Result<T, DataError>) {
    debug_assert!(r.is_ok(), "cancellation impossible : {r:?}");
}

impl OperationInverse {
    fn cancel(self, tree: &mut DataTree) {
        match self {
            OperationInverse::Delete(cur_path) => verify_cancel(tree.delete(&cur_path)),
            OperationInverse::RestoreLeaf { path, value } => {
                verify_cancel(tree.define_leaf(&path, value));
            }
            OperationInverse::RestoreDefault { path, value } => {
                verify_cancel(tree.delete(&path));
                verify_cancel(tree.define_default(&path, value));
            }
            OperationInverse::RestoreSubtree { path, sub_tree } => {
                verify_cancel(tree.graft(&path, sub_tree));
            }
        }
    }
}

/// Children of node `parent` (the tree root included: its children are the top-level nodes). Empty if
/// `parent` does not exist.
pub(crate) fn children_of<'a>(tree: &'a DataTree, parent: &DataPath) -> Vec<NodeView<'a>> {
    if parent.is_root() {
        tree.roots()
    } else {
        tree.obtain(parent)
            .map(|v| v.children())
            .unwrap_or_default()
    }
}

/// The first prefix of `path` that does not exist (the topmost node that a write will create).
fn first_nonexistent(tree: &DataTree, path: &DataPath) -> DataPath {
    let steps = path.steps();
    for i in 1..=steps.len() {
        let sub_path = DataPath::from_steps(steps[..i].to_vec());
        if tree.obtain(&sub_path).is_none() {
            return sub_path;
        }
    }
    path.clone()
}

/// The `(choice, case)` that contain `node`, from nearest to farthest (nested choices).
pub(crate) fn chain_of_cases(node: NodeSchema<'_>) -> Vec<(u32, u32)> {
    let mut chain = Vec::new();
    let mut current = node;
    while let Some(parent) = current.parent() {
        if parent.kind() != NodeKind::Case {
            break;
        }
        let Some(choice) = parent.parent() else {
            break;
        };
        chain.push((choice.id().rank(), parent.id().rank()));
        current = choice;
    }
    chain
}

/// `true` if two sibling nodes cannot coexist: one same choice, two different cases.
pub(crate) fn case_incompatible(a: &[(u32, u32)], b: &[(u32, u32)]) -> bool {
    a.iter()
        .any(|(choice, case)| b.iter().any(|(c2, k2)| c2 == choice && k2 != case))
}

/// Tree in which every write is logged (see the section header).
pub(crate) struct LoggedTree<'a> {
    tree: &'a mut DataTree,
    log: Vec<OperationInverse>,
    orders: Vec<ListOrder>,
    read_lists: HashSet<(DataPath, String, String)>,
    /// For a parent: the case chain of the last node created under it in a choice. As long as the
    /// subsequent creations under this parent have the same chain, no node of another case can have
    /// reappeared there (it would have had to be created, which would have changed the recorded chain).
    case_active: HashMap<DataPath, Vec<(u32, u32)>>,
}

impl<'a> LoggedTree<'a> {
    pub(crate) fn new(tree: &'a mut DataTree) -> Self {
        LoggedTree {
            tree,
            log: Vec::new(),
            orders: Vec::new(),
            read_lists: HashSet::new(),
            case_active: HashMap::new(),
        }
    }

    pub(crate) fn obtain(&self, path: &DataPath) -> Option<NodeView<'_>> {
        self.tree.obtain(path)
    }

    /// Records (once) the order of list `ordered-by user` of which `view` is an entry.
    fn read_list(&mut self, path: &DataPath) {
        let Some(view) = self.tree.obtain(path) else {
            return;
        };
        let schema = view.schema();
        if !matches!(schema.kind(), NodeKind::List | NodeKind::LeavesList)
            || !schema.ordered_by_user()
        {
            return;
        }
        let parent = path.parent().unwrap_or_else(DataPath::root);
        let key = (parent, schema.module().to_owned(), schema.name().to_owned());
        if self.read_lists.contains(&key) {
            return;
        }
        let entries = children_of(self.tree, &key.0)
            .into_iter()
            .filter(|e| e.schema() == schema)
            .map(|e| e.step().predicate)
            .collect();
        self.orders.push(ListOrder {
            parent: key.0.clone(),
            module: key.1.clone(),
            name: key.2.clone(),
            entries,
        });
        self.read_lists.insert(key);
    }

    /// Notes what is needed to undo the "default" mark of the existing node `path`, if it is set
    /// (any write on this node removes it).
    fn note_brand(&mut self, path: &DataPath) {
        if let Some(view) = self.tree.obtain(path)
            && view.is_default()
            && let Some(value) = view.value()
        {
            let value = value.clone();
            self.log.push(OperationInverse::RestoreDefault {
                path: path.clone(),
                value,
            });
        }
    }

    /// Before a write that creates `path` (absent): returns the topmost node that will be created and
    /// saves the nodes of the other cases that will be erased (I3).
    fn prepare_creation(&mut self, path: &DataPath) -> (DataPath, Vec<OperationInverse>) {
        let nonexistent = first_nonexistent(self.tree, path);
        let mut saved_entries = Vec::new();
        let Ok((_, schema_node)) = nonexistent.resolve(self.tree.schema()) else {
            return (nonexistent, saved_entries);
        };
        let chain = chain_of_cases(schema_node);
        if chain.is_empty() {
            return (nonexistent, saved_entries);
        }
        let parent = nonexistent.parent().unwrap_or_else(DataPath::root);
        if self.case_active.get(&parent) == Some(&chain) {
            return (nonexistent, saved_entries);
        }
        let mut to_read = Vec::new();
        for child in children_of(self.tree, &parent) {
            if case_incompatible(&chain, &chain_of_cases(child.schema())) {
                let child_path = child.path();
                if let Some(sub_tree) = self.tree.sub_tree(&child_path) {
                    to_read.push(child_path.clone());
                    saved_entries.push(OperationInverse::RestoreSubtree {
                        path: child_path,
                        sub_tree,
                    });
                }
            }
        }
        for c in &to_read {
            self.read_list(c);
        }
        self.case_active.insert(parent, chain);
        (nonexistent, saved_entries)
    }

    /// After a successful creation: notes the saved nodes, then the
    /// deletion of the created node (in the undo, in reverse order: the
    /// created node disappears first, then the other cases come back).
    fn note_creation(&mut self, nonexistent: DataPath, saved_entries: Vec<OperationInverse>) {
        self.log.extend(saved_entries);
        self.log.push(OperationInverse::Delete(nonexistent));
    }

    pub(crate) fn define_leaf(
        &mut self,
        path: &DataPath,
        value: DataValue,
    ) -> Result<(), DataError> {
        if let Some(view) = self.tree.obtain(path) {
            let former = view.value().cloned();
            let marked = view.is_default();
            self.tree.define_leaf(path, value)?;
            match former {
                Some(value) if marked => self.log.push(OperationInverse::RestoreDefault {
                    path: path.clone(),
                    value,
                }),
                Some(value) => self.log.push(OperationInverse::RestoreLeaf {
                    path: path.clone(),
                    value,
                }),
                None => {}
            }
        } else {
            let (nonexistent, saved_entries) = self.prepare_creation(path);
            self.tree.define_leaf(path, value)?;
            self.note_creation(nonexistent, saved_entries);
        }
        Ok(())
    }

    pub(crate) fn create(&mut self, path: &DataPath) -> Result<bool, DataError> {
        if self.tree.obtain(path).is_some() {
            let prior = self.log.len();
            self.note_brand(path);
            let r = self.tree.create(path);
            if r.is_err() {
                self.log.truncate(prior);
            }
            return r;
        }
        let (nonexistent, saved_entries) = self.prepare_creation(path);
        let created = self.tree.create(path)?;
        if created {
            self.note_creation(nonexistent, saved_entries);
        }
        Ok(created)
    }

    pub(crate) fn delete(&mut self, path: &DataPath) -> Result<bool, DataError> {
        let Some(sub_tree) = self.tree.sub_tree(path) else {
            return self.tree.delete(path);
        };
        self.read_list(path);
        let deleted = self.tree.delete(path)?;
        if deleted {
            self.log.push(OperationInverse::RestoreSubtree {
                path: path.clone(),
                sub_tree,
            });
        }
        Ok(deleted)
    }

    pub(crate) fn place(&mut self, path: &DataPath, position: Position) -> Result<(), DataError> {
        if self.tree.obtain(path).is_some() {
            self.read_list(path);
            let prior = self.log.len();
            self.note_brand(path);
            let r = self.tree.place(path, position);
            if r.is_err() {
                self.log.truncate(prior);
            }
            return r;
        }
        let (nonexistent, saved_entries) = self.prepare_creation(path);
        self.tree.place(path, position)?;
        self.note_creation(nonexistent, saved_entries);
        Ok(())
    }

    pub(crate) fn graft(&mut self, path: &DataPath, sub_tree: Subtree) -> Result<(), DataError> {
        if let Some(old) = self.tree.sub_tree(path) {
            self.tree.graft(path, sub_tree)?;
            self.log.push(OperationInverse::RestoreSubtree {
                path: path.clone(),
                sub_tree: old,
            });
            return Ok(());
        }
        let (nonexistent, saved_entries) = self.prepare_creation(path);
        self.tree.graft(path, sub_tree)?;
        self.note_creation(nonexistent, saved_entries);
        Ok(())
    }

    /// Undoes all writes: content in reverse order, then the recorded list orders.
    pub(crate) fn abandon(self) {
        for op in self.log.into_iter().rev() {
            op.cancel(self.tree);
        }
        for order in &self.orders {
            restore_order(self.tree, order);
        }
    }

    pub(crate) fn validate(self) {}
}

/// Puts the entries of list `ordered-by user` back in the recorded order. No effect if the order is
/// already correct; otherwise each entry is placed, from last to first, just before
/// the one that follows it (O(width)).
fn restore_order(tree: &mut DataTree, order: &ListOrder) {
    let current_items: Vec<Predicate> = children_of(tree, &order.parent)
        .into_iter()
        .filter(|e| e.name() == order.name && e.module() == order.module)
        .map(|e| e.step().predicate)
        .collect();
    if current_items == order.entries {
        return;
    }
    let present_entries: HashSet<&Predicate> = current_items.iter().collect();
    let mut following: Option<&Predicate> = None;
    for p in order.entries.iter().rev() {
        if !present_entries.contains(p) {
            continue;
        }
        let path = order.parent.join(Step::new_value(
            Some(order.module.as_str()),
            &order.name,
            p.clone(),
        ));
        let position = match following {
            Some(s) => Position::Before(s.clone()),
            None => Position::Last,
        };
        verify_cancel(tree.place(&path, position));
        following = Some(p);
    }
}

/// Recursively applies a node of the edit to the tree.
fn apply_node_edition(
    tree: &mut LoggedTree<'_>,
    schema: &Arc<YangContext>,
    node: &NodeEdition,
    op_parent: Option<OperationKind>,
    default_value: DefaultOperation,
) -> Result<(), DataError> {
    let (norm, schema_node) = node.path.resolve(schema)?;
    if norm != node.path {
        return Err(DataError::UnknownPath {
            path: node.path.clone(),
        });
    }

    let mut seen_items = HashSet::new();
    for child in &node.children {
        if !seen_items.insert(&child.path) {
            return Err(DataError::DuplicatedItem {
                path: child.path.clone(),
            });
        }
        if child.path.parent().as_ref() != Some(&node.path) {
            return Err(DataError::IncompatibleKind {
                path: child.path.clone(),
                reason: "the child path does not extend the parent path".to_owned(),
            });
        }
    }

    if schema_node.kind() == NodeKind::List {
        let keys = schema_node.keys();
        if node.children.len() < keys.len() {
            return Err(DataError::MissingKeys {
                path: node.path.clone(),
                keys: keys.iter().map(|k| k.name().to_owned()).collect(),
            });
        }
        for (i, key) in keys.iter().enumerate() {
            let child = &node.children[i];
            let expected = node.path.join(Step::simple(Some(key.module()), key.name()));
            if child.path != expected {
                return Err(DataError::IncompatibleKind {
                    path: child.path.clone(),
                    reason: "invalid key path".to_owned(),
                });
            }
            if child.operation.is_some() || child.insertion.is_some() {
                return Err(DataError::IncompatibleKind {
                    path: child.path.clone(),
                    reason: "a key cannot carry an operation or an insertion".to_owned(),
                });
            }
            let Some(ref val) = child.value else {
                return Err(DataError::IncompatibleKind {
                    path: child.path.clone(),
                    reason: "key value required".to_owned(),
                });
            };
            let latest = node
                .path
                .last_step()
                .ok_or_else(|| DataError::IncompatibleKind {
                    path: node.path.clone(),
                    reason: "entry without step".to_owned(),
                })?;
            match &latest.predicate {
                Predicate::Keys(pairs) => {
                    let val_predicate = pairs.iter().find(|(k, _)| k == key.name()).map(|(_, v)| v);
                    if val_predicate != Some(&val.canonical_form()) {
                        return Err(DataError::InvalidPredicate {
                            path: child.path.clone(),
                            reason: "the key value differs from the predicate".to_owned(),
                        });
                    }
                }
                _ => {
                    return Err(DataError::InvalidPredicate {
                        path: node.path.clone(),
                        reason: "invalid list predicate".to_owned(),
                    });
                }
            }
        }
    }

    match schema_node.kind() {
        NodeKind::Container { .. } | NodeKind::List => {
            if node.value.is_some() {
                return Err(DataError::IncompatibleKind {
                    path: node.path.clone(),
                    reason: "value forbidden on a container or list".to_owned(),
                });
            }
        }
        NodeKind::Leaf => match &node.value {
            None => {
                let erasure_direct = matches!(
                    node.operation,
                    Some(OperationKind::Erasure | OperationKind::Removal)
                );
                if !erasure_direct {
                    return Err(DataError::IncompatibleKind {
                        path: node.path.clone(),
                        reason: "value required for a leaf".to_owned(),
                    });
                }
            }
            Some(v) => {
                v.conforms_to(schema_node)
                    .map_err(|e| with_path(e, node.path.clone()))?;
                verify_instance(schema, v, &node.path)?;
            }
        },
        NodeKind::LeavesList => {
            let Some(ref v) = node.value else {
                return Err(DataError::IncompatibleKind {
                    path: node.path.clone(),
                    reason: "value required for a leaf-list entry".to_owned(),
                });
            };
            v.conforms_to(schema_node)
                .map_err(|e| with_path(e, node.path.clone()))?;
            verify_instance(schema, v, &node.path)?;
            let latest = node
                .path
                .last_step()
                .ok_or_else(|| DataError::IncompatibleKind {
                    path: node.path.clone(),
                    reason: "entry without step".to_owned(),
                })?;
            match &latest.predicate {
                Predicate::DataValue(s) => {
                    if *s != v.canonical_form() {
                        return Err(DataError::InvalidPredicate {
                            path: node.path.clone(),
                            reason: "the value differs from the predicate".to_owned(),
                        });
                    }
                }
                _ => {
                    return Err(DataError::InvalidPredicate {
                        path: node.path.clone(),
                        reason: "invalid leaf-list predicate".to_owned(),
                    });
                }
            }
        }
        _ => {}
    }

    if let Some(ref ins) = node.insertion {
        if !matches!(schema_node.kind(), NodeKind::List | NodeKind::LeavesList)
            || !schema_node.ordered_by_user()
        {
            return Err(DataError::UnknownAttribute {
                path: node.path.clone(),
                attribute: "insert".to_owned(),
            });
        }
        let step_result = resolve_from_context(node.path.steps(), schema)?;
        let current_keys = step_result.last().map(|p| p.keys.as_slice()).unwrap_or(&[]);
        validate_position(schema_node, &ins.position, &node.path, current_keys)?;
    }

    let op_effective = match node.operation {
        Some(op) => Some(op),
        None => match op_parent {
            Some(op) => Some(op),
            None => match default_value {
                DefaultOperation::Merge => Some(OperationKind::Merge),
                DefaultOperation::Replacement => Some(OperationKind::Replacement),
                DefaultOperation::NoneEntry => None,
            },
        },
    };

    let existing = tree.obtain(&node.path);
    let is_present = match existing {
        Some(view) => {
            if view.is_default() {
                false
            } else if matches!(schema_node.kind(), NodeKind::Container { presence: false }) {
                has_explicit_descendant(view)
            } else {
                true
            }
        }
        None => false,
    };

    match op_effective {
        None => {
            if !is_present {
                return Err(DataError::MissingData {
                    path: node.path.clone(),
                });
            }
            let keys_count = if schema_node.kind() == NodeKind::List {
                schema_node.keys().len()
            } else {
                0
            };
            for child in &node.children[keys_count..] {
                apply_node_edition(tree, schema, child, None, default_value)?;
            }
        }
        Some(OperationKind::Erasure) => {
            if !is_present {
                return Err(DataError::MissingData {
                    path: node.path.clone(),
                });
            }
            if schema_node.kind() == NodeKind::Leaf
                && let Some(ref expected_value) = node.value
            {
                let val_current = existing.and_then(|v| v.value());
                if val_current != Some(expected_value) {
                    return Err(DataError::MissingData {
                        path: node.path.clone(),
                    });
                }
            }
            tree.delete(&node.path)?;
        }
        Some(OperationKind::Removal) => {
            if is_present {
                let mut delete = true;
                if schema_node.kind() == NodeKind::Leaf
                    && let Some(ref expected_value) = node.value
                {
                    let val_current = existing.and_then(|v| v.value());
                    if val_current != Some(expected_value) {
                        delete = false;
                    }
                }
                if delete {
                    tree.delete(&node.path)?;
                }
            }
        }
        Some(OperationKind::Creation) => {
            if is_present {
                return Err(DataError::ExistingData {
                    path: node.path.clone(),
                });
            }

            match schema_node.kind() {
                NodeKind::Leaf => {
                    let val = node
                        .value
                        .clone()
                        .ok_or_else(|| DataError::IncompatibleKind {
                            path: node.path.clone(),
                            reason: "missing value for leaf".to_owned(),
                        })?;
                    tree.define_leaf(&node.path, val)?;
                }
                NodeKind::Container { presence: true } => {
                    tree.create(&node.path)?;
                }
                NodeKind::Container { presence: false } => {}
                NodeKind::List => {
                    if schema_node.ordered_by_user() {
                        let pos = node
                            .insertion
                            .as_ref()
                            .map(|i| i.position.clone())
                            .unwrap_or(Position::Last);
                        tree.place(&node.path, pos)?;
                    } else {
                        tree.create(&node.path)?;
                    }
                }
                NodeKind::LeavesList => {
                    if schema_node.ordered_by_user() {
                        let pos = node
                            .insertion
                            .as_ref()
                            .map(|i| i.position.clone())
                            .unwrap_or(Position::Last);
                        tree.place(&node.path, pos)?;
                    } else {
                        tree.create(&node.path)?;
                    }
                }
                _ => {}
            }
            let keys_count = if schema_node.kind() == NodeKind::List {
                schema_node.keys().len()
            } else {
                0
            };
            for child in &node.children[keys_count..] {
                apply_node_edition(
                    tree,
                    schema,
                    child,
                    Some(OperationKind::Creation),
                    default_value,
                )?;
            }
        }
        Some(OperationKind::Replacement) => {
            if !is_present {
                match schema_node.kind() {
                    NodeKind::Leaf => {
                        let val =
                            node.value
                                .clone()
                                .ok_or_else(|| DataError::IncompatibleKind {
                                    path: node.path.clone(),
                                    reason: "missing value for leaf".to_owned(),
                                })?;
                        tree.define_leaf(&node.path, val)?;
                    }
                    NodeKind::Container { presence: true } => {
                        tree.create(&node.path)?;
                    }
                    NodeKind::Container { presence: false } => {
                        if existing.is_some() {
                            tree.delete(&node.path)?;
                        }
                    }
                    NodeKind::List => {
                        if schema_node.ordered_by_user() {
                            let pos = node
                                .insertion
                                .as_ref()
                                .map(|i| i.position.clone())
                                .unwrap_or(Position::Last);
                            tree.place(&node.path, pos)?;
                        } else {
                            tree.create(&node.path)?;
                        }
                    }
                    NodeKind::LeavesList => {
                        if schema_node.ordered_by_user() {
                            let pos = node
                                .insertion
                                .as_ref()
                                .map(|i| i.position.clone())
                                .unwrap_or(Position::Last);
                            tree.place(&node.path, pos)?;
                        } else {
                            tree.create(&node.path)?;
                        }
                    }
                    _ => {}
                }
                let keys_count = if schema_node.kind() == NodeKind::List {
                    schema_node.keys().len()
                } else {
                    0
                };
                for child in &node.children[keys_count..] {
                    apply_node_edition(
                        tree,
                        schema,
                        child,
                        Some(OperationKind::Creation),
                        default_value,
                    )?;
                }
            } else {
                match schema_node.kind() {
                    NodeKind::Leaf => {
                        let val =
                            node.value
                                .clone()
                                .ok_or_else(|| DataError::IncompatibleKind {
                                    path: node.path.clone(),
                                    reason: "missing value for leaf".to_owned(),
                                })?;
                        tree.define_leaf(&node.path, val)?;
                    }
                    NodeKind::List => {
                        if schema_node.ordered_by_user()
                            && let Some(ref ins) = node.insertion
                        {
                            tree.place(&node.path, ins.position.clone())?;
                        }
                        if let Some(view) = tree.obtain(&node.path) {
                            let not_keys: Vec<DataPath> = view
                                .children()
                                .into_iter()
                                .filter(|e| !e.schema().is_key())
                                .map(|e| e.path())
                                .collect();
                            for cur_path in not_keys {
                                tree.delete(&cur_path)?;
                            }
                        }
                        let keys_count = schema_node.keys().len();
                        for child in &node.children[keys_count..] {
                            apply_node_edition(
                                tree,
                                schema,
                                child,
                                Some(OperationKind::Creation),
                                default_value,
                            )?;
                        }
                    }
                    NodeKind::Container { presence } => {
                        if let Some(view) = tree.obtain(&node.path) {
                            let children: Vec<DataPath> =
                                view.children().into_iter().map(|e| e.path()).collect();
                            for cur_path in children {
                                tree.delete(&cur_path)?;
                            }
                        }
                        if presence {
                            tree.create(&node.path)?;
                        }
                        for child in &node.children {
                            apply_node_edition(
                                tree,
                                schema,
                                child,
                                Some(OperationKind::Creation),
                                default_value,
                            )?;
                        }
                    }
                    NodeKind::LeavesList if schema_node.ordered_by_user() => {
                        if let Some(ref ins) = node.insertion {
                            tree.place(&node.path, ins.position.clone())?;
                        }
                    }
                    _ => {}
                }
            }
        }
        Some(OperationKind::Merge) => match schema_node.kind() {
            NodeKind::Leaf => {
                let val = node
                    .value
                    .clone()
                    .ok_or_else(|| DataError::IncompatibleKind {
                        path: node.path.clone(),
                        reason: "missing value for leaf".to_owned(),
                    })?;
                tree.define_leaf(&node.path, val)?;
            }
            NodeKind::Container { presence } => {
                if presence && !is_present {
                    tree.create(&node.path)?;
                }
                for child in &node.children {
                    apply_node_edition(
                        tree,
                        schema,
                        child,
                        Some(OperationKind::Merge),
                        default_value,
                    )?;
                }
            }
            NodeKind::List => {
                if !is_present {
                    if schema_node.ordered_by_user() {
                        let pos = node
                            .insertion
                            .as_ref()
                            .map(|i| i.position.clone())
                            .unwrap_or(Position::Last);
                        tree.place(&node.path, pos)?;
                    } else {
                        tree.create(&node.path)?;
                    }
                } else if schema_node.ordered_by_user()
                    && let Some(ref ins) = node.insertion
                {
                    tree.place(&node.path, ins.position.clone())?;
                }
                let keys_count = schema_node.keys().len();
                for child in &node.children[keys_count..] {
                    apply_node_edition(
                        tree,
                        schema,
                        child,
                        Some(OperationKind::Merge),
                        default_value,
                    )?;
                }
            }
            NodeKind::LeavesList => {
                if !is_present {
                    if schema_node.ordered_by_user() {
                        let pos = node
                            .insertion
                            .as_ref()
                            .map(|i| i.position.clone())
                            .unwrap_or(Position::Last);
                        tree.place(&node.path, pos)?;
                    } else {
                        tree.create(&node.path)?;
                    }
                } else if schema_node.ordered_by_user()
                    && let Some(ref ins) = node.insertion
                {
                    tree.place(&node.path, ins.position.clone())?;
                }
            }
            _ => {}
        },
    }
    Ok(())
}

/// Applies an edit to `tree` according to `<edit-config>` (RFC 6241 §7.2, RFC 7950 §7.5.8 to §7.9.5 and
/// §8.3.2, **explicit** basic mode of RFC 6243 §2.3).
///
/// # Rules
///
/// **Effective operation** of a node: its own `operation`, otherwise that of the nearest ancestor that
/// carries one, otherwise `default_value`. Nodes are processed depth-first, in edit order (roots, then children);
/// the entries of a list `ordered-by user` are therefore processed one by one in that order. The key leaves of an
/// entry are never processed alone. The children of a node whose effective operation is `delete` or `remove`
/// are not examined.
///
/// | Operation | Node absent | Node present |
/// |---|---|---|
/// | `merge` | created (leaf: written value) | leaf: value replaced; container, entry: children merged |
/// | `replace` | created | the subtree is deleted, then recreated with the content of the edit (see below for user lists and containers without `presence`) |
/// | `create` | created | `ExistingData` |
/// | `delete` | `MissingData` | deleted (with its subtree) |
/// | `remove` | nothing | deleted |
/// | `none` (default only) | `MissingData` | nothing is changed; descend into the children |
///
/// - **Node marked `is_default`**: treated as **absent** (RFC
///   6243 §2.3.3): `create` succeeds, `delete` gives `MissingData`, `merge` /
///   `replace` write an explicit value (the mark disappears).
/// - **Leaf with `value: Some(x)` and operation `delete` / `remove`** (the strictest RFC 6241
///   behavior): the targeted data is "the leaf with value `x`". If the
///   leaf exists with another value: `delete` gives `MissingData`, `remove` does nothing
///   (the leaf is kept, no error). With `value: None` or an equal value: normal
///   deletion. A leaf-list entry is always identified by its value.
/// - **Container without `presence`**: exists if and only if it has children (I4). `create`: if the
///   container has children, `ExistingData`, otherwise created (it then exists only if the edit
///   gives it children). `delete`: if the container has no children, `MissingData`, otherwise
///   deleted with its content. `remove`: deleted if it has children, otherwise nothing. `merge`: merge
///   of the children. `replace`: the current content is deleted, then the content of the edit is written
///   (if the edit has no children, the container disappears). A container without `presence` that stays
///   empty is never created. **To be checked on the bench with the SR OS**: many devices see these
///   containers as always present (`create` in `data-exists`, `delete` without error); the difference does not
///   concern the tree of `nos-data`, which follows I4.
/// - **Inheritance to children**: without its own operation, a child inherits the effective operation of
///   its parent, including `replace` (a child of a `replace` therefore acts as `replace` on an already emptied
///   parent, which amounts to creating) and `create` (a child of an already done `create` cannot
///   exist: same result as a creation).
/// - **Default `none` operation**: a node with no explicit effective operation must exist
///   (otherwise `MissingData`); a leaf with a value is not modified.
/// - **Choice** (RFC 7950 §7.9.5, I3): creating or writing a node of one case deletes the nodes of the
///   other cases of the same choice. No error is produced for this implicit deletion.
/// - **`ordered-by user` lists** (RFC 7950 §7.7.9, §7.8.6): with `merge` / `replace`, a
///   missing entry is created at the requested position; a present entry
///   is moved if an insertion is given, otherwise it stays in place;
///   with `create` and no insertion, the entry is added last. **`replace` of an
///   existing entry without insertion: it keeps its place** (its content
///   is replaced); with insertion, it is replaced then moved. Insertion
///   on a list or leaf-list `ordered-by system`: `UnknownAttribute { attribute: "insert" }`. Missing reference entry: `InstanceMissing`
///   (labels `bad-attribute` / `missing-instance`). Reference predicate that does not match:
///   `InvalidAttribute`. Reference to the entry itself: `InvalidAttribute`.
/// - **`replace` of a whole list** does not exist in the model (an edit only designates entries); to replace
///   a whole list, the caller sends `replace` on the parent.
/// - Values are checked (`DataValue::conforms_to`): `InvalidValue`.
///
/// # Edit validation
///
/// Before any change: `SchemaDifferent` if the fingerprints differ; non-canonical edit
/// (see the module documentation): `IncompatibleKind` (value on a container, leaf without a
/// value for `merge` / `replace` / `create`, inconsistent child path), `InvalidPredicate` (key
/// of the edit different from the predicate), `DuplicatedItem` (two children with the same path);
/// `UnknownPath` for a path outside the schema; `NodeNotConfig` is **not** checked here.
///
/// # Errors and atomicity
///
/// The first error encountered (depth-first, in edit order) is returned, and
/// `tree` is strictly unchanged (I11). Complexity: O(edit size × depth × log
/// width); no full copy of the tree.
///
/// ```no_run
/// use nos_data::merge::{apply_edition, DefaultOperation};
/// # fn example(a: &mut nos_data::tree::DataTree, e: &nos_data::merge::Edition) -> Result<(), nos_data::errors::DataError> {
/// apply_edition(a, e, DefaultOperation::Merge)?;
/// # Ok(()) }
/// ```
pub fn apply_edition(
    tree: &mut DataTree,
    edition: &Edition,
    default_value: DefaultOperation,
) -> Result<(), DataError> {
    if tree.fingerprint_schema() != edition.fingerprint_schema() {
        return Err(DataError::SchemaDifferent {
            expected: tree.fingerprint_schema(),
            found: edition.fingerprint_schema(),
        });
    }
    if edition.is_empty() {
        return Ok(());
    }

    let schema = tree.schema().clone();
    let mut logged = LoggedTree::new(tree);
    let mut seen_roots = HashSet::new();

    for root in &edition.roots {
        if !seen_roots.insert(&root.path) {
            logged.abandon();
            return Err(DataError::DuplicatedItem {
                path: root.path.clone(),
            });
        }
        if let Err(e) = apply_node_edition(&mut logged, &schema, root, None, default_value) {
            logged.abandon();
            return Err(e);
        }
    }

    logged.validate();
    Ok(())
}

fn has_explicit_descendant(view: NodeView<'_>) -> bool {
    view.children().into_iter().any(|child| {
        if child.is_default() {
            false
        } else if matches!(
            child.schema().kind(),
            NodeKind::Container { presence: false }
        ) {
            has_explicit_descendant(child)
        } else {
            true
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_yang::context::{ContextBuilder, FormatSource};

    const YANG_TEST: &str = r#"
module t-heritage {
  yang-version 1.1; namespace "urn:test:heritage"; prefix th;
  container c1 {
    container c2 {
      container c3 {
        leaf feuille { type string; }
      }
    }
  }
  container racine {
    leaf f1 { type string; }
    leaf f2 { type uint32; }
    list regle {
      key seq;
      ordered-by user;
      leaf seq { type uint32; }
      leaf val { type string; }
    }
    choice test-choix {
      case cas-a {
        leaf a { type string; }
      }
      case cas-b {
        leaf b { type string; }
      }
    }
  }
}
"#;

    fn ctx_test() -> Arc<YangContext> {
        let c = ContextBuilder::new()
            .add_module_text(YANG_TEST, FormatSource::Yang)
            .expect("yang valid")
            .compile()
            .expect("compile");
        Arc::new(c)
    }

    #[test]
    fn inheritance_three_levels() {
        // exigence: BRIEF-TEST-3
        let c = ctx_test();
        let mut tree = DataTree::new(Arc::clone(&c));
        let child_f = DataPath::parse("/t-heritage:c1/c2/c3/feuille").expect("path");
        tree.define_text(&child_f, "initial")
            .expect("define initial");
        assert_eq!(tree.size(), 4);

        let mut ed = Edition::new_value(Arc::clone(&c));
        ed.add(
            &DataPath::parse("/t-heritage:c1").expect("c1"),
            Some(OperationKind::Replacement),
            None,
            None,
        )
        .expect("add c1");
        ed.add(
            &child_f,
            None,
            Some(DataValue::Chain("new".to_owned())),
            None,
        )
        .expect("add leaf");

        apply_edition(&mut tree, &ed, DefaultOperation::Merge).expect("apply");
        let view_f = tree.obtain(&child_f).expect("leaf present");
        assert_eq!(view_f.value(), Some(&DataValue::Chain("new".to_owned())));
        assert_eq!(tree.size(), 4);
    }

    #[test]
    fn test_kinds_and_xml_operations() {
        // exigence: BRIEF-TEST-3
        assert_eq!(OperationKind::Merge.xml_name(), "merge");
        assert_eq!(OperationKind::Replacement.xml_name(), "replace");
        assert_eq!(OperationKind::Creation.xml_name(), "create");
        assert_eq!(OperationKind::Erasure.xml_name(), "delete");
        assert_eq!(OperationKind::Removal.xml_name(), "remove");

        assert_eq!(OperationKind::from_xml("merge"), Some(OperationKind::Merge));
        assert_eq!(
            OperationKind::from_xml("replace"),
            Some(OperationKind::Replacement)
        );
        assert_eq!(
            OperationKind::from_xml("create"),
            Some(OperationKind::Creation)
        );
        assert_eq!(
            OperationKind::from_xml("delete"),
            Some(OperationKind::Erasure)
        );
        assert_eq!(
            OperationKind::from_xml("remove"),
            Some(OperationKind::Removal)
        );
        assert_eq!(OperationKind::from_xml("inconnu"), None);

        assert_eq!(DefaultOperation::Merge.xml_name(), "merge");
        assert_eq!(DefaultOperation::Replacement.xml_name(), "replace");
        assert_eq!(DefaultOperation::NoneEntry.xml_name(), "none");
    }

    #[test]
    fn test_edit_base_methods() {
        // exigence: BRIEF-TEST-3
        let c = ctx_test();
        let mut ed = Edition::new_value(Arc::clone(&c));
        assert!(ed.is_empty());
        assert_eq!(ed.fingerprint_schema(), c.fingerprint());
        assert!(ed.roots.is_empty());

        let cur_path = DataPath::parse("/t-heritage:racine/f1").expect("path");
        ed.add(
            &cur_path,
            Some(OperationKind::Creation),
            Some(DataValue::Chain("v".to_owned())),
            None,
        )
        .expect("add");
        assert!(!ed.is_empty());
        assert_eq!(ed.roots.len(), 1);
    }

    #[test]
    fn test_edit_validation_errors() {
        // exigence: BRIEF-TEST-3
        let c = ctx_test();
        let mut ed = Edition::new_value(Arc::clone(&c));
        let child_f1 = DataPath::parse("/t-heritage:racine/f1").expect("path");
        ed.add(
            &child_f1,
            Some(OperationKind::Creation),
            Some(DataValue::Chain("v".to_owned())),
            None,
        )
        .expect("add");

        // Duplicate element
        let err = ed.add(
            &child_f1,
            Some(OperationKind::Creation),
            Some(DataValue::Chain("v2".to_owned())),
            None,
        );
        assert!(matches!(err, Err(DataError::DuplicatedItem { .. })));

        // Position on a non-list leaf
        let child_f2 = DataPath::parse("/t-heritage:racine/f2").expect("path");
        let err_pos = ed.add(
            &child_f2,
            Some(OperationKind::Creation),
            Some(DataValue::Uint32(1)),
            Some(Insertion {
                position: Position::First,
            }),
        );
        assert!(matches!(err_pos, Err(DataError::UnknownAttribute { .. })));

        // Leaf creation without value
        let mut ed2 = Edition::new_value(Arc::clone(&c));
        let err_val = ed2.add(&child_f2, Some(OperationKind::Creation), None, None);
        assert!(matches!(err_val, Err(DataError::IncompatibleKind { .. })));
    }

    #[test]
    fn test_apply_edition_errors_and_edges() {
        // exigence: BRIEF-TEST-3
        let c = ctx_test();
        let mut tree = DataTree::new(Arc::clone(&c));

        // Schema different
        let c2 = ContextBuilder::new().compile().unwrap();
        let edit_other = Edition::new_value(Arc::new(c2));
        assert!(matches!(
            apply_edition(&mut tree, &edit_other, DefaultOperation::Merge),
            Err(DataError::SchemaDifferent { .. })
        ));

        // Delete on absent node
        let child_f1 = DataPath::parse("/t-heritage:racine/f1").unwrap();
        let mut ed_del = Edition::new_value(Arc::clone(&c));
        ed_del
            .add(&child_f1, Some(OperationKind::Erasure), None, None)
            .unwrap();
        assert!(matches!(
            apply_edition(&mut tree, &ed_del, DefaultOperation::Merge),
            Err(DataError::MissingData { .. })
        ));

        // Create on existing node
        tree.define_text(&child_f1, "existing").unwrap();
        let mut ed_create = Edition::new_value(Arc::clone(&c));
        ed_create
            .add(
                &child_f1,
                Some(OperationKind::Creation),
                Some(DataValue::Chain("new".to_owned())),
                None,
            )
            .unwrap();
        assert!(matches!(
            apply_edition(&mut tree, &ed_create, DefaultOperation::Merge),
            Err(DataError::ExistingData { .. })
        ));

        // Silent remove with wrong value
        let mut ed_rem = Edition::new_value(Arc::clone(&c));
        ed_rem
            .add(
                &child_f1,
                Some(OperationKind::Removal),
                Some(DataValue::Chain("other".to_owned())),
                None,
            )
            .unwrap();
        assert!(apply_edition(&mut tree, &ed_rem, DefaultOperation::Merge).is_ok());
        assert!(tree.obtain(&child_f1).is_some()); // Not deleted

        // None operation without operation
        let mut ed_none = Edition::new_value(Arc::clone(&c));
        let child_f2 = DataPath::parse("/t-heritage:racine/f2").unwrap();
        tree.define_leaf(&child_f2, DataValue::Uint32(10)).unwrap();
        ed_none
            .add(&child_f2, None, Some(DataValue::Uint32(42)), None)
            .unwrap();
        let res = apply_edition(&mut tree, &ed_none, DefaultOperation::NoneEntry);
        assert!(res.is_ok());
        assert_eq!(
            tree.obtain(&child_f2).and_then(|v| v.value()),
            Some(&DataValue::Uint32(10))
        );
    }

    #[test]
    fn test_forms_non_canonical() {
        // exigence: BRIEF-TEST-3
        let c = ctx_test();
        let mut ed = Edition::new_value(Arc::clone(&c));

        // 1. Container with value
        let child_root = DataPath::parse("/t-heritage:racine").unwrap();
        let err_cont = ed.add(
            &child_root,
            Some(OperationKind::Creation),
            Some(DataValue::Chain("value".to_owned())),
            None,
        );
        assert!(matches!(err_cont, Err(DataError::IncompatibleKind { .. })));

        // 2. Root duplicated in edition.racines
        let child_f1 = DataPath::parse("/t-heritage:racine/f1").unwrap();
        let mut ed_dup = Edition::new_value(Arc::clone(&c));
        ed_dup
            .add(
                &child_f1,
                Some(OperationKind::Creation),
                Some(DataValue::Chain("1".to_owned())),
                None,
            )
            .unwrap();
        let r0 = ed_dup.roots[0].clone();
        ed_dup.roots.push(r0);
        let mut a = DataTree::new(Arc::clone(&c));
        let err_dup = apply_edition(&mut a, &ed_dup, DefaultOperation::Merge);
        assert!(matches!(err_dup, Err(DataError::DuplicatedItem { .. })));

        // 3. Key with operation
        let child_r = DataPath::parse("/t-heritage:racine/regle[seq='1']").unwrap();
        let mut edit_key = Edition::new_value(Arc::clone(&c));
        edit_key
            .add(&child_r, Some(OperationKind::Creation), None, None)
            .unwrap();
        let list_node = &mut edit_key.roots[0].children[0];
        list_node.children[0].operation = Some(OperationKind::Erasure);
        let err_key_op = apply_edition(&mut a, &edit_key, DefaultOperation::Merge);
        assert!(matches!(
            err_key_op,
            Err(DataError::IncompatibleKind { .. })
        ));

        // 4. Key missing in the list node
        let mut edit_key_missing = Edition::new_value(Arc::clone(&c));
        edit_key_missing
            .add(&child_r, Some(OperationKind::Creation), None, None)
            .unwrap();
        let list_node2 = &mut edit_key_missing.roots[0].children[0];
        list_node2.children.clear();
        let err_key_m = apply_edition(&mut a, &edit_key_missing, DefaultOperation::Merge);
        assert!(matches!(err_key_m, Err(DataError::MissingKeys { .. })));
    }

    #[test]
    fn test_atomicity_log_cancel_failure_in_middle() {
        // exigence: BRIEF-TEST-3
        let c = ctx_test();
        let mut tree = DataTree::new(Arc::clone(&c));
        let child_f1 = DataPath::parse("/t-heritage:racine/f1").unwrap();
        tree.define_text(&child_f1, "original").unwrap();
        let copy_before = tree.clone();

        // Edit with:
        // 1. merge of root/f1 into "modified"
        // 2. delete of a nonexistent rule (fails with DonneesManquantes)
        let mut ed = Edition::new_value(Arc::clone(&c));
        ed.add(
            &child_f1,
            Some(OperationKind::Merge),
            Some(DataValue::Chain("modified".to_owned())),
            None,
        )
        .unwrap();
        let child_r = DataPath::parse("/t-heritage:racine/regle[seq='999']").unwrap();
        ed.add(&child_r, Some(OperationKind::Erasure), None, None)
            .unwrap();

        let res = apply_edition(&mut tree, &ed, DefaultOperation::Merge);
        assert!(matches!(res, Err(DataError::MissingData { .. })));
        assert_eq!(tree, copy_before);
        assert_eq!(
            tree.obtain(&child_f1).and_then(|v| v.value()),
            Some(&DataValue::Chain("original".to_owned()))
        );
    }

    // ---------------------------------------------------------------------------------------------
    // Tests added during the second review: "default" marks and order restored after a failure,
    // log duration on a large list.
    // ---------------------------------------------------------------------------------------------

    const T_DEFAULTS: &str = r#"
module t-defauts {
  yang-version 1.1; namespace "urn:test:defauts"; prefix tdf;
  container racine {
    leaf mtu { type uint16; default 1500; }
    leaf-list vu { type uint16; ordered-by user; default 1; default 2; }
    leaf-list vs { type uint16; default 7; }
    list regle { key seq; ordered-by user; leaf seq { type uint32; } leaf val { type string; } }
  }
}
"#;

    fn ctx_defaults() -> Arc<YangContext> {
        let c = ContextBuilder::new()
            .add_module_text(T_DEFAULTS, FormatSource::Yang)
            .expect("yang valid")
            .compile()
            .expect("compile");
        Arc::new(c)
    }

    fn cur_path(text: &str) -> DataPath {
        DataPath::parse(text).expect("valid path")
    }

    /// Path and "default" mark of each node, in order (equality `==` ignores the marks).
    fn marks(tree: &DataTree) -> Vec<(DataPath, bool)> {
        tree.browse().map(|(c, v)| (c, v.is_default())).collect()
    }

    /// Failing edit node: `delete` of a missing rule (`MissingData`).
    fn add_failure(ed: &mut Edition) {
        ed.add(
            &cur_path("/t-defauts:racine/regle[seq='999']"),
            Some(OperationKind::Erasure),
            None,
            None,
        )
        .expect("add the failure");
    }

    #[test]
    fn failure_after_merge_on_default_leaf() {
        // exigence: RFC6243-2.3.3-MUST-2
        let c = ctx_defaults();
        let mut tree = DataTree::new(Arc::clone(&c));
        let mtu = cur_path("/t-defauts:racine/mtu");
        tree.define_default(&mtu, DataValue::Uint16(1500))
            .expect("default");
        let copy = tree.clone();

        let mut ed = Edition::new_value(Arc::clone(&c));
        ed.add(
            &mtu,
            Some(OperationKind::Merge),
            Some(DataValue::Uint16(9000)),
            None,
        )
        .expect("add mtu");
        add_failure(&mut ed);

        let res = apply_edition(&mut tree, &ed, DefaultOperation::Merge);
        assert!(matches!(res, Err(DataError::MissingData { .. })));
        let view = tree.obtain(&mtu).expect("mtu present");
        assert_eq!(view.value(), Some(&DataValue::Uint16(1500)));
        assert!(view.is_default());
        assert_eq!(tree, copy);
        assert_eq!(marks(&tree), marks(&copy));
    }

    #[test]
    fn failure_after_create_on_default_entry() {
        // exigence: RFC6243-2.3.3-MUST-4
        // `create` of a leaf-list entry (system order) marked "default": succeeds
        // (the marked node counts as absent), then the failure must restore the mark.
        let c = ctx_defaults();
        let mut tree = DataTree::new(Arc::clone(&c));
        let vs7 = cur_path("/t-defauts:racine/vs[.='7']");
        tree.define_default(&vs7, DataValue::Uint16(7))
            .expect("default");
        let copy = tree.clone();

        let mut ed = Edition::new_value(Arc::clone(&c));
        ed.add(
            &vs7,
            Some(OperationKind::Creation),
            Some(DataValue::Uint16(7)),
            None,
        )
        .expect("add vs");
        add_failure(&mut ed);

        let res = apply_edition(&mut tree, &ed, DefaultOperation::Merge);
        assert!(matches!(res, Err(DataError::MissingData { .. })));
        assert!(tree.obtain(&vs7).is_some_and(|v| v.is_default()));
        assert_eq!(marks(&tree), marks(&copy));
    }

    #[test]
    fn failure_after_place_on_default_entry() {
        // exigence: RFC6243-2.3.3-MUST-4
        // Leaf-list `ordered-by user` [1, 2] marked "default"; `merge` of 2 first
        // (marked entry: treated as absent, hence placed), then failure: order and marks restored.
        let c = ctx_defaults();
        let mut tree = DataTree::new(Arc::clone(&c));
        for v in [1u16, 2] {
            tree.define_default(
                &cur_path(&format!("/t-defauts:racine/vu[.='{v}']")),
                DataValue::Uint16(v),
            )
            .expect("default");
        }
        let copy = tree.clone();

        let mut ed = Edition::new_value(Arc::clone(&c));
        ed.add(
            &cur_path("/t-defauts:racine/vu[.='2']"),
            Some(OperationKind::Merge),
            Some(DataValue::Uint16(2)),
            Some(Insertion {
                position: Position::First,
            }),
        )
        .expect("add vu");
        add_failure(&mut ed);

        let res = apply_edition(&mut tree, &ed, DefaultOperation::Merge);
        assert!(matches!(res, Err(DataError::MissingData { .. })));
        assert_eq!(tree, copy);
        assert_eq!(marks(&tree), marks(&copy));
    }

    /// Edit on a user list of 10,000 entries: 3,000 deletions and 3,000
    /// moves to the head, built directly (without `Edition::add`).
    fn revision_big_list(c: &Arc<YangContext>, with_failure: bool) -> Edition {
        let root = cur_path("/t-defauts:racine");
        let entry = |seq: u32, op: Option<OperationKind>, ins: Option<Insertion>| {
            let path = cur_path(&format!("/t-defauts:racine/regle[seq='{seq}']"));
            NodeEdition {
                children: vec![NodeEdition {
                    path: path.join(Step::simple(Some("t-defauts"), "seq")),
                    value: Some(DataValue::Uint32(seq)),
                    operation: None,
                    insertion: None,
                    children: Vec::new(),
                }],
                path,
                value: None,
                operation: op,
                insertion: ins,
            }
        };
        let mut children = Vec::new();
        for i in 0..3_000u32 {
            children.push(entry(i * 3, Some(OperationKind::Erasure), None));
            children.push(entry(
                i * 3 + 1,
                None,
                Some(Insertion {
                    position: Position::First,
                }),
            ));
        }
        if with_failure {
            children.push(entry(99_999, Some(OperationKind::Erasure), None));
        }
        let mut ed = Edition::new_value(Arc::clone(c));
        ed.roots.push(NodeEdition {
            path: root,
            value: None,
            operation: None,
            insertion: None,
            children,
        });
        ed
    }

    #[test]
    fn log_big_list_duration_and_cancel() {
        // exigence: BRIEF-PERF-1
        let c = ctx_defaults();
        let mut tree = DataTree::new(Arc::clone(&c));
        for i in 0..10_000u32 {
            tree.place(
                &cur_path(&format!("/t-defauts:racine/regle[seq='{i}']")),
                Position::Last,
            )
            .expect("place");
        }
        let copy = tree.clone();

        // Success: 6,000 operations on the list.
        let ed = revision_big_list(&c, false);
        let mut ok = tree.clone();
        let t0 = std::time::Instant::now();
        apply_edition(&mut ok, &ed, DefaultOperation::Merge).expect("apply");
        let duration = t0.elapsed();
        assert_eq!(ok.size(), copy.size() - 2 * 3_000);
        assert!(duration.as_secs() < 5, "apply_edition took {duration:?}");

        // Failure at the end: the tree (order included) is returned as it was.
        let ed = revision_big_list(&c, true);
        let t0 = std::time::Instant::now();
        let res = apply_edition(&mut tree, &ed, DefaultOperation::Merge);
        let duration = t0.elapsed();
        assert!(matches!(res, Err(DataError::MissingData { .. })));
        assert_eq!(tree, copy);
        let first_ones: Vec<DataPath> = tree
            .obtain(&cur_path("/t-defauts:racine"))
            .map(|v| v.children().iter().take(3).map(|e| e.path()).collect())
            .unwrap_or_default();
        assert_eq!(
            first_ones,
            vec![
                cur_path("/t-defauts:racine/regle[seq='0']"),
                cur_path("/t-defauts:racine/regle[seq='1']"),
                cur_path("/t-defauts:racine/regle[seq='2']"),
            ]
        );
        assert!(
            duration.as_secs() < 8,
            "failure and cancellation took {duration:?}"
        );
    }

    #[test]
    fn non_presence_container_with_only_marked_defaults_acts_as_absent() {
        const YANG_NP: &str = r#"
        module test-np-def {
          yang-version 1.1; namespace "urn:nos:test:np:def"; prefix tnd;
          container outer {
            container inner {
              leaf d { type uint16; default 1500; }
              leaf explicit-leaf { type string; }
            }
          }
        }
        "#;
        let Ok(b) = ContextBuilder::new().add_module_text(YANG_NP, FormatSource::Yang) else {
            panic!("module");
        };
        let Ok(compiled) = b.compile() else {
            panic!("compile");
        };
        let ctx = Arc::new(compiled);
        let empty = DataTree::new(Arc::clone(&ctx));
        let full = crate::defaults::full_form(&empty);
        let inner_path = cur_path("/test-np-def:outer/inner");
        assert!(full.obtain(&inner_path).is_some());

        let mut t_del = full.clone();
        let mut ed_del = Edition::new_value(Arc::clone(&ctx));
        assert!(
            ed_del
                .add(&inner_path, Some(OperationKind::Erasure), None, None)
                .is_ok()
        );
        assert!(matches!(
            apply_edition(&mut t_del, &ed_del, DefaultOperation::Merge),
            Err(DataError::MissingData { .. })
        ));

        let mut t_cr = full;
        let mut ed_cr = Edition::new_value(Arc::clone(&ctx));
        assert!(
            ed_cr
                .add(&inner_path, Some(OperationKind::Creation), None, None)
                .is_ok()
        );
        let exp_path = cur_path("/test-np-def:outer/inner/explicit-leaf");
        assert!(
            ed_cr
                .add(
                    &exp_path,
                    None,
                    Some(DataValue::Chain("ok".to_owned())),
                    None
                )
                .is_ok()
        );
        assert!(apply_edition(&mut t_cr, &ed_cr, DefaultOperation::Merge).is_ok());
        assert_eq!(
            t_cr.obtain(&exp_path).and_then(|v| v.value()),
            Some(&DataValue::Chain("ok".to_owned()))
        );
    }
}
