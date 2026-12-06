//! Difference between two trees (WP102 contract).
//!
//! [`diff`] computes what changes between a configuration A and a configuration B; [`apply`]
//! applies this difference to A; [`Difference::in_revision`] produces the edit `<edit-config>` that
//! will be sent to the device. Properties (I7 to I11, for trees **without any node marked** "default";
//! normalize first with `reduced_form`):
//!
//! - **I7** `apply(&mut a, &diff(&a, &b)?)` gives a tree equal to `b`, except for the XML re-reading
//!   string-to-non-string branch of a leaf `union` described in I9;
//! - **I8** for `s` equal to `Deletion::Delete` or `Deletion::Remove`,
//!   `apply_edition(&mut a, &diff(&a, &b)?.in_revision(s), DefaultOperation::Merge)` gives a
//!   tree equal to `b`, with the same representation exception `union` as in I9;
//! - **I9** `diff(a, b)` is empty if and only if `a == b`, except for union leaves:
//!   when A carries a non-string branch and B the `string` branch of the same canonical form, the diff
//!   contains `ModifiedValue` in order to propagate the representation requested by a JSON write;
//!   in the string-to-non-string direction, the diff remains empty, because it is an XML re-reading of
//!   the same value. For these transitions, `diff(a, b).inverse()` is therefore not always
//!   `diff(b, a)` (equality of [`Difference`] does not take the order of the changes into account);
//! - **I10** for a list `ordered-by user`, the number of changes `Moved` is equal to the number
//!   of entries common to A and B minus the length of the longest common subsequence of their
//!   orders;
//! - **I11** `apply` is atomic.
//!
//! # Granularity
//!
//! A created or deleted subtree gives **a single** change, at the highest node;
//! no change concerns a descendant of a created or deleted node; never two
//! changes on the same path. A leaf whose value changes gives `ModifiedValue` (a key never
//! changes: changing a key means deleting the entry and creating another one).
//! A leaf-list entry is created or deleted, never modified. A container without
//! `presence` is never alone in a difference if its children are the only ones to
//! change; a container with `presence` created empty gives `Created`.
//!
//! A case change of a `choice` gives the deletion of the nodes of the old case and the creation of
//! those of the new case (two sibling changes).
//!
//! # Position (`ordered-by user` lists only)
//!
//! `position` / `former_position` / `prior` / `after` are `Position::Avant(predicate of the entry that
//! follows)` or `Position::Dernier` (the entry is currently last) ; never `Premier` nor `Apres`. In
//! `Created.position` and `Moved.after` the rule applies to **B**; in `Deleted.former_position`
//! and `Moved.prior` to **A**. Outside a list `ordered-by user`, these fields are `None`.
//!
//! # Order of the changes (deterministic)
//!
//! Prefix traversal of the union of the two trees. At each level, the children are taken in this order:
//!
//! 1. nodes of different schema: schema order (I5);
//! 2. entries of a list or leaf-list `ordered-by system`: sorted merge of the keys (order of
//!    `DataValue`, key by key) of A and of B; a union-type key is normalized according to its type before
//!    the join;
//! 3. entries of a list or leaf-list `ordered-by user`: in the **order of B**; each deleted entry
//!    (present in A only) is placed right after the entry of A that precedes it most
//!    closely and that also exists in B (and after the other deleted entries already
//!    attached to it, in the order of A); if no entry of A that precedes it exists in B, it
//!    is placed at the very beginning, before the first entry of B, in the order of A.
//!
//! For an entry present in both A and B, its internal changes follow
//! the possible change `Moved` of the entry itself. The changes of a node
//! (the node, then its descendants) precede those of its next sibling.
//!
//! # Choice of the entries that do not move (tie-breaking, mandatory)
//!
//! In a list (or leaf-list) `ordered-by user`, the entries present in A and in B form two
//! sequences; a longest common subsequence (LCS) gives the entries that are
//! **not** moved; all the other common entries are `Moved` (I10). When several
//! LCS have the same length, we keep the one whose **set of entries**,
//! sorted in the order of `DataValue` (key by key for a list with several keys), is
//! lexicographically smallest (the two sorted sequences are compared term by
//! term). This rule does not depend on the direction (A to B or B to A), so
//! for list moves `diff(a, b).inverse() == diff(b, a)` holds. The changes of leaf representation `union` follow
//! the asymmetric exception described in I9.
//!
//! Example: A = [1, 2, 3, 4], B = [4, 3, 2, 1]. The LCS has length 1; the possible sets
//! are {1}, {2}, {3}, {4}; the smallest is {1}. Entry 1 stays in place; **three** `Moved`:
//!
//! | Path | `prior` (in A) | `after` (in B) |
//! |---|---|---|
//! | `…/rule[id='4']` | `Last` | `Before([id='3'])` |
//! | `…/rule[id='3']` | `Before([id='4'])` | `Before([id='2'])` |
//! | `…/rule[id='2']` | `Before([id='3'])` | `Before([id='1'])` |
//!
//! (in the order of B: 4, 3, 2). The corresponding edit emits 2, 3, 4 (reverse order of B): 2
//! before 1 gives [2, 1, 3, 4], 3 before 2 gives [3, 2, 1, 4], 4 before 3 gives [4, 3, 2, 1].
//!
//! # Preliminary normalization (M4, M5)
//!
//! `diff` treats a node marked "default" as an ordinary node. Before comparing two
//! configurations of which one may contain defaults (configuration read from a device),
//! normalize both with `defaults::reduced_form`, otherwise artificial
//! differences appear.
//!
//! # Worked example
//!
//! See the contract proposal `WP102-contrat-nos-data.md`, §"diff: order and edit produced".

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use nos_yang::context::{SchemaFingerprint, YangContext};
use nos_yang::schema::{NodeKind, NodeSchema};

use crate::errors::DataError;
use crate::merge::{
    Deletion, Edition, Insertion, LoggedTree, NodeEdition, OperationKind, chain_of_cases,
    children_of,
};
use crate::path::{DataPath, Predicate, Step, predicate_text};
use crate::tree::{DataTree, NodeView, Position, Subtree};
use crate::value::{DataValue, equal_for_node};

/// What changes at a path.
///
/// ```no_run
/// # fn example(c: &nos_data::diff::Change) {
/// use nos_data::diff::ChangeKind;
/// match &c.kind {
///     ChangeKind::Created { content, .. } => println!("created: {}", content.size()),
///     ChangeKind::Deleted { .. } => println!("deleted"),
///     ChangeKind::ModifiedValue { prior, after } => println!("{prior:?} -> {after:?}"),
///     ChangeKind::Moved { .. } => println!("moved"),
/// }
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChangeKind {
    /// The node (and its descendants) exists in B only.
    Created {
        /// The node and its descendants, as in B.
        content: Subtree,
        /// Position in B (list `ordered-by user` only, see the module documentation).
        position: Option<Position>,
    },
    /// The node (and its descendants) exists in A only.
    Deleted {
        /// The node and its descendants, as in A.
        old: Subtree,
        /// Position in A (list `ordered-by user` only).
        former_position: Option<Position>,
    },
    /// The leaf exists on both sides with different values.
    ModifiedValue {
        /// Value in A.
        prior: DataValue,
        /// Value in B.
        after: DataValue,
    },
    /// The entry of a list `ordered-by user` exists on both sides but must change position.
    Moved {
        /// Position in A.
        prior: Position,
        /// Position in B.
        after: Position,
    },
}

/// One change: where and what.
///
/// ```no_run
/// # fn example(c: &nos_data::diff::Change) { println!("{}", c.path); }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    /// Normalized path of the node (that of the highest node for `Created` and `Deleted`).
    pub path: DataPath,
    /// Nature of the change.
    pub kind: ChangeKind,
}

/// Count of the changes of a difference.
///
/// ```
/// use nos_data::diff::DiffSummary;
///
/// assert_eq!(DiffSummary::default().created_items, 0);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DiffSummary {
    /// Number of changes `Created`.
    pub created_items: usize,
    /// Number of changes `Deleted`.
    pub deleted_items: usize,
    /// Number of changes `ModifiedValue`.
    pub modifies: usize,
    /// Number of changes `Moved`.
    pub moved: usize,
}

/// Diff between two trees: a list of [`Change`]s with no duplicate path.
///
/// `==` compares the **sets** of changes (order does not matter), which makes the inversion property
/// checkable outside the asymmetric exception for leaves `union` described in I9
/// (`inverse()` does not reconstruct the exact order of `diff(b, a)`). The tests that check order
/// read `changes()` on the result of `diff`.
///
/// ```no_run
/// # fn example(a: &nos_data::tree::DataTree, b: &nos_data::tree::DataTree) -> Result<(), nos_data::errors::DataError> {
/// let d = nos_data::diff::diff(a, b)?;
/// println!("{} change(s)", d.changes().len());
/// # Ok(()) }
/// ```
#[derive(Debug, Clone)]
pub struct Difference {
    schema: Arc<YangContext>,
    changes: Vec<Change>,
}

impl Difference {
    /// Empty diff for this schema.
    ///
    /// ```no_run
    /// # fn example(ctx: std::sync::Arc<nos_yang::context::YangContext>) {
    /// assert!(nos_data::diff::Difference::empty(ctx).is_empty());
    /// # }
    /// ```
    pub fn empty(schema: Arc<YangContext>) -> Difference {
        Difference {
            schema,
            changes: Vec::new(),
        }
    }

    /// Rebuilds a diff (for example, read back from disk by M3) from changes.
    /// The given order is preserved.
    ///
    /// Checks each change: path resolved against the schema (errors of `DataPath::resolve`),
    /// kind consistent with the node (`ModifiedValue` on a `Leaf` only, `Moved` and
    /// positions on a list entry `ordered-by user` only, `content` / `old` whose
    /// path is that of the change; otherwise `IncompatibleKind`), values conforming (`InvalidValue`),
    /// and uniqueness: `DuplicatedItem` if two changes have the same path, `Conflict` if a
    /// change targets a descendant of a created or deleted node. `SchemaDifferent` if a
    /// `Subtree` does not have the same fingerprint.
    ///
    /// ```no_run
    /// # fn example(ctx: std::sync::Arc<nos_yang::context::YangContext>, v: Vec<nos_data::diff::Change>) -> Result<(), nos_data::errors::DataError> {
    /// let d = nos_data::diff::Difference::from_changes(ctx, v)?;
    /// # let _ = d; Ok(()) }
    /// ```
    pub fn from_changes(
        schema: Arc<YangContext>,
        changes: Vec<Change>,
    ) -> Result<Difference, DataError> {
        let mut seen_items = HashSet::new();
        let mut created_or_deleted: Vec<DataPath> = Vec::new();

        // First pass: checking uniqueness and ancestor conflicts
        for c in &changes {
            if !seen_items.insert(&c.path) {
                return Err(DataError::DuplicatedItem {
                    path: c.path.clone(),
                });
            }
            for cs in &created_or_deleted {
                if is_strict_descendant(&c.path, cs) {
                    return Err(DataError::Conflict {
                        path: c.path.clone(),
                        reason: "change on a descendant of a created or deleted node".to_owned(),
                    });
                }
                if is_strict_descendant(cs, &c.path) {
                    return Err(DataError::Conflict {
                        path: cs.clone(),
                        reason: "change on a descendant of a created or deleted node".to_owned(),
                    });
                }
            }
            if matches!(
                c.kind,
                ChangeKind::Created { .. } | ChangeKind::Deleted { .. }
            ) {
                created_or_deleted.push(c.path.clone());
            }
        }

        // Second pass: checking against the schema
        for c in &changes {
            let (norm, schema_node) = c.path.resolve(&schema)?;
            if norm != c.path {
                return Err(DataError::UnknownPath {
                    path: c.path.clone(),
                });
            }

            match &c.kind {
                ChangeKind::Created { content, position } => {
                    if content.fingerprint_schema() != schema.fingerprint() {
                        return Err(DataError::SchemaDifferent {
                            expected: schema.fingerprint(),
                            found: content.fingerprint_schema(),
                        });
                    }
                    if content.path() != c.path {
                        return Err(DataError::IncompatibleKind {
                            path: c.path.clone(),
                            reason: "the subtree path differs from the change".to_owned(),
                        });
                    }
                    if position.is_some() && !schema_node.ordered_by_user() {
                        return Err(DataError::IncompatibleKind {
                            path: c.path.clone(),
                            reason: "position on a node not ordered by the user".to_owned(),
                        });
                    }
                }
                ChangeKind::Deleted {
                    old,
                    former_position,
                } => {
                    if old.fingerprint_schema() != schema.fingerprint() {
                        return Err(DataError::SchemaDifferent {
                            expected: schema.fingerprint(),
                            found: old.fingerprint_schema(),
                        });
                    }
                    if old.path() != c.path {
                        return Err(DataError::IncompatibleKind {
                            path: c.path.clone(),
                            reason: "the subtree path differs from the change".to_owned(),
                        });
                    }
                    if former_position.is_some() && !schema_node.ordered_by_user() {
                        return Err(DataError::IncompatibleKind {
                            path: c.path.clone(),
                            reason: "position on a node not ordered by the user".to_owned(),
                        });
                    }
                }
                ChangeKind::ModifiedValue { prior, after } => {
                    if schema_node.kind() != NodeKind::Leaf {
                        return Err(DataError::IncompatibleKind {
                            path: c.path.clone(),
                            reason: "ModifiedValue on a node that is not a leaf".to_owned(),
                        });
                    }
                    if schema_node.is_key() {
                        return Err(DataError::ImmutableKey {
                            path: c.path.clone(),
                        });
                    }
                    prior
                        .conforms_to(schema_node)
                        .map_err(|e| with_path(e, c.path.clone()))?;
                    after
                        .conforms_to(schema_node)
                        .map_err(|e| with_path(e, c.path.clone()))?;
                }
                ChangeKind::Moved { prior, after } => {
                    if !matches!(schema_node.kind(), NodeKind::List | NodeKind::LeavesList)
                        || !schema_node.ordered_by_user()
                    {
                        return Err(DataError::IncompatibleKind {
                            path: c.path.clone(),
                            reason: "Moved on a node not ordered by the user".to_owned(),
                        });
                    }
                    if matches!(prior, Position::First | Position::After(_))
                        || matches!(after, Position::First | Position::After(_))
                    {
                        return Err(DataError::IncompatibleKind {
                            path: c.path.clone(),
                            reason: "First or After position not allowed".to_owned(),
                        });
                    }
                }
            }
        }

        Ok(Difference { schema, changes })
    }

    /// The schema of the diff.
    ///
    /// ```no_run
    /// # fn example(d: &nos_data::diff::Difference) { let _ = d.schema(); }
    /// ```
    pub fn schema(&self) -> &Arc<YangContext> {
        &self.schema
    }

    /// Fingerprint of the diff's schema.
    ///
    /// ```no_run
    /// # fn example(d: &nos_data::diff::Difference) { let _ = d.fingerprint_schema(); }
    /// ```
    pub fn fingerprint_schema(&self) -> SchemaFingerprint {
        self.schema.fingerprint()
    }

    /// The changes, in the order of the module documentation (for a diff returned by
    /// `diff`).
    ///
    /// ```no_run
    /// # fn example(d: &nos_data::diff::Difference) { for c in d.changes() { println!("{}", c.path); } }
    /// ```
    pub fn changes(&self) -> &[Change] {
        &self.changes
    }

    /// `true` if there are no changes.
    ///
    /// ```no_run
    /// # fn example(d: &nos_data::diff::Difference) { assert_eq!(d.is_empty(), d.changes().is_empty()); }
    /// ```
    pub fn is_empty(&self) -> bool {
        self.changes.is_empty()
    }

    /// The inverse diff: apply it to B to recover A.
    ///
    /// `Created` becomes `Deleted` (`position` becomes `former_position`) and vice versa;
    /// `ModifiedValue` swaps `prior` and `after`; `Moved` swaps `prior` and `after`. The
    /// changes are returned in the **reverse** order of the original sequence (the exact order of
    /// `diff(b, a)` is not reconstructed, see `==`). Checks `d.inverse().inverse() == d`; for
    /// leaves `union`, I9 documents why this inversion is not always `diff(b, a)`.
    ///
    /// ```no_run
    /// # fn example(d: &nos_data::diff::Difference) { let _i = d.inverse(); }
    /// ```
    pub fn inverse(&self) -> Difference {
        let mut inv = Vec::with_capacity(self.changes.len());
        for c in self.changes.iter().rev() {
            let kind = match &c.kind {
                ChangeKind::Created { content, position } => ChangeKind::Deleted {
                    old: content.clone(),
                    former_position: position.clone(),
                },
                ChangeKind::Deleted {
                    old,
                    former_position,
                } => ChangeKind::Created {
                    content: old.clone(),
                    position: former_position.clone(),
                },
                ChangeKind::ModifiedValue { prior, after } => ChangeKind::ModifiedValue {
                    prior: after.clone(),
                    after: prior.clone(),
                },
                ChangeKind::Moved { prior, after } => ChangeKind::Moved {
                    prior: after.clone(),
                    after: prior.clone(),
                },
            };
            inv.push(Change {
                path: c.path.clone(),
                kind,
            });
        }
        Difference {
            schema: self.schema.clone(),
            changes: inv,
        }
    }

    /// Count by kind of change.
    ///
    /// ```no_run
    /// # fn example(d: &nos_data::diff::Difference) { let r = d.summary(); println!("{}", r.created_items + r.deleted_items); }
    /// ```
    pub fn summary(&self) -> DiffSummary {
        let mut r = DiffSummary::default();
        for c in &self.changes {
            match &c.kind {
                ChangeKind::Created { .. } => r.created_items += 1,
                ChangeKind::Deleted { .. } => r.deleted_items += 1,
                ChangeKind::ModifiedValue { .. } => r.modifies += 1,
                ChangeKind::Moved { .. } => r.moved += 1,
            }
        }
        r
    }

    /// Paths of the changes, sorted, without duplicates. The sort is the `Ord` order of `DataPath`, hence
    /// **textual** on the key values (`[id='10']` before `[id='9']`).
    ///
    /// ```no_run
    /// # fn example(d: &nos_data::diff::Difference) { let _c = d.touched_paths(); }
    /// ```
    pub fn touched_paths(&self) -> Vec<DataPath> {
        let mut v: Vec<DataPath> = self.changes.iter().map(|c| c.path.clone()).collect();
        v.sort();
        v.dedup();
        v
    }

    /// `<edit-config>` edit that applies this diff: what will be sent to the device.
    ///
    /// The edit is canonical (see `merge.rs`) and contains only: the nodes that change, their
    /// ancestors (without operation) and the keys of the list entries on the path — nothing else.
    ///
    /// - `Deleted`: the node (a list entry has only its keys as children) with
    ///   `operation = Some(Erasure)` or `Some(Removal)` depending on `deletion`; a leaf has
    ///   `value: None`; a leaf-list entry has its `value`.
    /// - `Created`: the full content (order I5), without operation (merge).
    /// - `ModifiedValue`: the leaf with the new value, without operation.
    /// - `Moved`: the entry with its keys only (or its value), without operation, with `insertion`.
    /// - In a `ordered-by user` list, each created or moved entry carries `insertion`
    ///   `Before(key or value of the entry that follows it in B)` or `Last`.
    ///
    /// **Order of children** of the same node in the edit: schema order, keys first (I5),
    /// as in a tree; the entries of a `ordered-by system` list by ascending keys. Two
    /// special rules:
    ///
    /// - among siblings that belong to the **same `choice`** (same `NodeSchema::parent_choice`),
    ///   deleted nodes come first (the removal of the old case precedes the creation of the
    ///   new one, otherwise the `delete` would fail with `data-missing`), each group keeping the schema order;
    ///   outside this case, no deletion is moved earlier;
    /// - for the entries of the same `ordered-by user` list: first the entries that are neither
    ///   created nor moved (deleted or having only internal changes), in the order of
    ///   `changes()`; then the entries created or moved in the **reverse** order of B,
    ///   that is, respecting the constraint 'an entry is emitted after the created or
    ///   moved entry that follows it in B'; for equal constraints, the later entry in
    ///   `changes()` first. Each entry is thus placed before an entry already at its
    ///   final place (RFC 7950 §7.8.6: processed one by one, in element order).
    ///
    /// An empty diff yields an empty edit. Complexity O(diff size × depth).
    ///
    /// ```no_run
    /// # fn example(d: &nos_data::diff::Difference) {
    /// use nos_data::merge::Deletion;
    /// let e = d.in_revision(Deletion::Delete);
    /// println!("{}", e.roots.len());
    /// # }
    /// ```
    pub fn in_revision(&self, deletion: Deletion) -> Edition {
        if self.is_empty() {
            return Edition::new_value(self.schema.clone());
        }

        let mut builder = EditBuilder::new(&self.schema, deletion);
        for (i, c) in self.changes.iter().enumerate() {
            builder.add_change(i, c);
        }

        builder.build()
    }
}

impl PartialEq for Difference {
    /// Same schema fingerprint and same set of changes (order is ignored; each path
    /// appears only once).
    fn eq(&self, other: &Difference) -> bool {
        if self.fingerprint_schema() != other.fingerprint_schema() {
            return false;
        }
        if self.changes.len() != other.changes.len() {
            return false;
        }

        let mut card = HashMap::with_capacity(self.changes.len());
        for c in &self.changes {
            card.insert(&c.path, c);
        }

        for c_autre in &other.changes {
            match card.get(&c_autre.path) {
                Some(&c_self) if c_self == c_autre => {}
                _ => return false,
            }
        }

        true
    }
}

impl Eq for Difference {}

/// Computes the diff between `a` (before) and `b` (after).
///
/// Errors: `SchemaDifferent { expected: fingerprint de a, found: fingerprint de b }`. Nodes
/// marked 'default' count as ordinary nodes. Complexity: O(n log n) on the number of
/// nodes; for a `ordered-by user` list, O((n + m) · log(n + m)) (tie-break B1, see
/// `find_plsc`). The longest common subsequence algorithm is free; the number of
/// `Moved` is imposed by I10.
///
/// ```no_run
/// # fn example(a: &nos_data::tree::DataTree, b: &nos_data::tree::DataTree) -> Result<(), nos_data::errors::DataError> {
/// let d = nos_data::diff::diff(a, b)?;
/// assert_eq!(d.is_empty(), a == b);
/// # Ok(()) }
/// ```
pub fn diff(a: &DataTree, b: &DataTree) -> Result<Difference, DataError> {
    if a.fingerprint_schema() != b.fingerprint_schema() {
        return Err(DataError::SchemaDifferent {
            expected: a.fingerprint_schema(),
            found: b.fingerprint_schema(),
        });
    }

    if a == b {
        return Ok(Difference::empty(a.schema().clone()));
    }

    let mut changes = Vec::new();
    diff_children(a, b, a.roots(), b.roots(), &mut changes)?;

    Ok(Difference {
        schema: a.schema().clone(),
        changes,
    })
}

fn sort_user_changes<'a>(changes: &[&'a Change]) -> Vec<&'a Change> {
    if changes.len() <= 1 {
        return changes.to_vec();
    }

    // Group by parent deterministically
    let mut by_parent: BTreeMap<DataPath, Vec<(usize, &'a Change)>> = BTreeMap::new();
    for (i, c) in changes.iter().enumerate() {
        let parent = c.path.parent().unwrap_or_else(DataPath::root);
        by_parent.entry(parent).or_default().push((i, *c));
    }

    let mut outcome = Vec::with_capacity(changes.len());

    for (_, group) in by_parent {
        let n = group.len();
        if n == 1 {
            outcome.push(group[0].1);
            continue;
        }

        // Index by (module, node_name, &predicate) -> index in group
        let mut index_by_node: HashMap<(Option<&str>, &str, &Predicate), usize> =
            HashMap::with_capacity(n);
        for (idx, (_, c)) in group.iter().enumerate() {
            if let Some(latest) = c.path.last_step() {
                index_by_node.insert(
                    (
                        latest.module.as_deref(),
                        latest.name.as_str(),
                        &latest.predicate,
                    ),
                    idx,
                );
            }
        }

        let mut in_degree = vec![0usize; n];
        let mut adj = vec![Vec::new(); n];

        for i in 0..n {
            let (_, ci) = group[i];
            let pos_ref = match &ci.kind {
                ChangeKind::Created {
                    position: Some(Position::Before(p) | Position::After(p)),
                    ..
                } => Some(p),
                ChangeKind::Moved {
                    after: Position::Before(p) | Position::After(p),
                    ..
                } => Some(p),
                _ => None,
            };

            if let Some(pred_ref) = pos_ref
                && let Some(latest) = ci.path.last_step()
                && let Some(&j) =
                    index_by_node.get(&(latest.module.as_deref(), latest.name.as_str(), pred_ref))
                && i != j
            {
                adj[j].push(i);
                in_degree[i] += 1;
            }
        }

        let mut heap = std::collections::BinaryHeap::new();
        for i in 0..n {
            if in_degree[i] == 0 {
                heap.push(std::cmp::Reverse((group[i].0, i)));
            }
        }

        let mut order_group = Vec::with_capacity(n);
        let mut seen_items = vec![false; n];

        while let Some(std::cmp::Reverse((_, u))) = heap.pop() {
            seen_items[u] = true;
            order_group.push(group[u].1);
            for &v in &adj[u] {
                in_degree[v] = in_degree[v].saturating_sub(1);
                if in_degree[v] == 0 && !seen_items[v] {
                    heap.push(std::cmp::Reverse((group[v].0, v)));
                }
            }
        }

        // If residual cycle, add the rest
        for i in 0..n {
            if !seen_items[i] {
                order_group.push(group[i].1);
            }
        }

        outcome.extend(order_group);
    }

    outcome
}

/// Applies `d` to `tree`, strictly.
///
/// The conditions are checked against the **initial** state of `tree` (before any modification):
/// `Deleted`: the node exists and its subtree is equal (I6) to `old`; `Created`: the node does not exist
/// (a node marked 'default' counts as existing); `ModifiedValue`: the leaf exists and its
/// value is `prior`; `Moved`: the entry exists. Otherwise `Conflict { path, reason }`. Then the
/// changes are applied in a safe order chosen by the implementation (deletions first;
/// for a `ordered-by user` list, the entries created or moved in the reverse order of their
/// sequence, see `in_revision`). No node is implicitly deleted by the choice rule (I3):
/// if the result contained two cases of the same choice: `MultipleCases`. A position that designates
/// an entry absent from the final state: `Conflict`.
///
/// Errors: `SchemaDifferent` (fingerprints of `tree` and `d`), `Conflict`, `MultipleCases`.
/// Atomic (I11): each write is logged (actual content and 'default' marks of the nodes
/// touched, original order of the `ordered-by user` lists whose order changes, recorded once per
/// list); on error the log is replayed in reverse, without copying the tree.
///
/// Complexity: O(diff size × depth × log width), plus the comparison and the
/// copy of the deleted subtrees, plus O(width) once per affected parent (checking the
/// choices and reference positions) and once per user list whose order changes.
///
/// ```no_run
/// # fn example(a: &mut nos_data::tree::DataTree, d: &nos_data::diff::Difference) -> Result<(), nos_data::errors::DataError> {
/// nos_data::diff::apply(a, d)?;
/// # Ok(()) }
/// ```
pub fn apply(tree: &mut DataTree, d: &Difference) -> Result<(), DataError> {
    if tree.fingerprint_schema() != d.fingerprint_schema() {
        return Err(DataError::SchemaDifferent {
            expected: tree.fingerprint_schema(),
            found: d.fingerprint_schema(),
        });
    }

    if d.is_empty() {
        return Ok(());
    }

    // 1. Strict validation on the initial state
    let mut positions = PositionCache::default();
    for c in &d.changes {
        match &c.kind {
            ChangeKind::Deleted {
                old,
                former_position,
            } => {
                let _view = tree.obtain(&c.path).ok_or_else(|| DataError::Conflict {
                    path: c.path.clone(),
                    reason: "the node to delete does not exist".to_owned(),
                })?;
                if let Some(expected) = former_position
                    && positions.differs(tree, &c.path, expected)
                {
                    return Err(DataError::Conflict {
                        path: c.path.clone(),
                        reason:
                            "the current position of the entry differs from the expected position"
                                .to_owned(),
                    });
                }
                let sa = tree.sub_tree(&c.path).ok_or_else(|| DataError::Conflict {
                    path: c.path.clone(),
                    reason: "cannot extract the subtree".to_owned(),
                })?;
                if &sa != old {
                    return Err(DataError::Conflict {
                        path: c.path.clone(),
                        reason: "the current subtree differs from the expected state".to_owned(),
                    });
                }
            }
            ChangeKind::Created { position, .. } => {
                if tree.obtain(&c.path).is_some() {
                    return Err(DataError::Conflict {
                        path: c.path.clone(),
                        reason: "the node to create already exists".to_owned(),
                    });
                }
                if let Some(Position::Before(pred) | Position::After(pred)) = position
                    && let Some(latest) = c.path.last_step()
                    && latest.predicate == *pred
                {
                    let attr = if matches!(pred, Predicate::DataValue(_)) {
                        "value"
                    } else {
                        "key"
                    };
                    return Err(DataError::InvalidAttribute {
                        path: c.path.clone(),
                        attribute: attr.to_owned(),
                        value: predicate_text(pred),
                    });
                }
            }
            ChangeKind::ModifiedValue { prior, .. } => {
                let view = tree.obtain(&c.path).ok_or_else(|| DataError::Conflict {
                    path: c.path.clone(),
                    reason: "the leaf to modify does not exist".to_owned(),
                })?;
                if view.schema().is_key() {
                    return Err(DataError::ImmutableKey {
                        path: c.path.clone(),
                    });
                }
                if !view
                    .value()
                    .is_some_and(|current| equal_for_node(view.schema(), current, prior))
                {
                    return Err(DataError::Conflict {
                        path: c.path.clone(),
                        reason: "the current value differs from the expected value".to_owned(),
                    });
                }
            }
            ChangeKind::Moved { prior, after } => {
                if tree.obtain(&c.path).is_none() {
                    return Err(DataError::Conflict {
                        path: c.path.clone(),
                        reason: "the entry to move does not exist".to_owned(),
                    });
                }
                if positions.differs(tree, &c.path, prior) {
                    return Err(DataError::Conflict {
                        path: c.path.clone(),
                        reason:
                            "the current position of the entry differs from the expected position"
                                .to_owned(),
                    });
                }
                if let Position::Before(pred) | Position::After(pred) = after
                    && let Some(latest) = c.path.last_step()
                    && latest.predicate == *pred
                {
                    let attr = if matches!(pred, Predicate::DataValue(_)) {
                        "value"
                    } else {
                        "key"
                    };
                    return Err(DataError::InvalidAttribute {
                        path: c.path.clone(),
                        attribute: attr.to_owned(),
                        value: predicate_text(pred),
                    });
                }
            }
        }
    }

    // 2. Choice (I3): `apply` never implicitly deletes a node. Under each parent where a
    //    node of a `case` is created, the remaining children (not deleted) and the created nodes must not
    //    occupy two cases of the same choice (nested choices included). The children of a
    //    parent (top level included) are read only once.
    let schema_arc = tree.schema().clone();
    let deleted_set: HashSet<DataPath> = d
        .changes
        .iter()
        .filter(|c| matches!(c.kind, ChangeKind::Deleted { .. }))
        .map(|c| c.path.clone())
        .collect();

    let mut chains_created: HashMap<DataPath, Vec<Vec<(u32, u32)>>> = HashMap::new();
    for c in &d.changes {
        if let ChangeKind::Created { .. } = c.kind {
            let (_, schema_node) = c.path.resolve(&schema_arc)?;
            let chain = chain_of_cases(schema_node);
            if !chain.is_empty() {
                let parent = c.path.parent().unwrap_or_else(DataPath::root);
                chains_created.entry(parent).or_default().push(chain);
            }
        }
    }
    for (parent, created_items) in &chains_created {
        let mut occupied_items: HashMap<u32, u32> = HashMap::new();
        let mut by_schema: HashMap<u32, Vec<(u32, u32)>> = HashMap::new();
        let mut remaining_entries: Vec<Vec<(u32, u32)>> = Vec::new();
        for child in children_of(tree, parent) {
            let chain = by_schema
                .entry(child.schema().id().rank())
                .or_insert_with(|| chain_of_cases(child.schema()));
            if !chain.is_empty() && !deleted_set.contains(&child.path()) {
                remaining_entries.push(chain.clone());
            }
        }
        for chain in remaining_entries.iter().chain(created_items) {
            for &(choice, case) in chain {
                if *occupied_items.entry(choice).or_insert(case) != case {
                    return Err(DataError::MultipleCases {
                        path: parent.clone(),
                    });
                }
            }
        }
    }

    // 3. Checking the reference positions in the final state (one read of the children per
    //    affected parent).
    type EntryKeyId = (Option<String>, String, Predicate);
    let mut creations_per_parent: BTreeMap<DataPath, HashSet<EntryKeyId>> = BTreeMap::new();
    for c in &d.changes {
        if let ChangeKind::Created { .. } = c.kind {
            let parent_child = c.path.parent().unwrap_or_else(DataPath::root);
            if let Some(latest) = c.path.last_step() {
                creations_per_parent
                    .entry(parent_child)
                    .or_default()
                    .insert((
                        latest.module.clone(),
                        latest.name.clone(),
                        latest.predicate.clone(),
                    ));
            }
        }
    }

    let mut final_entries_by_parent: BTreeMap<DataPath, HashSet<EntryKeyId>> = BTreeMap::new();
    for c in &d.changes {
        let pos_ref = match &c.kind {
            ChangeKind::Created {
                position: Some(Position::Before(pred) | Position::After(pred)),
                ..
            } => Some(pred),
            ChangeKind::Moved {
                after: Position::Before(pred) | Position::After(pred),
                ..
            } => Some(pred),
            _ => None,
        };

        if pos_ref.is_some() {
            let parent_child = c.path.parent().unwrap_or_else(DataPath::root);
            final_entries_by_parent.entry(parent_child).or_default();
        }
    }

    for (parent_child, set) in &mut final_entries_by_parent {
        for e in children_of(tree, parent_child) {
            if !deleted_set.contains(&e.path()) {
                let and = e.step();
                set.insert((and.module, and.name, and.predicate));
            }
        }
        if let Some(created_items) = creations_per_parent.get(parent_child) {
            set.extend(created_items.iter().cloned());
        }
    }

    for c in &d.changes {
        let pos_ref = match &c.kind {
            ChangeKind::Created {
                position: Some(Position::Before(pred)),
                ..
            } => Some(pred),
            ChangeKind::Moved {
                after: Position::Before(pred),
                ..
            } => Some(pred),
            _ => None,
        };

        if let Some(pred) = pos_ref {
            let parent_child = c.path.parent().unwrap_or_else(DataPath::root);
            let (module, name) = c
                .path
                .last_step()
                .map(|e| (e.module.clone(), e.name.clone()))
                .unwrap_or_default();
            if let Some(set) = final_entries_by_parent.get(&parent_child)
                && !set.contains(&(module, name, pred.clone()))
            {
                return Err(DataError::Conflict {
                    path: c.path.clone(),
                    reason:
                        "the reference entry for the insertion does not exist in the final state"
                            .to_owned(),
                });
            }
        }
    }

    // 4. Application, each write being logged (see `merge::LoggedTree`: actual content
    //    and 'default' marks of the touched nodes, original order of user lists).
    let mut deleted_items: Vec<&Change> = d
        .changes
        .iter()
        .filter(|c| matches!(c.kind, ChangeKind::Deleted { .. }))
        .collect();
    deleted_items.sort_by_key(|c| std::cmp::Reverse(c.path.steps().len()));

    let mut user_changes: Vec<&Change> = Vec::new();
    let mut other_additions: Vec<&Change> = Vec::new();
    for c in &d.changes {
        match &c.kind {
            ChangeKind::Created {
                position: Some(_), ..
            }
            | ChangeKind::Moved { .. } => user_changes.push(c),
            ChangeKind::Created { position: None, .. } => other_additions.push(c),
            _ => {}
        }
    }
    let user_ordered = sort_user_changes(&user_changes);

    let mut log = LoggedTree::new(tree);
    let outcome = execute_changes(
        &mut log,
        &deleted_items,
        &d.changes,
        &other_additions,
        &user_ordered,
    );
    match outcome {
        Ok(()) => {
            log.validate();
            Ok(())
        }
        Err(e) => {
            log.abandon();
            Err(e)
        }
    }
}

/// Positions of the entries of the user lists of a tree (`Before(next entry)` or `Last`), read
/// once per list: used to check the expected position of a `Deleted` or `Moved` entry.
#[derive(Default)]
struct PositionCache {
    lists: HashMap<(DataPath, u32), Vec<Predicate>>,
}

impl PositionCache {
    /// True if `path` is an entry of a list `ordered-by user` whose current position is known
    /// to differ from `expected` (`Before` / `Last`). Other positions and other nodes: false.
    fn differs(&mut self, tree: &DataTree, path: &DataPath, expected: &Position) -> bool {
        if !matches!(expected, Position::Before(_) | Position::Last) {
            return false;
        }
        let Some(view) = tree.obtain(path) else {
            return false;
        };
        if !view.schema().ordered_by_user() {
            return false;
        }
        let parent = path.parent().unwrap_or_else(DataPath::root);
        let schema_id = view.schema().id();
        let key = (parent.clone(), schema_id.rank());
        let list = self.lists.entry(key).or_insert_with(|| {
            children_of(tree, &parent)
                .into_iter()
                .filter(|v| v.schema().id() == schema_id)
                .map(|v| v.step().predicate)
                .collect()
        });
        let wanted = view.step().predicate;
        let Some(index) = list.iter().position(|p| *p == wanted) else {
            return false;
        };
        let current = match list.get(index + 1) {
            Some(next) => Position::Before(next.clone()),
            None => Position::Last,
        };
        current != *expected
    }
}

/// Step 4 of [`apply`]: deletions, values, creations, then user lists.
fn execute_changes(
    log: &mut LoggedTree<'_>,
    deleted_items: &[&Change],
    all: &[Change],
    other_additions: &[&Change],
    user_ordered: &[&Change],
) -> Result<(), DataError> {
    for c in deleted_items {
        log.delete(&c.path)?;
    }
    for c in all {
        if let ChangeKind::ModifiedValue { after, .. } = &c.kind {
            log.define_leaf(&c.path, after.clone())?;
        }
    }
    for c in other_additions {
        if let ChangeKind::Created { content, .. } = &c.kind {
            log.graft(&c.path, content.clone())?;
        }
    }
    for c in user_ordered {
        match &c.kind {
            ChangeKind::Created { content, position } => {
                log.graft(&c.path, content.clone())?;
                if let Some(pos) = position
                    && *pos != Position::Last
                {
                    log.place(&c.path, pos.clone())?;
                }
            }
            ChangeKind::Moved { after, .. } => {
                log.place(&c.path, after.clone())?;
            }
            _ => {}
        }
    }
    Ok(())
}

// -------------------------------------------------------------------------------------------------
// Comparison and traversal of two trees
// -------------------------------------------------------------------------------------------------

/// Sort key of instances for lexicographic tie-breaking.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct SortKey(Vec<DataValue>);

fn compare_keys(node: NodeSchema<'_>, a: &SortKey, b: &SortKey) -> std::cmp::Ordering {
    let schemas = match node.kind() {
        NodeKind::List => node.keys(),
        NodeKind::LeavesList => vec![node],
        _ => Vec::new(),
    };
    for ((va, vb), schema_cle) in a.0.iter().zip(&b.0).zip(schemas) {
        if equal_for_node(schema_cle, va, vb) {
            continue;
        }
        let order = va.cmp(vb);
        if order != std::cmp::Ordering::Equal {
            return order;
        }
    }
    a.0.len().cmp(&b.0.len())
}

fn key_sort_normalized(view: &NodeView<'_>, node: NodeSchema<'_>) -> SortKey {
    let mut key = extract_sort_key(view, node);
    let schemas = match node.kind() {
        NodeKind::List => node.keys(),
        NodeKind::LeavesList => vec![node],
        _ => Vec::new(),
    };
    for (value, schema_cle) in key.0.iter_mut().zip(schemas) {
        *value = normalize_union_key(schema_cle, value);
    }
    key
}

fn normalize_union_key(schema: NodeSchema<'_>, value: &DataValue) -> DataValue {
    if schema
        .leaf_type()
        .is_some_and(|leaf_type| leaf_type.kind() == nos_yang::schema::TypeKind::Union)
        && let Ok(canonical_form) = schema.canonize(&value.canonical_form())
    {
        DataValue::Chain(canonical_form.text)
    } else {
        value.clone()
    }
}

fn extract_sort_key(view: &NodeView<'_>, schema_node: NodeSchema<'_>) -> SortKey {
    match schema_node.kind() {
        NodeKind::List => {
            let keys = schema_node.keys();
            let mut vals = Vec::with_capacity(keys.len());
            for cle_schema in keys {
                if let Some(child) = view.child(&Step::simple(None, cle_schema.name()))
                    && let Some(v) = child.value()
                {
                    vals.push(v.clone());
                }
            }
            SortKey(vals)
        }
        NodeKind::LeavesList => {
            if let Some(v) = view.value() {
                SortKey(vec![v.clone()])
            } else {
                SortKey(Vec::new())
            }
        }
        _ => SortKey(Vec::new()),
    }
}

const LIMIT_KEYS: u64 = 1 << 32;

fn rank_of_key(node: NodeSchema<'_>) -> Option<usize> {
    if !node.is_key() {
        return None;
    }
    node.parent_data()?
        .keys()
        .iter()
        .position(|key| *key == node)
}

fn order_schema(node: NodeSchema<'_>) -> u64 {
    match rank_of_key(node) {
        Some(rank) => rank as u64,
        None => LIMIT_KEYS + u64::from(node.id().rank()),
    }
}

fn choice_group_sort_key(node: NodeSchema<'_>, has_delete: bool) -> (u8, Vec<(u32, u8)>) {
    if let Some(rank) = rank_of_key(node) {
        return (0, vec![(u32::try_from(rank).unwrap_or(u32::MAX), 0)]);
    }
    let del_flag = u8::from(!has_delete);
    let mut choices = Vec::new();
    let mut cur = node.parent();
    while let Some(p) = cur {
        match p.kind() {
            NodeKind::Choice => {
                choices.push(p.id().rank());
                cur = p.parent();
            }
            NodeKind::Case => cur = p.parent(),
            _ => break,
        }
    }
    choices.reverse();
    let mut ranks: Vec<(u32, u8)> = choices.into_iter().map(|r| (r, del_flag)).collect();
    ranks.push((node.id().rank(), del_flag));
    (1, ranks)
}

fn compute_position_in_list(nodes: &[NodeView<'_>], idx: usize) -> Position {
    if idx + 1 >= nodes.len() {
        Position::Last
    } else {
        Position::Before(nodes[idx + 1].step().predicate)
    }
}

fn is_strict_descendant(parent: &DataPath, descendant: &DataPath) -> bool {
    let ep = parent.steps();
    let ed = descendant.steps();
    ed.len() > ep.len() && ed.starts_with(ep)
}

fn with_path(e: DataError, cur_path: DataPath) -> DataError {
    match e {
        DataError::InvalidValue {
            reason,
            value,
            label_app,
            ..
        } => DataError::InvalidValue {
            path: cur_path,
            reason,
            value,
            label_app,
        },
        other => other,
    }
}

/// Recursive diff between the children of two nodes (or the roots).
fn diff_children(
    a: &DataTree,
    b: &DataTree,
    children_a: Vec<NodeView<'_>>,
    children_b: Vec<NodeView<'_>>,
    changes: &mut Vec<Change>,
) -> Result<(), DataError> {
    let groups_a = group_by_schema_node(children_a);
    let groups_b = group_by_schema_node(children_b);

    let mut ai = 0;
    let mut ib = 0;

    while ai < groups_a.len() && ib < groups_b.len() {
        let (schema_a, ref nodes_a) = groups_a[ai];
        let (schema_b, ref nodes_b) = groups_b[ib];

        let ord_a = order_schema(schema_a);
        let ord_b = order_schema(schema_b);

        if ord_a < ord_b {
            // The schema exists in A only -> deletion
            for (idx, na) in nodes_a.iter().enumerate() {
                let pos = if schema_a.ordered_by_user() {
                    Some(compute_position_in_list(nodes_a, idx))
                } else {
                    None
                };
                if let Some(old) = a.sub_tree(&na.path()) {
                    changes.push(Change {
                        path: na.path(),
                        kind: ChangeKind::Deleted {
                            old,
                            former_position: pos,
                        },
                    });
                }
            }
            ai += 1;
        } else if ord_b < ord_a {
            // The schema exists in B only -> creation
            for (idx, count) in nodes_b.iter().enumerate() {
                let pos = if schema_b.ordered_by_user() {
                    Some(compute_position_in_list(nodes_b, idx))
                } else {
                    None
                };
                if let Some(content) = b.sub_tree(&count.path()) {
                    changes.push(Change {
                        path: count.path(),
                        kind: ChangeKind::Created {
                            content,
                            position: pos,
                        },
                    });
                }
            }
            ib += 1;
        } else {
            // The same schema node exists in both
            diff_group_schema(a, b, schema_a, nodes_a, nodes_b, changes)?;
            ai += 1;
            ib += 1;
        }
    }

    while ai < groups_a.len() {
        let (schema_a, ref nodes_a) = groups_a[ai];
        for (idx, na) in nodes_a.iter().enumerate() {
            let pos = if schema_a.ordered_by_user() {
                Some(compute_position_in_list(nodes_a, idx))
            } else {
                None
            };
            if let Some(old) = a.sub_tree(&na.path()) {
                changes.push(Change {
                    path: na.path(),
                    kind: ChangeKind::Deleted {
                        old,
                        former_position: pos,
                    },
                });
            }
        }
        ai += 1;
    }

    while ib < groups_b.len() {
        let (schema_b, ref nodes_b) = groups_b[ib];
        for (idx, count) in nodes_b.iter().enumerate() {
            let pos = if schema_b.ordered_by_user() {
                Some(compute_position_in_list(nodes_b, idx))
            } else {
                None
            };
            if let Some(content) = b.sub_tree(&count.path()) {
                changes.push(Change {
                    path: count.path(),
                    kind: ChangeKind::Created {
                        content,
                        position: pos,
                    },
                });
            }
        }
        ib += 1;
    }

    Ok(())
}

fn group_by_schema_node<'a>(
    children: Vec<NodeView<'a>>,
) -> Vec<(NodeSchema<'a>, Vec<NodeView<'a>>)> {
    let mut groups: Vec<(NodeSchema<'a>, Vec<NodeView<'a>>)> = Vec::new();
    for e in children {
        let s = e.schema();
        if let Some((dernier_schema, list)) = groups.last_mut()
            && *dernier_schema == s
        {
            list.push(e);
            continue;
        }
        groups.push((s, vec![e]));
    }
    groups
}

/// Diff for a group of instances of the same schema node.
fn diff_group_schema(
    a: &DataTree,
    b: &DataTree,
    schema: NodeSchema<'_>,
    nodes_a: &[NodeView<'_>],
    nodes_b: &[NodeView<'_>],
    changes: &mut Vec<Change>,
) -> Result<(), DataError> {
    match schema.kind() {
        NodeKind::Leaf => {
            if let (Some(na), Some(count)) = (nodes_a.first(), nodes_b.first())
                && let (Some(v_a), Some(v_b)) = (na.value(), count.value())
                && !equal_for_diff(schema, v_a, v_b)
            {
                changes.push(Change {
                    path: count.path(),
                    kind: ChangeKind::ModifiedValue {
                        prior: v_a.clone(),
                        after: v_b.clone(),
                    },
                });
            }
        }
        NodeKind::Container { presence } => {
            if let (Some(na), Some(count)) = (nodes_a.first(), nodes_b.first()) {
                let _ = presence;
                diff_children(a, b, na.children(), count.children(), changes)?;
            }
        }
        NodeKind::List | NodeKind::LeavesList => {
            if schema.ordered_by_user() {
                diff_user_list(a, b, schema, nodes_a, nodes_b, changes)?;
            } else {
                diff_system_list(a, b, schema, nodes_a, nodes_b, changes)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Compares a leaf in the A → B direction of the diff.
///
/// A JSON string targets the `string` branch of a union even if another branch accepts the same
/// text. This representation request must therefore be propagated as `ModifiedValue`. In the
/// reverse direction, a string value later read back as a non-string branch (for example XML) is the
/// same data and produces no diff. List keys keep the symmetric canonical
/// comparison `equal_for_node`, because their identity does not depend on the lexically re-read branch.
fn equal_for_diff(node: NodeSchema<'_>, a: &DataValue, b: &DataValue) -> bool {
    if a == b {
        return true;
    }
    if !node
        .leaf_type()
        .is_some_and(|t| t.resolved_type().kind() == nos_yang::schema::TypeKind::Union)
    {
        return false;
    }

    let Ok(canonique_a) = node.canonize(&a.canonical_form()) else {
        return false;
    };
    let Ok(canonique_b) = node.canonize(&b.canonical_form()) else {
        return false;
    };
    if canonique_a.text != canonique_b.text {
        return false;
    }

    !(matches!(b, DataValue::Chain(_)) && !matches!(a, DataValue::Chain(_)))
}

/// Diff of a list or leaf-list `ordered-by system`.
fn diff_system_list(
    a: &DataTree,
    b: &DataTree,
    schema: NodeSchema<'_>,
    nodes_a: &[NodeView<'_>],
    nodes_b: &[NodeView<'_>],
    changes: &mut Vec<Change>,
) -> Result<(), DataError> {
    let mut sorted_a: Vec<_> = nodes_a
        .iter()
        .map(|view| (key_sort_normalized(view, schema), view))
        .collect();
    let mut sorted_b: Vec<_> = nodes_b
        .iter()
        .map(|view| (key_sort_normalized(view, schema), view))
        .collect();
    sorted_a.sort_by(|(cle_a, _), (cle_b, _)| compare_keys(schema, cle_a, cle_b));
    sorted_b.sort_by(|(cle_a, _), (cle_b, _)| compare_keys(schema, cle_a, cle_b));

    let mut ai = 0;
    let mut ib = 0;

    while ai < sorted_a.len() && ib < sorted_b.len() {
        let (cle_a, na) = &sorted_a[ai];
        let (cle_b, count) = &sorted_b[ib];

        match compare_keys(schema, cle_a, cle_b) {
            std::cmp::Ordering::Less => {
                if let Some(old) = a.sub_tree(&na.path()) {
                    changes.push(Change {
                        path: na.path(),
                        kind: ChangeKind::Deleted {
                            old,
                            former_position: None,
                        },
                    });
                }
                ai += 1;
            }
            std::cmp::Ordering::Greater => {
                if let Some(content) = b.sub_tree(&count.path()) {
                    changes.push(Change {
                        path: count.path(),
                        kind: ChangeKind::Created {
                            content,
                            position: None,
                        },
                    });
                }
                ib += 1;
            }
            std::cmp::Ordering::Equal => {
                if schema.kind() == NodeKind::List {
                    diff_children(a, b, na.children(), count.children(), changes)?;
                }
                ai += 1;
                ib += 1;
            }
        }
    }

    while ai < sorted_a.len() {
        let na = sorted_a[ai].1;
        if let Some(old) = a.sub_tree(&na.path()) {
            changes.push(Change {
                path: na.path(),
                kind: ChangeKind::Deleted {
                    old,
                    former_position: None,
                },
            });
        }
        ai += 1;
    }

    while ib < sorted_b.len() {
        let count = sorted_b[ib].1;
        if let Some(content) = b.sub_tree(&count.path()) {
            changes.push(Change {
                path: count.path(),
                kind: ChangeKind::Created {
                    content,
                    position: None,
                },
            });
        }
        ib += 1;
    }

    Ok(())
}

#[derive(Debug, Clone)]
struct CommonEntry {
    predicate: Predicate,
    key: SortKey,
    idx_a: usize,
}

/// Diff of a list or leaf-list `ordered-by user`.
fn diff_user_list(
    a: &DataTree,
    b: &DataTree,
    schema: NodeSchema<'_>,
    nodes_a: &[NodeView<'_>],
    nodes_b: &[NodeView<'_>],
    changes: &mut Vec<Change>,
) -> Result<(), DataError> {
    let mut map_a: HashMap<Predicate, usize> = HashMap::with_capacity(nodes_a.len());
    for (i, na) in nodes_a.iter().enumerate() {
        map_a.insert(na.step().predicate, i);
    }

    let mut set_b: HashSet<Predicate> = HashSet::with_capacity(nodes_b.len());
    for count in nodes_b {
        set_b.insert(count.step().predicate);
    }

    let mut commons_b = Vec::new();
    for count in nodes_b {
        let pred = count.step().predicate;
        if let Some(&ai) = map_a.get(&pred) {
            commons_b.push(CommonEntry {
                predicate: pred,
                key: extract_sort_key(count, schema),
                idx_a: ai,
            });
        }
    }

    // 1. Computing the PLSC with symmetric tie-breaking
    let plsc = find_plsc(&commons_b);

    // 2. Matching deleted nodes to anchors in A
    // The anchor is the last entry of A that precedes it and exists in B
    let mut deleted_anchors: HashMap<Option<Predicate>, Vec<usize>> = HashMap::new();
    let mut current_anchor: Option<Predicate> = None;

    for (ai, na) in nodes_a.iter().enumerate() {
        let pred = na.step().predicate;
        if set_b.contains(&pred) {
            current_anchor = Some(pred);
        } else {
            deleted_anchors
                .entry(current_anchor.clone())
                .or_default()
                .push(ai);
        }
    }

    // 3. Emission in the strict order of the documentation
    // First the deleted entries having no common anchor preceding them in A
    if let Some(supps_tete) = deleted_anchors.get(&None) {
        for &ai in supps_tete {
            let na = &nodes_a[ai];
            let pos_a = compute_position_in_list(nodes_a, ai);
            if let Some(old) = a.sub_tree(&na.path()) {
                changes.push(Change {
                    path: na.path(),
                    kind: ChangeKind::Deleted {
                        old,
                        former_position: Some(pos_a),
                    },
                });
            }
        }
    }

    // Then traversal in B's order
    for (ib, count) in nodes_b.iter().enumerate() {
        let pred_b = count.step().predicate;
        if let Some(&ai) = map_a.get(&pred_b) {
            let na = &nodes_a[ai];
            // Common entry: moved if outside the PLSC
            if !plsc.contains(&pred_b) {
                let pos_a = compute_position_in_list(nodes_a, ai);
                let pos_b = compute_position_in_list(nodes_b, ib);
                changes.push(Change {
                    path: count.path(),
                    kind: ChangeKind::Moved {
                        prior: pos_a,
                        after: pos_b,
                    },
                });
            }
            // Internal changes of the entry
            if schema.kind() == NodeKind::List {
                diff_children(a, b, na.children(), count.children(), changes)?;
            }
            // Deletions attached to this anchor
            if let Some(deletions) = deleted_anchors.get(&Some(pred_b)) {
                for &ia_supp in deletions {
                    let na_delete = &nodes_a[ia_supp];
                    let pos_a = compute_position_in_list(nodes_a, ia_supp);
                    if let Some(old) = a.sub_tree(&na_delete.path()) {
                        changes.push(Change {
                            path: na_delete.path(),
                            kind: ChangeKind::Deleted {
                                old,
                                former_position: Some(pos_a),
                            },
                        });
                    }
                }
            }
        } else {
            // Entry created in B
            let pos_b = compute_position_in_list(nodes_b, ib);
            if let Some(content) = b.sub_tree(&count.path()) {
                changes.push(Change {
                    path: count.path(),
                    kind: ChangeKind::Created {
                        content,
                        position: Some(pos_b),
                    },
                });
            }
        }
    }

    Ok(())
}

/// Entries that do not move: the longest common subsequence chosen by rule B1.
///
/// `commons_b` gives, in B's order, the entries present on both sides with their rank in
/// A (`idx_a`, pairwise distinct). A common subsequence is a subsequence of `commons_b`
/// whose `idx_a` increase. Among those of maximal length, we return the one whose set
/// of keys, sorted, is lexicographically smallest (B1).
///
/// Method, O(n log n):
/// 1. `end[i]` (length of the longest subsequence ending at `i`) and `start[i]` (starting
///    at `i`) via the patience 'piles' method, with binary search;
/// 2. `i` lies on a maximal subsequence (length `L`) if and only if
///    `end[i] + start[i] - 1 == L`, and it then always occupies rank `end[i]`: these entries are arranged in
///    `L` layers. Within a layer, B's order makes `idx_a` decrease;
/// 3. take the entries by increasing key; an entry is kept if it is compatible with
///    the entries already kept. This is exact: the smallest compatible key is necessarily in
///    the minimal set (a set not containing it has, at the first divergence, a larger key
///    ). The compatible entries of a layer form an interval of that layer; keeping
///    an entry shrinks its interval by itself, then we propagate to neighbouring layers
///    (successors upward, predecessors downward), stopping as soon as an interval no
///    longer changes. Each propagation step that continues shrinks an interval by at least one
///    entry: O(n) steps in total, each in O(log n).
fn find_plsc(commons_b: &[CommonEntry]) -> HashSet<Predicate> {
    let ranks: Vec<usize> = commons_b.iter().map(|c| c.idx_a).collect();
    let mut by_key: Vec<usize> = (0..commons_b.len()).collect();
    by_key.sort_by(|&i, &j| commons_b[i].key.cmp(&commons_b[j].key).then(i.cmp(&j)));
    plsc_b1(&ranks, &by_key)
        .into_iter()
        .map(|i| commons_b[i].predicate.clone())
        .collect()
}

/// Core of [`find_plsc`]: `a` (pairwise distinct values) and `by_key` (the indices of
/// `a` by increasing key). Returns the kept indices.
fn plsc_b1(a: &[usize], by_key: &[usize]) -> Vec<usize> {
    let n = a.len();
    if n == 0 {
        return Vec::new();
    }

    // 1. Lengths of the longest increasing subsequence ending (resp. starting) at i.
    let mut end = vec![0usize; n];
    let mut stacks: Vec<usize> = Vec::new();
    for (i, &x) in a.iter().enumerate() {
        let p = stacks.partition_point(|&t| t < x);
        if p == stacks.len() {
            stacks.push(x);
        } else {
            stacks[p] = x;
        }
        end[i] = p + 1;
    }
    let l = stacks.len();
    let mut start = vec![0usize; n];
    // Right to left: we look for a decreasing sequence, hence increasing on `MAX - x`.
    let mut stacks: Vec<usize> = Vec::new();
    for i in (0..n).rev() {
        let x = usize::MAX - a[i];
        let p = stacks.partition_point(|&t| t < x);
        if p == stacks.len() {
            stacks.push(x);
        } else {
            stacks[p] = x;
        }
        start[i] = p + 1;
    }

    // 2. Layers of the entries that lie on a maximal subsequence.
    let mut layers: Vec<Vec<usize>> = vec![Vec::new(); l];
    let mut layer_rank = vec![usize::MAX; n];
    for i in 0..n {
        if end[i] + start[i] == l + 1 {
            let k = end[i] - 1;
            layer_rank[i] = layers[k].len();
            layers[k].push(i);
        }
    }

    // 3. Intervals of entries still compatible, layer by layer.
    let mut low: Vec<usize> = vec![0; l];
    let mut high: Vec<usize> = layers.iter().map(|c| c.len().saturating_sub(1)).collect();
    let mut pinned = vec![false; l];
    let mut remaining_items = l;

    for &y in by_key {
        if remaining_items == 0 {
            break;
        }
        let r = layer_rank[y];
        if r == usize::MAX {
            continue;
        }
        let k = end[y] - 1;
        if pinned[k] || r < low[k] || r > high[k] {
            continue;
        }
        pinned[k] = true;
        remaining_items -= 1;
        low[k] = r;
        high[k] = r;

        // Upward: successors of the interval of layer j - 1 in layer j.
        for j in k + 1..l {
            let prev = &layers[j - 1];
            let x_low = prev[low[j - 1]];
            let x_high = prev[high[j - 1]];
            let c = &layers[j];
            // Successors of x: further along in B (prefix excluded) and further along in A (prefix).
            let g = c.partition_point(|&z| z <= x_low);
            let d = c.partition_point(|&z| a[z] > a[x_high]).saturating_sub(1);
            let (count, nh) = (low[j].max(g), high[j].min(d));
            if (count, nh) == (low[j], high[j]) {
                break;
            }
            low[j] = count;
            high[j] = nh;
        }
        // Downward: predecessors of the interval of layer j + 1 in layer j.
        for j in (0..k).rev() {
            let next_one = &layers[j + 1];
            let z_low = next_one[low[j + 1]];
            let z_high = next_one[high[j + 1]];
            let c = &layers[j];
            let g = c.partition_point(|&x| a[x] > a[z_low]);
            let d = c.partition_point(|&x| x < z_high).saturating_sub(1);
            let (count, nh) = (low[j].max(g), high[j].min(d));
            if (count, nh) == (low[j], high[j]) {
                break;
            }
            low[j] = count;
            high[j] = nh;
        }
    }

    layers
        .iter()
        .zip(&low)
        .filter_map(|(c, &b)| c.get(b).copied())
        .collect()
}

// -------------------------------------------------------------------------------------------------
// Building the canonical edit
// -------------------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct NodeEditionInternal {
    path: DataPath,
    value: Option<DataValue>,
    operation: Option<OperationKind>,
    insertion: Option<Insertion>,
    is_deleted: bool,
    order_change: usize,
    order_tree: usize,
    children: HashMap<DataPath, NodeEditionInternal>,
}

impl NodeEditionInternal {
    fn new(path: DataPath) -> Self {
        NodeEditionInternal {
            path,
            value: None,
            operation: None,
            insertion: None,
            is_deleted: false,
            order_change: usize::MAX,
            order_tree: 0,
            children: HashMap::new(),
        }
    }
}

fn add_keys_if_list(schema: &YangContext, node: &mut NodeEditionInternal) {
    if let Ok((_, schema_node)) = node.path.resolve(schema)
        && schema_node.kind() == NodeKind::List
        && let Some(latest) = node.path.last_step()
        && let Predicate::Keys(ref kvs) = latest.predicate
    {
        for cle_schema in schema_node.keys() {
            let path_key = node
                .path
                .join(Step::simple(Some(cle_schema.module()), cle_schema.name()));
            if node.children.contains_key(&path_key) {
                continue;
            }
            if let Some((_, val_str)) = kvs.iter().find(|(k, _)| k == cle_schema.name())
                && let Ok(val) = DataValue::from_lexical(cle_schema, val_str)
            {
                node.children
                    .entry(path_key.clone())
                    .or_insert_with(|| NodeEditionInternal {
                        path: path_key,
                        value: Some(val),
                        operation: None,
                        insertion: None,
                        is_deleted: false,
                        order_change: usize::MAX,
                        order_tree: 0,
                        children: HashMap::new(),
                    });
            }
        }
    }
}

fn index_change_min(e: &NodeEditionInternal) -> usize {
    let mut min = e.order_change;
    for child in e.children.values() {
        min = min.min(index_change_min(child));
    }
    min
}

fn import_content(dest: &mut NodeEditionInternal, view: NodeView<'_>, counter: &mut usize) {
    dest.value = view.value().cloned();
    for child in view.children() {
        let mut child_dest = NodeEditionInternal::new(child.path());
        *counter += 1;
        child_dest.order_tree = *counter;
        import_content(&mut child_dest, child, counter);
        dest.children.insert(child.path(), child_dest);
    }
}

fn key_sort_edition(node: &NodeEditionInternal, schema: NodeSchema<'_>) -> SortKey {
    match schema.kind() {
        NodeKind::List => {
            let schema_keys = schema.keys();
            let mut values = Vec::with_capacity(schema_keys.len());
            let latest = node.path.last_step();
            if let Some(d) = latest
                && let Predicate::Keys(ref kvs) = d.predicate
            {
                for c_schema in schema_keys {
                    if let Some((_, v_str)) = kvs.iter().find(|(k, _)| k == c_schema.name())
                        && let Ok(v) = DataValue::from_lexical(c_schema, v_str)
                    {
                        values.push(v);
                    }
                }
            }
            SortKey(values)
        }
        NodeKind::LeavesList => {
            let latest = node.path.last_step();
            if let Some(d) = latest
                && let Predicate::DataValue(ref v_str) = d.predicate
            {
                if let Ok(v) = DataValue::from_lexical(schema, v_str) {
                    SortKey(vec![v])
                } else {
                    SortKey(Vec::new())
                }
            } else {
                SortKey(Vec::new())
            }
        }
        _ => SortKey(Vec::new()),
    }
}

struct EditBuilder {
    schema: Arc<YangContext>,
    deletion: Deletion,
    roots: HashMap<DataPath, NodeEditionInternal>,
}

impl EditBuilder {
    fn new(schema: &Arc<YangContext>, deletion: Deletion) -> Self {
        EditBuilder {
            schema: schema.clone(),
            deletion,
            roots: HashMap::new(),
        }
    }

    fn ensure_ancestors(&mut self, path: &DataPath) -> &mut NodeEditionInternal {
        let steps = path.steps();
        let root_path = match steps.first() {
            Some(e) => DataPath::from_steps(vec![e.clone()]),
            None => DataPath::root(),
        };
        let mut current = self
            .roots
            .entry(root_path.clone())
            .or_insert_with(|| NodeEditionInternal::new(root_path));

        add_keys_if_list(&self.schema, current);

        for len in 2..=steps.len() {
            let sub_path = DataPath::from_steps(steps[..len].to_vec());
            current = current
                .children
                .entry(sub_path.clone())
                .or_insert_with(|| NodeEditionInternal::new(sub_path));
            add_keys_if_list(&self.schema, current);
        }

        current
    }

    fn add_change(&mut self, idx: usize, c: &Change) {
        let del = self.deletion;
        let schema = self.schema.clone();
        let node = self.ensure_ancestors(&c.path);
        node.order_change = idx;

        match &c.kind {
            ChangeKind::Deleted { old, .. } => {
                node.operation = Some(OperationKind::from(del));
                node.is_deleted = true;
                if let Ok((_, schema_node)) = c.path.resolve(&schema)
                    && schema_node.kind() == NodeKind::LeavesList
                {
                    node.value = old.view().value().cloned();
                }
            }
            ChangeKind::Created { content, position } => {
                node.insertion = position.as_ref().map(|p| Insertion {
                    position: p.clone(),
                });
                // Graft all descendants of `content` into `node`
                let mut counter = 0;
                import_content(node, content.view(), &mut counter);
            }
            ChangeKind::ModifiedValue { after, .. } => {
                node.value = Some(after.clone());
            }
            ChangeKind::Moved { after, .. } => {
                node.insertion = Some(Insertion {
                    position: after.clone(),
                });
                if let Ok((_, schema_node)) = c.path.resolve(&schema)
                    && schema_node.kind() == NodeKind::LeavesList
                    && let Some(latest) = c.path.last_step()
                    && let Predicate::DataValue(ref s) = latest.predicate
                    && let Ok(val) = DataValue::from_lexical(schema_node, s)
                {
                    node.value = Some(val);
                }
            }
        }
    }

    fn convert_node(&self, internal: NodeEditionInternal) -> NodeEdition {
        let mut internal_children: Vec<NodeEditionInternal> =
            internal.children.into_values().collect();
        self.sort_children(&internal.path, &mut internal_children);

        let children = internal_children
            .into_iter()
            .map(|e| self.convert_node(e))
            .collect();

        NodeEdition {
            path: internal.path,
            value: internal.value,
            operation: internal.operation,
            insertion: internal.insertion,
            children,
        }
    }

    fn sort_children(&self, _parent_child: &DataPath, children: &mut [NodeEditionInternal]) {
        if children.is_empty() {
            return;
        }

        // 1. Group the children by schema node
        let mut schema_groups: Vec<(NodeSchema<'_>, Vec<NodeEditionInternal>)> = Vec::new();
        for e in children.iter().cloned() {
            if let Ok((_, s)) = e.path.resolve(&self.schema) {
                if let Some((_, list)) = schema_groups.iter_mut().find(|(gs, _)| *gs == s) {
                    list.push(e);
                } else {
                    schema_groups.push((s, vec![e]));
                }
            }
        }

        // 2. Sort each group by its kind
        for (schema, instances) in &mut schema_groups {
            if schema.ordered_by_user() {
                // User-ordered list or leaf-list:
                // Group 1: not created / not moved
                // Group 2: created or moved (carry insertion)
                let mut g1 = Vec::new();
                let mut g2 = Vec::new();

                for inst in instances.drain(..) {
                    if inst.insertion.is_some() {
                        g2.push(inst);
                    } else {
                        g1.push(inst);
                    }
                }

                g1.sort_by(|a, b| {
                    let ca = index_change_min(a);
                    let cb = index_change_min(b);
                    if ca != cb {
                        ca.cmp(&cb)
                    } else {
                        a.order_tree.cmp(&b.order_tree)
                    }
                });

                // Topological sort on g2: emitted after the created or moved entry that follows it in B,
                // tie-broken by the reverse order in changements().
                let n2 = g2.len();
                let mut predicate_index: HashMap<Predicate, usize> = HashMap::with_capacity(n2);
                for (idx, inst) in g2.iter().enumerate() {
                    if let Some(d) = inst.path.last_step() {
                        predicate_index.insert(d.predicate.clone(), idx);
                    }
                }

                let mut in_degree = vec![0usize; n2];
                let mut adj = vec![Vec::new(); n2];

                for i in 0..n2 {
                    if let Some(ref ins) = g2[i].insertion
                        && let Position::Before(ref p_suivante) = ins.position
                        && let Some(&j) = predicate_index.get(p_suivante)
                        && i != j
                    {
                        // j (the entry that follows it in B) must be emitted before i
                        adj[j].push(i);
                        in_degree[i] += 1;
                    }
                }

                let mut heap = std::collections::BinaryHeap::new();
                for i in 0..n2 {
                    if in_degree[i] == 0 {
                        heap.push((g2[i].order_change, i));
                    }
                }

                let mut g2_ordered = Vec::with_capacity(n2);
                let mut seen_items = vec![false; n2];

                while let Some((_, u)) = heap.pop() {
                    seen_items[u] = true;
                    for &v in &adj[u] {
                        in_degree[v] = in_degree[v].saturating_sub(1);
                        if in_degree[v] == 0 && !seen_items[v] {
                            heap.push((g2[v].order_change, v));
                        }
                    }
                    g2_ordered.push(u);
                }

                let mut not_seen: Vec<usize> = (0..n2).filter(|&i| !seen_items[i]).collect();
                not_seen.sort_by_key(|&i| std::cmp::Reverse(g2[i].order_change));
                g2_ordered.extend(not_seen);

                let mut g2_opts: Vec<Option<NodeEditionInternal>> =
                    g2.into_iter().map(Some).collect();
                let mut g2_final = Vec::with_capacity(n2);
                for idx in g2_ordered {
                    if let Some(inst) = g2_opts[idx].take() {
                        g2_final.push(inst);
                    }
                }

                instances.extend(g1);
                instances.extend(g2_final);
            } else if matches!(schema.kind(), NodeKind::List | NodeKind::LeavesList) {
                // System-ordered list: sorted by key / value (Value order)
                instances.sort_by(|a, b| {
                    let ca = key_sort_edition(a, *schema);
                    let cb = key_sort_edition(b, *schema);
                    ca.cmp(&cb)
                });
            }
        }

        // 3. Sort the schema groups among themselves using a strict total-order key:
        //    keys first, then enclosing choices (outermost to innermost) with deletions
        //    before creations/modifications at each choice level, then schema node rank.
        schema_groups.sort_by_key(|(sa, inst_a)| {
            choice_group_sort_key(*sa, inst_a.iter().any(|e| e.is_deleted))
        });

        // 4. Rebuild the flattened list
        let mut outcome = Vec::with_capacity(children.len());
        for (_, instances) in schema_groups {
            outcome.extend(instances);
        }
        if outcome.len() == children.len() {
            children.clone_from_slice(&outcome);
        }
    }

    fn build(mut self) -> Edition {
        let mut internal_roots: Vec<NodeEditionInternal> =
            std::mem::take(&mut self.roots).into_values().collect();
        self.sort_children(&DataPath::root(), &mut internal_roots);

        let roots = internal_roots
            .into_iter()
            .map(|r| self.convert_node(r))
            .collect();

        Edition {
            schema: self.schema.clone(),
            roots,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_yang::context::{ContextBuilder, FormatSource};

    const YANG_TEST: &str = r#"
module t-diff {
  yang-version 1.1; namespace "urn:test:diff"; prefix td;
  container racine {
    leaf nom { type string; }
    list regle {
      key id;
      ordered-by user;
      leaf id { type uint32; }
      leaf action { type string; }
    }
    list union-cle {
      key id;
      leaf id { type union { type uint8; type string; } }
    }
  }
}
"#;

    fn test_ctx() -> Arc<YangContext> {
        let ctx = ContextBuilder::new()
            .add_module_text(YANG_TEST, FormatSource::Yang)
            .expect("module valid")
            .compile()
            .expect("compilation");
        Arc::new(ctx)
    }

    #[test]
    fn normalization_sort_union_aligned_orders_lexical_and_numeric() {
        let ctx = test_ctx();
        let list = ctx.node("/t-diff:racine/union-cle").expect("list");
        let key = list.keys().into_iter().next().expect("key");
        let mut keys = [
            DataValue::Uint8(2),
            DataValue::Uint8(11),
            DataValue::Uint8(7),
        ]
        .into_iter()
        .map(|value| normalize_union_key(key, &value))
        .collect::<Vec<_>>();
        keys.sort();

        assert_eq!(
            normalize_union_key(key, &DataValue::Uint8(42)),
            DataValue::Chain("42".to_owned())
        );
        assert_eq!(
            normalize_union_key(key, &DataValue::Chain("42".to_owned())),
            DataValue::Chain("42".to_owned())
        );
        assert_eq!(
            keys,
            vec![
                DataValue::Chain("11".to_owned()),
                DataValue::Chain("2".to_owned()),
                DataValue::Chain("7".to_owned())
            ]
        );
    }

    const T_DATA: &str = r#"
module t-donnees {
  yang-version 1.1; namespace "urn:nos:test:donnees"; prefix td;
  container racine {
    leaf nom-hote { type string; }
    list regle {
      key seq;
      ordered-by user;
      leaf seq { type uint32; }
      leaf action { type enumeration { enum accepter; enum refuser; } }
    }
    list port {
      key id;
      leaf id { type uint32; }
    }
    choice mode {
      case acces { leaf vlan { type uint16; } }
      case tronc { leaf-list vlans { type uint16; } }
    }
  }
}
"#;

    fn t_data_ctx() -> Arc<YangContext> {
        let ctx = ContextBuilder::new()
            .add_module_text(T_DATA, FormatSource::Yang)
            .expect("module valid")
            .compile()
            .expect("compilation");
        Arc::new(ctx)
    }

    #[test]
    fn test_edit_created_list() {
        // exigence: BRIEF-TEST-3
        let ctx = t_data_ctx();
        let a = DataTree::new(ctx.clone());
        let mut b = DataTree::new(ctx.clone());
        b.place(
            &DataPath::parse("/t-donnees:racine/regle[seq='2']").unwrap(),
            Position::Last,
        )
        .unwrap();
        b.place(
            &DataPath::parse("/t-donnees:racine/regle[seq='3']").unwrap(),
            Position::Last,
        )
        .unwrap();

        let d = diff(&a, &b).unwrap();
        let e = d.in_revision(Deletion::Delete);

        let mut c = a.clone();
        crate::merge::apply_edition(&mut c, &e, crate::merge::DefaultOperation::Merge).unwrap();
        assert_eq!(c, b);
    }

    #[test]
    fn test_plsc_boundary_cases() {
        // exigence: BRIEF-TEST-3
        // 1. Empty list
        let empties: Vec<CommonEntry> = Vec::new();
        assert!(find_plsc(&empties).is_empty());

        // 2. Identical elements
        let cle1 = SortKey(vec![DataValue::Uint32(1)]);
        let cle2 = SortKey(vec![DataValue::Uint32(2)]);
        let pred1 = Predicate::DataValue("1".to_owned());
        let pred2 = Predicate::DataValue("2".to_owned());

        let identical_items = vec![
            CommonEntry {
                predicate: pred1.clone(),
                key: cle1.clone(),
                idx_a: 0,
            },
            CommonEntry {
                predicate: pred2.clone(),
                key: cle2.clone(),
                idx_a: 1,
            },
        ];
        let plsc = find_plsc(&identical_items);
        assert_eq!(plsc.len(), 2);
        assert!(plsc.contains(&pred1));
        assert!(plsc.contains(&pred2));

        // 3. Reversed elements [2, 1]
        let inverse_items = vec![
            CommonEntry {
                predicate: pred2.clone(),
                key: cle2.clone(),
                idx_a: 1,
            },
            CommonEntry {
                predicate: pred1.clone(),
                key: cle1.clone(),
                idx_a: 0,
            },
        ];
        let plsc_inv = find_plsc(&inverse_items);
        assert_eq!(plsc_inv.len(), 1);
        // Tie-break: key 1 is smaller than key 2
        assert!(plsc_inv.contains(&pred1));
    }

    #[test]
    fn test_edit_empty() {
        // exigence: BRIEF-TEST-3
        let ctx = test_ctx();
        let d = Difference::empty(ctx.clone());
        let e = d.in_revision(Deletion::Delete);
        assert!(e.is_empty());
        assert_eq!(e.roots.len(), 0);
        assert!(d.is_empty());
        assert_eq!(d.changes().len(), 0);
        assert_eq!(d.touched_paths().len(), 0);
        assert_eq!(d.schema().fingerprint(), ctx.fingerprint());
        assert_eq!(
            d.summary(),
            DiffSummary {
                created_items: 0,
                deleted_items: 0,
                modifies: 0,
                moved: 0,
            }
        );
    }

    #[test]
    fn test_from_changes_and_errors() {
        // exigence: BRIEF-TEST-3
        let ctx = test_ctx();
        let child_name = DataPath::parse("/t-diff:racine/nom").unwrap();
        let child_unknown = DataPath::parse("/t-diff:racine/inconnu").unwrap();

        // 1. Duplicate element
        let err_dup = Difference::from_changes(
            ctx.clone(),
            vec![
                Change {
                    path: child_name.clone(),
                    kind: ChangeKind::ModifiedValue {
                        prior: DataValue::Chain("a".to_owned()),
                        after: DataValue::Chain("b".to_owned()),
                    },
                },
                Change {
                    path: child_name.clone(),
                    kind: ChangeKind::ModifiedValue {
                        prior: DataValue::Chain("b".to_owned()),
                        after: DataValue::Chain("c".to_owned()),
                    },
                },
            ],
        );
        assert!(matches!(err_dup, Err(DataError::DuplicatedItem { .. })));

        // 2. Ancestor / descendant conflict
        let mut tree_base = DataTree::new(ctx.clone());
        tree_base.define_text(&child_name, "test").unwrap();
        let child_root = DataPath::parse("/t-diff:racine").unwrap();
        let sub_tree_root = tree_base.sub_tree(&child_root).unwrap();
        let sub_tree_name = tree_base.sub_tree(&child_name).unwrap();

        let err_conflict = Difference::from_changes(
            ctx.clone(),
            vec![
                Change {
                    path: child_root.clone(),
                    kind: ChangeKind::Deleted {
                        old: sub_tree_root,
                        former_position: None,
                    },
                },
                Change {
                    path: child_name.clone(),
                    kind: ChangeKind::Created {
                        content: sub_tree_name.clone(),
                        position: None,
                    },
                },
            ],
        );
        assert!(matches!(err_conflict, Err(DataError::Conflict { .. })));

        // 3. Unknown path
        let err_inc = Difference::from_changes(
            ctx.clone(),
            vec![Change {
                path: child_unknown,
                kind: ChangeKind::Created {
                    content: sub_tree_name,
                    position: None,
                },
            }],
        );
        assert!(matches!(err_inc, Err(DataError::UnknownPath { .. })));

        // 4. Success
        let diff_ok = Difference::from_changes(
            ctx.clone(),
            vec![Change {
                path: child_name.clone(),
                kind: ChangeKind::ModifiedValue {
                    prior: DataValue::Chain("a".to_owned()),
                    after: DataValue::Chain("b".to_owned()),
                },
            }],
        )
        .expect("diff valid");
        assert_eq!(
            diff_ok.summary(),
            DiffSummary {
                created_items: 0,
                deleted_items: 0,
                modifies: 1,
                moved: 0,
            }
        );
        assert_eq!(diff_ok.touched_paths(), vec![child_name.clone()]);
    }

    #[test]
    fn test_invert_all_kinds() {
        // exigence: BRIEF-TEST-3
        let ctx = t_data_ctx();
        let child_r1 = DataPath::parse("/t-donnees:racine/regle[seq='1']").unwrap();
        let child_r2 = DataPath::parse("/t-donnees:racine/regle[seq='2']").unwrap();
        let mut a = DataTree::new(ctx.clone());
        a.place(&child_r1, Position::Last).unwrap();
        a.place(&child_r2, Position::Last).unwrap();

        let mut b = DataTree::new(ctx.clone());
        b.place(&child_r2, Position::Last).unwrap();
        b.place(&child_r1, Position::Last).unwrap();

        let d = diff(&a, &b).unwrap();
        let inv = d.inverse();
        assert_eq!(inv.changes().len(), 1);
        let mut c = b.clone();
        apply(&mut c, &inv).unwrap();
        assert_eq!(c, a);
    }

    #[test]
    fn test_plsc_10k_30_pairs_exchanged() {
        // exigence: BRIEF-TEST-3
        let ctx = t_data_ctx();
        let mut a = DataTree::new(ctx.clone());
        for i in 0..10_000u32 {
            let cur_path = DataPath::parse(&format!("/t-donnees:racine/regle[seq='{i}']")).unwrap();
            a.place(&cur_path, Position::Last).unwrap();
        }

        let mut b = a.clone();
        // Swap 30 adjacent pairs in b
        for k in 0..30u32 {
            let i = k * 100;
            let child_i = DataPath::parse(&format!("/t-donnees:racine/regle[seq='{i}']")).unwrap();
            let next_seq = i + 2;
            let pos = if next_seq < 10_000 {
                Position::Before(Predicate::Keys(vec![(
                    "seq".to_owned(),
                    next_seq.to_string(),
                )]))
            } else {
                Position::Last
            };
            b.place(&child_i, pos).unwrap();
        }

        let t0 = std::time::Instant::now();
        let d = diff(&a, &b).unwrap();
        let duration = t0.elapsed();
        assert!(duration.as_secs() < 2, "diff took {:?}", duration);

        let mut has_copy = a.clone();
        apply(&mut has_copy, &d).unwrap();
        assert_eq!(has_copy, b);
    }

    #[test]
    fn test_point3_from_changes_refused_value_modified_key() {
        // exigence: BRIEF-TEST-3
        let ctx = t_data_ctx();
        let child_key = DataPath::parse("/t-donnees:racine/regle[seq='1']/seq").unwrap();
        let err = Difference::from_changes(
            ctx,
            vec![Change {
                path: child_key.clone(),
                kind: ChangeKind::ModifiedValue {
                    prior: DataValue::Uint32(1),
                    after: DataValue::Uint32(2),
                },
            }],
        );
        assert!(matches!(err, Err(DataError::ImmutableKey { path }) if path == child_key));
    }

    #[test]
    fn test_point3_apply_modified_value_key_after_deletion_tree_unchanged() {
        // exigence: BRIEF-TEST-3
        let ctx = t_data_ctx();
        let mut a = DataTree::new(ctx.clone());
        let child_r1 = DataPath::parse("/t-donnees:racine/regle[seq='1']").unwrap();
        let child_r2 = DataPath::parse("/t-donnees:racine/regle[seq='2']").unwrap();
        a.place(&child_r1, Position::Last).unwrap();
        a.place(&child_r2, Position::Last).unwrap();
        let copy_before = a.clone();

        let sa_r1 = a.sub_tree(&child_r1).unwrap();
        let child_key_r2 = DataPath::parse("/t-donnees:racine/regle[seq='2']/seq").unwrap();

        // Forged diff: deletes rule[1], then ValeurModifiee on the key of rule[2]
        let d = Difference {
            schema: ctx,
            changes: vec![
                Change {
                    path: child_r1,
                    kind: ChangeKind::Deleted {
                        old: sa_r1,
                        former_position: Some(Position::Before(Predicate::Keys(vec![(
                            "seq".to_owned(),
                            "2".to_owned(),
                        )]))),
                    },
                },
                Change {
                    path: child_key_r2.clone(),
                    kind: ChangeKind::ModifiedValue {
                        prior: DataValue::Uint32(2),
                        after: DataValue::Uint32(99),
                    },
                },
            ],
        };

        let res = apply(&mut a, &d);
        assert!(matches!(res, Err(DataError::ImmutableKey { .. })));
        assert_eq!(a, copy_before);
    }

    #[test]
    fn test_point3_apply_created_before_itself_tree_unchanged() {
        // exigence: BRIEF-TEST-3
        let ctx = t_data_ctx();
        let mut a = DataTree::new(ctx.clone());
        let child_r1 = DataPath::parse("/t-donnees:racine/regle[seq='1']").unwrap();
        a.place(&child_r1, Position::Last).unwrap();
        let copy_before = a.clone();

        let mut b = DataTree::new(ctx.clone());
        let child_r2 = DataPath::parse("/t-donnees:racine/regle[seq='2']").unwrap();
        b.place(&child_r2, Position::Last).unwrap();
        let sa_r2 = b.sub_tree(&child_r2).unwrap();

        // Forged diff: Created rule[2] with Avant([seq='2']) (self-reference)
        let d = Difference {
            schema: ctx,
            changes: vec![Change {
                path: child_r2,
                kind: ChangeKind::Created {
                    content: sa_r2,
                    position: Some(Position::Before(Predicate::Keys(vec![(
                        "seq".to_owned(),
                        "2".to_owned(),
                    )]))),
                },
            }],
        };

        let res = apply(&mut a, &d);
        assert!(matches!(res, Err(DataError::InvalidAttribute { .. })));
        assert_eq!(a, copy_before);
    }

    #[test]
    fn test_point4_two_created_different_cases_multiple_cases() {
        // exigence: BRIEF-TEST-3
        let ctx = t_data_ctx();
        let mut a = DataTree::new(ctx.clone());
        let copy_before = a.clone();

        let mut b1 = DataTree::new(ctx.clone());
        let child_vlan = DataPath::parse("/t-donnees:racine/vlan").unwrap();
        b1.define_leaf(&child_vlan, DataValue::Uint16(10)).unwrap();
        let sa_vlan = b1.sub_tree(&child_vlan).unwrap();

        let mut b2 = DataTree::new(ctx.clone());
        let child_vlans = DataPath::parse("/t-donnees:racine/vlans[.='20']").unwrap();
        b2.define_leaf(&child_vlans, DataValue::Uint16(20)).unwrap();
        let sa_vlans = b2.sub_tree(&child_vlans).unwrap();

        let d = Difference {
            schema: ctx,
            changes: vec![
                Change {
                    path: child_vlan,
                    kind: ChangeKind::Created {
                        content: sa_vlan,
                        position: None,
                    },
                },
                Change {
                    path: child_vlans,
                    kind: ChangeKind::Created {
                        content: sa_vlans,
                        position: None,
                    },
                },
            ],
        };

        let res = apply(&mut a, &d);
        assert!(matches!(res, Err(DataError::MultipleCases { .. })));
        assert_eq!(a, copy_before);
    }

    #[test]
    fn test_point4_delete_descendant_sibling_does_not_delete_sibling() {
        // exigence: BRIEF-TEST-3
        let ctx = t_data_ctx();
        let mut a = DataTree::new(ctx.clone());
        let child_vlan = DataPath::parse("/t-donnees:racine/vlan").unwrap();
        a.define_leaf(&child_vlan, DataValue::Uint16(10)).unwrap();
        let copy_before = a.clone();

        let mut b = DataTree::new(ctx.clone());
        let child_vlans = DataPath::parse("/t-donnees:racine/vlans[.='20']").unwrap();
        b.define_leaf(&child_vlans, DataValue::Uint16(20)).unwrap();
        let sa_vlans = b.sub_tree(&child_vlans).unwrap();

        let d = Difference {
            schema: ctx,
            changes: vec![Change {
                path: child_vlans,
                kind: ChangeKind::Created {
                    content: sa_vlans,
                    position: None,
                },
            }],
        };

        let res = apply(&mut a, &d);
        assert!(matches!(res, Err(DataError::MultipleCases { .. })));
        assert_eq!(a, copy_before);
    }

    #[test]
    fn test_point5_apply_10k_creations_user_list_perf() {
        // exigence: BRIEF-TEST-3
        let ctx = t_data_ctx();
        let a = DataTree::new(ctx.clone());
        let mut b = DataTree::new(ctx.clone());

        let mut changes = Vec::with_capacity(10_000);
        for i in 0..10_000u32 {
            let cur_path = DataPath::parse(&format!("/t-donnees:racine/regle[seq='{i}']")).unwrap();
            b.place(&cur_path, Position::Last).unwrap();
            let sa = b.sub_tree(&cur_path).unwrap();
            changes.push(Change {
                path: cur_path,
                kind: ChangeKind::Created {
                    content: sa,
                    position: Some(Position::Last),
                },
            });
        }

        let d = Difference {
            schema: ctx,
            changes,
        };

        let mut tree = a;
        let t0 = std::time::Instant::now();
        apply(&mut tree, &d).unwrap();
        let duration = t0.elapsed();
        assert!(
            duration.as_secs() < 5,
            "applying 10k creations took {:?}",
            duration
        );
        assert_eq!(tree, b);
    }

    #[test]
    fn test_point6_topological_edit_counterexample() {
        // exigence: BRIEF-TEST-3
        let ctx = t_data_ctx();
        let mut a = DataTree::new(ctx.clone());
        for &s in &[1, 2, 3, 4, 5] {
            let cur_path = DataPath::parse(&format!("/t-donnees:racine/regle[seq='{s}']")).unwrap();
            a.place(&cur_path, Position::Last).unwrap();
        }

        let mut b = DataTree::new(ctx.clone());
        for &s in &[3, 4, 5, 1, 2] {
            let cur_path = DataPath::parse(&format!("/t-donnees:racine/regle[seq='{s}']")).unwrap();
            b.place(&cur_path, Position::Last).unwrap();
        }

        let d = diff(&a, &b).unwrap();
        let ed_inv = d.inverse().in_revision(Deletion::Delete);

        let mut b_copy = b;
        crate::merge::apply_edition(&mut b_copy, &ed_inv, crate::merge::DefaultOperation::Merge)
            .unwrap();
        assert_eq!(b_copy, a);
    }

    #[test]
    fn test_point8_system_edit_increasing_keys_value_order() {
        // exigence: BRIEF-TEST-3
        let ctx = t_data_ctx();
        let a = DataTree::new(ctx.clone());
        let mut b = DataTree::new(ctx.clone());
        let child_p9 = DataPath::parse("/t-donnees:racine/port[id='9']").unwrap();
        let child_p10 = DataPath::parse("/t-donnees:racine/port[id='10']").unwrap();
        b.create(&child_p9).unwrap();
        b.create(&child_p10).unwrap();

        let d = diff(&a, &b).unwrap();
        let ed = d.in_revision(Deletion::Delete);
        // Root children must be ordered: port[id='9'] before port[id='10']
        let root_edit = &ed.roots[0];
        assert_eq!(root_edit.children.len(), 2);
        assert_eq!(root_edit.children[0].path, child_p9);
        assert_eq!(root_edit.children[1].path, child_p10);
    }

    // ---------------------------------------------------------------------------------------------
    // Tests added in the second review (tie-break B1, rollback journal, top level).
    // ---------------------------------------------------------------------------------------------

    const T_FIRST: &str = r#"
module t-premier {
  yang-version 1.1; namespace "urn:test:premier"; prefix tp;
  list top { key id; ordered-by user; leaf id { type uint32; } }
  choice c {
    case x { leaf lx { type string; } }
    case y { leaf ly { type string; } }
  }
  container boite {
    leaf mtu { type uint16; default 1500; }
    list liste { key id; ordered-by user; leaf id { type uint32; } }
    choice mode {
      case cas-liste { list entree { key id; ordered-by user; leaf id { type uint32; } } }
      case cas-autre { leaf rien { type string; } }
    }
  }
}
"#;

    fn t_first_ctx() -> Arc<YangContext> {
        let ctx = ContextBuilder::new()
            .add_module_text(T_FIRST, FormatSource::Yang)
            .expect("module valid")
            .compile()
            .expect("compilation");
        Arc::new(ctx)
    }

    fn cur_path(text: &str) -> DataPath {
        DataPath::parse(text).expect("path valid")
    }

    fn key_id(id: u32) -> Predicate {
        Predicate::Keys(vec![("id".to_owned(), id.to_string())])
    }

    /// Order of list entries (value of the first key, or value of the entry).
    fn order_list(tree: &DataTree, parent: &str, name: &str) -> Vec<String> {
        let children = if parent.is_empty() {
            tree.roots()
        } else {
            tree.obtain(&cur_path(parent))
                .map(|v| v.children())
                .unwrap_or_default()
        };
        children
            .into_iter()
            .filter(|e| e.name() == name)
            .map(|e| match e.step().predicate {
                Predicate::Keys(c) => c[0].1.clone(),
                Predicate::DataValue(v) => v,
                Predicate::NoneValue => String::new(),
            })
            .collect()
    }

    /// Path and 'default' mark of each node (the `==` equality of trees ignores marks).
    fn marks(tree: &DataTree) -> Vec<(DataPath, bool)> {
        tree.browse().map(|(c, v)| (c, v.is_default())).collect()
    }

    fn entry(key: u32, idx_a: usize) -> CommonEntry {
        CommonEntry {
            predicate: Predicate::DataValue(key.to_string()),
            key: SortKey(vec![DataValue::Uint32(key)]),
            idx_a,
        }
    }

    /// Exhaustive search: among the increasing subsequences (on `idx_a`) of maximal length,
    /// the one whose sorted set of keys is the smallest.
    fn plsc_exhaustive(commons: &[CommonEntry]) -> Vec<u32> {
        let n = commons.len();
        let mut best: Option<Vec<u32>> = None;
        for masked in 0u32..(1u32 << n) {
            let chosen_items: Vec<usize> = (0..n).filter(|i| masked & (1 << i) != 0).collect();
            if chosen_items
                .windows(2)
                .any(|w| commons[w[0]].idx_a >= commons[w[1]].idx_a)
            {
                continue;
            }
            let mut keys: Vec<u32> = chosen_items
                .iter()
                .map(|&i| match commons[i].key.0[0] {
                    DataValue::Uint32(v) => v,
                    _ => u32::MAX,
                })
                .collect();
            keys.sort_unstable();
            best = match best {
                None => Some(keys),
                Some(m) if keys.len() > m.len() || (keys.len() == m.len() && keys < m) => {
                    Some(keys)
                }
                Some(m) => Some(m),
            };
        }
        best.unwrap_or_default()
    }

    fn keys_of(plsc: &HashSet<Predicate>) -> Vec<u32> {
        let mut v: Vec<u32> = plsc
            .iter()
            .map(|p| match p {
                Predicate::DataValue(s) => s.parse().expect("integer"),
                _ => u32::MAX,
            })
            .collect();
        v.sort_unstable();
        v
    }

    fn permutations(n: usize) -> Vec<Vec<usize>> {
        fn rec(remains: &mut Vec<usize>, current: &mut Vec<usize>, output: &mut Vec<Vec<usize>>) {
            if remains.is_empty() {
                output.push(current.clone());
                return;
            }
            for i in 0..remains.len() {
                let x = remains.remove(i);
                current.push(x);
                rec(remains, current, output);
                current.pop();
                remains.insert(i, x);
            }
        }
        let mut output = Vec::new();
        rec(&mut (0..n).collect(), &mut Vec::new(), &mut output);
        output
    }

    fn rule(seq: u32) -> DataPath {
        cur_path(&format!("/t-donnees:racine/regle[seq='{seq}']"))
    }

    #[test]
    fn b1_counter_example_2341_3124() {
        // exigence: RFC7950-7.8.6-MUST-1
        // A = [2, 3, 4, 1], B = [3, 1, 2, 4]: length 2; candidates {1, 3}, {2, 4}, {3, 4};
        // B1 keeps {1, 3}, so 2 and 4 are moved.
        let a = [2u32, 3, 4, 1];
        let b = [3u32, 1, 2, 4];
        let commons: Vec<CommonEntry> = b
            .iter()
            .map(|k| entry(*k, a.iter().position(|x| x == k).expect("common")))
            .collect();
        assert_eq!(keys_of(&find_plsc(&commons)), vec![1, 3]);

        // Same end to end with `diff`.
        let ctx = t_data_ctx();
        let mut ta = DataTree::new(ctx.clone());
        let mut tb = DataTree::new(ctx);
        for k in a {
            ta.place(&rule(k), Position::Last).expect("place");
        }
        for k in b {
            tb.place(&rule(k), Position::Last).expect("place");
        }
        let d = diff(&ta, &tb).expect("diff");
        let moved: Vec<DataPath> = d
            .changes()
            .iter()
            .filter(|c| matches!(c.kind, ChangeKind::Moved { .. }))
            .map(|c| c.path.clone())
            .collect();
        assert_eq!(moved, vec![rule(2), rule(4)]);
        assert_eq!(d.inverse(), diff(&tb, &ta).expect("diff inverse"));
        let mut c = ta.clone();
        apply(&mut c, &d).expect("apply");
        assert_eq!(c, tb);
    }

    #[test]
    fn b1_exhaustive_until_7_entries() {
        // exigence: RFC7950-7.8.6-MUST-1
        // All permutations up to 7 entries. Up to 5 entries, all key assignments are
        // tried; at 6 and 7, three assignments (identity, reverse, mixed).
        for n in 0..=7usize {
            let perms = permutations(n);
            let orders_keys: Vec<Vec<usize>> = if n <= 5 {
                perms.clone()
            } else {
                vec![
                    (0..n).collect(),
                    (0..n).rev().collect(),
                    (0..n).map(|i| (i * 5 + 2) % n).collect(),
                ]
            };
            for keys in &orders_keys {
                for perm in &perms {
                    // perm[j] = rank in A of entry j of B; the entry of rank r has key keys[r].
                    let commons: Vec<CommonEntry> =
                        perm.iter().map(|&ai| entry(keys[ai] as u32, ai)).collect();
                    let expected = plsc_exhaustive(&commons);
                    assert_eq!(
                        keys_of(&find_plsc(&commons)),
                        expected,
                        "perm {perm:?}, keys {keys:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn b1_10k_30_pairs_exchanged_moved_and_duration() {
        // exigence: BRIEF-PERF-1
        let ctx = t_data_ctx();
        let mut a = DataTree::new(ctx);
        for i in 0..10_000u32 {
            a.place(&rule(i), Position::Last).expect("place");
        }
        let mut b = a.clone();
        for k in 0..30u32 {
            let i = k * 300 + 7;
            // Swap of i and i + 1: i moves before i + 2.
            b.place(
                &rule(i),
                Position::Before(Predicate::Keys(vec![(
                    "seq".to_owned(),
                    (i + 2).to_string(),
                )])),
            )
            .expect("place");
        }
        let t0 = std::time::Instant::now();
        let d = diff(&a, &b).expect("diff");
        let duration = t0.elapsed();
        assert_eq!(d.summary().moved, 30);
        assert_eq!(d.changes().len(), 30);
        // B1: in each swapped pair (i + 1, i), the entry with the smaller key (i) stays; it is
        // therefore i + 1 that is moved.
        for k in 0..30u32 {
            let i = k * 300 + 7;
            assert_eq!(d.changes()[k as usize].path, rule(i + 1));
        }
        let mut c = a.clone();
        apply(&mut c, &d).expect("apply");
        assert_eq!(c, b);
        assert!(duration.as_secs() < 2, "diff took {duration:?}");
    }

    fn two_crossed_creations(ctx: &Arc<YangContext>) -> Vec<Change> {
        let mut source = DataTree::new(ctx.clone());
        for i in [10u32, 11] {
            source
                .place(
                    &cur_path(&format!("/t-premier:boite/liste[id='{i}']")),
                    Position::Last,
                )
                .expect("place");
        }
        [(10u32, 11u32), (11, 10)]
            .into_iter()
            .map(|(i, j)| {
                let path = cur_path(&format!("/t-premier:boite/liste[id='{i}']"));
                Change {
                    kind: ChangeKind::Created {
                        content: source.sub_tree(&path).expect("entry"),
                        position: Some(Position::Before(key_id(j))),
                    },
                    path,
                }
            })
            .collect()
    }

    #[test]
    fn apply_failure_returns_origin_order() {
        // exigence: RFC7950-7.8.6-MUST-1
        // A = [1, 2, 3]; the diff deletes 2, moves 1 to last, then two creations that
        // refer to each other fail: the tree must return to [1, 2, 3].
        let ctx = t_first_ctx();
        let mut a = DataTree::new(ctx.clone());
        for i in 1..=3u32 {
            a.place(
                &cur_path(&format!("/t-premier:boite/liste[id='{i}']")),
                Position::Last,
            )
            .expect("place");
        }
        let copy = a.clone();
        let mut changes = vec![
            Change {
                path: cur_path("/t-premier:boite/liste[id='2']"),
                kind: ChangeKind::Deleted {
                    old: a
                        .sub_tree(&cur_path("/t-premier:boite/liste[id='2']"))
                        .expect("2"),
                    former_position: Some(Position::Before(key_id(3))),
                },
            },
            Change {
                path: cur_path("/t-premier:boite/liste[id='1']"),
                kind: ChangeKind::Moved {
                    prior: Position::Before(key_id(2)),
                    after: Position::Last,
                },
            },
        ];
        changes.extend(two_crossed_creations(&ctx));
        let d = Difference {
            schema: ctx,
            changes,
        };
        assert!(apply(&mut a, &d).is_err());
        assert_eq!(
            order_list(&a, "/t-premier:boite", "liste"),
            vec!["1", "2", "3"]
        );
        assert_eq!(a, copy);
        assert_eq!(marks(&a), marks(&copy));
    }

    #[test]
    fn apply_failure_guard_brand_default() {
        // exigence: RFC6243-2.3.3-MUST-2
        let ctx = t_first_ctx();
        let mut a = DataTree::new(ctx.clone());
        let mtu = cur_path("/t-premier:boite/mtu");
        a.define_default(&mtu, DataValue::Uint16(1500))
            .expect("default");
        a.place(&cur_path("/t-premier:boite/liste[id='1']"), Position::Last)
            .expect("place");
        let copy = a.clone();
        let mut changes = vec![Change {
            path: mtu.clone(),
            kind: ChangeKind::ModifiedValue {
                prior: DataValue::Uint16(1500),
                after: DataValue::Uint16(9000),
            },
        }];
        changes.extend(two_crossed_creations(&ctx));
        let d = Difference {
            schema: ctx,
            changes,
        };
        assert!(apply(&mut a, &d).is_err());
        let view = a.obtain(&mtu).expect("mtu present");
        assert_eq!(view.value(), Some(&DataValue::Uint16(1500)));
        assert!(view.is_default());
        assert_eq!(a, copy);
        assert_eq!(marks(&a), marks(&copy));
    }

    #[test]
    fn first_level_before_existing_entry() {
        // exigence: RFC7950-7.8.6-MUST-1
        // Top-level user list: A = [1], B = [2, 1]: `Created` of 2 `Before(1)`.
        let ctx = t_first_ctx();
        let mut a = DataTree::new(ctx.clone());
        a.place(&cur_path("/t-premier:top[id='1']"), Position::Last)
            .expect("place");
        let mut b = DataTree::new(ctx);
        b.place(&cur_path("/t-premier:top[id='2']"), Position::Last)
            .expect("place");
        b.place(&cur_path("/t-premier:top[id='1']"), Position::Last)
            .expect("place");
        let d = diff(&a, &b).expect("diff");
        apply(&mut a, &d).expect("apply at the first level");
        assert_eq!(a, b);
        assert_eq!(order_list(&a, "", "top"), vec!["2", "1"]);
    }

    #[test]
    fn first_level_multiple_cases() {
        // exigence: RFC7950-7.8.6-MUST-1
        // Top-level choice: `lx` exists and is not deleted; creating `ly` gives CasMultiples.
        let ctx = t_first_ctx();
        let mut a = DataTree::new(ctx.clone());
        a.define_text(&cur_path("/t-premier:lx"), "x").expect("lx");
        let copy = a.clone();
        let mut source = DataTree::new(ctx.clone());
        source
            .define_text(&cur_path("/t-premier:ly"), "y")
            .expect("ly");
        let d = Difference {
            schema: ctx,
            changes: vec![Change {
                path: cur_path("/t-premier:ly"),
                kind: ChangeKind::Created {
                    content: source.sub_tree(&cur_path("/t-premier:ly")).expect("ly"),
                    position: None,
                },
            }],
        };
        let res = apply(&mut a, &d);
        assert!(
            matches!(res, Err(DataError::MultipleCases { .. })),
            "{res:?}"
        );
        assert_eq!(a, copy);
    }

    #[test]
    fn list_in_case_many_creations_duration() {
        // exigence: BRIEF-PERF-1
        // User list placed in a `case`: n existing entries, n created entries. We
        // compare n = 2 000 and n = 8 000: a linear (or n log n) cost is multiplied by 4 to 5,
        // a quadratic cost by 16. The comparison does not depend on the machine's speed.
        fn measure_run(n: u32) -> std::time::Duration {
            let ctx = t_first_ctx();
            let mut a = DataTree::new(ctx);
            for i in 0..n {
                a.place(
                    &cur_path(&format!("/t-premier:boite/entree[id='{i}']")),
                    Position::Last,
                )
                .expect("place");
            }
            let mut b = a.clone();
            for i in n..2 * n {
                b.place(
                    &cur_path(&format!("/t-premier:boite/entree[id='{i}']")),
                    Position::Last,
                )
                .expect("place");
            }
            let d = diff(&a, &b).expect("diff");
            assert_eq!(d.summary().created_items, n as usize);
            let t0 = std::time::Instant::now();
            apply(&mut a, &d).expect("apply");
            let duration = t0.elapsed();
            assert_eq!(a, b);
            duration
        }
        let small = measure_run(2_000);
        let big = measure_run(8_000);
        assert!(
            big < small * 10,
            "growth too strong: {small:?} for 2,000, {big:?} for 8,000"
        );
        assert!(big.as_secs() < 10, "apply took {big:?}");
    }

    #[test]
    fn homonymous_augmented_user_lists_and_nested_choices_preserve_i7_and_i8() {
        const BASE: &str = r#"
        module diff-base {
          yang-version 1.1; namespace "urn:test:diff:base"; prefix db;
          container box {
            choice outer {
              case c1 {
                choice inner {
                  case ic1 { leaf x { type string; } }
                  case ic2 { leaf y { type string; } }
                }
              }
              case c2 { leaf z { type string; } }
            }
          }
        }
        "#;
        const AUG1: &str = r#"
        module diff-aug1 {
          yang-version 1.1; namespace "urn:test:diff:aug1"; prefix da1;
          import diff-base { prefix db; }
          augment "/db:box" {
            list rule { key id; ordered-by user; leaf id { type string; } }
          }
        }
        "#;
        const AUG2: &str = r#"
        module diff-aug2 {
          yang-version 1.1; namespace "urn:test:diff:aug2"; prefix da2;
          import diff-base { prefix db; }
          augment "/db:box" {
            list rule { key id; ordered-by user; leaf id { type string; } }
          }
        }
        "#;
        let Ok(b1) = ContextBuilder::new().add_module_text(BASE, FormatSource::Yang) else {
            panic!("base");
        };
        let Ok(b2) = b1.add_module_text(AUG1, FormatSource::Yang) else {
            panic!("aug1");
        };
        let Ok(b3) = b2.add_module_text(AUG2, FormatSource::Yang) else {
            panic!("aug2");
        };
        let Ok(compiled) = b3.compile() else {
            panic!("compile");
        };
        let ctx = Arc::new(compiled);

        let mut a = DataTree::new(Arc::clone(&ctx));
        assert!(a.define_text(&cur_path("/diff-base:box/z"), "old").is_ok());
        assert!(
            a.place(
                &cur_path("/diff-base:box/diff-aug1:rule[id='k1']"),
                Position::Last
            )
            .is_ok()
        );
        assert!(
            a.place(
                &cur_path("/diff-base:box/diff-aug1:rule[id='k2']"),
                Position::Last
            )
            .is_ok()
        );
        assert!(
            a.place(
                &cur_path("/diff-base:box/diff-aug2:rule[id='k2']"),
                Position::Last
            )
            .is_ok()
        );
        assert!(
            a.place(
                &cur_path("/diff-base:box/diff-aug2:rule[id='k1']"),
                Position::Last
            )
            .is_ok()
        );

        let mut b = DataTree::new(Arc::clone(&ctx));
        assert!(b.define_text(&cur_path("/diff-base:box/x"), "new").is_ok());
        assert!(
            b.place(
                &cur_path("/diff-base:box/diff-aug1:rule[id='k2']"),
                Position::Last
            )
            .is_ok()
        );
        assert!(
            b.place(
                &cur_path("/diff-base:box/diff-aug1:rule[id='k1']"),
                Position::Last
            )
            .is_ok()
        );
        assert!(
            b.place(
                &cur_path("/diff-base:box/diff-aug2:rule[id='k1']"),
                Position::Last
            )
            .is_ok()
        );
        assert!(
            b.place(
                &cur_path("/diff-base:box/diff-aug2:rule[id='k2']"),
                Position::Last
            )
            .is_ok()
        );

        let Ok(d) = diff(&a, &b) else {
            panic!("diff");
        };
        let mut copy_i7 = a.clone();
        assert!(apply(&mut copy_i7, &d).is_ok());
        assert_eq!(copy_i7, b);

        let ed = d.in_revision(Deletion::Delete);
        let mut copy_i8 = a;
        assert!(
            crate::merge::apply_edition(&mut copy_i8, &ed, crate::merge::DefaultOperation::Merge)
                .is_ok()
        );
        assert_eq!(copy_i8, b);
    }
}
