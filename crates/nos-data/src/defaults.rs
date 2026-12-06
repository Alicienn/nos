//! Default values and `with-defaults` modes (WP102 contract).
//!
//! RFC 7950 §7.6.1 (leaf), §7.7.2 (leaf-list), §7.9.3 (default case); RFC 6243.
//!
//! # Default "in use"
//!
//! The default of a leaf (or of a leaf-list) is **in use** if:
//! - the leaf has no value in the tree (leaf-list: no entry); and
//! - we take its nearest schema ancestor that is a `case`, a `list` or a container with
//!   `presence` (containers without `presence` are ignored):
//!   - none: the default is in use;
//!   - a `case`: in use if a node of that case exists in the tree, or if the case is the
//!     default case of its choice (`NodeSchema::case_default_value`) and no node of another case of the choice exists;
//!     the rule then applies recursively to the reference ancestor of this choice;
//!   - a `list` or a container with `presence`: in use if this ancestor exists in the tree.
//!
//! The defaults come from `NodeSchema::defaults()` (canonical text, read by `DataValue::from_lexical`).
//! The nodes for which `a_condition_when()` is true, and their descendants, are ignored in J1
//! (`full_form` adds nothing to them, `reduced_form` removes nothing from them). The `config false` nodes
//! are treated like the others (their defaults are added and removed); the functions do not
//! look at the scope.
//!
//! # Intended use by M5
//!
//! To avoid the false differences described in the NSO documentation (development guide, handling of
//! default values on devices), M5 compares `reduced_form(saved config)` and
//! `reduced_form(config read_data)`, whatever the base mode of the device.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use nos_yang::context::SchemaNodeId;
use nos_yang::schema::{NodeKind, NodeSchema};

use crate::errors::DataError;
use crate::path::{DataPath, Predicate, Step};
use crate::tree::{DataTree, NodeView};
use crate::value::DataValue;

/// Retrieval mode `with-defaults` (RFC 6243 §3).
///
/// ```
/// use nos_data::defaults::DefaultMode;
///
/// assert_eq!(DefaultMode::Reduce.parameter(), "trim");
/// assert_eq!(DefaultMode::from_parameter("report-all-tagged"), Some(DefaultMode::ReportAllBrands));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DefaultMode {
    /// `report-all`: all nodes, defaults included.
    ReportAll,
    /// `trim`: no node equal to its default.
    Reduce,
    /// `explicit`: the nodes set by a client, even equal to the default; not those of the server.
    Explicit,
    /// `report-all-tagged`: like `report-all`, the server's defaults carry `wd:default="true"`.
    ReportAllBrands,
}

impl DefaultMode {
    /// Value of the parameter `<with-defaults>`: `report-all`, `trim`, `explicit`, `report-all-tagged`.
    ///
    /// ```
    /// use nos_data::defaults::DefaultMode;
    ///
    /// assert_eq!(DefaultMode::Explicit.parameter(), "explicit");
    /// ```
    pub fn parameter(&self) -> &'static str {
        match self {
            DefaultMode::ReportAll => "report-all",
            DefaultMode::Reduce => "trim",
            DefaultMode::Explicit => "explicit",
            DefaultMode::ReportAllBrands => "report-all-tagged",
        }
    }

    /// Reads the value of a parameter (case-sensitive); `None` if unknown.
    ///
    /// ```
    /// use nos_data::defaults::DefaultMode;
    ///
    /// assert_eq!(DefaultMode::from_parameter("trim"), Some(DefaultMode::Reduce));
    /// assert_eq!(DefaultMode::from_parameter("TRIM"), None);
    /// ```
    pub fn from_parameter(text: &str) -> Option<DefaultMode> {
        match text {
            "report-all" => Some(DefaultMode::ReportAll),
            "trim" => Some(DefaultMode::Reduce),
            "explicit" => Some(DefaultMode::Explicit),
            "report-all-tagged" => Some(DefaultMode::ReportAllBrands),
            _ => None,
        }
    }
}

/// Capability `urn:ietf:params:netconf:capability:with-defaults:1.0` of a device (RFC 6243 §4).
///
/// ```no_run
/// use nos_data::defaults::{CapabilityWithDefaults, DefaultMode};
/// # fn main() -> Result<(), nos_data::errors::DataError> {
/// let c = CapabilityWithDefaults::parse(
///     "urn:ietf:params:netconf:capability:with-defaults:1.0?basic-mode=explicit&also-supported=report-all,trim",
/// )?;
/// assert_eq!(c.map(|c| c.base), Some(DefaultMode::Explicit));
/// # Ok(()) }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CapabilityWithDefaults {
    /// Basic mode (`basic-mode`): never `ReportAllBrands`.
    pub base: DefaultMode,
    /// Additional modes (`also-supported`), in order of appearance, without duplicates and without
    /// `base`.
    pub also: Vec<DefaultMode>,
}

impl CapabilityWithDefaults {
    /// Parses a capability URI.
    ///
    /// - `Ok(None)` if the URI is not the capability `with-defaults` (before the `?`, exact comparison
    ///   with `urn:ietf:params:netconf:capability:with-defaults:1.0`).
    /// - Otherwise parameters `key=value` separated by `&`: `basic-mode` is mandatory
    ///   (exactly once, value `report-all`, `trim` or `explicit`); `also-supported` is optional (at most
    ///   once), a comma-separated list of modes, ASCII spaces tolerated
    ///   around the commas; repeated values in the list are merged; a mode
    ///   equal to `basic-mode` is ignored; an unknown parameter is ignored.
    ///
    /// Errors: `InvalidCapability { uri, reason }` (`basic-mode` missing, repeated or unknown, unknown mode
    /// in `also-supported`, `also-supported` repeated, parameter without `=`).
    ///
    /// ```no_run
    /// use nos_data::defaults::CapabilityWithDefaults;
    /// # fn main() -> Result<(), nos_data::errors::DataError> {
    /// assert!(CapabilityWithDefaults::parse("urn:ietf:params:netconf:capability:candidate:1.0")?.is_none());
    /// # Ok(()) }
    /// ```
    pub fn parse(uri: &str) -> Result<Option<CapabilityWithDefaults>, DataError> {
        const CAPACITY_PREFIX: &str = "urn:ietf:params:netconf:capability:with-defaults:1.0";

        let (base_uri, params_str) = match uri.split_once('?') {
            Some((b, p)) => (b, Some(p)),
            None => (uri, None),
        };

        if base_uri != CAPACITY_PREFIX {
            return Ok(None);
        }

        let params = match params_str {
            Some(p) => p,
            None => {
                return Err(DataError::InvalidCapability {
                    uri: uri.to_owned(),
                    reason: "'basic-mode' parameter missing".to_owned(),
                });
            }
        };

        let mut basic_mode: Option<DefaultMode> = None;
        let mut also_supported_str: Option<&str> = None;

        for chunk in params.split('&') {
            if chunk.is_empty() {
                continue;
            }
            let (key, val) = match chunk.split_once('=') {
                Some((c, v)) => (c, v),
                None => {
                    return Err(DataError::InvalidCapability {
                        uri: uri.to_owned(),
                        reason: format!("parameter without '=': '{chunk}'"),
                    });
                }
            };

            match key {
                "basic-mode" => {
                    if basic_mode.is_some() {
                        return Err(DataError::InvalidCapability {
                            uri: uri.to_owned(),
                            reason: "'basic-mode' parameter repeated".to_owned(),
                        });
                    }
                    if val == "report-all-tagged" {
                        return Err(DataError::InvalidCapability {
                            uri: uri.to_owned(),
                            reason: "'report-all-tagged' is not allowed as basic-mode".to_owned(),
                        });
                    }
                    match DefaultMode::from_parameter(val) {
                        Some(m) => basic_mode = Some(m),
                        _ => {
                            return Err(DataError::InvalidCapability {
                                uri: uri.to_owned(),
                                reason: format!("unknown or invalid base mode: '{val}'"),
                            });
                        }
                    }
                }
                "also-supported" => {
                    if also_supported_str.is_some() {
                        return Err(DataError::InvalidCapability {
                            uri: uri.to_owned(),
                            reason: "'also-supported' parameter repeated".to_owned(),
                        });
                    }
                    also_supported_str = Some(val);
                }
                _ => {
                    // Unknown parameter ignored according to the contract
                }
            }
        }

        let base = match basic_mode {
            Some(b) => b,
            None => {
                return Err(DataError::InvalidCapability {
                    uri: uri.to_owned(),
                    reason: "'basic-mode' parameter missing".to_owned(),
                });
            }
        };

        let mut also = Vec::new();
        if let Some(s) = also_supported_str {
            for item in s.split(',') {
                let net = item.trim_matches([' ', '\t', '\n', '\r']);
                if net.is_empty() {
                    continue;
                }
                match DefaultMode::from_parameter(net) {
                    Some(m) => {
                        if m != base && !also.contains(&m) {
                            also.push(m);
                        }
                    }
                    None => {
                        return Err(DataError::InvalidCapability {
                            uri: uri.to_owned(),
                            reason: format!("unknown mode in 'also-supported': '{net}'"),
                        });
                    }
                }
            }
        }

        Ok(Some(CapabilityWithDefaults { base, also }))
    }

    /// `true` if `mode` is the basic mode or one of the additional modes.
    ///
    /// ```
    /// use nos_data::defaults::{CapabilityWithDefaults, DefaultMode};
    ///
    /// let c = CapabilityWithDefaults { base: DefaultMode::Explicit, also: vec![DefaultMode::Reduce] };
    /// assert!(c.supported(DefaultMode::Reduce));
    /// assert!(!c.supported(DefaultMode::ReportAll));
    /// ```
    pub fn supported(&self, mode: DefaultMode) -> bool {
        self.base == mode || self.also.contains(&mode)
    }
}

/// Recursively checks whether a schema node or one of its ancestors carries a `when` condition.
pub(crate) fn is_when_sub_condition(node: NodeSchema<'_>) -> bool {
    let mut current = Some(node);
    while let Some(n) = current {
        if n.a_condition_when() {
            return true;
        }
        current = n.parent();
    }
    false
}

/// Checks whether a given data child exists in the tree under a context parent.
pub(crate) fn child_of_data_exists_under(
    tree: &DataTree,
    parent_context: &DataPath,
    child_schema: NodeSchema<'_>,
) -> bool {
    let mut intermediate_steps = Vec::new();
    let mut current = child_schema.parent_data();
    let id_target_ancestor = if parent_context.is_root() {
        None
    } else {
        tree.obtain(parent_context).map(|v| v.schema().id())
    };

    while let Some(anc) = current {
        if id_target_ancestor == Some(anc.id()) {
            break;
        }
        if matches!(anc.kind(), NodeKind::Container { presence: false }) {
            intermediate_steps.push(Step::simple(Some(anc.module()), anc.name()));
        }
        current = anc.parent_data();
    }
    intermediate_steps.reverse();

    let mut direct_parent_path = parent_context.clone();
    for step in intermediate_steps {
        direct_parent_path = direct_parent_path.join(step);
    }

    match child_schema.kind() {
        NodeKind::Leaf | NodeKind::Container { .. } => {
            let full_path = direct_parent_path.join(Step::simple(
                Some(child_schema.module()),
                child_schema.name(),
            ));
            tree.obtain(&full_path).is_some()
        }
        NodeKind::List | NodeKind::LeavesList => {
            let child_views = if direct_parent_path.is_root() {
                tree.roots()
            } else {
                match tree.obtain(&direct_parent_path) {
                    Some(v) => v.children(),
                    None => Vec::new(),
                }
            };
            child_views
                .into_iter()
                .any(|v| v.schema().id() == child_schema.id())
        }
        _ => false,
    }
}

/// Checks whether a case has at least one data node present in the tree under a context parent.
pub(crate) fn case_with_node_present(
    tree: &DataTree,
    case: NodeSchema<'_>,
    parent_context: &DataPath,
) -> bool {
    if !parent_context.is_root() && tree.obtain(parent_context).is_none() {
        return false;
    }
    for child in case.children_data() {
        if child_of_data_exists_under(tree, parent_context, child) {
            return true;
        }
    }
    false
}

/// Checks whether a given case is in use according to the rules of RFC 7950 §7.6.1 / §7.9.3.
pub(crate) fn case_in_use(
    tree: &DataTree,
    case: NodeSchema<'_>,
    parent_context: &DataPath,
) -> bool {
    // 1. A node of this case exists in the tree
    if case_with_node_present(tree, case, parent_context) {
        return true;
    }

    // 2. Or it is the default case of its choice and no node of another case exists
    let choice = match case.parent() {
        Some(p) => p,
        None => return false,
    };

    let is_default_case = choice
        .case_default_value()
        .is_some_and(|c| c.id() == case.id());
    if !is_default_case {
        return false;
    }

    // No node of another case of the choice exists
    for autre_cas in choice.children() {
        if autre_cas.id() != case.id() && case_with_node_present(tree, autre_cas, parent_context) {
            return false;
        }
    }

    // The rule then applies recursively to the reference ancestor of this choice
    let mut current = choice.parent();
    while let Some(anc) = current {
        match anc.kind() {
            NodeKind::Case => return case_in_use(tree, anc, parent_context),
            NodeKind::Container { presence: true } | NodeKind::List => break,
            _ => current = anc.parent(),
        }
    }

    true
}

/// Checks whether the default of a node is in use in this reference ancestor domain.
fn default_is_in_use(tree: &DataTree, node: NodeSchema<'_>, parent_context: &DataPath) -> bool {
    // Find the nearest case, list or container with presence ancestor
    let mut current = node.parent();
    while let Some(anc) = current {
        match anc.kind() {
            NodeKind::Case => {
                return case_in_use(tree, anc, parent_context);
            }
            NodeKind::Container { presence: true } | NodeKind::List => {
                // The reference ancestor is the context itself
                return true;
            }
            _ => current = anc.parent(),
        }
    }
    // Without a reference ancestor: the default is in use
    true
}

/// Checks whether a leaf-list already has at least one present entry under its parent.
fn list_leaves_with_entry(
    tree: &DataTree,
    parent_data_path: &DataPath,
    schema_lf: NodeSchema<'_>,
) -> bool {
    let child_views = if parent_data_path.is_root() {
        tree.roots()
    } else {
        match tree.obtain(parent_data_path) {
            Some(v) => v.children(),
            None => Vec::new(),
        }
    };
    child_views
        .into_iter()
        .any(|v| v.schema().id() == schema_lf.id())
}

/// Explores the schema nodes under an ancestor context to add all the defaults in use.
fn complete_domain(
    res: &mut DataTree,
    schema_node: NodeSchema<'_>,
    path_context: &DataPath,
    parent_data_path: &DataPath,
    config_only: bool,
) -> Result<(), DataError> {
    if config_only && !schema_node.is_config() {
        return Ok(());
    }
    if is_when_sub_condition(schema_node) {
        return Ok(());
    }

    match schema_node.kind() {
        NodeKind::Leaf => {
            // A mandatory leaf never has a default added (RFC 7950 §7.6.1-MUST-4)
            if schema_node.mandatory() {
                return Ok(());
            }
            let defaults = schema_node.defaults();
            if defaults.is_empty() {
                return Ok(());
            }
            let leaf_path =
                parent_data_path.join(Step::simple(Some(schema_node.module()), schema_node.name()));
            if res.obtain(&leaf_path).is_some() {
                return Ok(());
            }
            if default_is_in_use(res, schema_node, path_context) {
                let def_txt = &defaults[0];
                match DataValue::from_lexical(schema_node, def_txt) {
                    Ok(val) => {
                        if let Err(e) = res.define_default(&leaf_path, val) {
                            tracing::warn!("cannot define the default for {leaf_path}: {e}");
                            return Err(e);
                        }
                    }
                    Err(e) => {
                        tracing::warn!(
                            "cannot convert the default value '{def_txt}' for {leaf_path}: {e}"
                        );
                        return Err(e);
                    }
                }
            }
            Ok(())
        }
        NodeKind::LeavesList => {
            let defaults = schema_node.defaults();
            if defaults.is_empty() {
                return Ok(());
            }
            if list_leaves_with_entry(res, parent_data_path, schema_node) {
                return Ok(());
            }
            if default_is_in_use(res, schema_node, path_context) {
                for def_txt in &defaults {
                    match DataValue::from_lexical(schema_node, def_txt) {
                        Ok(val) => {
                            let step = Step::new_value(
                                Some(schema_node.module()),
                                schema_node.name(),
                                Predicate::DataValue(val.canonical_form()),
                            );
                            let entry_path = parent_data_path.join(step);
                            if let Err(e) = res.define_default(&entry_path, val) {
                                tracing::warn!(
                                    "cannot define the leaf-list default for {entry_path}: {e}"
                                );
                                return Err(e);
                            }
                        }
                        Err(e) => {
                            tracing::warn!(
                                "cannot convert the default value '{def_txt}' for the leaf-list: {e}"
                            );
                            return Err(e);
                        }
                    }
                }
            }
            Ok(())
        }
        NodeKind::Container { presence: false } => {
            let path_np =
                parent_data_path.join(Step::simple(Some(schema_node.module()), schema_node.name()));
            for child in schema_node.children() {
                if let Err(e) = complete_domain(res, child, path_context, &path_np, config_only) {
                    tracing::warn!(
                        "cannot add the default for {} under {path_np}: {e}",
                        child.name()
                    );
                }
            }
            Ok(())
        }
        NodeKind::Choice => {
            for case in schema_node.children() {
                if let Err(e) =
                    complete_domain(res, case, path_context, parent_data_path, config_only)
                {
                    tracing::warn!(
                        "cannot add the default for case {} of choice {}: {e}",
                        case.name(),
                        schema_node.name()
                    );
                }
            }
            Ok(())
        }
        NodeKind::Case => {
            for child in schema_node.children() {
                if let Err(e) =
                    complete_domain(res, child, path_context, parent_data_path, config_only)
                {
                    tracing::warn!(
                        "cannot add the default for {} in case {}: {e}",
                        child.name(),
                        schema_node.name()
                    );
                }
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Full form: adds to a copy of `tree` all the default values **in use**, each
/// marked `is_default() == true` (by `define_default`). Nodes already present (marked or not)
/// do not change. Containers without `presence` needed for a default are created (unmarked).
/// A leaf-list with defaults receives all its default values, in the order of
/// `defaults()`. Complexity O(n + number of defaults).
///
/// ```no_run
/// # fn example(a: &nos_data::tree::DataTree) {
/// let complete = nos_data::defaults::full_form(a);
/// assert!(complete.size() >= a.size());
/// # }
/// ```
pub fn full_form(tree: &DataTree) -> DataTree {
    full_form_with_scope(tree, false)
}

/// Full form of a configuration tree: adds defaults only under `config true` schema nodes.
/// State retrieval uses [`full_form`] and keeps its complete default expansion.
pub(crate) fn full_config_form(tree: &DataTree) -> DataTree {
    full_form_with_scope(tree, true)
}

fn full_form_with_scope(tree: &DataTree, config_only: bool) -> DataTree {
    let mut res = tree.clone();
    let schema_ctx = Arc::clone(tree.schema());

    // Collect the existing reference ancestor contexts in the original tree
    // 1. The root
    // 2. The existing containers with presence
    // 3. The existing list entries
    let mut contexts: Vec<(DataPath, Option<NodeSchema<'_>>)> = Vec::new();
    contexts.push((DataPath::root(), None));

    for (path, view) in tree.browse() {
        match view.schema().kind() {
            NodeKind::Container { presence: true } | NodeKind::List => {
                contexts.push((path, Some(view.schema())));
            }
            _ => {}
        }
    }

    // For each context, explore the accessible schema nodes
    for (path_context, parent_schema) in contexts {
        let schema_children = match parent_schema {
            Some(schema) => schema.children(),
            None => {
                let mut roots = Vec::new();
                for r in schema_ctx.roots() {
                    let mut higher = r;
                    while let Some(parent) = higher.parent() {
                        higher = parent;
                    }
                    if !roots.iter().any(|n: &NodeSchema<'_>| n.id() == higher.id()) {
                        roots.push(higher);
                    }
                }
                roots
            }
        };

        for child in schema_children {
            if let Err(e) =
                complete_domain(&mut res, child, &path_context, &path_context, config_only)
            {
                tracing::warn!("error while completing the domain: {e}");
            }
        }
    }

    res
}

/// Walks up the schema hierarchy from the parent of the node through the containers without presence
/// to find all enclosing choices and cases (from the outermost to the innermost).
fn chain_node_choice(schema: NodeSchema<'_>) -> Vec<(SchemaNodeId, SchemaNodeId)> {
    let mut chain = Vec::new();
    let mut current = schema.parent();
    while let Some(n) = current {
        match n.kind() {
            NodeKind::Case => {
                if let Some(cur_path) = n.parent().filter(|c| matches!(c.kind(), NodeKind::Choice))
                {
                    chain.push((cur_path.id(), n.id()));
                    current = cur_path.parent();
                    continue;
                }
                break;
            }
            NodeKind::Container { presence: true } | NodeKind::List => {
                break;
            }
            _ => {
                current = n.parent();
            }
        }
    }
    chain.reverse();
    chain
}

/// Reduced form (`trim`): removes from a copy of `tree` every leaf equal to its default, every
/// leaf-list equal to its defaults (same values; same order if it is `ordered-by user`),
/// then every container without `presence` that has become empty (walking up), **provided that the default remains
/// in use after the removal**. Keys and list entries are never removed. Marks
/// have no influence: a marked node is treated as an ordinary node; the result
/// contains no marked node.
///
/// Example of a condition: in a choice without a default case, the only leaf of a case, equal to its
/// default, is kept (removing it would make the active case disappear).
///
/// **Deterministic rule for a case whose present leaves are all at their default**
/// (non-default case, or choice without a default case): we keep the **first** present leaf
/// in the order I5 and remove the others; the case thus remains active. A case that is the
/// default case of its choice loses all its leaves at default (the case remains active by
/// default). The leaves of a case that also contains a non-removable node are all removed.
///
/// **Reminder for M4 and M5**: call `reduced_form` on both configurations before `diff`.
///
/// Idempotent: `reduced_form(reduced_form(a)) == reduced_form(a)`. Complexity O(n).
///
/// ```no_run
/// # fn example(kept: &nos_data::tree::DataTree, read_data: &nos_data::tree::DataTree) {
/// use nos_data::defaults::reduced_form;
/// let ecart_reel = reduced_form(kept) != reduced_form(read_data);
/// # let _ = ecart_reel; }
/// ```
pub fn reduced_form(tree: &DataTree) -> DataTree {
    let mut res = tree.clone();

    // 1. Identify all reference ancestor contexts (root, container with presence, list entry)
    let mut contexts = HashSet::new();
    contexts.insert(DataPath::root());
    for (path, view) in tree.browse() {
        match view.schema().kind() {
            NodeKind::Container { presence: true } | NodeKind::List => {
                contexts.insert(path);
            }
            _ => {}
        }
    }

    // 2. Group the nodes by reference ancestor context, preserving the traversal order
    let mut order_contexts = Vec::new();
    let mut nodes_by_context: HashMap<DataPath, Vec<(DataPath, NodeView<'_>)>> = HashMap::new();

    for (path, view) in tree.browse() {
        let mut p = path.parent();
        let mut anc_ctx = DataPath::root();
        while let Some(parent) = p {
            if contexts.contains(&parent) {
                anc_ctx = parent;
                break;
            }
            p = parent.parent();
        }
        let list = nodes_by_context.entry(anc_ctx.clone()).or_insert_with(|| {
            order_contexts.push(anc_ctx);
            Vec::new()
        });
        list.push((path, view));
    }

    let mut paths_to_drop: Vec<DataPath> = Vec::new();

    // Representation of an element in the context
    enum ContextItem<'a> {
        Leaf {
            path: DataPath,
            is_candidate: bool,
            chain: Vec<(SchemaNodeId, SchemaNodeId)>,
        },
        LeavesList {
            paths: Vec<DataPath>,
            schema: NodeSchema<'a>,
            values: Vec<DataValue>,
            chain: Vec<(SchemaNodeId, SchemaNodeId)>,
        },
        NotRemovable {
            chain: Vec<(SchemaNodeId, SchemaNodeId)>,
        },
    }

    // 3. For each context, examine the elements
    for path_context in order_contexts {
        let nodes = match nodes_by_context.remove(&path_context) {
            Some(n) => n,
            None => continue,
        };

        let mut elements: Vec<ContextItem<'_>> = Vec::new();
        let mut leaf_list_indices: HashMap<(DataPath, SchemaNodeId), usize> = HashMap::new();

        for (path, view) in nodes {
            let schema = view.schema();
            let chain = chain_node_choice(schema);

            if is_when_sub_condition(schema) || schema.is_key() {
                elements.push(ContextItem::NotRemovable { chain });
                continue;
            }

            match schema.kind() {
                NodeKind::Leaf => {
                    let defaults = schema.defaults();
                    let is_default = if let Some(def_txt) = defaults.first() {
                        DataValue::from_lexical(schema, def_txt).ok().as_ref() == view.value()
                    } else {
                        false
                    };
                    elements.push(ContextItem::Leaf {
                        path,
                        is_candidate: is_default,
                        chain,
                    });
                }
                NodeKind::LeavesList => {
                    let parent_direct = path.parent().unwrap_or_else(DataPath::root);
                    let key_lf = (parent_direct, schema.id());
                    if let Some(&idx) = leaf_list_indices.get(&key_lf) {
                        if let ContextItem::LeavesList { paths, values, .. } = &mut elements[idx] {
                            paths.push(path);
                            if let Some(val) = view.value() {
                                values.push(val.clone());
                            }
                        }
                    } else {
                        let idx = elements.len();
                        leaf_list_indices.insert(key_lf, idx);
                        let mut paths = Vec::new();
                        let mut values = Vec::new();
                        paths.push(path);
                        if let Some(val) = view.value() {
                            values.push(val.clone());
                        }
                        elements.push(ContextItem::LeavesList {
                            paths,
                            schema,
                            values,
                            chain,
                        });
                    }
                }
                NodeKind::Container { presence: true } | NodeKind::List => {
                    elements.push(ContextItem::NotRemovable { chain });
                }
                _ => {}
            }
        }

        // Evaluate the default condition for leaf-lists and count the non-removable ones
        let mut not_removable_by_case: HashMap<(SchemaNodeId, SchemaNodeId), usize> =
            HashMap::new();

        enum ItemProcessed {
            LeafCandidate {
                path: DataPath,
                chain: Vec<(SchemaNodeId, SchemaNodeId)>,
            },
            LeafListCandidates {
                paths: Vec<DataPath>,
                chain: Vec<(SchemaNodeId, SchemaNodeId)>,
            },
            NotRemovable,
        }

        let mut items_processed: Vec<ItemProcessed> = Vec::new();

        for el in elements {
            match el {
                ContextItem::Leaf {
                    path,
                    is_candidate,
                    chain,
                } => {
                    if is_candidate {
                        items_processed.push(ItemProcessed::LeafCandidate { path, chain });
                    } else {
                        for &cas_cle in &chain {
                            *not_removable_by_case.entry(cas_cle).or_default() += 1;
                        }
                        items_processed.push(ItemProcessed::NotRemovable);
                    }
                }
                ContextItem::LeavesList {
                    paths,
                    schema,
                    mut values,
                    chain,
                } => {
                    let defaults = schema.defaults();
                    let typed_defaults: Option<Vec<DataValue>> = defaults
                        .iter()
                        .map(|d| DataValue::from_lexical(schema, d).ok())
                        .collect();
                    let is_default = match typed_defaults {
                        Some(mut defs) if !defs.is_empty() => {
                            if schema.ordered_by_user() {
                                values == defs
                            } else {
                                defs.sort();
                                values.sort();
                                values == defs
                            }
                        }
                        _ => false,
                    };

                    if is_default {
                        items_processed.push(ItemProcessed::LeafListCandidates { paths, chain });
                    } else {
                        for &cas_cle in &chain {
                            *not_removable_by_case.entry(cas_cle).or_default() += 1;
                        }
                        items_processed.push(ItemProcessed::NotRemovable);
                    }
                }
                ContextItem::NotRemovable { chain } => {
                    for &cas_cle in &chain {
                        *not_removable_by_case.entry(cas_cle).or_default() += 1;
                    }
                    items_processed.push(ItemProcessed::NotRemovable);
                }
            }
        }

        // Decide for each candidate in the order of the I5 traversal
        let mut case_with_node_guard: HashSet<(SchemaNodeId, SchemaNodeId)> = HashSet::new();

        for item in items_processed {
            let (paths_to_remove, chain) = match item {
                ItemProcessed::LeafCandidate { path, chain } => (vec![path], chain),
                ItemProcessed::LeafListCandidates { paths, chain } => (paths, chain),
                ItemProcessed::NotRemovable => continue,
            };

            let mut must_be_guarded = false;
            for &(child_id, cas_id) in &chain {
                let child_schema = res.schema().node_by_id(child_id);
                let is_default_case = child_schema
                    .and_then(|cur_path| cur_path.case_default_value())
                    .is_some_and(|c| c.id() == cas_id);
                let non_removable_count = not_removable_by_case
                    .get(&(child_id, cas_id))
                    .copied()
                    .unwrap_or(0);

                if !is_default_case
                    && non_removable_count == 0
                    && !case_with_node_guard.contains(&(child_id, cas_id))
                {
                    must_be_guarded = true;
                    break;
                }
            }

            if must_be_guarded {
                for &cas_cle in &chain {
                    case_with_node_guard.insert(cas_cle);
                }
            } else {
                paths_to_drop.extend(paths_to_remove);
            }
        }
    }

    // Remove each retained node (in reverse order so that leaves are removed first)
    for c in paths_to_drop.into_iter().rev() {
        let _ = res.delete(&c);
    }

    // Remove the "default" mark from all remaining nodes in the result
    let marked_paths: Vec<DataPath> = res
        .browse()
        .filter_map(|(c, v)| if v.is_default() { Some(c) } else { None })
        .collect();
    for c in marked_paths {
        res.remove_brand(&c);
    }

    res
}

/// Explicit form: removes from a copy of `tree` **only** the nodes marked "default", then
/// the containers without `presence` that become empty (I4). Unmarked nodes, even equal to
/// their default, are kept. Complexity O(n).
///
/// ```no_run
/// # fn example(a: &nos_data::tree::DataTree) {
/// let e = nos_data::defaults::explicit_form(a);
/// assert!(e.browse().all(|(_, v)| !v.is_default()));
/// # }
/// ```
pub fn explicit_form(tree: &DataTree) -> DataTree {
    let mut res = tree.clone();
    let marked_paths: Vec<DataPath> = tree
        .browse()
        .filter_map(|(c, v)| if v.is_default() { Some(c) } else { None })
        .collect();
    for path in marked_paths.into_iter().rev() {
        let _ = res.delete(&path);
    }
    res
}

/// What a server whose basic mode is **explicit** answers for `mode` (RFC 6243 §3):
///
/// | `mode` | Result |
/// |---|---|
/// | `ReportAll` | `full_form(tree)` |
/// | `ReportAllBrands` | `full_form(tree)` (the added defaults are marked; the nodes set by a client, even equal to the default, are not) |
/// | `Reduce` | `reduced_form(tree)` |
/// | `Explicit` | `explicit_form(tree)` |
///
/// ```no_run
/// # fn example(a: &nos_data::tree::DataTree) {
/// use nos_data::defaults::{view_recovery, DefaultMode};
/// let _v = view_recovery(a, DefaultMode::Reduce);
/// # }
/// ```
pub fn view_recovery(tree: &DataTree, mode: DefaultMode) -> DataTree {
    match mode {
        DefaultMode::ReportAll | DefaultMode::ReportAllBrands => full_form(tree),
        DefaultMode::Reduce => reduced_form(tree),
        DefaultMode::Explicit => explicit_form(tree),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_yang::context::{ContextBuilder, FormatSource, YangContext};
    use std::sync::Arc;

    const YANG_DEFAULTS: &str = r#"
    module test-def {
      yang-version 1.1; namespace "urn:nos:test:def"; prefix td;
      container base {
        leaf nom { type string; default "router"; }
        leaf port { type uint16; default 8080; }
        choice protocole { default tcp;
          case tcp {
            leaf port-tcp { type uint16; default 443; }
            choice sec { default tls;
              case tls { leaf version-tls { type string; default "1.3"; } }
              case clair { leaf alerte { type boolean; default false; } }
            }
          }
          case udp { leaf port-udp { type uint16; default 53; } } }
      }
      container opt { presence "opt active"; leaf timeout { type uint32; default 60; } }
      list elem {
        key id;
        leaf id { type uint32; }
        leaf val { type string; default "def"; }
      }
    }
    "#;

    fn ctx_def() -> Arc<YangContext> {
        let b = ContextBuilder::new()
            .add_module_text(YANG_DEFAULTS, FormatSource::Yang)
            .expect("yang");
        Arc::new(b.compile().expect("compilation"))
    }

    #[test]
    fn config_full_form_skips_direct_and_deviated_state_defaults() {
        let module = r#"module test-config-state {
          yang-version 1.1; namespace "urn:nos:test:config-state"; prefix state;
          container configure {
            leaf config-default { type string; default "config"; }
          }
          container state {
            config false;
            leaf direct-default { type string; default "direct"; }
            leaf deviated-default { type string; }
          }
        }"#;
        let deviation = r#"module test-config-state-deviation {
          yang-version 1.1; namespace "urn:nos:test:config-state-deviation"; prefix deviation;
          import test-config-state { prefix state; }
          deviation "/state:state/state:deviated-default" {
            deviate add { default "deviated"; }
          }
        }"#;
        let context = Arc::new(
            ContextBuilder::new()
                .add_module_text(module, FormatSource::Yang)
                .expect("state module")
                .add_module_text(deviation, FormatSource::Yang)
                .expect("deviation module")
                .compile()
                .expect("compilation"),
        );
        let tree = DataTree::new(context);

        let all = full_form(&tree);
        assert!(
            all.obtain(&DataPath::parse("/test-config-state:state/direct-default").unwrap())
                .is_some()
        );
        assert!(
            all.obtain(&DataPath::parse("/test-config-state:state/deviated-default").unwrap())
                .is_some()
        );

        let config = full_config_form(&tree);
        assert!(
            config
                .obtain(&DataPath::parse("/test-config-state:configure/config-default").unwrap())
                .is_some()
        );
        assert!(
            config
                .obtain(&DataPath::parse("/test-config-state:state").unwrap())
                .is_none()
        );
    }

    #[test]
    fn test_calculation_default_in_use() {
        let ctx = ctx_def();
        let a = DataTree::new(ctx);

        // Full form on an empty tree
        let c = full_form(&a);
        assert_eq!(
            c.obtain(&DataPath::parse("/test-def:base/nom").unwrap())
                .and_then(|v| v.value().cloned()),
            Some(DataValue::Chain("router".to_owned()))
        );
        assert_eq!(
            c.obtain(&DataPath::parse("/test-def:base/port-tcp").unwrap())
                .and_then(|v| v.value().cloned()),
            Some(DataValue::Uint16(443))
        );
        // Nested choice: default tls -> version-tls "1.3"
        assert_eq!(
            c.obtain(&DataPath::parse("/test-def:base/version-tls").unwrap())
                .and_then(|v| v.value().cloned()),
            Some(DataValue::Chain("1.3".to_owned()))
        );
        // Non-default case in the nested choice absent
        assert!(
            c.obtain(&DataPath::parse("/test-def:base/alerte").unwrap())
                .is_none()
        );
        // opt with presence is absent: timeout must not be in use
        assert!(
            c.obtain(&DataPath::parse("/test-def:opt/timeout").unwrap())
                .is_none()
        );
    }

    #[test]
    fn test_reduced_form_50000_leaves() {
        use std::time::Instant;

        let ctx = ctx_def();
        let mut a = DataTree::new(ctx);

        let t_build = Instant::now();
        for i in 0..50_000u32 {
            let step_elem = Step::new_value(
                Some("test-def"),
                "elem",
                Predicate::Keys(vec![("id".to_string(), i.to_string())]),
            );
            let step_value = Step::simple(Some("test-def"), "val");
            let child_value = DataPath::from_steps(vec![step_elem, step_value]);
            a.define_leaf(&child_value, DataValue::Chain("def".to_owned()))
                .unwrap();
        }
        println!("Tree construction (150,000 nodes): {:?}", t_build.elapsed());
        assert_eq!(a.size(), 150_000);

        let start = Instant::now();
        let reduced = reduced_form(&a);
        let duration = start.elapsed();
        println!("reduced_form on 50,000 default leaves: {:?}", duration);

        assert_eq!(reduced.size(), 100_000);
        assert!(
            duration.as_secs() < 10,
            "reduced_form must be fast: {:?}",
            duration
        );
    }

    #[test]
    fn test_capacity_also_supported_spaces_and_duplicates() {
        let uri = "urn:ietf:params:netconf:capability:with-defaults:1.0?basic-mode=explicit&also-supported=trim , report-all, trim";
        let cap = CapabilityWithDefaults::parse(uri).unwrap().unwrap();
        assert_eq!(cap.base, DefaultMode::Explicit);
        assert_eq!(cap.also, vec![DefaultMode::Reduce, DefaultMode::ReportAll]);
    }

    #[test]
    fn test_parameters_modes_and_basic_mode_marked_refused() {
        // Targeted mutant (WP115): WP115-MUTANT-MODE-PARAMETRE
        assert_eq!(DefaultMode::ReportAll.parameter(), "report-all");
        assert_eq!(DefaultMode::Reduce.parameter(), "trim");
        assert_eq!(DefaultMode::Explicit.parameter(), "explicit");
        assert_eq!(
            DefaultMode::ReportAllBrands.parameter(),
            "report-all-tagged"
        );

        // Targeted mutant (WP115): WP115-MUTANT-BASIC-MODE-MARQUE
        let uri =
            "urn:ietf:params:netconf:capability:with-defaults:1.0?basic-mode=report-all-tagged";
        assert!(CapabilityWithDefaults::parse(uri).is_err());
    }

    #[test]
    fn test_capacity_invalid() {
        // Without basic-mode
        let uri1 = "urn:ietf:params:netconf:capability:with-defaults:1.0?also-supported=trim";
        assert!(CapabilityWithDefaults::parse(uri1).is_err());

        // Unknown basic mode
        let uri2 = "urn:ietf:params:netconf:capability:with-defaults:1.0?basic-mode=autre";
        assert!(CapabilityWithDefaults::parse(uri2).is_err());

        // Other URI
        let uri3 = "urn:ietf:params:netconf:base:1.1";
        assert_eq!(CapabilityWithDefaults::parse(uri3).unwrap(), None);
    }

    #[test]
    fn test_default_in_use_existing_ancestor() {
        // Deliverables point 4: existing ancestor (container with presence or present list entry)
        let ctx = ctx_def();
        let mut a = DataTree::new(ctx);

        // 1. Container with presence present: its default in use is added
        a.create(&DataPath::parse("/test-def:opt").unwrap())
            .unwrap();
        // 2. Present list entry: its default in use is added
        let step_elem = Step::new_value(
            Some("test-def"),
            "elem",
            Predicate::Keys(vec![("id".to_string(), "1".to_string())]),
        );
        a.create(&DataPath::from_steps(vec![step_elem])).unwrap();

        let c = full_form(&a);

        // timeout (default 60) must be added under opt
        let timeout_view = c
            .obtain(&DataPath::parse("/test-def:opt/timeout").unwrap())
            .expect("timeout under opt");
        assert_eq!(timeout_view.value(), Some(&DataValue::Uint32(60)));
        assert!(timeout_view.is_default());

        // val (default "def") must be added under elem[id=1]
        let val_view = c
            .obtain(&DataPath::parse("/test-def:elem[id='1']/val").unwrap())
            .expect("val under elem[id=1]");
        assert_eq!(val_view.value(), Some(&DataValue::Chain("def".to_owned())));
        assert!(val_view.is_default());
    }

    #[test]
    fn test_default_in_use_other_case_present() {
        // Deliverables point 4: other case present (default of the default case not added)
        let ctx = ctx_def();
        let mut a = DataTree::new(ctx);

        // The choice protocol has default tcp. We set a node of the udp case.
        a.define_text(&DataPath::parse("/test-def:base/port-udp").unwrap(), "53")
            .unwrap();

        let c = full_form(&a);

        // The udp case is present, so the default of the tcp case (port-tcp 443) must NOT be added
        assert!(
            c.obtain(&DataPath::parse("/test-def:base/port-tcp").unwrap())
                .is_none(),
            "port-tcp must not be added when the udp case is present"
        );
        // Likewise for the choices nested in the tcp case
        assert!(
            c.obtain(&DataPath::parse("/test-def:base/version-tls").unwrap())
                .is_none()
        );
    }

    const YANG_EDITS: &str = r#"
    module test-retouches {
      yang-version 1.1; namespace "urn:nos:test:retouches"; prefix tr;

      // Point 2a: container without presence in a non-default case
      choice ch-sp {
        case cas-sp {
          container c-sp {
            leaf val-def { type string; default "def-sp"; }
          }
        }
        case cas-autre {
          leaf autre { type string; }
        }
      }

      // Point 2b: nested choices, outer case not the default
      choice ch-ext {
        case cas-ext-def {
          leaf ext-def { type string; default "ed"; }
        }
        case cas-ext-non-def {
          choice ch-int {
            default cas-int-def;
            case cas-int-def {
              leaf int-def { type string; default "id"; }
            }
            case cas-int-autre {
              leaf int-autre { type string; }
            }
          }
        }
      }

      // Point 3: list of leaves in a non-default case
      choice ch-ll {
        case cas-ll {
          leaf-list serveurs {
            type string;
            ordered-by user;
            default "s1";
            default "s2";
          }
        }
        case cas-ll-autre {
          leaf ll-autre { type string; }
        }
      }
    }
    "#;

    fn ctx_edits() -> Arc<YangContext> {
        let b = ContextBuilder::new()
            .add_module_text(YANG_EDITS, FormatSource::Yang)
            .expect("yang edits");
        Arc::new(b.compile().expect("compilation edits"))
    }

    #[test]
    fn test_reduced_form_container_without_presence_in_case() {
        // Point 2a: a leaf at its default in a container without presence in a non-default case
        // must not be removed if it is the only node of the case.
        let ctx = ctx_edits();
        let mut a = DataTree::new(ctx);
        a.define_text(
            &DataPath::parse("/test-retouches:c-sp/val-def").unwrap(),
            "def-sp",
        )
        .unwrap();

        let reduced = reduced_form(&a);
        assert!(
            reduced
                .obtain(&DataPath::parse("/test-retouches:c-sp/val-def").unwrap())
                .is_some(),
            "leaf val-def must be kept so that case cas-sp stays active"
        );
    }

    #[test]
    fn test_reduced_form_nested_choice_outer_case_not_default() {
        // Point 2b: in nested choices, if the leaves of the default case of the inner choice
        // make up all the content of an outer non-default case, they must not all be removed
        // because the outer case would disappear.
        let ctx = ctx_edits();
        let mut a = DataTree::new(ctx);
        a.define_text(&DataPath::parse("/test-retouches:int-def").unwrap(), "id")
            .unwrap();

        let reduced = reduced_form(&a);
        assert!(
            reduced
                .obtain(&DataPath::parse("/test-retouches:int-def").unwrap())
                .is_some(),
            "int-def must be kept so that the outer case cas-ext-non-def stays active"
        );
    }

    #[test]
    fn test_reduced_form_list_leaves_block_in_case() {
        // Point 3: a leaf-list equal to its defaults in a non-default case
        // must be treated as ONE block (all entries kept, not only the first).
        let ctx = ctx_edits();
        let mut a = DataTree::new(ctx);
        a.create(&DataPath::parse("/test-retouches:serveurs[.='s1']").unwrap())
            .unwrap();
        a.create(&DataPath::parse("/test-retouches:serveurs[.='s2']").unwrap())
            .unwrap();

        let reduced = reduced_form(&a);
        assert!(
            reduced
                .obtain(&DataPath::parse("/test-retouches:serveurs[.='s1']").unwrap())
                .is_some(),
            "servers s1 must be present"
        );
        assert!(
            reduced
                .obtain(&DataPath::parse("/test-retouches:serveurs[.='s2']").unwrap())
                .is_some(),
            "servers s2 must be present (the leaf-list must stay complete)"
        );
    }

    #[test]
    fn test_default_unreadable_neighbor_added() {
        const YANG_TEST: &str = r#"
        module test-illisible {
          yang-version 1.1; namespace "urn:nos:test:illisible"; prefix ti;
          container cible {
            list sans-cle {
              config false;
              leaf a { type string; }
            }
          }
          container c-test {
            leaf def-err {
              type instance-identifier { require-instance false; }
              default "/ti:cible/ti:sans-cle[1]";
            }
            leaf def-ok {
              type string;
              default "value-ok";
            }
            choice ch-test {
              default cas-mixte;
              case cas-mixte {
                leaf def-cas-err {
                  type instance-identifier { require-instance false; }
                  default "/ti:cible/ti:sans-cle[1]";
                }
                leaf def-cas-ok {
                  type string;
                  default "case-ok-val";
                }
              }
            }
          }
        }
        "#;
        let b = ContextBuilder::new()
            .add_module_text(YANG_TEST, FormatSource::Yang)
            .expect("yang");
        let ctx = Arc::new(b.compile().expect("compil"));
        let a = DataTree::new(ctx);
        let complete = full_form(&a);

        let view_ok = complete
            .obtain(&DataPath::parse("/test-illisible:c-test/def-ok").unwrap())
            .expect("def-ok must be added despite the error on def-err");
        assert!(view_ok.is_default(), "def-ok must be marked as default");
        assert_eq!(
            view_ok.value(),
            Some(&DataValue::Chain("value-ok".to_owned()))
        );

        assert!(
            complete
                .obtain(&DataPath::parse("/test-illisible:c-test/def-err").unwrap())
                .is_none(),
            "def-err must not be added"
        );

        let view_case_ok = complete
            .obtain(&DataPath::parse("/test-illisible:c-test/def-cas-ok").unwrap())
            .expect("def-cas-ok must be added despite the error on def-cas-err");
        assert!(
            view_case_ok.is_default(),
            "def-cas-ok must be marked as default"
        );
        assert_eq!(
            view_case_ok.value(),
            Some(&DataValue::Chain("case-ok-val".to_owned()))
        );

        assert!(
            complete
                .obtain(&DataPath::parse("/test-illisible:c-test/def-cas-err").unwrap())
                .is_none(),
            "def-cas-err must not be added"
        );
    }

    #[test]
    fn test_when_excludes_complement_and_reduction() {
        // Targeted mutant (WP115): WP115-MUTANT-WHEN-DEFAULTS
        const YANG: &str = r#"
        module test-when {
          yang-version 1.1; namespace "urn:nos:test:when"; prefix tw;
          container base {
            leaf actif { type boolean; }
            leaf conditionnel { when "../actif = 'true'"; type string; default "yes"; }
          }
        }
        "#;
        let b = ContextBuilder::new()
            .add_module_text(YANG, FormatSource::Yang)
            .expect("module when");
        let ctx = Arc::new(b.compile().expect("compilation when"));
        let mut tree = DataTree::new(ctx);
        tree.define_text(&DataPath::parse("/test-when:base/actif").unwrap(), "true")
            .unwrap();
        let complete = full_form(&tree);
        assert!(
            complete
                .obtain(&DataPath::parse("/test-when:base/conditionnel").unwrap())
                .is_none()
        );

        tree.define_text(
            &DataPath::parse("/test-when:base/conditionnel").unwrap(),
            "yes",
        )
        .unwrap();
        assert!(
            reduced_form(&tree)
                .obtain(&DataPath::parse("/test-when:base/conditionnel").unwrap())
                .is_some()
        );
    }

    #[test]
    fn test_complete_form_in_presence_and_existing_lists() {
        // Targeted mutant (WP115): WP115-MUTANT-COMPLETER-CONTEXTES
        let mut tree = DataTree::new(ctx_def());
        tree.create(&DataPath::parse("/test-def:opt").unwrap())
            .unwrap();
        tree.create(&DataPath::parse("/test-def:elem[id='7']").unwrap())
            .unwrap();
        let complete = full_form(&tree);
        assert_eq!(
            complete
                .obtain(&DataPath::parse("/test-def:opt/timeout").unwrap())
                .and_then(|v| v.value()),
            Some(&DataValue::Uint32(60))
        );
        assert_eq!(
            complete
                .obtain(&DataPath::parse("/test-def:elem[id='7']/val").unwrap())
                .and_then(|v| v.value()),
            Some(&DataValue::Chain("def".to_owned()))
        );
    }

    #[test]
    fn test_reduced_form_preserves_and_reduces_per_context() {
        // Targeted mutant (WP115): WP115-MUTANT-REDUCTION-CONTEXTES
        let mut tree = DataTree::new(ctx_def());
        tree.define_text(&DataPath::parse("/test-def:base/nom").unwrap(), "router")
            .unwrap();
        tree.define_text(&DataPath::parse("/test-def:base/port-tcp").unwrap(), "443")
            .unwrap();
        tree.create(&DataPath::parse("/test-def:opt").unwrap())
            .unwrap();
        tree.define_text(&DataPath::parse("/test-def:opt/timeout").unwrap(), "60")
            .unwrap();
        tree.create(&DataPath::parse("/test-def:elem[id='7']").unwrap())
            .unwrap();
        tree.define_text(
            &DataPath::parse("/test-def:elem[id='7']/val").unwrap(),
            "def",
        )
        .unwrap();

        let reduced = reduced_form(&tree);
        assert!(
            reduced
                .obtain(&DataPath::parse("/test-def:base/nom").unwrap())
                .is_none()
        );
        assert!(
            reduced
                .obtain(&DataPath::parse("/test-def:base/port-tcp").unwrap())
                .is_none()
        );
        assert!(
            reduced
                .obtain(&DataPath::parse("/test-def:opt/timeout").unwrap())
                .is_none()
        );
        assert!(
            reduced
                .obtain(&DataPath::parse("/test-def:elem[id='7']").unwrap())
                .is_some()
        );
        assert!(
            reduced
                .obtain(&DataPath::parse("/test-def:elem[id='7']/val").unwrap())
                .is_none()
        );
    }

    #[test]
    fn test_choice_in_list_presence_and_alternative_cases_structured() {
        // Targeted mutant (WP115): WP115-MUTANT-USAGE-CHOIX-CONTEXTES
        const YANG: &str = r#"
        module test-mut-def {
          yang-version 1.1; namespace "urn:nos:test:mut:def"; prefix tm;
          container racine {
            choice principal { default normal;
              case normal { leaf normal-def { type string; default "n"; } }
              case autre { leaf autre-val { type string; } }
            }
            container actif { presence "actif";
              choice interieur { default d;
                case d { leaf interieur-def { type string; default "d"; } }
                case x { leaf interieur-autre { type string; } }
              }
            }
            list item { key id; leaf id { type string; }
              choice interieur { default d;
                case d { leaf item-def { type string; default "d"; } }
                case x { leaf item-autre { type string; } }
              }
            }
            choice structure_liste { default d;
              case d { leaf liste-def { type string; default "d"; } }
              case x { list autre-liste { key id; leaf id { type string; } } }
            }
            choice structure_lf { default d;
              case d { leaf feuilles-def { type string; default "d"; } }
              case x { leaf-list autre-feuilles { type string; } }
            }
            choice garde { case actif { leaf def1 { type string; default "a"; } leaf def2 { type string; default "b"; } leaf explicite1 { type string; } leaf explicite2 { type string; } } }
            choice garde_presence { case actif { container existe { presence "existe"; leaf valeur { type string; } } leaf def_presence { type string; default "p"; } } }
            choice garde_liste { case actif { list existe-liste { key id; leaf id { type string; } } leaf def_liste { type string; default "l"; } } }
          }
        }
        "#;
        let b = ContextBuilder::new()
            .add_module_text(YANG, FormatSource::Yang)
            .expect("choice module");
        let ctx = Arc::new(b.compile().expect("choice compilation"));

        let empty = DataTree::new(Arc::clone(&ctx));
        let complete_empty = full_form(&empty);
        assert!(
            complete_empty
                .obtain(&DataPath::parse("/test-mut-def:racine/normal-def").unwrap())
                .is_some()
        );
        assert!(
            complete_empty
                .obtain(&DataPath::parse("/test-mut-def:racine/actif/interieur-def").unwrap())
                .is_none()
        );
        assert!(
            complete_empty
                .obtain(&DataPath::parse("/test-mut-def:racine/item[id='1']/item-def").unwrap())
                .is_none()
        );
        assert!(
            complete_empty
                .obtain(&DataPath::parse("/test-mut-def:racine/liste-def").unwrap())
                .is_some()
        );
        assert!(
            complete_empty
                .obtain(&DataPath::parse("/test-mut-def:racine/feuilles-def").unwrap())
                .is_some()
        );

        // Targeted mutant (WP115): WP115-MUTANT-EXISTENCE-LISTES-CHOIX
        let mut tree = DataTree::new(ctx);
        tree.create(&DataPath::parse("/test-mut-def:racine/actif").unwrap())
            .unwrap();
        tree.create(&DataPath::parse("/test-mut-def:racine/item[id='1']").unwrap())
            .unwrap();
        tree.create(&DataPath::parse("/test-mut-def:racine/autre-liste[id='1']").unwrap())
            .unwrap();
        tree.create(&DataPath::parse("/test-mut-def:racine/autre-feuilles[.='x']").unwrap())
            .unwrap();
        let complete = full_form(&tree);
        assert!(
            complete
                .obtain(&DataPath::parse("/test-mut-def:racine/actif/interieur-def").unwrap())
                .is_some()
        );
        assert!(
            complete
                .obtain(&DataPath::parse("/test-mut-def:racine/item[id='1']/item-def").unwrap())
                .is_some()
        );
        assert!(
            complete
                .obtain(&DataPath::parse("/test-mut-def:racine/liste-def").unwrap())
                .is_none()
        );
        assert!(
            complete
                .obtain(&DataPath::parse("/test-mut-def:racine/feuilles-def").unwrap())
                .is_none()
        );

        // Targeted mutant (WP115): WP115-MUTANT-COMPTEURS-CAS
        tree.define_text(&DataPath::parse("/test-mut-def:racine/def1").unwrap(), "a")
            .unwrap();
        tree.define_text(&DataPath::parse("/test-mut-def:racine/def2").unwrap(), "b")
            .unwrap();
        tree.define_text(
            &DataPath::parse("/test-mut-def:racine/explicite1").unwrap(),
            "x",
        )
        .unwrap();
        tree.define_text(
            &DataPath::parse("/test-mut-def:racine/explicite2").unwrap(),
            "y",
        )
        .unwrap();
        tree.create(&DataPath::parse("/test-mut-def:racine/existe").unwrap())
            .unwrap();
        tree.create(&DataPath::parse("/test-mut-def:racine/existe-liste[id='1']").unwrap())
            .unwrap();
        tree.define_text(
            &DataPath::parse("/test-mut-def:racine/def_presence").unwrap(),
            "p",
        )
        .unwrap();
        tree.define_text(
            &DataPath::parse("/test-mut-def:racine/def_liste").unwrap(),
            "l",
        )
        .unwrap();
        let reduced = reduced_form(&tree);
        assert!(
            reduced
                .obtain(&DataPath::parse("/test-mut-def:racine/def1").unwrap())
                .is_none()
        );
        assert!(
            reduced
                .obtain(&DataPath::parse("/test-mut-def:racine/def2").unwrap())
                .is_none()
        );
        assert!(
            reduced
                .obtain(&DataPath::parse("/test-mut-def:racine/explicite1").unwrap())
                .is_some()
        );
        assert!(
            reduced
                .obtain(&DataPath::parse("/test-mut-def:racine/def_presence").unwrap())
                .is_none()
        );
        assert!(
            reduced
                .obtain(&DataPath::parse("/test-mut-def:racine/def_liste").unwrap())
                .is_none()
        );

        // Targeted mutant (WP115): WP115-MUTANT-CHOIX-IMBRIQUE-INACTIF
        let tree_edits = DataTree::new(ctx_edits());
        let complete_edits = full_form(&tree_edits);
        assert!(
            complete_edits
                .obtain(&DataPath::parse("/test-retouches:int-def").unwrap())
                .is_none()
        );
    }

    #[test]
    fn test_helpers_cases_existence_ancestors_and_lists() {
        // Targeted mutant (WP115): WP115-MUTANT-HELPERS-DEFAUTS
        const YANG: &str = r#"
        module test-mut-helper {
          yang-version 1.1; namespace "urn:nos:test:mut:helper"; prefix tmh;
          container racine {
            choice choix { default normal;
              case normal { leaf normal-def { type string; default "n"; } }
              case autre {
                list lignes { key id; leaf id { type string; } }
                leaf-list etiquettes { type string; }
              }
            }
            choice exterieur { default actif;
              case actif { leaf actif-def { type string; default "a"; } }
              case inactif { container presence { presence "active";
                choice interieur { default d;
                  case d { leaf interieur-def { type string; default "d"; } }
                  case x { leaf interieur-autre { type string; } }
                }
              } }
            }
            list items { key id; leaf id { type string; }
              choice mode {
                case selection { leaf defaut { type string; default "d"; } leaf explicite { type string; } }
              }
            }
            leaf-list systeme { type string; default "a"; default "b"; }
            choice choix_lf { case actif { leaf-list tags { type string; default "d"; } leaf defaut-lf { type string; default "f"; } } }
          }
        }
        "#;
        let b = ContextBuilder::new()
            .add_module_text(YANG, FormatSource::Yang)
            .expect("module helpers");
        let ctx = Arc::new(b.compile().expect("compilation helpers"));
        let root = DataPath::parse("/test-mut-helper:racine").unwrap();
        let schema_normal = ctx
            .node("/test-mut-helper:racine/normal-def")
            .expect("leaf of the normal case");
        let case_normal = schema_normal.parent().expect("normal case");
        let choice = case_normal.parent().expect("choice");
        let case_other = choice
            .children()
            .into_iter()
            .find(|c| c.name() == "autre")
            .expect("other case");
        let mut tree = DataTree::new(Arc::clone(&ctx));

        // Targeted mutant (WP115): WP115-MUTANT-CAS-ABSENT-ET-LISTES
        assert!(!case_with_node_present(&tree, case_other, &root));
        assert!(!case_in_use(&tree, case_other, &root));
        let schema_lines = ctx.node("/test-mut-helper:racine/lignes").expect("list");
        let schema_labels = ctx
            .node("/test-mut-helper:racine/etiquettes")
            .expect("leaf-list");
        tree.create(&DataPath::parse("/test-mut-helper:racine/lignes[id='1']").unwrap())
            .unwrap();
        tree.create(&DataPath::parse("/test-mut-helper:racine/etiquettes[.='x']").unwrap())
            .unwrap();
        assert!(child_of_data_exists_under(&tree, &root, schema_lines));
        assert!(child_of_data_exists_under(&tree, &root, schema_labels));
        assert!(case_with_node_present(&tree, case_other, &root));
        assert!(!case_in_use(&tree, case_normal, &root));
        let schema_normal_def = ctx
            .node("/test-mut-helper:racine/normal-def")
            .expect("normal default");
        assert!(!default_is_in_use(&tree, schema_normal_def, &root));

        // Targeted mutant (WP115): WP115-MUTANT-CHOIX-AU-DESSUS-PRESENCE
        let schema_inner_def = ctx
            .node("/test-mut-helper:racine/presence/interieur-def")
            .expect("inner default");
        let case_inner = schema_inner_def.parent().expect("inner case");
        let inner_choice = case_inner.parent().expect("inner choice");
        let schema_active = ctx
            .node("/test-mut-helper:racine/actif-def")
            .expect("leaf of the active case");
        let case_active = schema_active.parent().expect("active case");
        let outer_choice = case_active.parent().expect("outer choice");
        let case_outer_inactive = outer_choice
            .children()
            .into_iter()
            .find(|c| c.name() == "inactif")
            .expect("inactive case");
        let empty = DataTree::new(Arc::clone(&ctx));
        assert!(!case_in_use(&empty, case_outer_inactive, &root));
        // The container with presence is itself the context: the walk-up stops there.
        let presence_context = DataPath::parse("/test-mut-helper:racine/presence").unwrap();
        assert!(case_in_use(&empty, case_inner, &presence_context));
        assert!(default_is_in_use(
            &empty,
            schema_inner_def,
            &presence_context
        ));
        let chain = chain_node_choice(schema_inner_def);
        assert_eq!(chain.len(), 1);
        assert_eq!(chain[0], (inner_choice.id(), case_inner.id()));

        // Targeted mutant (WP115): WP115-MUTANT-REDUCTION-LISTES-ISOLEES
        let mut list = DataTree::new(ctx);
        list.define_text(
            &DataPath::parse("/test-mut-helper:racine/items[id='1']/explicite").unwrap(),
            "x",
        )
        .unwrap();
        list.define_text(
            &DataPath::parse("/test-mut-helper:racine/items[id='2']/defaut").unwrap(),
            "d",
        )
        .unwrap();
        list.create(&DataPath::parse("/test-mut-helper:racine/systeme[.='b']").unwrap())
            .unwrap();
        list.create(&DataPath::parse("/test-mut-helper:racine/systeme[.='a']").unwrap())
            .unwrap();
        list.create(&DataPath::parse("/test-mut-helper:racine/tags[.='x']").unwrap())
            .unwrap();
        list.define_text(
            &DataPath::parse("/test-mut-helper:racine/defaut-lf").unwrap(),
            "f",
        )
        .unwrap();
        let reduced = reduced_form(&list);
        assert!(
            reduced
                .obtain(&DataPath::parse("/test-mut-helper:racine/items[id='2']/defaut").unwrap())
                .is_some()
        );
        assert!(
            reduced
                .obtain(&DataPath::parse("/test-mut-helper:racine/systeme[.='a']").unwrap())
                .is_none()
        );
        assert!(
            reduced
                .obtain(&DataPath::parse("/test-mut-helper:racine/systeme[.='b']").unwrap())
                .is_none()
        );
        assert!(
            reduced
                .obtain(&DataPath::parse("/test-mut-helper:racine/defaut-lf").unwrap())
                .is_none()
        );
        assert!(
            reduced
                .obtain(&DataPath::parse("/test-mut-helper:racine/tags[.='x']").unwrap())
                .is_some()
        );
    }

    #[test]
    fn test_container_presence_in_non_default_case_complete_and_reduced() {
        // exigence: RFC7950-7.6.1-MUST-1
        const YANG: &str = r#"
        module test-pres-cas {
          yang-version 1.1; namespace "urn:nos:test:pres:cas"; prefix tpc;
          container racine {
            choice ch { default a;
              case a { leaf fa { type string; } }
              case x {
                container p { presence "p";
                  leaf f { type string; default "d"; }
                }
              }
            }
          }
        }
        "#;
        let b = ContextBuilder::new()
            .add_module_text(YANG, FormatSource::Yang)
            .expect("module presence in case");
        let ctx = Arc::new(b.compile().expect("presence in case compilation"));
        let path_p = DataPath::parse("/test-pres-cas:racine/p").unwrap();
        let path_f = DataPath::parse("/test-pres-cas:racine/p/f").unwrap();

        // P exists: case x is active, so f = "d" is added
        let mut tree = DataTree::new(ctx);
        tree.create(&path_p).unwrap();
        let complete = full_form(&tree);
        assert_eq!(
            complete.obtain(&path_f).and_then(|v| v.value()),
            Some(&DataValue::Chain("d".to_owned()))
        );

        // Explicit f = "d" is removed in reduced mode, without making P disappear
        tree.define_text(&path_f, "d").unwrap();
        let reduced = reduced_form(&tree);
        assert!(reduced.obtain(&path_f).is_none());
        assert!(reduced.obtain(&path_p).is_some());
    }

    #[test]
    fn reduced_form_keeps_union_string_branch_distinct_from_numeric_default() {
        const YANG_U: &str = r#"
        module test-def-union {
          yang-version 1.1; namespace "urn:nos:test:def:union"; prefix tdu;
          container c {
            leaf u {
              type union { type uint8; type string; }
              default 42;
            }
          }
        }
        "#;
        let Ok(b) = ContextBuilder::new().add_module_text(YANG_U, FormatSource::Yang) else {
            panic!("module");
        };
        let Ok(compiled) = b.compile() else {
            panic!("compile");
        };
        let ctx = Arc::new(compiled);
        let Ok(path_u) = DataPath::parse("/test-def-union:c/u") else {
            panic!("path");
        };

        let mut tree_str = DataTree::new(Arc::clone(&ctx));
        assert!(
            tree_str
                .define_leaf(&path_u, DataValue::Chain("42".to_owned()))
                .is_ok()
        );
        let reduced_str = reduced_form(&tree_str);
        assert_eq!(
            reduced_str.obtain(&path_u).and_then(|v| v.value()),
            Some(&DataValue::Chain("42".to_owned()))
        );
        assert_eq!(full_form(&reduced_str), full_form(&tree_str));

        let mut tree_num = DataTree::new(ctx);
        assert!(tree_num.define_leaf(&path_u, DataValue::Uint8(42)).is_ok());
        let reduced_num = reduced_form(&tree_num);
        assert!(reduced_num.obtain(&path_u).is_none());
    }
}
