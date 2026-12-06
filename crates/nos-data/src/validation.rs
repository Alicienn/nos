//! Minimal validation of J1 (contract of WP102).
//!
//! Checks of J1: mandatory leaves (RFC 7950 §7.6.5), mandatory choices (§7.9.4, §15.6) and
//! `config false` nodes forbidden in `Config` scope. Types, keys, multiple cases and
//! empty containers are already guaranteed by the tree itself (I1 to I4).
//!
//! # Ancestor rule (RFC 7950 §7.6.5, §7.9.4)
//!
//! For a `mandatory true` leaf (or a `mandatory true` choice), the **reference ancestor** is
//! the nearest schema ancestor that is a `case`, a `list`, or a container with `presence`
//! (containers without `presence` are ignored). Without a reference ancestor: the leaf must always
//! exist. If it is a `case`: it must exist as soon as a node of this case exists. Otherwise: it must
//! exist as soon as the ancestor exists in the tree. The `path` of the error is that of the node under
//! which the leaf (or the choice) should be located, traversing containers without `presence`
//! (empty path for a top-level node).
//!
//! # Limits of J1
//!
//! The nodes for which `NodeSchema::a_condition_when()` is true, and their descendants, are
//! **not** checked (J2, WP211); this behavior is not fixed by a test. `must`, `leafref`,
//! `unique`, `min-elements` and `max-elements` are outside J1: they are handled by the full
//! validation of J2 ([`validate_complete`], contract of WP201, further down in this file).

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use nos_yang::context::YangContext;
use nos_yang::errors::YangError;
use nos_yang::schema::{NodeKind, NodeSchema};

use crate::defaults::{case_with_node_present, is_when_sub_condition};
use crate::diff::Difference;
use crate::errors::{DataError, ValidationError, ValidationKind, ValidationReport};
use crate::path::{DataPath, Predicate, Step};
use crate::tree::{DataTree, NodeView};
use crate::xpath::{Expression, Prefixes, XPathContext, XPathLimits};

/// Which part of the data is validated.
///
/// ```
/// use nos_data::validation::Scope;
///
/// assert_eq!(Scope::default(), Scope::Config);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Scope {
    /// Configuration only (`config true`): a `config false` node is an error
    /// (`NodeNotConfig`) and mandatory leaves `config false` are not checked.
    #[default]
    Config,
    /// Configuration and state: `config false` nodes are allowed and their obligations checked.
    All,
}

/// Options of [`validate`].
///
/// ```
/// use nos_data::validation::{OptionsValidation, Scope};
///
/// let o = OptionsValidation { scope: Scope::All };
/// assert_eq!(o.scope, Scope::All);
/// assert_eq!(OptionsValidation::default().scope, Scope::Config);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct OptionsValidation {
    /// Scope of the check.
    pub scope: Scope,
}

/// Checks the `config false` nodes in the tree for the scope `Config`.
///
/// Compliant with the rule: one error per topmost `config false` node; its descendants are
/// not reported.
fn validate_non_config(view: NodeView<'_>, errors: &mut Vec<ValidationError>) {
    if !view.schema().is_config() {
        errors.push(ValidationError {
            path: view.path(),
            kind: ValidationKind::NodeNotConfig,
            message: format!(
                "node '{}' is config false and forbidden in Config scope",
                view.name()
            ),
        });
        return;
    }
    for child in view.children() {
        validate_non_config(child, errors);
    }
}

/// What the mandatory check needs to know about the `when` conditions (J2 only).
#[derive(Clone, Copy)]
struct WhenEnv<'a> {
    scope: Scope,
    /// Status of each present node that carries a `when`; `None` in J1 (`validate`).
    statuses: Option<&'a HashMap<DataPath, bool>>,
    masks: &'a MaskSet,
    limits: XPathLimits,
}

/// Paths of the nodes whose `when` is false: they and their descendants are not part of the
/// accessible tree (RFC 7950 §7.21.5, §6.4.1).
#[derive(Debug, Default)]
struct MaskSet {
    paths: HashSet<DataPath>,
}

impl MaskSet {
    fn from_statuses(statuses: &HashMap<DataPath, bool>) -> MaskSet {
        MaskSet {
            paths: statuses
                .iter()
                .filter(|(_, ok)| !**ok)
                .map(|(p, _)| p.clone())
                .collect(),
        }
    }

    /// True if `path` or one of its ancestors is masked.
    fn covers(&self, path: &DataPath) -> bool {
        if self.paths.is_empty() {
            return false;
        }
        let steps = path.steps();
        (1..=steps.len()).any(|k| {
            self.paths
                .contains(&DataPath::from_steps(steps[..k].to_vec()))
        })
    }

    fn to_vec(&self) -> Vec<DataPath> {
        self.paths.iter().cloned().collect()
    }
}

/// Evaluates the `when` conditions of a node **absent** from the tree, with the absent node
/// itself as context node (its parent is then the parent path). `true` if they all hold (or
/// cannot be evaluated: the error is reported on the nodes that are present).
fn absent_conditions_hold(
    tree: &DataTree,
    schema: NodeSchema<'_>,
    parent: &DataPath,
    masks: &MaskSet,
    limits: XPathLimits,
) -> bool {
    let node_path = if schema.kind().is_data_node() {
        parent.join(Step::simple(Some(schema.module()), schema.name()))
    } else {
        parent.clone()
    };
    for when in schema.conditions_when() {
        let context = if when.parent_context {
            parent.clone()
        } else {
            node_path.clone()
        };
        let mut ctx = XPathContext::new(tree, &context)
            .with_limits(limits)
            .with_absent_context()
            .with_masked_nodes(masks.to_vec());
        if when.parent_context {
            let added_items: Vec<_> = when
                .added_nodes
                .iter()
                .flat_map(|p| schema_instances_from_schema(tree, p, &context))
                .collect();
            ctx = ctx.with_masked_nodes(added_items);
        }
        if let Ok(false) = compile_expression(&when.constraint, &limits)
            .and_then(|e| e.evaluate_boolean(&ctx).map_err(|e| e.to_string()))
        {
            return false;
        }
    }
    true
}

/// Checks the mandatory leaves and choices under a reference-ancestor domain.
fn verify_node_mandatory(
    tree: &DataTree,
    schema_node: NodeSchema<'_>,
    path_context: &DataPath,
    parent_data_path: &DataPath,
    in_case: Option<NodeSchema<'_>>,
    validation_when: WhenEnv<'_>,
    errors: &mut Vec<ValidationError>,
) {
    let scope = validation_when.scope;
    match validation_when.statuses {
        None => {
            if is_when_sub_condition(schema_node) {
                return;
            }
        }
        Some(statuses) => {
            if statuses.get(path_context) == Some(&false)
                || validation_when.masks.covers(parent_data_path)
            {
                return;
            }
            if schema_node.kind() != NodeKind::List && !schema_node.conditions_when().is_empty() {
                let active = if schema_node.kind().is_data_node() {
                    let node_path = parent_data_path
                        .join(Step::simple(Some(schema_node.module()), schema_node.name()));
                    match statuses.get(&node_path) {
                        Some(&status) => status,
                        None => absent_conditions_hold(
                            tree,
                            schema_node,
                            parent_data_path,
                            validation_when.masks,
                            validation_when.limits,
                        ),
                    }
                } else {
                    absent_conditions_hold(
                        tree,
                        schema_node,
                        parent_data_path,
                        validation_when.masks,
                        validation_when.limits,
                    )
                };
                if !active {
                    return;
                }
            }
        }
    }
    if scope == Scope::Config && !schema_node.is_config() {
        return;
    }

    match schema_node.kind() {
        NodeKind::Leaf => {
            if schema_node.mandatory() {
                let active = match in_case {
                    Some(case) => case_with_node_present(tree, case, path_context),
                    None => true,
                };
                if active {
                    let leaf_path = parent_data_path
                        .join(Step::simple(Some(schema_node.module()), schema_node.name()));
                    if tree.obtain(&leaf_path).is_none() {
                        errors.push(ValidationError {
                            path: parent_data_path.clone(),
                            kind: ValidationKind::MissingMandatory {
                                name: schema_node.name().to_owned(),
                            },
                            message: format!(
                                "mandatory leaf '{}' missing under {}",
                                schema_node.name(),
                                parent_data_path
                            ),
                        });
                    }
                }
            }
        }
        NodeKind::Choice => {
            if schema_node.mandatory() {
                let active = match in_case {
                    Some(case) => case_with_node_present(tree, case, path_context),
                    None => true,
                };
                if active {
                    let case_present = schema_node
                        .children()
                        .iter()
                        .any(|&case| case_with_node_present(tree, case, path_context));
                    if !case_present {
                        errors.push(ValidationError {
                            path: parent_data_path.clone(),
                            kind: ValidationKind::MissingMandatoryChoice {
                                name: schema_node.name().to_owned(),
                            },
                            message: format!(
                                "mandatory choice '{}' without case under {}",
                                schema_node.name(),
                                parent_data_path
                            ),
                        });
                    }
                }
            }
            for case in schema_node.children() {
                verify_node_mandatory(
                    tree,
                    case,
                    path_context,
                    parent_data_path,
                    Some(case),
                    validation_when,
                    errors,
                );
            }
        }
        NodeKind::Case => {
            for child in schema_node.children() {
                verify_node_mandatory(
                    tree,
                    child,
                    path_context,
                    parent_data_path,
                    in_case,
                    validation_when,
                    errors,
                );
            }
        }
        NodeKind::Container { presence: false } => {
            let path_np =
                parent_data_path.join(Step::simple(Some(schema_node.module()), schema_node.name()));
            for child in schema_node.children() {
                verify_node_mandatory(
                    tree,
                    child,
                    path_context,
                    &path_np,
                    in_case,
                    validation_when,
                    errors,
                );
            }
        }
        NodeKind::Container { presence: true } => {
            let path_p =
                parent_data_path.join(Step::simple(Some(schema_node.module()), schema_node.name()));
            if tree.obtain(&path_p).is_some() {
                for child in schema_node.children() {
                    verify_node_mandatory(
                        tree,
                        child,
                        &path_p,
                        &path_p,
                        None,
                        validation_when,
                        errors,
                    );
                }
            }
        }
        NodeKind::List => {
            let child_views = if parent_data_path.is_root() {
                tree.roots()
            } else {
                match tree.obtain(parent_data_path) {
                    Some(v) => v.children(),
                    None => Vec::new(),
                }
            };
            for view in child_views {
                if view.schema().id() == schema_node.id() {
                    let entry_path = view.path();
                    if validation_when
                        .statuses
                        .is_some_and(|st| st.get(&entry_path) == Some(&false))
                        || validation_when.masks.covers(&entry_path)
                    {
                        continue;
                    }
                    for child in schema_node.children() {
                        verify_node_mandatory(
                            tree,
                            child,
                            &entry_path,
                            &entry_path,
                            None,
                            validation_when,
                            errors,
                        );
                    }
                }
            }
        }
        _ => {}
    }
}

/// Validates `tree`.
///
/// Returns `Ok(())` or a **complete** report (all errors), sorted and without duplicates (order of
/// `ValidationError`). Kinds produced: `MissingMandatory`, `MissingMandatoryChoice`,
/// `NodeNotConfig` (scope `Config`: one error per topmost `config false` node; its
/// descendants are not reported). Nodes marked "default" count as present.
/// Complexity O(tree size + number of schema nodes concerned).
/// ```no_run
/// use nos_data::validation::{validate, OptionsValidation};
/// # fn example(a: &nos_data::tree::DataTree) {
/// match validate(a, &OptionsValidation::default()) {
///     Ok(()) => println!("valid"),
///     Err(report) => println!("{} error(s)", report.errors.len()),
/// }
/// # }
/// ```
pub fn validate(tree: &DataTree, options: &OptionsValidation) -> Result<(), ValidationReport> {
    let mut errors = Vec::new();

    // 1. Check of non-config nodes in Config scope
    if options.scope == Scope::Config {
        for root in tree.roots() {
            validate_non_config(root, &mut errors);
        }
    }

    // 2. Check of mandatory leaves and choices
    let root_path = DataPath::root();
    let no_masks = MaskSet::default();
    let ctx = tree.schema();
    for racine_schema in ctx.roots() {
        // Get the topmost root node in the schema (including Choice/Container)
        let mut higher = racine_schema;
        while let Some(parent) = higher.parent() {
            higher = parent;
        }
        verify_node_mandatory(
            tree,
            higher,
            &root_path,
            &root_path,
            None,
            WhenEnv {
                scope: options.scope,
                statuses: None,
                masks: &no_masks,
                limits: XPathLimits::default(),
            },
            &mut errors,
        );
    }

    if errors.is_empty() {
        Ok(())
    } else {
        errors.sort();
        errors.dedup();
        Err(ValidationReport { errors })
    }
}

/// Resolves a path step by step in the target context to identify the schema node or the error.
fn find_node_in_schema<'c>(
    target: &'c YangContext,
    path: &DataPath,
) -> Result<NodeSchema<'c>, ValidationKind> {
    let steps = path.steps();
    if steps.is_empty() {
        return Err(ValidationKind::NodeUnknown);
    }

    let mut parent: Option<NodeSchema<'c>> = None;
    for step in steps {
        let module_opt = step.module.as_deref();
        let current_node = match parent {
            Some(p) => p.child(module_opt, &step.name),
            None => {
                let module = module_opt.ok_or(ValidationKind::NodeUnknown)?;
                target
                    .roots()
                    .into_iter()
                    .find(|r| r.module() == module && r.name() == step.name)
            }
        };

        let node = current_node.ok_or(ValidationKind::NodeUnknown)?;
        if !node.kind().is_data_node() {
            return Err(ValidationKind::NodeUnknown);
        }
        parent = Some(node);
    }

    match parent {
        Some(n) => Ok(n),
        None => Err(ValidationKind::NodeUnknown),
    }
}

/// Converts an operation error [`DataError`] into [`ValidationError`] without blindly classifying as NoeudInconnu.
fn data_error_to_validation_error(
    e: DataError,
    node_path: &DataPath,
    value_opt: Option<&str>,
) -> ValidationError {
    match e {
        DataError::InvalidValue {
            path,
            value,
            reason,
            ..
        } => ValidationError {
            path,
            kind: ValidationKind::InvalidValue {
                value,
                reason: reason.clone(),
            },
            message: format!("invalid value for {node_path}: {reason}"),
        },
        DataError::UnknownPath { path } => ValidationError {
            path,
            kind: ValidationKind::NodeUnknown,
            message: format!("node '{node_path}' does not exist in the new schema"),
        },
        DataError::MissingKeys { path, keys } => {
            let first_key = keys.first().cloned().unwrap_or_default();
            let keys_str = keys.join(", ");
            ValidationError {
                path,
                kind: ValidationKind::MissingKey { name: first_key },
                message: format!("missing key(s) [{keys_str}] for {node_path}"),
            }
        }
        DataError::NodeNotConfig { path } => ValidationError {
            path,
            kind: ValidationKind::NodeNotConfig,
            message: format!("node '{node_path}' is config false"),
        },
        other => {
            let cur_path = other.path().cloned().unwrap_or_else(|| node_path.clone());
            let msg = other.to_string();
            let kind = ValidationKind::InvalidValue {
                value: value_opt.unwrap_or_default().to_owned(),
                reason: msg.clone(),
            };
            ValidationError {
                path: cur_path,
                kind,
                message: format!("error while rebuilding {node_path}: {msg}"),
            }
        }
    }
}

/// Rebuilds `tree` in the schema `target` (updated models) and validates it in scope `Config`.
///
/// Each node is found by its path (module, name, keys) in `target`; each value is reread
/// with the type of the new schema from its canonical form. Errors reported (all, not
/// only the first): `NodeUnknown` (node absent from the new schema, or no longer data;
/// its descendants are not reported), `InvalidValue { value, reason }` (value refused by the
/// new type), `MissingKey { name }` (key added to a list; `path` of the entry),
/// `NodeNotConfig` (node that became `config false`), then, if the rebuild is error-free, the
/// checks of [`validate`] in scope `Config`. Nodes marked "default" are **ignored** (a
/// default of the old model has no meaning in the new one). The report is sorted and without duplicates;
/// the paths are those of the original tree (or, for the checks of `validate`, of the new tree).
///
/// If `target` has the same fingerprint as the schema of `tree`, the result equals `tree` minus
/// its marked nodes.
///
/// ```no_run
/// use nos_data::validation::revalidate_in;
/// # fn example(a: &nos_data::tree::DataTree, target: &std::sync::Arc<nos_yang::context::YangContext>) {
/// match revalidate_in(a, target) {
///     Ok(new) => println!("{} nodes", new.size()),
///     Err(report) => println!("{report}"),
/// }
/// # }
/// ```
pub fn revalidate_in(
    tree: &DataTree,
    target: &Arc<YangContext>,
) -> Result<DataTree, ValidationReport> {
    // If the fingerprint is identical, remove the "default" marks and validate in Config scope
    if tree.fingerprint_schema() == target.fingerprint() {
        let mut copy = tree.clone();
        let marked_paths: Vec<DataPath> = tree
            .browse()
            .filter_map(|(c, v)| if v.is_default() { Some(c) } else { None })
            .collect();
        for c in marked_paths.into_iter().rev() {
            let _ = copy.delete(&c);
        }
        validate(
            &copy,
            &OptionsValidation {
                scope: Scope::Config,
            },
        )?;
        return Ok(copy);
    }

    let mut errors = Vec::new();
    let mut unknown_paths: HashSet<DataPath> = HashSet::new();
    let mut non_config_paths: HashSet<DataPath> = HashSet::new();

    // 1. First pass: verify the rebuild of each explicit node
    for (path, view) in tree.browse() {
        if view.is_default() {
            continue;
        }

        // Check whether an ancestor is unknown or non-config
        let mut is_unknown_descendant = false;
        let mut is_non_config_descendant = false;
        let mut parent_opt = path.parent();
        while let Some(p) = parent_opt {
            if unknown_paths.contains(&p) {
                is_unknown_descendant = true;
                break;
            }
            if non_config_paths.contains(&p) {
                is_non_config_descendant = true;
                break;
            }
            parent_opt = p.parent();
        }

        if is_unknown_descendant || is_non_config_descendant {
            continue;
        }

        // Find the node in the target schema
        let target_node = match find_node_in_schema(target, &path) {
            Ok(n) => n,
            Err(_) => {
                errors.push(ValidationError {
                    path: path.clone(),
                    kind: ValidationKind::NodeUnknown,
                    message: format!("node '{path}' does not exist in the new schema"),
                });
                unknown_paths.insert(path.clone());
                continue;
            }
        };

        // Config scope check
        if !target_node.is_config() {
            errors.push(ValidationError {
                path: path.clone(),
                kind: ValidationKind::NodeNotConfig,
                message: format!(
                    "node '{path}' became config false and is forbidden in Config scope"
                ),
            });
            non_config_paths.insert(path.clone());
            continue;
        }

        // Key check if it is a list entry
        if view.schema().kind() == NodeKind::List {
            let expected_keys = target_node.keys();
            let empty_keys = Vec::new();
            let present_keys = match path.last_step() {
                Some(Step {
                    predicate: Predicate::Keys(pairs),
                    ..
                }) => pairs,
                _ => &empty_keys,
            };
            for cle_cible in &expected_keys {
                if !present_keys
                    .iter()
                    .any(|(name, _)| name == cle_cible.name())
                {
                    errors.push(ValidationError {
                        path: path.clone(),
                        kind: ValidationKind::MissingKey {
                            name: cle_cible.name().to_owned(),
                        },
                        message: format!(
                            "the key '{}' is missing for the entry {}",
                            cle_cible.name(),
                            path
                        ),
                    });
                }
            }
        }

        // Value check if it is a leaf or a leaf-list
        if let Some(value) = view.value()
            && value.conforms_to(target_node).is_err()
        {
            let txt = value.canonical_form();
            if let Err(err_yang) = target_node.canonize(&txt) {
                let reason = match err_yang {
                    YangError::InvalidValue { reason, .. } => reason,
                    other => other.to_string(),
                };
                errors.push(ValidationError {
                    path: path.clone(),
                    kind: ValidationKind::InvalidValue {
                        value: txt.clone(),
                        reason: reason.clone(),
                    },
                    message: format!("the value '{txt}' is not valid for {path}: {reason}"),
                });
            }
        }
    }

    // If rebuild errors exist, they are returned immediately without validating
    if !errors.is_empty() {
        errors.sort();
        errors.dedup();
        return Err(ValidationReport { errors });
    }

    // 2. Second pass: rebuild the tree in the target schema, collecting all errors
    let mut new = DataTree::new(Arc::clone(target));
    let mut reconstruction_errors = Vec::new();

    for (path, view) in tree.browse() {
        if view.is_default() {
            continue;
        }
        match view.schema().kind() {
            NodeKind::Leaf => {
                let target_leaf = find_node_in_schema(target, &path).ok();
                let preserved = match (view.value(), target_leaf) {
                    (Some(val), Some(tn)) if !tn.is_key() && val.conforms_to(tn).is_ok() => {
                        Some(new.define_leaf(&path, val.clone()))
                    }
                    _ => None,
                };
                let res = match preserved {
                    Some(r) => r,
                    None => {
                        let txt = view.value().map(|v| v.canonical_form()).unwrap_or_default();
                        new.define_text(&path, &txt)
                    }
                };
                if let Err(e) = res {
                    let txt = view.value().map(|v| v.canonical_form()).unwrap_or_default();
                    reconstruction_errors.push(data_error_to_validation_error(
                        e,
                        &path,
                        Some(&txt),
                    ));
                }
            }
            NodeKind::LeavesList => {
                let target_ll = find_node_in_schema(target, &path).ok();
                let res = match (view.value(), target_ll) {
                    (Some(val), Some(tn)) if val.conforms_to(tn).is_ok() => {
                        new.define_leaf(&path, val.clone())
                    }
                    _ => new.create(&path).map(|_| ()),
                };
                if let Err(e) = res {
                    let val_txt = view.value().map(|v| v.canonical_form());
                    reconstruction_errors.push(data_error_to_validation_error(
                        e,
                        &path,
                        val_txt.as_deref(),
                    ));
                }
            }
            NodeKind::Container { presence: true } | NodeKind::List => {
                if let Err(e) = new.create(&path) {
                    reconstruction_errors.push(data_error_to_validation_error(e, &path, None));
                }
            }
            _ => {}
        }
    }

    if !reconstruction_errors.is_empty() {
        reconstruction_errors.sort();
        reconstruction_errors.dedup();
        return Err(ValidationReport {
            errors: reconstruction_errors,
        });
    }

    // 3. Validate the new tree in Config scope
    match validate(
        &new,
        &OptionsValidation {
            scope: Scope::Config,
        },
    ) {
        Ok(()) => Ok(new),
        Err(report) => Err(report),
    }
}

// ---------------------------------------------------------------------------------------------
// J2 (contract of WP201): full validation. Body to be written by WP211.
// ---------------------------------------------------------------------------------------------

/// Options of [`validate_complete`], [`validate_modifications`] and [`apply_deletions`].
///
/// `limits` applies **per expression** (see [`XPathLimits`]).
///
/// [`OptionsValidation`] (J1) does not change: it has no extra field.
///
/// ```
/// use nos_data::validation::{OptionsValidationComplete, Scope};
///
/// let o = OptionsValidationComplete::default();
/// assert_eq!(o.scope, Scope::Config);
/// assert!(o.automatic_deletions);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OptionsValidationComplete {
    /// Scope of the check (as `OptionsValidation::scope`). In `Config`, the `config false` nodes
    /// are reported (`NodeNotConfig`) and no `must`, `when`, `leafref`, `unique` nor
    /// `min/max-elements` is checked on them; in `All`, they are checked like the others.
    pub scope: Scope,
    /// Limits passed to the XPath evaluator for each expression of the model. An overflow gives
    /// a `InvalidExpression` error on the node concerned, never a panic.
    pub limits: XPathLimits,
    /// If true, [`apply_deletions`] removes the nodes under a false `when` (RFC 7950 §8.2); if
    /// false, it removes nothing and returns `Ok(vec![])`. Has no effect on [`validate_complete`] nor
    /// on [`validate_modifications`]: a node present under a false `when` is always an error
    /// `WhenFalse`.
    pub automatic_deletions: bool,
}

impl Default for OptionsValidationComplete {
    /// `scope: Config`, default limits, `automatic_deletions: true`.
    ///
    /// ```
    /// use nos_data::validation::OptionsValidationComplete;
    ///
    /// assert!(OptionsValidationComplete::default().automatic_deletions);
    /// ```
    fn default() -> OptionsValidationComplete {
        OptionsValidationComplete {
            scope: Scope::Config,
            limits: XPathLimits::default(),
            automatic_deletions: true,
        }
    }
}

fn terminate_validation(mut errors: Vec<ValidationError>) -> Result<(), ValidationReport> {
    errors.sort();
    errors.dedup();
    if errors.is_empty() {
        Ok(())
    } else {
        Err(ValidationReport { errors })
    }
}

fn type_has_instance_control(ty: &nos_yang::schema::LeafType<'_>) -> bool {
    match ty.kind() {
        nos_yang::schema::TypeKind::Leafref => ty.requires_instance(),
        nos_yang::schema::TypeKind::InstanceIdentifier => ty.requires_instance(),
        nos_yang::schema::TypeKind::Union => {
            ty.union_members().iter().any(type_has_instance_control)
        }
        _ => false,
    }
}

/// True when the model carries no check whose validity can change with the data.
/// In this case, a previously valid tree stays valid after a diff: the tree already guarantees
/// the types, the keys, the kinds and the exclusive choices on each write.
fn schema_without_controls_data(node: NodeSchema<'_>) -> bool {
    !node.mandatory()
        && node.is_config()
        && node.must_constraints().is_empty()
        && node.conditions_when().is_empty()
        && node.clauses_unique().is_empty()
        && node.min_elements() == 0
        && node.max_elements().is_none()
        && !matches!(
            node.kind(),
            NodeKind::Leaf | NodeKind::LeavesList
                if node.leaf_type().is_some_and(|t| type_has_instance_control(&t))
        )
        && node
            .children()
            .into_iter()
            .all(schema_without_controls_data)
}

fn expression_error(path: DataPath, reason: String) -> ValidationError {
    ValidationError {
        path,
        kind: ValidationKind::InvalidExpression {
            reason: reason.clone(),
        },
        message: format!("invalid model expression: {reason}"),
    }
}

fn compile_expression(
    constraint: &nos_yang::schema::XPathConstraint,
    limits: &XPathLimits,
) -> Result<Expression, String> {
    let mut p = Prefixes::new().with_current_module(&constraint.module_definition);
    for (path_prefix, module) in &constraint.prefixes {
        p = p.with(path_prefix, module);
    }
    Expression::parse_with_limits(&constraint.text, &p, limits).map_err(|e| e.to_string())
}

/// Evaluates a `must`: the accessible tree excludes the nodes whose `when` is false.
fn evaluate_expression(
    tree: &DataTree,
    path: &DataPath,
    constraint: &nos_yang::schema::XPathConstraint,
    options: &OptionsValidationComplete,
    masks: &MaskSet,
) -> Result<bool, String> {
    let expression = compile_expression(constraint, &options.limits)?;
    expression
        .evaluate_boolean(
            &XPathContext::new(tree, path)
                .with_limits(options.limits)
                .with_masked_nodes(masks.to_vec()),
        )
        .map_err(|e| e.to_string())
}

/// Names an expression can read: identifiers (without prefix, not followed by `(`), and, when
/// the expression tests names (`local-name()`, `name()`), its string literals.
fn expression_names(text: &str) -> HashSet<String> {
    let mut names = HashSet::new();
    let tests_names = text.contains("local-name") || text.contains("name()");
    let chars: Vec<char> = text.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '\'' || c == '"' {
            let mut j = i + 1;
            let mut literal = String::new();
            while j < chars.len() && chars[j] != c {
                literal.push(chars[j]);
                j += 1;
            }
            if tests_names {
                names.insert(literal);
            }
            i = j + 1;
        } else if c == '_' || c.is_alphabetic() {
            let mut j = i;
            let mut word = String::new();
            while j < chars.len()
                && (chars[j] == '_'
                    || chars[j] == '-'
                    || chars[j] == '.'
                    || chars[j].is_alphanumeric()
                    || chars[j] == ':')
            {
                word.push(chars[j]);
                j += 1;
            }
            let mut k = j;
            while k < chars.len() && chars[k].is_whitespace() {
                k += 1;
            }
            let is_function = k < chars.len() && chars[k] == '(';
            if !is_function {
                let local = word.rsplit(':').next().unwrap_or(&word).to_owned();
                if !local.is_empty() {
                    names.insert(local);
                }
            }
            i = j.max(i + 1);
        } else {
            i += 1;
        }
    }
    names
}

fn collect_subtree_names<'a>(schema: NodeSchema<'a>, out: &mut Vec<&'a str>) {
    out.push(schema.name());
    for child in schema.children() {
        collect_subtree_names(child, out);
    }
}

/// Schema nodes whose `when` takes part in a circular dependency (RFC 7950 §7.21.5), plus
/// topological evaluation order (`0..`) for non-cyclic schema nodes so dependencies are evaluated first.
fn when_cycle_and_order_schemas(
    entries: &[(DataPath, NodeSchema<'_>)],
) -> (
    HashSet<nos_yang::context::SchemaNodeId>,
    HashMap<nos_yang::context::SchemaNodeId, usize>,
) {
    let mut index: HashMap<nos_yang::context::SchemaNodeId, usize> = HashMap::new();
    let mut schemas: Vec<NodeSchema<'_>> = Vec::new();
    for (_, schema) in entries {
        index.entry(schema.id()).or_insert_with(|| {
            schemas.push(*schema);
            schemas.len() - 1
        });
    }
    let mut by_name: HashMap<&str, Vec<usize>> = HashMap::new();
    for (i, schema) in schemas.iter().enumerate() {
        let mut names = Vec::new();
        collect_subtree_names(*schema, &mut names);
        for nm in names {
            let list = by_name.entry(nm).or_default();
            if !list.contains(&i) {
                list.push(i);
            }
        }
    }
    // `edges[i]` = schema indices `j` that `i` reads (`j` must be evaluated before `i`).
    let mut edges: Vec<Vec<usize>> = vec![Vec::new(); schemas.len()];
    for (i, schema) in schemas.iter().enumerate() {
        let mut names = HashSet::new();
        for condition in schema.conditions_when() {
            names.extend(expression_names(&condition.constraint.text));
        }
        for name in &names {
            if let Some(targets) = by_name.get(name.as_str()) {
                for &j in targets {
                    if j != i && !edges[i].contains(&j) {
                        edges[i].push(j);
                    }
                }
            }
        }
    }
    // Iterative Tarjan. Note: in Tarjan DFS, finishing order (`low[v] == order[v]`) visits
    // sinks (`j` with no outgoing edges) BEFORE nodes `i` that depend on `j`!
    let n = schemas.len();
    let mut order = vec![usize::MAX; n];
    let mut low = vec![0usize; n];
    let mut on_stack = vec![false; n];
    let mut stack: Vec<usize> = Vec::new();
    let mut counter = 0usize;
    let mut in_cycle = vec![false; n];
    let mut topo_rank: HashMap<nos_yang::context::SchemaNodeId, usize> = HashMap::new();
    let mut next_topo = 0usize;
    for root in 0..n {
        if order[root] != usize::MAX {
            continue;
        }
        let mut work: Vec<(usize, usize)> = vec![(root, 0)];
        order[root] = counter;
        low[root] = counter;
        counter += 1;
        stack.push(root);
        on_stack[root] = true;
        while let Some(&(v, next)) = work.last() {
            if next < edges[v].len() {
                if let Some(top) = work.last_mut() {
                    top.1 += 1;
                }
                let w = edges[v][next];
                if order[w] == usize::MAX {
                    order[w] = counter;
                    low[w] = counter;
                    counter += 1;
                    stack.push(w);
                    on_stack[w] = true;
                    work.push((w, 0));
                } else if on_stack[w] {
                    low[v] = low[v].min(order[w]);
                }
            } else {
                work.pop();
                if let Some(&(parent, _)) = work.last() {
                    low[parent] = low[parent].min(low[v]);
                }
                if low[v] == order[v] {
                    let mut component = Vec::new();
                    while let Some(w) = stack.pop() {
                        on_stack[w] = false;
                        component.push(w);
                        if w == v {
                            break;
                        }
                    }
                    if component.len() > 1 {
                        for w in component {
                            in_cycle[w] = true;
                        }
                    } else if let Some(&single) = component.first() {
                        topo_rank.insert(schemas[single].id(), next_topo);
                        next_topo += 1;
                    }
                }
            }
        }
    }
    let cyclic = schemas
        .iter()
        .enumerate()
        .filter(|(i, _)| in_cycle[*i])
        .map(|(_, schema)| schema.id())
        .collect();
    (cyclic, topo_rank)
}

type WhenEvaluationOutput = (HashMap<DataPath, bool>, HashMap<DataPath, Vec<String>>);

fn evaluate_whens_detailed(
    tree: &DataTree,
    options: &OptionsValidationComplete,
    errors: &mut Vec<ValidationError>,
) -> WhenEvaluationOutput {
    let mut entries = Vec::new();
    for (path, view) in tree.browse() {
        if (options.scope == Scope::All || view.schema().is_config())
            && !view.schema().conditions_when().is_empty()
        {
            entries.push((path, view.schema()));
        }
    }
    let mut results = HashMap::new();
    let mut false_clauses: HashMap<DataPath, Vec<String>> = HashMap::new();
    let (cyclic_schemas, topo_rank) = when_cycle_and_order_schemas(&entries);
    let mut ordered_entries: Vec<(usize, DataPath, NodeSchema<'_>)> = Vec::new();
    for (orig_idx, (path, schema)) in entries.into_iter().enumerate() {
        if cyclic_schemas.contains(&schema.id()) {
            errors.push(expression_error(
                path.clone(),
                "circular dependency between when expressions".to_owned(),
            ));
            results.insert(path, true);
        } else {
            ordered_entries.push((orig_idx, path, schema));
        }
    }
    if ordered_entries.is_empty() {
        return (results, false_clauses);
    }
    ordered_entries.sort_by_key(|(orig_idx, _, schema)| {
        (
            topo_rank.get(&schema.id()).copied().unwrap_or(usize::MAX),
            *orig_idx,
        )
    });

    type CompiledWhenClause = (nos_yang::schema::ConditionWhen, Result<Expression, String>);
    let mut compiled_by_schema: HashMap<nos_yang::context::SchemaNodeId, Vec<CompiledWhenClause>> =
        HashMap::new();
    for (_, _, schema) in &ordered_entries {
        compiled_by_schema.entry(schema.id()).or_insert_with(|| {
            schema
                .conditions_when()
                .into_iter()
                .map(|w| {
                    let compiled = compile_expression(&w.constraint, &options.limits);
                    (w, compiled)
                })
                .collect()
        });
    }

    let max_passes = ordered_entries.len().saturating_add(2);
    let mut prev_false_set: HashSet<DataPath> = HashSet::new();
    let mut converged = false;

    for pass in 0..max_passes {
        let mut current_false_set: HashSet<DataPath> = HashSet::new();
        let mut pass_results: HashMap<DataPath, bool> =
            HashMap::with_capacity(ordered_entries.len());
        let mut pass_false_clauses: HashMap<DataPath, Vec<String>> = HashMap::new();
        let mut pass_errors: Vec<ValidationError> = Vec::new();

        for (_, path, schema) in &ordered_entries {
            let mut active_masks: Vec<DataPath> = if pass == 0 {
                current_false_set.iter().cloned().collect()
            } else {
                prev_false_set
                    .iter()
                    .chain(current_false_set.iter())
                    .filter(|m| *m != path)
                    .cloned()
                    .collect()
            };
            active_masks.sort();
            active_masks.dedup();

            let mut status = true;
            let mut failed_exprs = Vec::new();
            if let Some(clauses) = compiled_by_schema.get(&schema.id()) {
                for (when, compiled) in clauses {
                    let context = if when.parent_context {
                        path.parent().unwrap_or_else(DataPath::root)
                    } else {
                        path.clone()
                    };
                    let mut ctx = XPathContext::new(tree, &context)
                        .with_limits(options.limits)
                        .with_masked_nodes(active_masks.clone());
                    if !when.parent_context {
                        ctx = ctx.with_dummy_nodes(vec![path.clone()]);
                    }
                    if when.parent_context {
                        let added_items: Vec<_> = when
                            .added_nodes
                            .iter()
                            .flat_map(|p| schema_instances_from_schema(tree, p, &context))
                            .collect();
                        ctx = ctx.with_masked_nodes(added_items);
                    }
                    let eval = match compiled {
                        Ok(expr) => expr.evaluate_boolean(&ctx).map_err(|e| e.to_string()),
                        Err(err) => Err(err.clone()),
                    };
                    match eval {
                        Ok(true) => {}
                        Ok(false) => {
                            status = false;
                            failed_exprs.push(when.constraint.text.clone());
                        }
                        Err(e) => {
                            pass_errors.push(expression_error(path.clone(), e));
                        }
                    }
                }
            }
            pass_results.insert(path.clone(), status);
            if !status {
                current_false_set.insert(path.clone());
                pass_false_clauses.insert(path.clone(), failed_exprs);
            }
        }

        if current_false_set == prev_false_set {
            results.extend(pass_results);
            false_clauses = pass_false_clauses;
            errors.extend(pass_errors);
            converged = true;
            break;
        }
        prev_false_set = current_false_set;
    }

    if !converged {
        for (_, path, _) in ordered_entries {
            errors.push(expression_error(
                path.clone(),
                "circular dependency between when expressions".to_owned(),
            ));
            results.insert(path, true);
        }
    }

    (results, false_clauses)
}

fn evaluate_whens(
    tree: &DataTree,
    options: &OptionsValidationComplete,
    errors: &mut Vec<ValidationError>,
) -> HashMap<DataPath, bool> {
    evaluate_whens_detailed(tree, options, errors).0
}

fn schema_instances_from_schema(
    tree: &DataTree,
    schema_path: &str,
    near: &DataPath,
) -> Vec<DataPath> {
    let children = if near.is_root() {
        tree.roots()
    } else {
        match tree.obtain(near) {
            Some(parent) => parent.children(),
            None => return Vec::new(),
        }
    };
    if let Ok(added_schema) = tree.schema().node(schema_path) {
        return children
            .into_iter()
            .filter(|v| v.schema().id() == added_schema.id())
            .map(|v| v.path())
            .collect();
    }
    let Some(name) = schema_path
        .rsplit('/')
        .next()
        .and_then(|s| s.split(':').next_back())
    else {
        return Vec::new();
    };
    children
        .into_iter()
        .filter(|v| v.name() == name)
        .map(|v| v.path())
        .collect()
}

fn evaluate_leafref_type_target_exists(
    tree: &DataTree,
    path: &DataPath,
    owner_schema: NodeSchema<'_>,
    ty: &nos_yang::schema::LeafType<'_>,
    canonical_form: &str,
    options: &OptionsValidationComplete,
    masks: &MaskSet,
) -> Result<bool, String> {
    let Some(text) = ty.leafref_path() else {
        return Err("leafref path missing from the compiled schema".to_owned());
    };
    let (module, prefixes) = ty
        .leafref_context()
        .unwrap_or_else(|| (owner_schema.module().to_owned(), Vec::new()));
    let mut p = Prefixes::new().with_current_module(&module);
    for (path_prefix, target) in prefixes {
        p = p.with(&path_prefix, &target);
    }
    let targets = Expression::parse_with_limits(&text, &p, &options.limits)
        .and_then(|e| {
            e.evaluate_nodes(
                &XPathContext::new(tree, path)
                    .with_limits(options.limits)
                    .with_masked_nodes(masks.to_vec()),
            )
        })
        .map_err(|e| e.to_string())?;
    Ok(targets.iter().any(|c| {
        tree.obtain(c)
            .and_then(|v| v.value())
            .is_some_and(|v| v.canonical_form() == canonical_form)
    }))
}

fn member_accepts_typed_value(
    member: &nos_yang::schema::LeafType<'_>,
    owner_schema: NodeSchema<'_>,
    value: &crate::value::DataValue,
) -> bool {
    let resolved = member.resolved_type();
    if resolved.kind() == nos_yang::schema::TypeKind::Union {
        return resolved
            .union_members()
            .iter()
            .any(|m| member_accepts_typed_value(m, owner_schema, value));
    }
    let text = value.canonical_form();
    member
        .canonize_for_node(owner_schema, &text)
        .ok()
        .and_then(|c| {
            (c.text == text)
                .then(|| crate::value::DataValue::from_canonical(owner_schema, &c).ok())
                .flatten()
        })
        .is_some_and(|v| &v == value)
}

/// Evaluates whether a union type accepts `value` with instance constraints satisfied:
/// returns `Ok(true)` if at least one matching member succeeds, `Ok(false)` if matching members
/// exist and all fail `require-instance true`, or `Err(reason)` on XPath evaluation error.
fn union_satisfies_instance_constraints(
    tree: &DataTree,
    path: &DataPath,
    owner_schema: NodeSchema<'_>,
    ty: &nos_yang::schema::LeafType<'_>,
    value: &crate::value::DataValue,
    options: &OptionsValidationComplete,
    masks: &MaskSet,
) -> Result<bool, String> {
    use nos_yang::schema::TypeKind;
    let mut matched_any = false;
    for member in ty.union_members() {
        match member.kind() {
            TypeKind::Union => {
                if union_satisfies_instance_constraints(
                    tree,
                    path,
                    owner_schema,
                    &member,
                    value,
                    options,
                    masks,
                )? {
                    return Ok(true);
                }
                if type_has_instance_control(&member)
                    && member_accepts_typed_value(&member, owner_schema, value)
                {
                    matched_any = true;
                }
            }
            TypeKind::InstanceIdentifier => {
                if let crate::value::DataValue::InstanceIdentifier(target) = value {
                    matched_any = true;
                    if !member.requires_instance()
                        || (tree.obtain(target).is_some() && !masks.covers(target))
                    {
                        return Ok(true);
                    }
                }
            }
            TypeKind::Leafref => {
                if member_accepts_typed_value(&member, owner_schema, value) {
                    matched_any = true;
                    if !member.requires_instance() {
                        return Ok(true);
                    }
                    let canonical = value.canonical_form();
                    if evaluate_leafref_type_target_exists(
                        tree,
                        path,
                        owner_schema,
                        &member,
                        &canonical,
                        options,
                        masks,
                    )? {
                        return Ok(true);
                    }
                }
            }
            _ => {
                if member_accepts_typed_value(&member, owner_schema, value) {
                    return Ok(true);
                }
            }
        }
    }
    Ok(!matched_any)
}

fn verify_leafref(
    tree: &DataTree,
    path: &DataPath,
    view: NodeView<'_>,
    options: &OptionsValidationComplete,
    masks: &MaskSet,
    errors: &mut Vec<ValidationError>,
) {
    let Some(value) = view.value() else {
        return;
    };
    let Some(ty) = view.schema().leaf_type() else {
        return;
    };
    if ty.kind() == nos_yang::schema::TypeKind::InstanceIdentifier && ty.requires_instance() {
        // `require-instance true`: the designated node must exist in the accessible tree.
        if let crate::value::DataValue::InstanceIdentifier(target) = value {
            let exists = tree.obtain(target).is_some() && !masks.covers(target);
            if !exists {
                let canonical_form = value.canonical_form();
                errors.push(ValidationError {
                    path: path.clone(),
                    kind: ValidationKind::InstanceRequired {
                        value: canonical_form.clone(),
                    },
                    message: format!(
                        "the instance-identifier value '{canonical_form}' of {path} designates no instance"
                    ),
                });
            }
        }
        return;
    }
    if ty.kind() == nos_yang::schema::TypeKind::Union {
        if !type_has_instance_control(&ty) {
            return;
        }
        match union_satisfies_instance_constraints(
            tree,
            path,
            view.schema(),
            &ty,
            value,
            options,
            masks,
        ) {
            Ok(true) => {}
            Ok(false) => {
                let canonical_form = value.canonical_form();
                errors.push(ValidationError {
                    path: path.clone(),
                    kind: ValidationKind::InstanceRequired {
                        value: canonical_form.clone(),
                    },
                    message: format!(
                        "the union reference value '{canonical_form}' of {path} designates no instance"
                    ),
                });
            }
            Err(reason) => errors.push(expression_error(path.clone(), reason)),
        }
        return;
    }
    if ty.kind() != nos_yang::schema::TypeKind::Leafref || !ty.requires_instance() {
        return;
    }
    let canonical_form = value.canonical_form();
    match evaluate_leafref_type_target_exists(
        tree,
        path,
        view.schema(),
        &ty,
        &canonical_form,
        options,
        masks,
    ) {
        Ok(true) => {}
        Ok(false) => {
            errors.push(ValidationError {
                path: path.clone(),
                kind: ValidationKind::InstanceRequired {
                    value: canonical_form.clone(),
                },
                message: format!(
                    "the leafref value '{canonical_form}' of {path} designates no instance"
                ),
            });
        }
        Err(reason) => errors.push(expression_error(path.clone(), reason)),
    }
}

fn sub_path(path: &DataPath, parent: &DataPath) -> bool {
    path.depth() >= parent.depth() && path.steps().starts_with(parent.steps())
}

fn verify_unique(
    tree: &DataTree,
    options: &OptionsValidationComplete,
    masks: &MaskSet,
    errors: &mut Vec<ValidationError>,
) {
    let entries: Vec<_> = tree
        .browse()
        .filter(|(p, v)| {
            v.schema().kind() == NodeKind::List
                && (options.scope == Scope::All || v.schema().is_config())
                && !masks.covers(p)
        })
        .collect();
    let mut group_list = HashSet::new();
    for (path, entry) in &entries {
        let Some(parent) = path.parent() else {
            continue;
        };
        if !group_list.insert((parent.clone(), entry.schema().id())) {
            continue;
        }
        let sisters: Vec<_> = entries
            .iter()
            .filter(|(p, v)| {
                p.parent().as_ref() == Some(&parent) && v.schema().id() == entry.schema().id()
            })
            .map(|(_, v)| *v)
            .collect();
        for clause in entry.schema().clauses_unique() {
            type UniqueGroup = (DataPath, Vec<(DataPath, Vec<DataPath>)>);
            let mut groups: HashMap<Vec<String>, UniqueGroup> = HashMap::new();
            for entry in &sisters {
                let mut values = Vec::new();
                let mut paths = Vec::new();
                let mut complete = true;
                for relative in &clause {
                    let mut current = entry.path();
                    let mut schema_current = entry.schema();
                    for n in relative.split('/') {
                        let Some(child) = find_data_schema(schema_current, n) else {
                            complete = false;
                            break;
                        };
                        current = current.join(Step::simple(Some(child.module()), n));
                        schema_current = child;
                    }
                    if !complete {
                        break;
                    }
                    match tree
                        .obtain(&current)
                        .filter(|_| !masks.covers(&current))
                        .and_then(|v| v.value().map(|x| (current.clone(), x.canonical_form())))
                    {
                        Some((p, v)) => {
                            paths.push(p);
                            values.push(v);
                        }
                        None => {
                            complete = false;
                            break;
                        }
                    }
                }
                if complete {
                    groups
                        .entry(values)
                        .or_insert_with(|| (entry.path(), Vec::new()))
                        .1
                        .push((entry.path(), paths));
                }
            }
            for (_, (first_one, duplicates)) in groups {
                for (path, leaves) in duplicates.into_iter().skip(1) {
                    let names = clause.join(", ");
                    errors.push(ValidationError { path: path.clone(), kind: ValidationKind::NonUniqueValue { other_entry: first_one.clone(), leaves: leaves.clone() }, message: format!("uniqueness violated: entries {first_one} and {path} have the same values for {names}") });
                }
            }
        }
    }
}

fn find_data_schema<'a>(schema: NodeSchema<'a>, name: &str) -> Option<NodeSchema<'a>> {
    for child in schema.children() {
        if child.name() == name {
            return Some(child);
        }
        if matches!(child.kind(), NodeKind::Choice | NodeKind::Case)
            && let Some(found) = find_data_schema(child, name)
        {
            return Some(found);
        }
    }
    None
}

/// What the bounds check needs: options and the status of the `when` conditions.
struct BoundsEnv<'a> {
    options: &'a OptionsValidationComplete,
    statuses: &'a HashMap<DataPath, bool>,
    masks: &'a MaskSet,
}

fn verify_schema_bounds(tree: &DataTree, env: &BoundsEnv<'_>, errors: &mut Vec<ValidationError>) {
    // Bounds are evaluated on instantiated nodes and on lists absent directly
    // under each concrete parent; presence-less containers are transparent.
    let mut domains = Vec::new();
    for (p, v) in tree.browse() {
        if v.schema().kind() == NodeKind::List && !env.masks.covers(&p) {
            domains.push((p, v.schema()));
        }
    }
    for schema in tree.schema().roots() {
        verify_recursive_bound(tree, schema, &DataPath::root(), env, errors);
    }
    for (parent_path, parent_schema) in domains {
        for schema in parent_schema.children() {
            verify_recursive_bound(tree, schema, &parent_path, env, errors);
        }
    }
}

fn verify_recursive_bound(
    tree: &DataTree,
    schema: NodeSchema<'_>,
    parent: &DataPath,
    env: &BoundsEnv<'_>,
    errors: &mut Vec<ValidationError>,
) {
    let options = env.options;
    if options.scope == Scope::Config && !schema.is_config() {
        return;
    }
    if env.masks.covers(parent) {
        return;
    }
    // A node (or choice/case) under a false `when` is out of the accessible tree: its bounds
    // do not apply. A node that is absent is judged by evaluating its own conditions.
    let own_conditions = !schema.conditions_when().is_empty();
    match schema.kind() {
        NodeKind::Choice => {
            if own_conditions
                && !absent_conditions_hold(tree, schema, parent, env.masks, options.limits)
            {
                return;
            }
            for e in schema.children() {
                verify_recursive_bound(tree, e, parent, env, errors);
            }
        }
        NodeKind::Case => {
            // Only the case in use (RFC 7950 §7.9.2) is part of the data: the bounds of the
            // other cases do not apply.
            if !crate::defaults::case_in_use(tree, schema, parent) {
                return;
            }
            if own_conditions
                && !absent_conditions_hold(tree, schema, parent, env.masks, options.limits)
            {
                return;
            }
            for e in schema.children() {
                verify_recursive_bound(tree, e, parent, env, errors);
            }
        }
        NodeKind::Container { presence: false } => {
            let p = parent.join(Step::simple(Some(schema.module()), schema.name()));
            if node_under_false_when(tree, schema, &p, parent, env) {
                return;
            }
            for e in schema.children() {
                verify_recursive_bound(tree, e, &p, env, errors);
            }
        }
        NodeKind::Container { presence: true } => {
            let p = parent.join(Step::simple(Some(schema.module()), schema.name()));
            if tree.obtain(&p).is_some() && !node_under_false_when(tree, schema, &p, parent, env) {
                for e in schema.children() {
                    verify_recursive_bound(tree, e, &p, env, errors);
                }
            }
        }
        NodeKind::List | NodeKind::LeavesList => {
            // The entries of a list or of a leaf-list are the siblings that share the schema
            // node. Only the children of the parent are looked at: a scan of the whole tree
            // per schema node made this check quadratic (46 s on a real router).
            let siblings = if parent.depth() == 0 {
                tree.roots()
            } else {
                tree.obtain(parent)
                    .map(|view| view.children())
                    .unwrap_or_default()
            };
            let n = siblings
                .into_iter()
                .filter(|v| v.schema().id() == schema.id())
                .filter(|v| env.statuses.get(&v.path()) != Some(&false))
                .count() as u32;
            if n == 0
                && own_conditions
                && !absent_conditions_hold(tree, schema, parent, env.masks, options.limits)
            {
                return;
            }
            if schema.min_elements() > 0 && n < schema.min_elements() {
                errors.push(ValidationError {
                    path: parent.clone(),
                    kind: ValidationKind::TooFewElements {
                        name: schema.name().to_owned(),
                        minimum: schema.min_elements(),
                        found: n,
                    },
                    message: format!(
                        "the list '{}' under {} contains {n} element(s), minimum {}",
                        schema.name(),
                        parent,
                        schema.min_elements()
                    ),
                });
            }
            if let Some(max) = schema.max_elements()
                && n > max
            {
                errors.push(ValidationError {
                    path: parent.clone(),
                    kind: ValidationKind::TooManyElements {
                        name: schema.name().to_owned(),
                        maximum: max,
                        found: n,
                    },
                    message: format!(
                        "the list '{}' under {} contains {n} element(s), maximum {max}",
                        schema.name(),
                        parent
                    ),
                });
            }
        }
        _ => {}
    }
}

/// True if the container `schema`, at path `node_path` under `parent`, is out of the
/// accessible tree because its `when` is false (present: known status; absent: evaluated).
fn node_under_false_when(
    tree: &DataTree,
    schema: NodeSchema<'_>,
    node_path: &DataPath,
    parent: &DataPath,
    env: &BoundsEnv<'_>,
) -> bool {
    if schema.conditions_when().is_empty() {
        return false;
    }
    match env.statuses.get(node_path) {
        Some(status) => !*status,
        None => !absent_conditions_hold(tree, schema, parent, env.masks, env.options.limits),
    }
}

/// Full validation of a configuration (RFC 7950 §8.1, §8.3.3; RFC 8342 §5.1.3).
///
/// Returns `Ok(())` or a **complete** report (all violations, not just the first), sorted (order
/// `Ord` of `ValidationError`), without duplicates, never empty in `Err`. Checks, in this order
/// (the order has no effect on the result, which is sorted):
///
/// 1. those of [`validate`] (mandatory leaves and choices, nodes `config false` in scope
///    `Config`);
/// 2. mandatory leaves and choices **under a true `when`** (which `validate` ignores: J1
///    skips any node under `when`); under a false `when`, they are not checked;
/// 3. `when`: a present node whose `when` is false: `WhenFalse` (`RFC7950-8.1-MUST-10`). The
///    `when` are evaluated in dependency order (`RFC7950-7.21.5-MUST-3`); a
///    circular dependency (`RFC7950-7.21.5-MUST-4`) yields `InvalidExpression` on the nodes of the
///    cycle. **Evaluation of a `when` (RFC 7950 §7.21.5)**: the accessible tree excludes the nodes
///    whose `when` is false (`XPathContext::with_masked_nodes`, hence the dependency
///    order). For a `when` of the node itself, the context node is a dummy node (with no
///    value and no child: `with_dummy_nodes`; an absent node is never evaluated: nothing is created).
///    For a `when`
///    coming from a `uses`, a `augment`, a `choice` or a `case` (`ConditionWhen::parent_context`
///    true), the context is the nearest ancestor that is a data node (the root otherwise) and
///    the instances of the nodes added by the statement are masked;
/// 4. `must`: for each present node (leaf, container, list entry, leaf-list
///    entry), each false `must`: `MustViolation` (`RFC7950-7.5.3-MUST-1`,
///    `RFC7950-8.1-MUST-11`). A container without `presence` is evaluated only if it is present in
///    the tree (i.e. if it has children); an empty list evaluates nothing. Reason: validation
///    walks the nodes of the given tree (I4 of WP102: no empty container); evaluating the
///    `must` of each container without `presence` (empty) would make the verdict depend solely on the list
///    of loaded models, including for functions the device has not configured. Deliberate
///    deviation from RFC 7950 §7.5.3 (“each node of the accessible tree”). **Contrast** with
///    `min-elements` (point 7): there, the absence of entries is itself the violation, so the
///    check traverses containers without `presence` that are absent;
/// 5. `leafref` and `instance-identifier` with `require-instance true`: a value without target instance
///    target: `InstanceRequired` (`RFC7950-9.9-MUST-1`, `RFC7950-8.1-MUST-12`). A target list
///    empty: any value has no instance; `require-instance false`: no check;
/// 6. `unique`: for each clause, the entries whose **all** leaves of the clause are
///    present are compared; an entry with an absent leaf is ignored (`RFC7950-7.8.3-MUST-4`,
///    `RFC7950-8.1-MUST-13`). For a group of n ≥ 2 equal entries: n − 1 errors
///    `NonUniqueValue`, one per entry except the first of the group in document order, each
///    with `other_entry` = that first entry and `leaves` = the paths of the leaves of the
///    clause; the `message` has the format set by `ValidationKind::NonUniqueValue` (it cites both
///    entries);
/// 7. `min-elements` and `max-elements`: `TooFewElements` (`RFC7950-7.7.5-MUST-1`) and
///    `TooManyElements`. The reference ancestor follows the module ancestor rule (a container
///    without `presence` absent does not prevent the check; a container with `presence` absent, an
///    absent entry or an absent `case` suspends it). `path` of the error (`error-path`): that of
///    the parent, and the `name` of the list is in the kind: together they designate the list.
///
/// An evaluator error (`XPathError`) on a model expression yields
/// `InvalidExpression` on the node concerned, and the check of this expression stops there.
///
/// **Default values in use**: `validate_complete` works internally on
/// `full_form(tree)` (a copy; the given tree is not modified). Leaves with a default value
/// therefore count as present for `unique` (`RFC7950-7.8.3-MUST-4`: “including
/// leafs with default values”), as targets of `leafref` (`RFC7950-9.9-MUST-1`: “a node with a
/// default value in use”) and for XPath (RFC 7950 §6.4.1: “all leafs and leaf-lists with default
/// values in use exist”). The error paths are those of this complete tree: an error on
/// a node with a default has a path that is not in the given tree. Scope checks `Config`
/// only look at the nodes `config true`.
///
/// Depends on M1 (WP224) for the expression text: see “Request to M1” in the proposal.
/// Complexity: O(n × cost of expressions), bounded by `options.limits`. Never panics; does not
/// modify the tree (`&DataTree`).
///
/// ```no_run
/// use nos_data::validation::{validate_complete, OptionsValidationComplete};
/// # fn example(a: &nos_data::tree::DataTree) {
/// match validate_complete(a, &OptionsValidationComplete::default()) {
///     Ok(()) => println!("valid"),
///     Err(report) => println!("{report}"),
/// }
/// # }
/// ```
pub fn validate_complete(
    tree: &DataTree,
    options: &OptionsValidationComplete,
) -> Result<(), ValidationReport> {
    let complete = if options.scope == Scope::Config {
        crate::defaults::full_config_form(tree)
    } else {
        crate::defaults::full_form(tree)
    };
    let mut errors = Vec::new();
    if options.scope == Scope::Config {
        for view in complete.roots() {
            validate_non_config(view, &mut errors);
        }
    }
    let (conditions, false_clauses) = evaluate_whens_detailed(&complete, options, &mut errors);
    let masks = MaskSet::from_statuses(&conditions);
    for (path, view) in complete.browse() {
        if options.scope == Scope::Config && !view.schema().is_config() {
            continue;
        }
        let active = conditions.get(&path).copied().unwrap_or(true);
        // A node below a node whose `when` is false is out of the accessible tree too: its
        // `must` and `leafref` are not evaluated (the `when` itself is reported once, above).
        let reachable = active && !masks.covers(&path);
        if !active && let Some(exprs) = false_clauses.get(&path) {
            for expr in exprs {
                errors.push(ValidationError {
                    path: path.clone(),
                    kind: ValidationKind::WhenFalse {
                        expression: expr.clone(),
                    },
                    message: format!("node {path} is present although when '{expr}' is false"),
                });
            }
        }
        if reachable {
            for constraint in view.schema().must_constraints() {
                let outcome = evaluate_expression(&complete, &path, &constraint, options, &masks);
                match outcome {
                    Ok(true) => {}
                    Ok(false) => errors.push(ValidationError {
                        path: path.clone(),
                        kind: ValidationKind::MustViolation {
                            expression: constraint.text.clone(),
                            model_message: constraint.error_message.clone(),
                            app_model_label: constraint.application_label.clone(),
                        },
                        message: constraint.error_message.clone().unwrap_or_else(|| {
                            format!("must '{}' false on {}", constraint.text, path)
                        }),
                    }),
                    Err(reason) => errors.push(expression_error(path.clone(), reason)),
                }
            }
            verify_leafref(&complete, &path, view, options, &masks, &mut errors);
        }
    }
    verify_unique(&complete, options, &masks, &mut errors);
    verify_schema_bounds(
        &complete,
        &BoundsEnv {
            options,
            statuses: &conditions,
            masks: &masks,
        },
        &mut errors,
    );
    // Absent conditional nodes are not visited, but the unconditional obligations
    // remain those of J1.
    if let Err(r) = validate(
        tree,
        &OptionsValidation {
            scope: options.scope,
        },
    ) {
        errors.extend(r.errors);
    }
    for racine_schema in complete.schema().roots() {
        let mut higher = racine_schema;
        while let Some(parent) = higher.parent() {
            higher = parent;
        }
        verify_node_mandatory(
            &complete,
            higher,
            &DataPath::root(),
            &DataPath::root(),
            None,
            WhenEnv {
                scope: options.scope,
                statuses: Some(&conditions),
                masks: &masks,
                limits: options.limits,
            },
            &mut errors,
        );
    }
    terminate_validation(errors)
}

/// Incremental validation: only revalidates what `difference` touches.
///
/// `tree` is the **final** tree (after the diff). **Precondition**: the tree before the
/// diff was valid in the sense of [`validate_complete`] with the same options (not verified;
/// if it is false, old violations are not reported). **Guarantee** (invariant
/// V6): under the precondition, the result is identical to that of `validate_complete(tree,
/// options)`: same `Ok`, or the same report.
///
/// What is revalidated: the paths of `Difference::touched_paths`, their ancestors, the sibling nodes
/// that share a list or a `choice` with a touched path (`unique`,
/// `min/max-elements`, mandatory) and any node whose expression (`must`, `when`, `path`)
/// can read a touched path (the way to find it is free: analysis of the paths read, or fallback
/// to the list concerned, as long as V6 holds).
///
/// Like `validate_complete`, it works on `full_form` of the final tree (V6 holds: the
/// two functions see the same complete tree).
///
/// Schema: if the fingerprint of `difference` is not that of `tree`, the report contains
/// only one error of kind `SchemaDifferent { expected, found }` (expected: the tree) on the root.
/// An empty diff yields `Ok(())` under the precondition.
///
/// ```no_run
/// use nos_data::validation::{validate_modifications, OptionsValidationComplete};
/// # fn example(a: &nos_data::tree::DataTree, d: &nos_data::diff::Difference) {
/// let r = validate_modifications(a, d, &OptionsValidationComplete::default());
/// println!("{}", r.is_ok());
/// # }
/// ```
pub fn validate_modifications(
    tree: &DataTree,
    difference: &Difference,
    options: &OptionsValidationComplete,
) -> Result<(), ValidationReport> {
    if tree.fingerprint_schema() != difference.fingerprint_schema() {
        return Err(ValidationReport {
            errors: vec![ValidationError {
                path: DataPath::root(),
                kind: ValidationKind::SchemaDifferent {
                    expected: tree.fingerprint_schema(),
                    found: difference.fingerprint_schema(),
                },
                message: "the difference and the tree use different schemas".to_owned(),
            }],
        });
    }
    if difference.is_empty() {
        return Ok(());
    }
    if tree
        .schema()
        .roots()
        .into_iter()
        .all(schema_without_controls_data)
    {
        return Ok(());
    }
    validate_complete(tree, options)
}

/// Automatic server deletions (RFC 7950 §8.2): removes from `tree` the nodes under a
/// `when` that has become false, and returns the removed paths, sorted (order `Ord` of `DataPath`), without
/// duplicates: the **root of each removed subtree** (not its descendants), plus the containers
/// without `presence` that have become empty and that the tree has therefore removed (I4 of WP102).
///
/// - If `options.automatic_deletions` is false: nothing is removed, returns `Ok(vec![])`.
/// - **Cascade**: the deletion of a node can make the `when` of another false; the pass is
///   repeated until no `when` changes (fixed point). The dependency order of
///   `RFC7950-7.21.5-MUST-3` is respected. A container without `presence` that has become empty disappears
///   (invariant I4 of the tree) and its path is returned too. A path already covered by a
///   removed subtree higher up is not returned separately.
/// - A false `when` on a `case` removes all nodes of the `case`. Only one branch of `choice`
///   is present in a tree (I3 of J1): there is no “other case” to remove in addition.
/// - **Idempotent** (invariant V7): a second call returns `Ok(vec![])` and leaves the tree
///   unchanged.
/// - **Atomic**: in case of `Err`, the tree is unchanged.
///
/// Errors: `ValidationReport` with `InvalidExpression` (a `when` does not evaluate, or
/// circular dependency).
///
/// ```no_run
/// use nos_data::validation::{apply_deletions, OptionsValidationComplete};
/// # fn example(a: &mut nos_data::tree::DataTree) {
/// match apply_deletions(a, &OptionsValidationComplete::default()) {
///     Ok(removed_entries) => println!("{} node(s) removed", removed_entries.len()),
///     Err(report) => println!("{report}"),
/// }
/// # }
/// ```
pub fn apply_deletions(
    tree: &mut DataTree,
    options: &OptionsValidationComplete,
) -> Result<Vec<DataPath>, ValidationReport> {
    if !options.automatic_deletions {
        return Ok(Vec::new());
    }
    let original = tree.clone();
    let mut removed = Vec::new();
    for _ in 0..=tree.size() {
        let complete = crate::defaults::full_form(tree);
        let mut errors = Vec::new();
        let statuses = evaluate_whens(&complete, options, &mut errors);
        if !errors.is_empty() {
            *tree = original;
            return Err(ValidationReport { errors });
        }
        let mut bogus: Vec<_> = statuses
            .into_iter()
            .filter_map(|(p, ok)| (!ok && tree.obtain(&p).is_some()).then_some(p))
            .collect();
        bogus.sort_by_key(DataPath::depth);
        bogus.dedup();
        let mut chosen: Vec<DataPath> = Vec::new();
        for p in bogus {
            if !chosen.iter().any(|high| sub_path(&p, high)) {
                chosen.push(p);
            }
        }
        if chosen.is_empty() {
            removed.sort();
            removed.dedup();
            return Ok(removed);
        }
        for p in chosen {
            let ancestor_containers: Vec<_> = (1..p.depth())
                .filter_map(|depth| {
                    let path = DataPath::from_steps(p.steps()[..depth].to_vec());
                    tree.obtain(&path).and_then(|view| {
                        matches!(
                            view.schema().kind(),
                            NodeKind::Container { presence: false }
                        )
                        .then_some(path)
                    })
                })
                .collect();
            if tree.delete(&p).is_err() {
                *tree = original;
                return Err(ValidationReport {
                    errors: vec![expression_error(
                        p,
                        "automatic removal impossible".to_owned(),
                    )],
                });
            }
            removed.push(p);
            removed.extend(
                ancestor_containers
                    .into_iter()
                    .filter(|path| tree.obtain(path).is_none()),
            );
        }
    }
    *tree = original;
    Err(ValidationReport {
        errors: vec![expression_error(
            DataPath::root(),
            "removal of conditional nodes does not reach a fixed point".to_owned(),
        )],
    })
}

// Compile-time assertion: the options pass from one thread to another.
const _: fn() = || {
    fn sendable<T: Send + Sync>() {}
    sendable::<OptionsValidationComplete>();
};

#[cfg(test)]
mod tests {
    use super::*;
    use nos_yang::context::{ContextBuilder, FormatSource};

    const YANG_TEST: &str = r#"
    module test-val {
      yang-version 1.1; namespace "urn:nos:test:val"; prefix tv;
      container config-root {
        leaf nom { type string; mandatory true; }
        leaf port { type uint16; default 80; }
        choice type-serv { mandatory true;
          case web { leaf docroot { type string; mandatory true; } }
          case api { leaf route { type string; } } }
        container opt { presence "opt active"; leaf debug { type boolean; } }
      }
      container etat-root { config false; leaf compte { type uint32; } }
    }
    "#;

    fn ctx_test() -> Arc<YangContext> {
        let b = ContextBuilder::new()
            .add_module_text(YANG_TEST, FormatSource::Yang)
            .expect("yang test");
        Arc::new(b.compile().expect("compilation"))
    }

    #[test]
    fn test_validate_empty_tree() {
        let ctx = ctx_test();
        let a = DataTree::new(ctx);
        let res = validate(&a, &OptionsValidation::default());
        assert!(res.is_err(), "empty tree must have errors");
        let r = match res {
            Err(rep) => rep,
            Ok(_) => unreachable!(),
        };
        // name mandatory and choice type-serv mandatory
        assert!(r.errors.len() >= 2);
        assert!(r.errors.iter().any(
            |e| matches!(&e.kind, ValidationKind::MissingMandatory { name } if name == "nom")
        ));
        assert!(r.errors.iter().any(|e| matches!(&e.kind, ValidationKind::MissingMandatoryChoice { name } if name == "type-serv")));
    }

    #[test]
    fn test_validate_scope_config_vs_all() {
        let ctx = ctx_test();
        let mut a = DataTree::new(ctx);
        a.define_text(
            &DataPath::parse("/test-val:config-root/nom").unwrap(),
            "server",
        )
        .unwrap();
        a.define_text(
            &DataPath::parse("/test-val:config-root/docroot").unwrap(),
            "/var/www",
        )
        .unwrap();
        a.define_text(
            &DataPath::parse("/test-val:etat-root/compte").unwrap(),
            "42",
        )
        .unwrap();

        // In Config scope: etat-root is non-config
        let res_config = validate(
            &a,
            &OptionsValidation {
                scope: Scope::Config,
            },
        );
        assert!(res_config.is_err());
        let report_config = match res_config {
            Err(rep) => rep,
            Ok(_) => unreachable!(),
        };
        assert_eq!(report_config.errors.len(), 1);
        assert_eq!(report_config.errors[0].kind, ValidationKind::NodeNotConfig);

        // In All scope: permitted
        let all_result = validate(&a, &OptionsValidation { scope: Scope::All });
        assert!(all_result.is_ok());
    }

    #[test]
    fn test_sort_errors() {
        let ctx = ctx_test();
        let a = DataTree::new(ctx);
        if let Err(rep) = validate(&a, &OptionsValidation::default()) {
            for w in rep.errors.windows(2) {
                assert!(w[0] < w[1], "the report must be strictly sorted");
            }
        } else {
            panic!("should have failed");
        }
    }

    #[test]
    fn test_revalidate_same_schema_tree_invalid_rejected() {
        // Review point 1: when the schemas have the same fingerprint,
        // an invalid tree (missing mandatory leaf or config false node)
        // must be rejected by revalider_dans in Config scope.
        let ctx = ctx_test();
        let mut a = DataTree::new(Arc::clone(&ctx));
        // Incomplete tree: config-root/port without the mandatory leaf `name`
        a.define_text(
            &DataPath::parse("/test-val:config-root/port").unwrap(),
            "8080",
        )
        .unwrap();
        let res = revalidate_in(&a, &ctx);
        assert!(
            res.is_err(),
            "revalidate_in must validate in Config scope even if the fingerprints are identical"
        );
    }

    #[test]
    fn test_error_data_to_validation_error() {
        let cur_path = DataPath::parse("/test-val:config-root/port").unwrap();
        let e1 = DataError::UnknownPath {
            path: cur_path.clone(),
        };
        let ev1 = data_error_to_validation_error(e1, &cur_path, None);
        assert_eq!(ev1.kind, ValidationKind::NodeUnknown);

        let e2 = DataError::MissingKeys {
            path: cur_path.clone(),
            keys: vec!["id".to_string(), "vrf".to_string()],
        };
        let ev2 = data_error_to_validation_error(e2, &cur_path, None);
        assert_eq!(
            ev2.kind,
            ValidationKind::MissingKey {
                name: "id".to_string()
            }
        );
        assert!(ev2.message.contains("id") && ev2.message.contains("vrf"));

        let e3 = DataError::NodeNotConfig {
            path: cur_path.clone(),
        };
        let ev3 = data_error_to_validation_error(e3, &cur_path, None);
        assert_eq!(ev3.kind, ValidationKind::NodeNotConfig);

        let e4 = DataError::Conflict {
            path: cur_path.clone(),
            reason: "test".to_string(),
        };
        let ev4 = data_error_to_validation_error(e4, &cur_path, Some("val"));
        assert!(matches!(ev4.kind, ValidationKind::InvalidValue { .. }));

        let e5 = DataError::Conflict {
            path: cur_path.clone(),
            reason: "test".to_string(),
        };
        let ev5 = data_error_to_validation_error(e5, &cur_path, None);
        assert!(matches!(ev5.kind, ValidationKind::InvalidValue { .. }));
    }

    #[test]
    fn test_revalidate_scope_all_verified_mandatory_not_config() {
        // targeted mutant (WP115): WP115-MUTANT-PORTÉE-TOUT
        const YANG: &str = r#"
        module test-etat-obligatoire {
          yang-version 1.1; namespace "urn:nos:test:etat:obl"; prefix teo;
          container etat { config false; leaf requis { type string; mandatory true; } }
        }
        "#;
        let b = ContextBuilder::new()
            .add_module_text(YANG, FormatSource::Yang)
            .expect("state module");
        let ctx = Arc::new(b.compile().expect("state compilation"));
        let tree = DataTree::new(ctx);
        let outcome = validate(&tree, &OptionsValidation { scope: Scope::All });
        assert!(outcome.is_err());
        assert!(outcome.err().is_some_and(|r| r.errors.iter().any(
            |e| matches!(e.kind, ValidationKind::MissingMandatory { ref name } if name == "requis")
        )));
    }

    #[test]
    fn test_schema_target_respects_name_and_module_root() {
        // targeted mutant (WP115): WP115-MUTANT-RESOLUTION-RACINE
        const YANG: &str = r#"
        module test-cible { yang-version 1.1; namespace "urn:nos:test:cible"; prefix tc;
          container racine { leaf valeur { type string; } }
        }
        "#;
        let b = ContextBuilder::new()
            .add_module_text(YANG, FormatSource::Yang)
            .expect("target module");
        let target = b.compile().expect("target compilation");
        let path = DataPath::from_steps(vec![Step::simple(Some("autre-module"), "racine")]);
        assert!(matches!(
            find_node_in_schema(&target, &path),
            Err(ValidationKind::NodeUnknown)
        ));
    }

    #[test]
    fn test_revalidate_does_not_signal_descendants_of_invalid_ancestor() {
        // targeted mutant (WP115): WP115-MUTANT-REVALIDATION-ANCETRE
        const SOURCE: &str = r#"
        module test-ancetre { yang-version 1.1; namespace "urn:nos:test:ancetre"; prefix ta;
          container racine {
            container retire { leaf detail { type string; } }
            container etat { leaf compte { type string; } }
          }
        }
        "#;
        const TARGET: &str = r#"
        module test-ancetre { yang-version 1.1; namespace "urn:nos:test:ancetre"; prefix ta;
          revision 2026-11-01;
          container racine { container etat { config false; leaf compte { type string; } } }
        }
        "#;
        let b_source = ContextBuilder::new()
            .add_module_text(SOURCE, FormatSource::Yang)
            .expect("module source");
        let source = Arc::new(b_source.compile().expect("compilation source"));
        let b_target = ContextBuilder::new()
            .add_module_text(TARGET, FormatSource::Yang)
            .expect("target module");
        let target = Arc::new(b_target.compile().expect("target compilation"));
        let mut tree = DataTree::new(source);
        tree.define_text(
            &DataPath::parse("/test-ancetre:racine/retire/detail").unwrap(),
            "x",
        )
        .unwrap();
        tree.define_text(
            &DataPath::parse("/test-ancetre:racine/etat/compte").unwrap(),
            "1",
        )
        .unwrap();
        let report = match revalidate_in(&tree, &target) {
            Err(r) => r,
            Ok(_) => panic!("revalidation must fail"),
        };
        assert_eq!(report.errors.len(), 2);
        assert!(
            report
                .errors
                .iter()
                .any(|e| e.path == DataPath::parse("/test-ancetre:racine/retire").unwrap())
        );
        assert!(
            report
                .errors
                .iter()
                .any(|e| e.path == DataPath::parse("/test-ancetre:racine/etat").unwrap())
        );
    }

    #[test]
    fn test_revalidate_rebuilt_lists_containers_presence_and_without_presence() {
        // targeted mutant (WP115): WP115-MUTANT-RECONSTRUCTION-GENRES
        const SOURCE: &str = r#"
        module test-reconstr { yang-version 1.1; namespace "urn:nos:test:reconstr"; prefix tr;
          container racine {
            container simple { leaf valeur { type string; } }
            container actif { presence "actif"; leaf valeur { type string; } }
            list item { key id; leaf id { type string; } leaf valeur { type string; } }
            leaf-list noms { type string; }
          }
        }
        "#;
        const TARGET: &str = r#"
        module test-reconstr { yang-version 1.1; namespace "urn:nos:test:reconstr"; prefix tr;
          revision 2026-11-01;
          container racine {
            container simple { leaf valeur { type string; } }
            container actif { presence "actif"; leaf valeur { type string; } }
            list item { key id; leaf id { type string; } leaf valeur { type string; } }
            leaf-list noms { type string; }
            leaf added { type string; }
          }
        }
        "#;
        let b_source = ContextBuilder::new()
            .add_module_text(SOURCE, FormatSource::Yang)
            .expect("source");
        let source = Arc::new(b_source.compile().expect("compilation source"));
        let b_target = ContextBuilder::new()
            .add_module_text(TARGET, FormatSource::Yang)
            .expect("target");
        let target = Arc::new(b_target.compile().expect("target compilation"));
        let mut tree = DataTree::new(source);
        tree.define_text(
            &DataPath::parse("/test-reconstr:racine/simple/valeur").unwrap(),
            "s",
        )
        .unwrap();
        tree.define_text(
            &DataPath::parse("/test-reconstr:racine/actif/valeur").unwrap(),
            "p",
        )
        .unwrap();
        tree.define_text(
            &DataPath::parse("/test-reconstr:racine/item[id='1']/valeur").unwrap(),
            "v",
        )
        .unwrap();
        tree.create(&DataPath::parse("/test-reconstr:racine/noms[.='a']").unwrap())
            .unwrap();
        let rebuilt = revalidate_in(&tree, &target).expect("reconstruction compatible");
        assert!(
            rebuilt
                .obtain(&DataPath::parse("/test-reconstr:racine/simple/valeur").unwrap())
                .is_some()
        );
        assert!(
            rebuilt
                .obtain(&DataPath::parse("/test-reconstr:racine/actif/valeur").unwrap())
                .is_some()
        );
        assert!(
            rebuilt
                .obtain(&DataPath::parse("/test-reconstr:racine/item[id='1']/valeur").unwrap())
                .is_some()
        );
        assert!(
            rebuilt
                .obtain(&DataPath::parse("/test-reconstr:racine/noms[.='a']").unwrap())
                .is_some()
        );
    }

    #[test]
    fn measure_validation_50000_entries() {
        const SOURCE: &str = r#"
        module test-mesure-validation { yang-version 1.1; namespace "urn:nos:test:mesure-validation"; prefix tm;
          container config { list item { key id; leaf id { type uint32; } leaf valeur { type string; } } }
        }
        "#;
        let context = Arc::new(
            ContextBuilder::new()
                .add_module_text(SOURCE, FormatSource::Yang)
                .expect("measure module")
                .compile()
                .expect("measure model compilation"),
        );
        let mut prior = DataTree::new(context);
        for id in 0..50_000 {
            let path = DataPath::parse(&format!(
                "/test-mesure-validation:config/item[id='{id}']/valeur"
            ))
            .expect("measure path");
            prior
                .define_text(&path, "value")
                .expect("measure insertion");
        }
        assert_eq!(prior.size(), 150_001);
        let mut after = prior.clone();
        let touch = DataPath::parse("/test-mesure-validation:config/item[id='0']/valeur")
            .expect("modified path");
        after
            .define_text(&touch, "modified")
            .expect("measure modification");
        let difference = crate::diff::diff(&prior, &after).expect("measure difference");
        let options = OptionsValidationComplete::default();

        let start = std::time::Instant::now();
        let complete_result = validate_complete(&after, &options);
        let duration_complete = start.elapsed();
        let start = std::time::Instant::now();
        let partial_result = validate_modifications(&after, &difference, &options);
        let partial_duration = start.elapsed();

        assert_eq!(complete_result, partial_result);
        println!(
            "validation 50,000 entries: complete={duration_complete:?}, partial={partial_duration:?}, ratio={:.2}x",
            duration_complete.as_secs_f64() / partial_duration.as_secs_f64()
        );
    }

    #[test]
    fn audit_when_mandatory_modifications_and_union_leafref_regressions() {
        const MODEL_REG: &str = r#"
        module val-reg {
          yang-version 1.1; namespace "urn:test:val:reg"; prefix vr;
          container root {
            leaf en { type string; }
            leaf-list targets { type string; }
            leaf-list refs { type leafref { path "../targets"; } }
            leaf union-ref {
              type union {
                type leafref { path "../targets"; }
                type uint8;
              }
            }
            container np {
              when "../en = 'true'";
              leaf req { type string; mandatory true; }
            }
            leaf before-b {
              when "not(../after-b)";
              type string;
            }
            leaf after-b {
              when "../en = 'on'";
              type string;
            }
            choice ch {
              when "en = 'true'";
              case c1 {
                leaf multi-when {
                  when "../after-b";
                  type string;
                }
              }
            }
          }
        }
        "#;
        let Ok(b) = ContextBuilder::new().add_module_text(MODEL_REG, FormatSource::Yang) else {
            panic!("model");
        };
        let Ok(compiled) = b.compile() else {
            panic!("compile");
        };
        let ctx = Arc::new(compiled);
        let opts = OptionsValidationComplete::default();

        // CORE-07: mandatory leaf under non-presence container with true `when`
        let mut t1 = DataTree::new(Arc::clone(&ctx));
        let Ok(p_en) = DataPath::parse("/val-reg:root/en") else {
            panic!("p_en");
        };
        assert!(t1.define_text(&p_en, "true").is_ok());
        let Err(rep1) = validate_complete(&t1, &opts) else {
            panic!("expected MissingMandatory on req");
        };
        assert!(rep1.errors.iter().any(|e| matches!(
            &e.kind,
            ValidationKind::MissingMandatory { name } if name == "req"
        )));

        // CORE-06(b) & CORE-22(2): `before-b` evaluated with `after-b` masked, and multi-when reports only false clause
        let Ok(p_req) = DataPath::parse("/val-reg:root/np/req") else {
            panic!("p_req");
        };
        let Ok(p_before) = DataPath::parse("/val-reg:root/before-b") else {
            panic!("p_before");
        };
        let Ok(p_after) = DataPath::parse("/val-reg:root/after-b") else {
            panic!("p_after");
        };
        let Ok(p_multi) = DataPath::parse("/val-reg:root/multi-when") else {
            panic!("p_multi");
        };
        assert!(t1.define_text(&p_req, "ok").is_ok());
        assert!(t1.define_text(&p_before, "v1").is_ok());
        assert!(t1.define_text(&p_after, "v2").is_ok());
        assert!(t1.define_text(&p_multi, "v3").is_ok());
        let Err(rep2) = validate_complete(&t1, &opts) else {
            panic!("expected WhenFalse on after-b and multi-when");
        };
        // `before-b` has `not(../after-b)`, which is TRUE once `after-b` is masked!
        assert!(!rep2.errors.iter().any(|e| e.path == p_before));
        // `multi-when` has true choice `when "en = 'true'"` and false leaf `when "../after-b"` -> only 1 WhenFalse!
        let multi_errs: Vec<_> = rep2.errors.iter().filter(|e| e.path == p_multi).collect();
        assert_eq!(multi_errs.len(), 1);
        assert_eq!(
            multi_errs[0].kind,
            ValidationKind::WhenFalse {
                expression: "../after-b".to_owned()
            }
        );

        // CORE-08 & CORE-22(3): union leafref & leaf-list leafref validated in validate_complete and validate_modifications
        let mut t_valid = DataTree::new(Arc::clone(&ctx));
        let Ok(p_t_a) = DataPath::parse("/val-reg:root/targets[.='a']") else {
            panic!("p_t_a");
        };
        let Ok(p_r_a) = DataPath::parse("/val-reg:root/refs[.='a']") else {
            panic!("p_r_a");
        };
        let Ok(p_u) = DataPath::parse("/val-reg:root/union-ref") else {
            panic!("p_u");
        };
        assert!(t_valid.create(&p_t_a).is_ok());
        assert!(t_valid.create(&p_r_a).is_ok());
        assert!(
            t_valid
                .define_leaf(&p_u, crate::value::DataValue::Chain("a".to_owned()))
                .is_ok()
        );
        assert_eq!(validate_complete(&t_valid, &opts), Ok(()));

        let mut t_broken = t_valid.clone();
        assert!(t_broken.delete(&p_t_a).is_ok());
        let Ok(d) = crate::diff::diff(&t_valid, &t_broken) else {
            panic!("diff");
        };
        assert_eq!(
            validate_modifications(&t_broken, &d, &opts),
            validate_complete(&t_broken, &opts)
        );
        assert!(validate_broken_has_two_instance_errors(&t_broken, &opts));
    }

    fn validate_broken_has_two_instance_errors(
        tree: &DataTree,
        opts: &OptionsValidationComplete,
    ) -> bool {
        let Err(rep) = validate_complete(tree, opts) else {
            return false;
        };
        rep.errors
            .iter()
            .filter(|e| matches!(e.kind, ValidationKind::InstanceRequired { .. }))
            .count()
            == 2
    }
}
