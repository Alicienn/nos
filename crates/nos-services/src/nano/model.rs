//! YANG nano-service model extraction: `ncs:plan-outline` and `ncs:service-behavior-tree`.

use std::collections::BTreeMap;

use nos_data::xpath::Prefixes;
use nos_yang::context::YangContext;
use nos_yang::extensions::{MODULE_TAILF_NCS, UsageExtension};

use crate::errors::ServiceError;

/// Canonical identity for the implicit `self` component type.
pub const SELF_COMPONENT_TYPE: &str = "tailf-ncs:self";
/// Canonical name for the implicit `self` component instance.
pub const SELF_COMPONENT_NAME: &str = "self";
/// Canonical identity for the `init` plan state.
pub const INIT_STATE: &str = "tailf-ncs:init";
/// Canonical identity for the `ready` plan state.
pub const READY_STATE: &str = "tailf-ncs:ready";

/// A single monitor condition inside a `ncs:pre-condition`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MonitorSpec {
    /// XPath expression identifying the monitored data node(s).
    pub monitor_xpath: String,
    /// Optional XPath trigger predicate evaluated relative to matched nodes.
    pub trigger_expr: Option<String>,
    /// When `true`, the condition triggers when the monitored node is deleted / absent.
    pub trigger_on_delete: bool,
}

/// Pre-condition attached to a state's `create` or `delete` transition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreCondition {
    /// Every monitor condition must hold (`ncs:all`, also the default).
    All(Vec<MonitorSpec>),
    /// At least one monitor condition must hold (`ncs:any`).
    Any(Vec<MonitorSpec>),
}

impl PreCondition {
    /// Returns all monitor specifications referenced by this pre-condition.
    pub fn monitors(&self) -> &[MonitorSpec] {
        match self {
            PreCondition::All(m) | PreCondition::Any(m) => m,
        }
    }
}

/// Post-action attached to a state's `create` or `delete` transition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostActionSpec {
    /// XPath to the node hosting the action (`ncs:post-action-node`).
    pub node_xpath: String,
    /// Local name of the action (`ncs:action-name`).
    pub action_name: String,
    /// Whether the component waits for this post-action to complete (`ncs:sync`).
    pub sync: bool,
    /// Optional XPath expression checking the action result (`ncs:result-expr`).
    pub result_expr: Option<String>,
}

/// Transition specification for `ncs:create` or `ncs:delete` inside a state.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StateTransition {
    /// Whether a nano callback (Python/Rust/template) is invoked on this transition.
    pub nano_callback: bool,
    /// Optional pre-condition gating this transition.
    pub pre_condition: Option<PreCondition>,
    /// Optional post-action scheduled after commit.
    pub post_action: Option<PostActionSpec>,
}

/// One state in a component type's ordered state list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateSpec {
    /// Canonical identity name (`module:local`, e.g. `tailf-ncs:init`).
    pub name: String,
    /// Optional `ncs:create` transition specification.
    pub create: Option<StateTransition>,
    /// Optional `ncs:delete` transition specification.
    pub delete: Option<StateTransition>,
}

/// Ordered list of states for one component type in a `ncs:plan-outline`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComponentTypeSpec {
    /// Canonical identity name (`module:local`, e.g. `tailf-ncs:self`).
    pub component_type: String,
    /// Ordered states from `init` through `ready`.
    pub states: Vec<StateSpec>,
}

/// Parsed `ncs:plan-outline` definition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanOutline {
    /// Outline name.
    pub name: String,
    /// Module that declared this outline.
    pub declaring_module: String,
    /// Component types keyed by canonical identity (`module:local`).
    pub component_types: BTreeMap<String, ComponentTypeSpec>,
}

/// A variable binding inside a behavior tree node (`ncs:variable` + `ncs:value-expr`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BehaviorVariable {
    /// Variable name (without `$`).
    pub name: String,
    /// XPath expression producing the variable's value.
    pub value_expr: String,
}

/// A static or XPath property attached to a created component.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BehaviorProperty {
    /// Property name.
    pub name: String,
    /// Property value or XPath expression.
    pub value: String,
}

/// Control or execution node in a `ncs:service-behavior-tree`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BehaviorNode {
    /// `ncs:selector`: groups child nodes with optional `ncs:when` guard and variable bindings.
    Selector {
        /// Optional XPath boolean guard.
        when: Option<String>,
        /// Variables bound for child evaluation.
        variables: Vec<BehaviorVariable>,
        /// Child behavior nodes in declaration order.
        children: Vec<BehaviorNode>,
    },
    /// `ncs:multiplier`: iterates `ncs:foreach` XPath nodes to synthesize dynamic components.
    Multiplier {
        /// XPath expression selecting nodes to iterate over.
        foreach_expr: String,
        /// Optional XPath boolean guard evaluated per iterated node.
        when: Option<String>,
        /// Variables bound per iteration.
        variables: Vec<BehaviorVariable>,
        /// Child behavior nodes evaluated per iteration.
        children: Vec<BehaviorNode>,
    },
    /// `ncs:create-component`: instantiates one plan component.
    CreateComponent {
        /// XPath expression evaluating to the component's string name (e.g. `"'vm1'"`).
        name_expr: String,
        /// Canonical identity of the component type (`ncs:component-type-ref`).
        component_type_ref: String,
        /// Optional XPath boolean guard.
        when: Option<String>,
        /// Initial component properties (`ncs:property` / `ncs:property-list`).
        properties: Vec<BehaviorProperty>,
    },
}

/// Parsed `ncs:service-behavior-tree` bound to a service point.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BehaviorTree {
    /// Target `ncs:servicepoint` name.
    pub servicepoint: String,
    /// Module that declared this behavior tree.
    pub declaring_module: String,
    /// Name of the referenced `ncs:plan-outline`.
    pub plan_outline_ref: String,
    /// Root control / execution nodes.
    pub nodes: Vec<BehaviorNode>,
}

/// Registry of all nano-service outlines and behavior trees extracted from a YANG context.
#[derive(Debug, Clone, Default)]
pub struct NanoModelRegistry {
    /// Plan outlines keyed by name.
    pub outlines: BTreeMap<String, PlanOutline>,
    /// Behavior trees keyed by servicepoint name.
    pub behavior_trees: BTreeMap<String, BehaviorTree>,
    /// XPath prefix map per declaring module.
    pub module_prefixes: BTreeMap<String, Prefixes>,
}

impl NanoModelRegistry {
    /// Returns the behavior tree and resolved plan outline for `servicepoint`.
    pub fn resolve(&self, servicepoint: &str) -> Option<(&BehaviorTree, &PlanOutline)> {
        let tree = self.behavior_trees.get(servicepoint)?;
        let outline = self.outlines.get(&tree.plan_outline_ref)?;
        Some((tree, outline))
    }

    /// Returns the XPath prefix table for a declaring module (or default all-module prefixes).
    pub fn prefixes_for(&self, declaring_module: &str) -> Prefixes {
        self.module_prefixes
            .get(declaring_module)
            .cloned()
            .unwrap_or_default()
    }

    /// Returns `true` if `servicepoint` has a registered nano-service behavior tree.
    pub fn is_nano_servicepoint(&self, servicepoint: &str) -> bool {
        self.behavior_trees.contains_key(servicepoint)
    }
}

/// Builds a `Prefixes` table mapping every loaded module's prefix and module name to its module name.
pub fn build_schema_prefixes(schema: &YangContext, current_module: Option<&str>) -> Prefixes {
    let mut prefixes = Prefixes::new();
    for info in schema.modules_ref() {
        prefixes = prefixes.with(&info.path_prefix, &info.name);
        prefixes = prefixes.with(&info.name, &info.name);
    }
    if let Some(current) = current_module {
        prefixes = prefixes.with_current_module(current);
    }
    prefixes
}

/// Normalizes a YANG identity reference string (`prefix:local` or `local`) to `module:local`.
pub fn normalize_identity(raw: &str, prefixes: &Prefixes, default_module: &str) -> String {
    let trimmed = raw.trim();
    if let Some((prefix, local)) = trimmed.split_once(':') {
        let module = prefixes.module(prefix).unwrap_or(prefix);
        format!("{module}:{local}")
    } else {
        match trimmed {
            "self" | "init" | "ready" => format!("{MODULE_TAILF_NCS}:{trimmed}"),
            other => format!("{default_module}:{other}"),
        }
    }
}

fn is_ncs_ext(ext: &UsageExtension, name: &str) -> bool {
    ext.module() == MODULE_TAILF_NCS && ext.name() == name
}

fn model_error(point: &str, reason: impl Into<String>) -> ServiceError {
    ServiceError::CallbackFailed {
        point: point.to_owned(),
        reason: reason.into(),
    }
}

fn parse_monitor(ext: &UsageExtension, point: &str) -> Result<MonitorSpec, ServiceError> {
    let monitor_xpath = ext
        .argument()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| model_error(point, "ncs:monitor requires an XPath argument"))?
        .to_owned();
    let mut trigger_expr = None;
    let mut trigger_on_delete = false;
    for sub in ext.sub_instructions() {
        if is_ncs_ext(sub, "trigger-expr") {
            trigger_expr = sub.argument().map(str::to_owned);
        } else if is_ncs_ext(sub, "trigger-on-delete") {
            trigger_on_delete = true;
        }
    }
    Ok(MonitorSpec {
        monitor_xpath,
        trigger_expr,
        trigger_on_delete,
    })
}

fn parse_pre_condition(ext: &UsageExtension, point: &str) -> Result<PreCondition, ServiceError> {
    let mut all_monitors = Vec::new();
    let mut any_monitors = Vec::new();
    let mut saw_any = false;
    for sub in ext.sub_instructions() {
        if is_ncs_ext(sub, "all") {
            for child in sub.sub_instructions() {
                if is_ncs_ext(child, "monitor") {
                    all_monitors.push(parse_monitor(child, point)?);
                }
            }
        } else if is_ncs_ext(sub, "any") {
            saw_any = true;
            for child in sub.sub_instructions() {
                if is_ncs_ext(child, "monitor") {
                    any_monitors.push(parse_monitor(child, point)?);
                }
            }
        } else if is_ncs_ext(sub, "monitor") {
            all_monitors.push(parse_monitor(sub, point)?);
        }
    }
    if saw_any && all_monitors.is_empty() {
        Ok(PreCondition::Any(any_monitors))
    } else {
        all_monitors.extend(any_monitors);
        Ok(PreCondition::All(all_monitors))
    }
}

fn parse_post_action(ext: &UsageExtension, point: &str) -> Result<PostActionSpec, ServiceError> {
    let node_xpath = ext
        .argument()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| model_error(point, "ncs:post-action-node requires an XPath argument"))?
        .to_owned();
    let mut action_name = None;
    let mut sync = false;
    let mut result_expr = None;
    for sub in ext.sub_instructions() {
        if is_ncs_ext(sub, "action-name") {
            action_name = sub.argument().map(str::to_owned);
        } else if is_ncs_ext(sub, "sync") {
            sync = true;
        } else if is_ncs_ext(sub, "result-expr") {
            result_expr = sub.argument().map(str::to_owned);
        }
    }
    let action_name = action_name
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| model_error(point, "ncs:post-action-node requires ncs:action-name"))?;
    Ok(PostActionSpec {
        node_xpath,
        action_name,
        sync,
        result_expr,
    })
}

fn parse_transition(ext: &UsageExtension, point: &str) -> Result<StateTransition, ServiceError> {
    let mut transition = StateTransition::default();
    for sub in ext.sub_instructions() {
        if is_ncs_ext(sub, "nano-callback") {
            transition.nano_callback = true;
        } else if is_ncs_ext(sub, "pre-condition") {
            transition.pre_condition = Some(parse_pre_condition(sub, point)?);
        } else if is_ncs_ext(sub, "post-action-node") {
            transition.post_action = Some(parse_post_action(sub, point)?);
        }
    }
    Ok(transition)
}

fn parse_plan_outline(
    declaring_module: &str,
    ext: &UsageExtension,
    prefixes: &Prefixes,
) -> Result<PlanOutline, ServiceError> {
    let name = ext
        .argument()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| model_error(declaring_module, "ncs:plan-outline requires a name"))?
        .to_owned();
    let mut component_types = BTreeMap::new();
    for sub in ext.sub_instructions() {
        if !is_ncs_ext(sub, "component-type") {
            continue;
        }
        let raw_type = sub
            .argument()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                model_error(&name, "ncs:component-type requires an identity argument")
            })?;
        let canonical_type = normalize_identity(raw_type, prefixes, declaring_module);
        let mut states = Vec::new();
        for state_ext in sub.sub_instructions() {
            if !is_ncs_ext(state_ext, "state") {
                continue;
            }
            let raw_state = state_ext
                .argument()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| model_error(&name, "ncs:state requires an identity argument"))?;
            let canonical_state = normalize_identity(raw_state, prefixes, declaring_module);
            let mut create = None;
            let mut delete = None;
            for child in state_ext.sub_instructions() {
                if is_ncs_ext(child, "create") {
                    create = Some(parse_transition(child, &name)?);
                } else if is_ncs_ext(child, "delete") {
                    delete = Some(parse_transition(child, &name)?);
                }
            }
            states.push(StateSpec {
                name: canonical_state,
                create,
                delete,
            });
        }
        component_types.insert(
            canonical_type.clone(),
            ComponentTypeSpec {
                component_type: canonical_type,
                states,
            },
        );
    }

    // Ensure the implicit `ncs:self` component type always exists with at least `init` and `ready`.
    component_types
        .entry(SELF_COMPONENT_TYPE.to_owned())
        .or_insert_with(|| ComponentTypeSpec {
            component_type: SELF_COMPONENT_TYPE.to_owned(),
            states: vec![
                StateSpec {
                    name: INIT_STATE.to_owned(),
                    create: None,
                    delete: None,
                },
                StateSpec {
                    name: READY_STATE.to_owned(),
                    create: None,
                    delete: None,
                },
            ],
        });

    Ok(PlanOutline {
        name,
        declaring_module: declaring_module.to_owned(),
        component_types,
    })
}

fn parse_variables_and_when(
    ext: &UsageExtension,
    point: &str,
) -> Result<(Option<String>, Vec<BehaviorVariable>), ServiceError> {
    let mut when = None;
    let mut variables = Vec::new();
    for (kw, arg) in ext.instructions_yang() {
        if kw == "when" {
            when = arg.clone();
        }
    }
    for sub in ext.sub_instructions() {
        if is_ncs_ext(sub, "when") {
            when = sub.argument().map(str::to_owned);
        } else if is_ncs_ext(sub, "variable") {
            let var_name = sub
                .argument()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| model_error(point, "ncs:variable requires a name"))?
                .to_owned();
            let value_expr = sub
                .sub_instructions()
                .iter()
                .find(|s| is_ncs_ext(s, "value-expr"))
                .and_then(|s| s.argument())
                .ok_or_else(|| model_error(point, "ncs:variable requires ncs:value-expr"))?
                .to_owned();
            variables.push(BehaviorVariable {
                name: var_name,
                value_expr,
            });
        }
    }
    Ok((when, variables))
}

fn parse_properties(ext: &UsageExtension) -> Vec<BehaviorProperty> {
    let mut properties = Vec::new();
    let mut collect_from = |container: &UsageExtension| {
        for sub in container.sub_instructions() {
            if is_ncs_ext(sub, "property")
                && let Some(name) = sub.argument()
            {
                let value = sub
                    .sub_instructions()
                    .iter()
                    .find(|c| is_ncs_ext(c, "value"))
                    .and_then(|c| c.argument())
                    .unwrap_or_default()
                    .to_owned();
                properties.push(BehaviorProperty {
                    name: name.to_owned(),
                    value,
                });
            }
        }
    };
    collect_from(ext);
    for sub in ext.sub_instructions() {
        if is_ncs_ext(sub, "property-list") {
            collect_from(sub);
        }
    }
    properties
}

fn parse_behavior_nodes(
    subs: &[UsageExtension],
    declaring_module: &str,
    prefixes: &Prefixes,
    point: &str,
    depth: usize,
) -> Result<Vec<BehaviorNode>, ServiceError> {
    if depth > 64 {
        return Err(model_error(point, "service-behavior-tree nesting too deep"));
    }
    let mut nodes = Vec::new();
    for sub in subs {
        if is_ncs_ext(sub, "selector") {
            let (when, variables) = parse_variables_and_when(sub, point)?;
            let children = parse_behavior_nodes(
                sub.sub_instructions(),
                declaring_module,
                prefixes,
                point,
                depth + 1,
            )?;
            nodes.push(BehaviorNode::Selector {
                when,
                variables,
                children,
            });
        } else if is_ncs_ext(sub, "multiplier") {
            let (outer_when, outer_vars) = parse_variables_and_when(sub, point)?;
            for child in sub.sub_instructions() {
                if is_ncs_ext(child, "foreach") {
                    let foreach_expr = child
                        .argument()
                        .filter(|s| !s.trim().is_empty())
                        .ok_or_else(|| {
                            model_error(point, "ncs:foreach requires an XPath argument")
                        })?
                        .to_owned();
                    let (inner_when, mut inner_vars) = parse_variables_and_when(child, point)?;
                    let mut combined_vars = outer_vars.clone();
                    combined_vars.append(&mut inner_vars);
                    let children = parse_behavior_nodes(
                        child.sub_instructions(),
                        declaring_module,
                        prefixes,
                        point,
                        depth + 1,
                    )?;
                    nodes.push(BehaviorNode::Multiplier {
                        foreach_expr,
                        when: inner_when.or_else(|| outer_when.clone()),
                        variables: combined_vars,
                        children,
                    });
                }
            }
        } else if is_ncs_ext(sub, "foreach") {
            let foreach_expr = sub
                .argument()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| model_error(point, "ncs:foreach requires an XPath argument"))?
                .to_owned();
            let (when, variables) = parse_variables_and_when(sub, point)?;
            let children = parse_behavior_nodes(
                sub.sub_instructions(),
                declaring_module,
                prefixes,
                point,
                depth + 1,
            )?;
            nodes.push(BehaviorNode::Multiplier {
                foreach_expr,
                when,
                variables,
                children,
            });
        } else if is_ncs_ext(sub, "create-component") {
            let name_expr = sub
                .argument()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    model_error(point, "ncs:create-component requires a name XPath argument")
                })?
                .to_owned();
            let raw_type = sub
                .sub_instructions()
                .iter()
                .find(|c| is_ncs_ext(c, "component-type-ref"))
                .and_then(|c| c.argument())
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    model_error(
                        point,
                        "ncs:create-component requires ncs:component-type-ref",
                    )
                })?;
            let component_type_ref = normalize_identity(raw_type, prefixes, declaring_module);
            let (when, _) = parse_variables_and_when(sub, point)?;
            let properties = parse_properties(sub);
            nodes.push(BehaviorNode::CreateComponent {
                name_expr,
                component_type_ref,
                when,
                properties,
            });
        }
    }
    Ok(nodes)
}

fn parse_behavior_tree(
    declaring_module: &str,
    ext: &UsageExtension,
    prefixes: &Prefixes,
) -> Result<BehaviorTree, ServiceError> {
    let servicepoint = ext
        .argument()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            model_error(
                declaring_module,
                "ncs:service-behavior-tree requires a servicepoint argument",
            )
        })?
        .to_owned();
    let plan_outline_ref = ext
        .sub_instructions()
        .iter()
        .find(|s| is_ncs_ext(s, "plan-outline-ref"))
        .and_then(|s| s.argument())
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            model_error(
                &servicepoint,
                "ncs:service-behavior-tree requires ncs:plan-outline-ref",
            )
        })?
        .to_owned();
    let nodes = parse_behavior_nodes(
        ext.sub_instructions(),
        declaring_module,
        prefixes,
        &servicepoint,
        0,
    )?;
    Ok(BehaviorTree {
        servicepoint,
        declaring_module: declaring_module.to_owned(),
        plan_outline_ref,
        nodes,
    })
}

/// Extracts all `ncs:plan-outline` and `ncs:service-behavior-tree` definitions from a compiled
/// [`YangContext`] and validates cross-references.
pub fn extract_nano_models(schema: &YangContext) -> Result<NanoModelRegistry, ServiceError> {
    let mut registry = NanoModelRegistry::default();
    for info in schema.modules_ref() {
        let prefixes = build_schema_prefixes(schema, Some(&info.name));
        registry.module_prefixes.insert(info.name.clone(), prefixes);
    }

    for (module_name, ext) in schema.module_extensions_by_def(MODULE_TAILF_NCS, "plan-outline") {
        let prefixes = registry.prefixes_for(&module_name);
        let outline = parse_plan_outline(&module_name, &ext, &prefixes)?;
        registry.outlines.insert(outline.name.clone(), outline);
    }

    for (module_name, ext) in
        schema.module_extensions_by_def(MODULE_TAILF_NCS, "service-behavior-tree")
    {
        let prefixes = registry.prefixes_for(&module_name);
        let tree = parse_behavior_tree(&module_name, &ext, &prefixes)?;
        if !registry.outlines.contains_key(&tree.plan_outline_ref) {
            return Err(model_error(
                &tree.servicepoint,
                format!("unknown plan-outline '{}'", tree.plan_outline_ref),
            ));
        }
        registry
            .behavior_trees
            .insert(tree.servicepoint.clone(), tree);
    }

    Ok(registry)
}
