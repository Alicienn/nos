//! Post-commit data kickers and equipment notification kickers.

use nos_compat::python_bridge::{ActionParam, ActionRequest};
use nos_data::codec_json::{JsonDecodingOptions, NodeOperation, decoder_notification_json};
use nos_data::diff::{Change, ChangeKind};
use nos_data::path::DataPath;
use nos_data::path::{Predicate, Step};
use nos_data::tree::DataTree;
use nos_data::tree::NodeView;
use nos_data::xpath::{Expression, Prefixes, XPathContext};
use nos_yang::context::{ContextBuilder, FormatSource};
use nos_yang::schema::{NodeKind, TypeKind};
use std::collections::HashSet;
use std::fmt::Display;
use std::future::Future;

/// Configured data-kicker trigger mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriggerType {
    /// Run only when the expression changes from false to true.
    Enter,
    /// Run when the expression changes in either direction.
    EnterAndLeave,
}

/// One configured action to run after a matching data commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataKicker {
    /// Stable list key.
    pub id: String,
    /// XPath selecting the monitored node set.
    pub monitor: String,
    /// XPath expression evaluated at a monitored node.
    pub trigger_expr: String,
    /// Transition rule that fires the action.
    pub trigger_type: TriggerType,
    /// Parent node on which the action is invoked.
    pub kick_node: String,
    /// Registered action point and action name.
    pub action_name: String,
    /// Named action input values.
    pub variables: Vec<(String, String)>,
    /// Lower values run first.
    pub priority: i32,
    /// Fires when the monitored node is deleted.
    pub trigger_on_delete: bool,
}

/// One configured action to run for a matching equipment notification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotificationKicker {
    /// Stable list key.
    pub id: String,
    /// XPath selecting matching notification content.
    pub selector_expr: String,
    /// Parent node on which the action is invoked.
    pub kick_node: String,
    /// Registered action point and action name.
    pub action_name: String,
    /// Named action input values.
    pub variables: Vec<(String, String)>,
}

/// Reads data-kicker entries from the running server configuration tree.
pub fn configured_data_kickers(tree: &DataTree) -> Result<Vec<DataKicker>, String> {
    let mut seen = HashSet::new();
    let mut kickers = Vec::new();
    for root in kicker_roots(tree)? {
        for node in root.children() {
            if node.name() != "data-kicker" {
                continue;
            }
            let id = required_child(&node, "id")?;
            if !seen.insert(id.clone()) {
                continue;
            }
            let trigger_type = match child_text(&node, "trigger-type").as_deref() {
                None | Some("enter") => TriggerType::Enter,
                Some("enter-and-leave") => TriggerType::EnterAndLeave,
                Some(value) => {
                    return Err(format!("invalid trigger type for kicker {id}: {value}"));
                }
            };
            let priority = child_text(&node, "priority")
                .as_deref()
                .unwrap_or("0")
                .parse::<i32>()
                .map_err(|_| format!("invalid priority for kicker {id}"))?;
            kickers.push(DataKicker {
                id,
                monitor: required_child(&node, "monitor")?,
                trigger_expr: required_child(&node, "trigger-expr")?,
                trigger_type,
                kick_node: required_child(&node, "kick-node")?,
                action_name: required_child(&node, "action-name")?,
                variables: child_list(&node, "variable")?,
                priority,
                trigger_on_delete: child_text(&node, "trigger-on-delete")
                    .as_deref()
                    .unwrap_or("false")
                    == "true",
            });
        }
    }
    Ok(kickers)
}

/// Reads notification-kicker entries from the running server configuration tree.
pub fn configured_notification_kickers(tree: &DataTree) -> Result<Vec<NotificationKicker>, String> {
    let mut seen = HashSet::new();
    let mut kickers = Vec::new();
    for root in kicker_roots(tree)? {
        for node in root.children() {
            if node.name() != "notification-kicker" {
                continue;
            }
            let id = required_child(&node, "id")?;
            if !seen.insert(id.clone()) {
                continue;
            }
            kickers.push(NotificationKicker {
                id,
                selector_expr: required_child(&node, "selector-expr")?,
                kick_node: required_child(&node, "kick-node")?,
                action_name: required_child(&node, "action-name")?,
                variables: child_list(&node, "variable")?,
            });
        }
    }
    Ok(kickers)
}

fn kicker_roots(tree: &DataTree) -> Result<Vec<NodeView<'_>>, String> {
    ["/nos-kickers:kickers", "/tailf-kicker:kickers"]
        .into_iter()
        .map(|path| DataPath::parse(path).map_err(|error| error.to_string()))
        .map(|path| path.map(|path| tree.obtain(&path)))
        .collect::<Result<Vec<_>, _>>()
        .map(|roots| roots.into_iter().flatten().collect())
}

fn child_text(node: &NodeView<'_>, name: &str) -> Option<String> {
    node.children()
        .into_iter()
        .find(|child| child.name() == name)
        .and_then(|child| child.value().map(|value| value.canonical_form()))
}

fn required_child(node: &NodeView<'_>, name: &str) -> Result<String, String> {
    child_text(node, name).ok_or_else(|| format!("kicker is missing required field {name}"))
}

fn child_list(node: &NodeView<'_>, name: &str) -> Result<Vec<(String, String)>, String> {
    node.children()
        .into_iter()
        .filter(|child| child.name() == name)
        .map(|entry| {
            Ok((
                required_child(&entry, "name")?,
                required_child(&entry, "value")?,
            ))
        })
        .collect()
}

/// Values passed to an action selected by a kicker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KickerInvocation {
    /// Identifier of the configured kicker.
    pub kicker_id: String,
    /// Changed data path or selected notification path.
    pub path: String,
    /// Commit or source transaction identifier.
    pub tid: String,
    /// Parent node on which the action is invoked.
    pub kick_node: String,
    /// Registered action point and action name.
    pub action_name: String,
    /// Named action input values.
    pub variables: Vec<(String, String)>,
}

impl KickerInvocation {
    /// Builds the Python bridge request with the standard kicker arguments and configured variables.
    pub fn python_request(&self) -> ActionRequest {
        let mut inputs = vec![
            ActionParam::leaf("kicker-id", self.kicker_id.clone()),
            ActionParam::leaf("path", self.path.clone()),
            ActionParam::leaf("tid", self.tid.clone()),
        ];
        inputs.extend(
            self.variables
                .iter()
                .map(|(name, value)| ActionParam::leaf(name.clone(), value.clone())),
        );
        ActionRequest {
            point: self.action_name.clone(),
            name: self.action_name.clone(),
            keypath: self.kick_node.clone(),
            username: "system".to_owned(),
            usid: 0,
            user_context: "kicker".to_owned(),
            inputs,
            access: None,
            traceparent: None,
            timeout: None,
        }
    }
}

/// Returns whether a configured monitor intersects any changed path.
pub fn monitor_touched(monitor_nodes: &[DataPath], changes: &[Change]) -> bool {
    monitor_nodes.iter().any(|monitor| {
        changes
            .iter()
            .any(|change| monitor.is_prefix_of(&change.path) || change.path.is_prefix_of(monitor))
    })
}

/// Evaluates a trigger expression at a monitor node in one tree.
pub fn evaluate_trigger(
    tree: &DataTree,
    monitor: &DataPath,
    expression: &str,
) -> Result<bool, String> {
    let prefixes = tree
        .schema()
        .modules_ref()
        .iter()
        .fold(Prefixes::new(), |prefixes, module| {
            prefixes.with(&module.path_prefix, &module.name)
        });
    let expression = Expression::parse(expression, &prefixes).map_err(|error| error.to_string())?;
    expression
        .evaluate_boolean(&XPathContext::new(tree, monitor))
        .map_err(|error| error.to_string())
}

/// Returns a firing path when the configured transition is satisfied.
pub fn data_kicker_transition(
    kicker: &DataKicker,
    before: &DataTree,
    after: &DataTree,
    changes: &[Change],
) -> Result<Option<String>, String> {
    let prefixes = before
        .schema()
        .modules_ref()
        .iter()
        .fold(Prefixes::new(), |prefixes, module| {
            prefixes.with(&module.path_prefix, &module.name)
        });
    let monitor =
        Expression::parse(&kicker.monitor, &prefixes).map_err(|error| error.to_string())?;
    let before_nodes = monitor
        .evaluate_nodes(&XPathContext::new(before, &DataPath::root()))
        .map_err(|error| error.to_string())?;
    let after_nodes = monitor
        .evaluate_nodes(&XPathContext::new(after, &DataPath::root()))
        .map_err(|error| error.to_string())?;
    if !monitor_touched(&before_nodes, changes) && !monitor_touched(&after_nodes, changes) {
        return Ok(None);
    }

    for change in changes {
        let deleted = matches!(change.kind, ChangeKind::Deleted { .. });
        if deleted
            && kicker.trigger_on_delete
            && before_nodes.contains(&change.path)
            && !after_nodes.contains(&change.path)
        {
            return Ok(Some(change.path.to_string()));
        }
        let monitored_nodes = before_nodes
            .iter()
            .chain(after_nodes.iter())
            .filter(|node| node.is_prefix_of(&change.path) || change.path.is_prefix_of(node));
        for node in monitored_nodes {
            let before_value = before
                .obtain(node)
                .map(|_| evaluate_trigger(before, node, &kicker.trigger_expr))
                .transpose()?;
            let after_value = after
                .obtain(node)
                .map(|_| evaluate_trigger(after, node, &kicker.trigger_expr))
                .transpose()?;
            let fired = match (before_value.unwrap_or(false), after_value.unwrap_or(false)) {
                (false, true) => true,
                (true, false) => kicker.trigger_type == TriggerType::EnterAndLeave,
                _ => false,
            };
            if fired {
                return Ok(Some(change.path.to_string()));
            }
        }
    }
    Ok(None)
}

/// Runs all invocations by ascending priority and logs failures without returning them to the committer.
pub async fn run_actions(
    bridge: &nos_compat::python_bridge::PythonBridge,
    invocations: Vec<(i32, KickerInvocation)>,
) {
    run_actions_with(invocations, |invocation| async move {
        bridge
            .invoke_action(invocation.python_request())
            .await
            .map(|_| ())
    })
    .await;
}

/// Runs an action list in priority order. Individual failures are logged and never stop later actions.
pub async fn run_actions_with<F, Fut, E>(
    mut invocations: Vec<(i32, KickerInvocation)>,
    mut invoke: F,
) where
    F: FnMut(KickerInvocation) -> Fut,
    Fut: Future<Output = Result<(), E>>,
    E: Display,
{
    invocations.sort_by(|left, right| {
        left.0
            .cmp(&right.0)
            .then_with(|| left.1.kicker_id.cmp(&right.1.kicker_id))
    });
    for (_, invocation) in invocations {
        if invoke(invocation.clone()).await.is_err() {
            tracing::warn!(
                kicker_id = %invocation.kicker_id,
                action = %invocation.action_name,
                "kicker action failed after commit"
            );
        }
    }
}

/// Builds a data-kicker invocation for a completed commit.
pub fn data_invocation(kicker: &DataKicker, path: String, tid: String) -> KickerInvocation {
    KickerInvocation {
        kicker_id: kicker.id.clone(),
        path,
        tid,
        kick_node: kicker.kick_node.clone(),
        action_name: kicker.action_name.clone(),
        variables: kicker.variables.clone(),
    }
}

/// Builds a notification-kicker invocation for a received notification.
pub fn notification_invocation(
    kicker: &NotificationKicker,
    path: String,
    tid: String,
) -> KickerInvocation {
    KickerInvocation {
        kicker_id: kicker.id.clone(),
        path,
        tid,
        kick_node: kicker.kick_node.clone(),
        action_name: kicker.action_name.clone(),
        variables: kicker.variables.clone(),
    }
}

/// Decoded notification content prepared for selector evaluation.
pub struct NotificationContent {
    tree: DataTree,
    prefixes: Prefixes,
    module: String,
    name: String,
    context_path: DataPath,
}

impl NotificationContent {
    /// Decodes and validates a notification JSON payload against its schema.
    pub fn decode(
        schema: &std::sync::Arc<nos_yang::context::YangContext>,
        payload_json: &str,
    ) -> Result<Self, String> {
        let nodes = decoder_notification_json(
            schema,
            payload_json.as_bytes(),
            &JsonDecodingOptions::default(),
        )
        .map_err(|error| error.to_string())?;
        let (module, name) = notification_name(payload_json)
            .ok_or_else(|| "invalid notification name".to_owned())?;
        let prefixes = schema
            .modules_ref()
            .iter()
            .fold(Prefixes::new(), |prefixes, module| {
                prefixes.with(&module.path_prefix, &module.name)
            });
        let root = schema
            .node(&format!("/{module}:{name}"))
            .map_err(|error| error.to_string())?;
        let module_info = schema
            .module_ref(module)
            .ok_or_else(|| "notification module is unavailable".to_owned())?;
        let mut yang = format!(
            "module {} {{ yang-version 1.1; namespace \"{}\"; prefix {}; container {} {{ config false;",
            module_info.name,
            module_info.namespace.replace('"', "\\\""),
            module_info.path_prefix,
            root.name(),
        );
        append_mirror_children(root.children_data(), &mut yang)?;
        yang.push_str("} }");
        let mirror_schema = std::sync::Arc::new(
            ContextBuilder::new()
                .add_module_text(&yang, FormatSource::Yang)
                .map_err(|error| error.to_string())?
                .compile()
                .map_err(|error| error.to_string())?,
        );
        let mut tree = DataTree::new(std::sync::Arc::clone(&mirror_schema));
        let root_path =
            DataPath::parse(&format!("/{module}:{name}")).map_err(|error| error.to_string())?;
        populate_notification_tree(schema, &mut tree, &root_path, &nodes)?;
        Ok(Self {
            tree,
            prefixes,
            module: module.to_owned(),
            name: name.to_owned(),
            context_path: root_path,
        })
    }

    /// Evaluates a selector against this notification and returns false for invalid selectors.
    pub fn matches(&self, selector_expr: &str) -> bool {
        let expression = selector_expr.trim();
        let Some(path) = expression.strip_prefix('/') else {
            return false;
        };
        let root_end = path.find(['/', '[']).unwrap_or(path.len());
        let Some((prefix, local)) = path[..root_end].split_once(':') else {
            return false;
        };
        if self.prefixes.module(prefix) != Some(self.module.as_str()) || local != self.name {
            return false;
        }
        let rewritten = format!(".{}", &path[root_end..]);
        let Ok(expression) = Expression::parse(&rewritten, &self.prefixes) else {
            return false;
        };
        expression
            .evaluate_boolean(&XPathContext::new(&self.tree, &self.context_path))
            .unwrap_or(false)
    }
}

/// Evaluates a notification selection expression against its decoded notification body.
pub fn notification_selector_matches(
    schema: &std::sync::Arc<nos_yang::context::YangContext>,
    selector_expr: &str,
    payload_json: &str,
) -> bool {
    NotificationContent::decode(schema, payload_json)
        .is_ok_and(|notification| notification.matches(selector_expr))
}

fn append_mirror_children(
    nodes: Vec<nos_yang::schema::NodeSchema<'_>>,
    yang: &mut String,
) -> Result<(), String> {
    for node in nodes {
        match node.kind() {
            NodeKind::Leaf => {
                let type_name = match node.leaf_type().map(|leaf_type| leaf_type.kind()) {
                    Some(TypeKind::Boolean) => "boolean",
                    Some(TypeKind::Int8) => "int8",
                    Some(TypeKind::Int16) => "int16",
                    Some(TypeKind::Int32) => "int32",
                    Some(TypeKind::Int64) => "int64",
                    Some(TypeKind::Uint8) => "uint8",
                    Some(TypeKind::Uint16) => "uint16",
                    Some(TypeKind::Uint32) => "uint32",
                    Some(TypeKind::Uint64) => "uint64",
                    Some(TypeKind::Decimal64 { digits }) => {
                        yang.push_str(&format!(
                            " leaf {} {{ type decimal64 {{ fraction-digits {}; }} }}",
                            node.name(),
                            digits
                        ));
                        continue;
                    }
                    _ => "string",
                };
                yang.push_str(&format!(" leaf {} {{ type {}; }}", node.name(), type_name));
            }
            NodeKind::LeavesList => {
                yang.push_str(&format!(" leaf-list {} {{ type string; }}", node.name()));
            }
            NodeKind::Container { presence } => {
                yang.push_str(&format!(" container {} {{", node.name()));
                if presence {
                    yang.push_str(" presence \"notification content\";");
                }
                append_mirror_children(node.children_data(), yang)?;
                yang.push_str(" }");
            }
            NodeKind::List => {
                let keys = node
                    .keys()
                    .iter()
                    .map(|key| key.name())
                    .collect::<Vec<_>>()
                    .join(" ");
                let key_clause = if keys.is_empty() {
                    String::new()
                } else {
                    format!(" key \"{keys}\";")
                };
                yang.push_str(&format!(" list {} {{{key_clause}", node.name()));
                append_mirror_children(node.children_data(), yang)?;
                yang.push_str(" }");
            }
            _ => return Err("unsupported notification content node".to_owned()),
        }
    }
    Ok(())
}

fn populate_notification_tree(
    schema: &nos_yang::context::YangContext,
    tree: &mut DataTree,
    parent: &DataPath,
    nodes: &[NodeOperation],
) -> Result<(), String> {
    for operation in nodes {
        let schema_node = schema
            .node_by_id(operation_node_id(operation))
            .ok_or_else(|| "notification contains an unknown schema node".to_owned())?;
        let step = match operation {
            NodeOperation::List { keys, .. } => {
                let predicates = keys
                    .iter()
                    .map(|(id, value)| {
                        schema
                            .node_by_id(*id)
                            .map(|key| (key.name().to_owned(), value.canonical_form()))
                            .ok_or_else(|| "notification contains an unknown list key".to_owned())
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                Step::new_value(
                    Some(schema_node.module()),
                    schema_node.name(),
                    Predicate::Keys(predicates),
                )
            }
            NodeOperation::ListLeaf { value, .. } => Step::new_value(
                Some(schema_node.module()),
                schema_node.name(),
                Predicate::DataValue(value.canonical_form()),
            ),
            _ => Step::simple(Some(schema_node.module()), schema_node.name()),
        };
        let path = parent.join(step);
        match operation {
            NodeOperation::Leaf { value, .. } | NodeOperation::ListLeaf { value, .. } => {
                tree.define_text(&path, &value.canonical_form())
                    .map_err(|error| error.to_string())?;
            }
            NodeOperation::Container { children, .. } => {
                if matches!(schema_node.kind(), NodeKind::Container { presence: true }) {
                    tree.create(&path).map_err(|error| error.to_string())?;
                }
                populate_notification_tree(schema, tree, &path, children)?;
            }
            NodeOperation::List { keys, children, .. } => {
                for (key_id, value) in keys {
                    let key = schema
                        .node_by_id(*key_id)
                        .ok_or_else(|| "notification contains an unknown list key".to_owned())?;
                    let key_path = path.join(Step::simple(Some(key.module()), key.name()));
                    tree.define_text(&key_path, &value.canonical_form())
                        .map_err(|error| error.to_string())?;
                }
                populate_notification_tree(schema, tree, &path, children)?;
            }
        }
    }
    Ok(())
}

fn operation_node_id(operation: &NodeOperation) -> nos_yang::context::SchemaNodeId {
    match operation {
        NodeOperation::Leaf { node, .. }
        | NodeOperation::ListLeaf { node, .. }
        | NodeOperation::Container { node, .. }
        | NodeOperation::List { node, .. } => *node,
    }
}

/// Extracts the validated top-level notification name from its single-member JSON object.
pub fn notification_name(payload_json: &str) -> Option<(&str, &str)> {
    let member = payload_json.trim_start().strip_prefix('{')?.trim_start();
    let member = member.strip_prefix('"')?;
    let end = member.find('"')?;
    let (module, name) = member[..end].split_once(':')?;
    Some((module, name))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_data::path::DataPath;
    use nos_data::tree::DataTree;
    use nos_yang::context::{ContextBuilder, FormatSource};
    use std::sync::Arc;

    fn schema() -> Arc<nos_yang::context::YangContext> {
        Arc::new(
            ContextBuilder::new()
                .add_module_text(
                    r#"module kicker-test { yang-version 1.1; namespace "urn:test:kicker"; prefix kt;
                    container root { leaf enabled { type boolean; } leaf state { type string; } }
                    notification changed { leaf state { type string; } }
                    }"#,
                    FormatSource::Yang,
                )
                .expect("module added")
                .compile()
                .expect("schema compiled"),
        )
    }

    fn tree(enabled: bool, state: Option<&str>) -> DataTree {
        let mut tree = DataTree::new(schema());
        tree.define_text(
            &DataPath::parse("/kicker-test:root/enabled").expect("enabled path"),
            if enabled { "true" } else { "false" },
        )
        .expect("enabled set");
        if let Some(state) = state {
            tree.define_text(
                &DataPath::parse("/kicker-test:root/state").expect("state path"),
                state,
            )
            .expect("state set");
        }
        tree
    }

    fn kicker(trigger_type: TriggerType) -> DataKicker {
        DataKicker {
            id: "k1".to_owned(),
            monitor: "/kt:root/enabled".to_owned(),
            trigger_expr: ". = 'true'".to_owned(),
            trigger_type,
            kick_node: "/kt:root".to_owned(),
            action_name: "run".to_owned(),
            variables: Vec::new(),
            priority: 0,
            trigger_on_delete: false,
        }
    }

    #[test]
    fn monitor_matches_its_path_and_descendants_only() {
        let monitor = DataPath::parse("/kicker-test:root").expect("monitor path");
        let before = tree(false, None);
        let after = tree(false, Some("up"));
        let changes = nos_data::diff::diff(&before, &after)
            .expect("diff created")
            .changes()
            .to_vec();
        assert!(monitor_touched(std::slice::from_ref(&monitor), &changes));
        let other = DataPath::parse("/kicker-test:other").expect("other path");
        assert!(!monitor_touched(&[other], &changes));
    }

    #[test]
    fn trigger_expression_uses_the_old_and_new_tree_values() {
        let before = tree(false, None);
        let after = tree(true, None);
        let path = DataPath::parse("/kicker-test:root/enabled").expect("enabled path");
        assert!(!evaluate_trigger(&before, &path, ". = 'true'").expect("false expression"));
        assert!(evaluate_trigger(&after, &path, ". = 'true'").expect("true expression"));
    }

    #[test]
    fn configured_data_kicker_reads_priority_transition_and_variables() {
        let schema = Arc::new(
            crate::server_schema::build(None, &[])
                .expect("schema")
                .schema,
        );
        let mut configured = DataTree::new(schema);
        for (path, value) in [
            (
                "/nos-kickers:kickers/data-kicker[id='a']/monitor",
                "/kt:root/enabled",
            ),
            (
                "/nos-kickers:kickers/data-kicker[id='a']/trigger-expr",
                ". = 'true'",
            ),
            (
                "/nos-kickers:kickers/data-kicker[id='a']/trigger-type",
                "enter-and-leave",
            ),
            (
                "/nos-kickers:kickers/data-kicker[id='a']/kick-node",
                "/kt:root",
            ),
            (
                "/nos-kickers:kickers/data-kicker[id='a']/action-name",
                "run",
            ),
            ("/nos-kickers:kickers/data-kicker[id='a']/priority", "9"),
            (
                "/nos-kickers:kickers/data-kicker[id='a']/trigger-on-delete",
                "true",
            ),
            (
                "/nos-kickers:kickers/data-kicker[id='a']/variable[name='mode']/value",
                "fast",
            ),
        ] {
            configured
                .define_text(&DataPath::parse(path).expect("configuration path"), value)
                .expect("configuration value");
        }
        let kickers = configured_data_kickers(&configured).expect("configured kickers");
        assert_eq!(kickers.len(), 1);
        assert_eq!(kickers[0].id, "a");
        assert_eq!(kickers[0].trigger_type, TriggerType::EnterAndLeave);
        assert_eq!(kickers[0].priority, 9);
        assert!(kickers[0].trigger_on_delete);
        assert_eq!(
            kickers[0].variables,
            vec![("mode".to_owned(), "fast".to_owned())]
        );
    }

    #[test]
    fn invalid_data_kicker_configuration_reports_the_bad_priority() {
        let schema = Arc::new(
            ContextBuilder::new()
                .add_module_text(
                    r#"module nos-kickers { yang-version 1.1; namespace "urn:nos:kickers"; prefix nk;
                    container kickers { list data-kicker { key "id"; leaf id { type string; }
                    leaf monitor { type string; } leaf trigger-expr { type string; }
                    leaf kick-node { type string; } leaf action-name { type string; }
                    leaf priority { type string; } } } }"#,
                    FormatSource::Yang,
                )
                .expect("kicker module added")
                .compile()
                .expect("schema compiled"),
        );
        let mut configured = DataTree::new(schema);
        for (path, value) in [
            (
                "/nos-kickers:kickers/data-kicker[id='bad-priority']/monitor",
                "/kt:root/enabled",
            ),
            (
                "/nos-kickers:kickers/data-kicker[id='bad-priority']/trigger-expr",
                "true()",
            ),
            (
                "/nos-kickers:kickers/data-kicker[id='bad-priority']/kick-node",
                "/kt:root",
            ),
            (
                "/nos-kickers:kickers/data-kicker[id='bad-priority']/action-name",
                "run",
            ),
            (
                "/nos-kickers:kickers/data-kicker[id='bad-priority']/priority",
                "urgent",
            ),
        ] {
            configured
                .define_text(&DataPath::parse(path).expect("configuration path"), value)
                .expect("configuration value");
        }

        assert_eq!(
            configured_data_kickers(&configured).expect_err("invalid priority is refused"),
            "invalid priority for kicker bad-priority"
        );
    }

    #[test]
    fn notification_kickers_require_their_selector_and_keep_configured_fields() {
        let schema = Arc::new(
            crate::server_schema::build(None, &[])
                .expect("schema")
                .schema,
        );
        let mut configured = DataTree::new(Arc::clone(&schema));
        configured
            .define_text(
                &DataPath::parse("/nos-kickers:kickers/notification-kicker[id='notice']/id")
                    .expect("notification kicker id path"),
                "notice",
            )
            .expect("notification kicker id");
        assert_eq!(
            configured_notification_kickers(&configured).expect_err("a selector is required"),
            "kicker is missing required field selector-expr"
        );

        for (path, value) in [
            (
                "/nos-kickers:kickers/notification-kicker[id='notice']/selector-expr",
                "/kt:changed",
            ),
            (
                "/nos-kickers:kickers/notification-kicker[id='notice']/kick-node",
                "/kt:root",
            ),
            (
                "/nos-kickers:kickers/notification-kicker[id='notice']/action-name",
                "run",
            ),
            (
                "/nos-kickers:kickers/notification-kicker[id='notice']/variable[name='mode']/value",
                "fast",
            ),
        ] {
            configured
                .define_text(&DataPath::parse(path).expect("configuration path"), value)
                .expect("configuration value");
        }

        let kickers =
            configured_notification_kickers(&configured).expect("notification kicker is complete");
        assert_eq!(kickers.len(), 1);
        assert_eq!(kickers[0].id, "notice");
        assert_eq!(kickers[0].selector_expr, "/kt:changed");
        assert_eq!(kickers[0].action_name, "run");
        assert_eq!(kickers[0].variables, vec![("mode".into(), "fast".into())]);
    }

    #[test]
    fn enter_and_enter_and_leave_have_distinct_transition_rules() {
        let before = tree(false, None);
        let after = tree(true, None);
        let change = nos_data::diff::diff(&before, &after)
            .expect("diff computed")
            .changes()
            .to_vec();
        let change_path = "/kicker-test:root/enabled";
        assert_eq!(
            data_kicker_transition(&kicker(TriggerType::Enter), &before, &after, &change)
                .expect("enter"),
            Some(change_path.to_owned())
        );
        assert_eq!(
            data_kicker_transition(
                &kicker(TriggerType::EnterAndLeave),
                &after,
                &before,
                &change
            )
            .expect("leave"),
            Some(change_path.to_owned())
        );
    }

    #[test]
    fn trigger_on_delete_fires_only_for_a_deleted_monitored_node() {
        let before = tree(true, None);
        let mut after_without_enabled = DataTree::new(schema());
        after_without_enabled
            .define_text(
                &DataPath::parse("/kicker-test:root/state").expect("state path"),
                "down",
            )
            .expect("state set");
        let changes = nos_data::diff::diff(&before, &after_without_enabled)
            .expect("diff computed")
            .changes()
            .to_vec();
        let mut configured = kicker(TriggerType::Enter);
        configured.trigger_on_delete = true;
        assert_eq!(
            data_kicker_transition(&configured, &before, &after_without_enabled, &changes)
                .expect("delete transition"),
            Some("/kicker-test:root/enabled".to_owned())
        );
        configured.trigger_on_delete = false;
        assert_eq!(
            data_kicker_transition(&configured, &before, &after_without_enabled, &changes)
                .expect("non-delete transition"),
            None
        );
    }

    #[test]
    fn action_request_carries_kicker_arguments_and_configured_variables() {
        let invocation = KickerInvocation {
            kicker_id: "k1".to_owned(),
            path: "/kicker-test:root/enabled".to_owned(),
            tid: "42".to_owned(),
            kick_node: "/kicker-test:root".to_owned(),
            action_name: "run".to_owned(),
            variables: vec![("mode".to_owned(), "fast".to_owned())],
        };
        let request = invocation.python_request();
        assert_eq!(request.point, "run");
        assert_eq!(request.name, "run");
        assert_eq!(request.keypath, "/kicker-test:root");
        assert_eq!(request.inputs[0], ActionParam::leaf("kicker-id", "k1"));
        assert_eq!(
            request.inputs[1],
            ActionParam::leaf("path", "/kicker-test:root/enabled")
        );
        assert_eq!(request.inputs[2], ActionParam::leaf("tid", "42"));
        assert_eq!(request.inputs[3], ActionParam::leaf("mode", "fast"));
    }

    #[tokio::test]
    async fn actions_run_by_priority_and_failure_does_not_stop_later_actions() {
        let mut calls = Vec::new();
        let invocation = |id: &str| KickerInvocation {
            kicker_id: id.to_owned(),
            path: "/kicker-test:root/state".to_owned(),
            tid: "7".to_owned(),
            kick_node: "/kicker-test:root".to_owned(),
            action_name: "run".to_owned(),
            variables: Vec::new(),
        };
        run_actions_with(
            vec![
                (20, invocation("late")),
                (1, invocation("failing")),
                (3, invocation("early")),
            ],
            |item| {
                calls.push(item.kicker_id.clone());
                async move {
                    if item.kicker_id == "failing" {
                        Err("expected action error")
                    } else {
                        Ok(())
                    }
                }
            },
        )
        .await;
        assert_eq!(calls, vec!["failing", "early", "late"]);
    }

    #[test]
    fn notification_selector_matches_the_notification_module_and_name() {
        let schema = schema();
        assert_eq!(
            notification_name(r#"{"kicker-test:changed":{"state":"up"}}"#),
            Some(("kicker-test", "changed"))
        );
        assert!(notification_selector_matches(
            &schema,
            "/kt:changed",
            r#"{"kicker-test:changed":{"state":"up"}}"#
        ));
        assert!(!notification_selector_matches(
            &schema,
            "/kt:other",
            r#"{"kicker-test:changed":{"state":"up"}}"#
        ));
    }

    #[test]
    fn notification_selector_evaluates_predicates_on_notification_content() {
        let schema = Arc::new(
            ContextBuilder::new()
                .add_module_text(
                    r#"module notice-test { yang-version 1.1; namespace "urn:test:notice"; prefix nt;
                    notification changed {
                      leaf state { type string; }
                      leaf severity { type string; }
                      leaf enabled { type boolean; }
                      leaf temperature { type decimal64 { fraction-digits 2; } }
                      container details { presence "available"; leaf code { type uint16; } }
                      list interface { key name; leaf name { type string; } leaf up { type boolean; } }
                      leaf-list tags { type string; }
                    }
                    }"#,
                    FormatSource::Yang,
                )
                .expect("module added")
                .compile()
                .expect("schema compiled"),
        );
        let payload = r#"{"notice-test:changed":{"state":"up","severity":"critical","enabled":true,"temperature":"1.25","details":{"code":42},"interface":[{"name":"xe0","up":true}],"tags":["edge","prod"]}}"#;
        let notification =
            NotificationContent::decode(&schema, payload).expect("notification decoded");
        assert!(notification.matches("/nt:changed[severity = 'critical']"));
        assert!(notification.matches("/nt:changed[enabled = 'true']"));
        assert!(notification.matches("/nt:changed[temperature > 1.2]"));
        assert!(notification.matches("/nt:changed[details/code = 42]"));
        assert!(notification.matches("/nt:changed[interface[name = 'xe0']/up = 'true']"));
        assert!(notification.matches("/nt:changed[tags = 'prod']"));
        assert!(!notification.matches("/nt:changed[severity = 'warning']"));
        assert!(!notification.matches("/nt:changed[state = 'down']"));
        assert!(!notification.matches("relative-expression"));
        assert!(!notification.matches("/unknown:changed"));
        assert!(!notification.matches("/nt:other"));
        assert!(!notification.matches("/nt:changed["));
    }
}
