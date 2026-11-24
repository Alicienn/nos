//! Post-commit data kickers and equipment notification kickers.

use nos_compat::python_bridge::{ActionParam, ActionRequest};
use nos_data::diff::{Change, ChangeKind};
use nos_data::path::DataPath;
use nos_data::tree::DataTree;
use nos_data::tree::NodeView;
use nos_data::xpath::{Expression, Prefixes, XPathContext};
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
    let Some(root) =
        tree.obtain(&DataPath::parse("/nos-kickers:kickers").map_err(|error| error.to_string())?)
    else {
        return Ok(Vec::new());
    };
    root.children()
        .into_iter()
        .filter(|node| node.name() == "data-kicker")
        .map(|node| {
            let id = required_child(&node, "id")?;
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
            Ok(DataKicker {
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
            })
        })
        .collect()
}

/// Reads notification-kicker entries from the running server configuration tree.
pub fn configured_notification_kickers(tree: &DataTree) -> Result<Vec<NotificationKicker>, String> {
    let Some(root) =
        tree.obtain(&DataPath::parse("/nos-kickers:kickers").map_err(|error| error.to_string())?)
    else {
        return Ok(Vec::new());
    };
    root.children()
        .into_iter()
        .filter(|node| node.name() == "notification-kicker")
        .map(|node| {
            Ok(NotificationKicker {
                id: required_child(&node, "id")?,
                selector_expr: required_child(&node, "selector-expr")?,
                kick_node: required_child(&node, "kick-node")?,
                action_name: required_child(&node, "action-name")?,
                variables: child_list(&node, "variable")?,
            })
        })
        .collect()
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

/// Matches a root notification selection expression against a validated notification name.
pub fn notification_root_matches(
    schema: &nos_yang::context::YangContext,
    selector_expr: &str,
    module_name: &str,
    notification_name: &str,
) -> bool {
    let prefixes = schema
        .modules_ref()
        .iter()
        .fold(Prefixes::new(), |prefixes, module| {
            prefixes.with(&module.path_prefix, &module.name)
        });
    if Expression::parse(selector_expr, &prefixes).is_err() {
        return false;
    }
    let expression = selector_expr.trim();
    let Some(last_step) = expression.rsplit('/').next() else {
        return false;
    };
    let Some((prefix, local)) = last_step.split_once(':') else {
        return false;
    };
    prefixes.module(prefix) == Some(module_name) && local == notification_name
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
        assert!(notification_root_matches(
            &schema,
            "/kt:changed",
            "kicker-test",
            "changed"
        ));
        assert!(!notification_root_matches(
            &schema,
            "/kt:other",
            "kicker-test",
            "changed"
        ));
    }
}
