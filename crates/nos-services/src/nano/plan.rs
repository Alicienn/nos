//! Nano-service operational plan state, zombies, alarms, and CLI/DataTree rendering.

use std::collections::BTreeMap;

use nos_data::path::{DataPath, Predicate, Step};
use nos_data::tree::DataTree;
use nos_data::value::DataValue;
use nos_yang::context::Identity;
use nos_yang::extensions::MODULE_TAILF_NCS;

use crate::errors::ServiceError;
use crate::memory::IdInstance;
use crate::servicepoint::Properties;
use crate::template::evaluation::DeviceEffect;

/// Execution status of a plan state (`ncs:plan-state-status-t`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PlanStatus {
    /// State has not yet been reached.
    NotReached,
    /// State was reached successfully.
    Reached,
    /// State failed during transition.
    Failed,
}

impl PlanStatus {
    /// YANG enumeration text.
    pub fn as_str(self) -> &'static str {
        match self {
            PlanStatus::NotReached => "not-reached",
            PlanStatus::Reached => "reached",
            PlanStatus::Failed => "failed",
        }
    }
}

/// Execution status of a state's post-action (`ncs:post-action-status-t`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum PostActionStatus {
    /// Post-action has not been triggered.
    #[default]
    NotReached,
    /// Create post-action queued / executing.
    CreateInit,
    /// Create post-action completed successfully.
    CreateReached,
    /// Delete post-action queued / executing.
    DeleteInit,
    /// Delete post-action completed successfully.
    DeleteReached,
    /// Post-action failed.
    Failed,
}

impl PostActionStatus {
    /// YANG enumeration text.
    pub fn as_str(self) -> &'static str {
        match self {
            PostActionStatus::NotReached => "not-reached",
            PostActionStatus::CreateInit => "create-init",
            PostActionStatus::CreateReached => "create-reached",
            PostActionStatus::DeleteInit => "delete-init",
            PostActionStatus::DeleteReached => "delete-reached",
            PostActionStatus::Failed => "failed",
        }
    }
}

/// Direction of a state transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NanoTransitionPhase {
    /// Forward creation transition.
    Create,
    /// Reverse back-tracking deletion transition.
    Delete,
}

/// Runtime entry for a single state of a plan component.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanStateEntry {
    /// Canonical identity name (`module:local`).
    pub name: String,
    /// Current status (`not-reached`, `reached`, `failed`).
    pub status: PlanStatus,
    /// Timestamp (`when`) of the last status change.
    pub when: Option<String>,
    /// Post-action status for this state.
    pub post_action_status: PostActionStatus,
}

/// Runtime entry for a single component in a nano-service plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanComponentEntry {
    /// Canonical component type identity (`module:local`).
    pub component_type: String,
    /// Component instance name (e.g. `"self"`, `"vm1"`).
    pub name: String,
    /// `true` while this component is back-tracking.
    pub back_track: bool,
    /// Optional target state for back-tracking.
    pub back_track_goal: Option<String>,
    /// Ordered states belonging to this component.
    pub states: Vec<PlanStateEntry>,
    /// Component-specific properties (`component_proplist`).
    pub properties: Properties,
}

impl PlanComponentEntry {
    /// Finds a state entry by canonical name.
    pub fn state(&self, name: &str) -> Option<&PlanStateEntry> {
        self.states.iter().find(|s| s.name == name)
    }

    /// Finds a mutable state entry by canonical name.
    pub fn state_mut(&mut self, name: &str) -> Option<&mut PlanStateEntry> {
        self.states.iter_mut().find(|s| s.name == name)
    }
}

/// Complete operational plan of a nano-service instance (`ncs:nano-plan-data`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NanoPlan {
    /// Components in evaluation order (non-`self` components, plus `ncs:self`).
    pub components: Vec<PlanComponentEntry>,
    /// Whether the overall plan is in a failed state (`plan/failed`).
    pub failed: bool,
    /// Optional diagnostic message (`plan/error-info/message`).
    pub error_message: Option<String>,
}

impl NanoPlan {
    /// Finds a component by `(component_type, name)`.
    pub fn component(&self, component_type: &str, name: &str) -> Option<&PlanComponentEntry> {
        self.components
            .iter()
            .find(|c| c.component_type == component_type && c.name == name)
    }

    /// Finds a mutable component by `(component_type, name)`.
    pub fn component_mut(
        &mut self,
        component_type: &str,
        name: &str,
    ) -> Option<&mut PlanComponentEntry> {
        self.components
            .iter_mut()
            .find(|c| c.component_type == component_type && c.name == name)
    }

    /// Renders the plan in an NSO-like tabular CLI layout (`show services <svc> <key> plan`).
    pub fn render_cli(&self, service_label: &str, key: &str) -> String {
        let mut out = format!("services {service_label} {key} plan\n");
        out.push_str(
            "COMPONENT TYPE         COMPONENT   STATE                  STATUS       POST-ACTION     WHEN\n",
        );
        for comp in &self.components {
            let bt = if comp.back_track { " (back-track)" } else { "" };
            for state in &comp.states {
                let when = state.when.as_deref().unwrap_or("-");
                out.push_str(&format!(
                    "{:<22} {:<11} {:<22} {:<12} {:<15} {}{}\n",
                    comp.component_type,
                    comp.name,
                    state.name,
                    state.status.as_str(),
                    state.post_action_status.as_str(),
                    when,
                    bt
                ));
            }
        }
        if self.failed {
            out.push_str("plan failed");
            if let Some(msg) = &self.error_message {
                out.push_str(&format!(": {msg}"));
            }
            out.push('\n');
        }
        out
    }

    /// Writes this plan into a [`DataTree`] under `<base_path>/plan` (conforming to `ncs:nano-plan-data`).
    ///
    /// `base_path` is either the service instance path (e.g. `/tailf-ncs:services/demo-nano:demo-vm[name='v1']`)
    /// or a zombie entry path (`/tailf-ncs:zombies/service[service-path='...']`).
    pub fn write_to_data_tree(
        &self,
        tree: &mut DataTree,
        base_path: &DataPath,
    ) -> Result<(), ServiceError> {
        let plan_module = base_path
            .last_step()
            .and_then(|s| s.module.clone())
            .unwrap_or_else(|| MODULE_TAILF_NCS.to_owned());
        let plan_step = Step::simple(Some(&plan_module), "plan");
        let plan_path = append_step(base_path, plan_step);

        for comp in &self.components {
            let comp_type_key = format_identity_for_schema(tree, &comp.component_type);
            let comp_path = append_step(
                &plan_path,
                Step::new_value(
                    Some(&plan_module),
                    "component",
                    Predicate::Keys(vec![
                        ("type".to_owned(), comp_type_key.clone()),
                        ("name".to_owned(), comp.name.clone()),
                    ]),
                ),
            );
            set_identity_leaf(
                tree,
                &append_step(&comp_path, Step::simple(Some(&plan_module), "type")),
                &comp.component_type,
            )?;
            define_leaf_text(
                tree,
                &append_step(&comp_path, Step::simple(Some(&plan_module), "name")),
                &comp.name,
            )?;
            define_leaf_text(
                tree,
                &append_step(&comp_path, Step::simple(Some(&plan_module), "back-track")),
                if comp.back_track { "true" } else { "false" },
            )?;
            if let Some(goal) = &comp.back_track_goal {
                set_identity_leaf(
                    tree,
                    &append_step(
                        &comp_path,
                        Step::simple(Some(&plan_module), "back-track-goal"),
                    ),
                    goal,
                )?;
            }
            for state in &comp.states {
                let state_key = format_identity_for_schema(tree, &state.name);
                let state_path = append_step(
                    &comp_path,
                    Step::new_value(
                        Some(&plan_module),
                        "state",
                        Predicate::Keys(vec![("name".to_owned(), state_key)]),
                    ),
                );
                set_identity_leaf(
                    tree,
                    &append_step(&state_path, Step::simple(Some(&plan_module), "name")),
                    &state.name,
                )?;
                define_leaf_text(
                    tree,
                    &append_step(&state_path, Step::simple(Some(&plan_module), "status")),
                    state.status.as_str(),
                )?;
                if let Some(when) = &state.when {
                    define_leaf_text(
                        tree,
                        &append_step(&state_path, Step::simple(Some(&plan_module), "when")),
                        when,
                    )?;
                }
                define_leaf_text(
                    tree,
                    &append_step(
                        &state_path,
                        Step::simple(Some(&plan_module), "post-action-status"),
                    ),
                    state.post_action_status.as_str(),
                )?;
            }
        }

        if self.failed {
            let failed_path = append_step(&plan_path, Step::simple(Some(&plan_module), "failed"));
            tree.create(&failed_path)
                .map_err(|e| ServiceError::Data(Box::new(e)))?;
        }
        if let Some(msg) = &self.error_message {
            let err_path = append_step(
                &append_step(&plan_path, Step::simple(Some(&plan_module), "error-info")),
                Step::simple(Some(&plan_module), "message"),
            );
            define_leaf_text(tree, &err_path, msg)?;
        }
        Ok(())
    }
}

/// Alarm raised by the nano-service engine (e.g. reactive loop detection or callback failure).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NanoAlarm {
    /// Service instance concerned.
    pub instance: IdInstance,
    /// Service point name.
    pub servicepoint: String,
    /// Human-readable alarm explanation.
    pub message: String,
    /// Deterministic timestamp when raised.
    pub timestamp: String,
}

/// A deleted nano-service still waiting for back-tracking to finish (`/ncs:zombies/service`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZombieService {
    /// Canonical instance path.
    pub instance: IdInstance,
    /// Service point name.
    pub servicepoint: String,
    /// Remaining plan while back-tracking progresses.
    pub plan: NanoPlan,
    /// Snapshot of the service instance XML (enables `resurrect`).
    pub data_xml: String,
    /// Service opaque properties.
    pub proplist: Properties,
    /// Per-component opaque properties keyed by `(component_type, component_name)`.
    pub component_proplists: BTreeMap<(String, String), Properties>,
    /// Per-component behavior-tree variables keyed by `(component_type, component_name)`.
    pub component_vars: BTreeMap<(String, String), BTreeMap<String, String>>,
}

/// Management action invoked on a zombie service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZombieAction {
    /// Re-evaluate back-tracking immediately.
    Redeploy,
    /// Reactive re-deploy triggered by a kicker or user.
    ReactiveRedeploy,
    /// Resurrect the zombie back into an active nano-service instance.
    Resurrect,
    /// Force back-tracking past blocked delete pre-conditions (up to `goal`, or full deletion if `None`).
    ForceBackTrack {
        /// Optional target state identity (`None` = undo everything and remove the zombie).
        goal: Option<String>,
    },
}

/// Per-state dry-run preview item showing what a state transition would produce.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NanoStatePreview {
    /// Component type identity.
    pub component_type: String,
    /// Component instance name.
    pub component_name: String,
    /// State identity.
    pub state: String,
    /// Direction (`Create` or `Delete`).
    pub phase: NanoTransitionPhase,
    /// Device effects produced by this state transition.
    pub effects: Vec<DeviceEffect>,
    /// Name of a post-action that would be scheduled on commit (skipped in dry-run).
    pub post_action_skipped_dry_run: Option<String>,
}

fn append_step(base: &DataPath, step: Step) -> DataPath {
    let mut steps = base.steps().to_vec();
    steps.push(step);
    DataPath::from_steps(steps)
}

fn define_leaf_text(tree: &mut DataTree, path: &DataPath, value: &str) -> Result<(), ServiceError> {
    tree.define_text(path, value)
        .map_err(|e| ServiceError::Data(Box::new(e)))
}

fn parse_identity(canonical: &str) -> Identity {
    if let Some((module, local)) = canonical.split_once(':') {
        Identity::new_value(module, local)
    } else {
        Identity::new_value(MODULE_TAILF_NCS, canonical)
    }
}

fn set_identity_leaf(
    tree: &mut DataTree,
    path: &DataPath,
    canonical: &str,
) -> Result<(), ServiceError> {
    let identity = parse_identity(canonical);
    tree.define_leaf(path, DataValue::Identityref(identity))
        .map_err(|e| ServiceError::Data(Box::new(e)))
}

fn format_identity_for_schema(_tree: &DataTree, canonical: &str) -> String {
    let id = parse_identity(canonical);
    format!("{}:{}", id.module, id.name)
}
