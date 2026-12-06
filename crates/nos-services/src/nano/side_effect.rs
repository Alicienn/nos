//! Post-action execution and `side-effect-queue`.
//!
//! Post-actions execute strictly after transaction commit (never in `dry-run`), at most once per
//! reached transition, and remain inspectable and retryable via `side-effect-queue`.

use std::collections::{BTreeMap, BTreeSet};

use nos_data::path::{DataPath, Predicate, Step};
use nos_data::tree::DataTree;
use nos_yang::extensions::MODULE_TAILF_NCS;

use crate::errors::ServiceError;
use crate::memory::IdInstance;
use crate::nano::plan::NanoTransitionPhase;

/// Execution state of a side-effect queue item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SideEffectStatus {
    /// Queued after commit, awaiting execution.
    Pending,
    /// Currently executing.
    Running,
    /// Completed successfully.
    Completed,
    /// Execution failed (eligible for retry).
    Failed,
}

impl SideEffectStatus {
    /// Textual label exposed in operational state and CLI.
    pub fn as_str(self) -> &'static str {
        match self {
            SideEffectStatus::Pending => "pending",
            SideEffectStatus::Running => "running",
            SideEffectStatus::Completed => "completed",
            SideEffectStatus::Failed => "failed",
        }
    }
}

/// Unique key identifying a single transition's post-action (ensures run-once semantics).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SideEffectKey {
    /// Service instance.
    pub instance: IdInstance,
    /// Component type identity.
    pub component_type: String,
    /// Component instance name.
    pub component_name: String,
    /// State identity.
    pub state: String,
    /// Transition phase (`Create` or `Delete`).
    pub phase: u8,
}

impl SideEffectKey {
    /// Builds a deduplication key for a transition post-action.
    pub fn new(
        instance: &IdInstance,
        component_type: &str,
        component_name: &str,
        state: &str,
        phase: NanoTransitionPhase,
    ) -> Self {
        Self {
            instance: instance.clone(),
            component_type: component_type.to_owned(),
            component_name: component_name.to_owned(),
            state: state.to_owned(),
            phase: match phase {
                NanoTransitionPhase::Create => 0,
                NanoTransitionPhase::Delete => 1,
            },
        }
    }
}

/// One item in the `side-effect-queue`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SideEffectItem {
    /// Monotonic queue item identifier.
    pub id: u64,
    /// Service instance path.
    pub instance: IdInstance,
    /// Service point name.
    pub servicepoint: String,
    /// Component type identity.
    pub component_type: String,
    /// Component instance name.
    pub component_name: String,
    /// State identity.
    pub state: String,
    /// Create or delete transition.
    pub phase: NanoTransitionPhase,
    /// Resolved XPath of the action node.
    pub action_node: String,
    /// Action name to invoke.
    pub action_name: String,
    /// Whether the component waits for this post-action (`ncs:sync`).
    pub sync: bool,
    /// Current status.
    pub status: SideEffectStatus,
    /// Last error message if failed.
    pub error_message: Option<String>,
    /// Number of execution attempts so far.
    pub attempts: u32,
}

/// Result of executing a single side-effect item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SideEffectOutcome {
    /// Queue item identifier.
    pub id: u64,
    /// Service instance that should be reactively re-deployed.
    pub instance: IdInstance,
    /// Component type identity.
    pub component_type: String,
    /// Component instance name.
    pub component_name: String,
    /// State identity.
    pub state: String,
    /// Transition phase.
    pub phase: NanoTransitionPhase,
    /// `true` on success, `false` on error.
    pub succeeded: bool,
    /// Optional error message.
    pub error: Option<String>,
}

/// Executor invoked by [`SideEffectQueue`] to perform a post-action after commit.
pub trait PostActionExecutor: Send + Sync {
    /// Executes the post-action described by `item`.
    /// Returns `Ok(optional_output)` on success or `Err(reason)` on failure.
    fn execute(&self, item: &SideEffectItem) -> Result<Option<String>, String>;
}

/// Queue of post-actions scheduled by committed nano-service transitions.
#[derive(Debug, Clone, Default)]
pub struct SideEffectQueue {
    next_id: u64,
    items: BTreeMap<u64, SideEffectItem>,
    /// Keys that have already been queued or completed (enforces at-most-once execution).
    executed_or_queued: BTreeSet<SideEffectKey>,
}

impl SideEffectQueue {
    /// Creates an empty side-effect queue.
    pub fn new() -> Self {
        Self::default()
    }

    /// Enqueues a post-action if it has not already been queued or executed for this transition.
    /// Returns `Some(id)` when newly enqueued, or `None` if already seen (idempotent).
    #[allow(clippy::too_many_arguments)]
    pub fn enqueue(
        &mut self,
        instance: IdInstance,
        servicepoint: String,
        component_type: String,
        component_name: String,
        state: String,
        phase: NanoTransitionPhase,
        action_node: String,
        action_name: String,
        sync: bool,
    ) -> Option<u64> {
        let key = SideEffectKey::new(&instance, &component_type, &component_name, &state, phase);
        if !self.executed_or_queued.insert(key) {
            return None;
        }
        self.next_id = self.next_id.saturating_add(1);
        let id = self.next_id;
        self.items.insert(
            id,
            SideEffectItem {
                id,
                instance,
                servicepoint,
                component_type,
                component_name,
                state,
                phase,
                action_node,
                action_name,
                sync,
                status: SideEffectStatus::Pending,
                error_message: None,
                attempts: 0,
            },
        );
        Some(id)
    }

    /// Whether a transition post-action has already been queued or executed since the last reset.
    pub(crate) fn has_seen_transition(
        &self,
        instance: &IdInstance,
        component_type: &str,
        component_name: &str,
        state: &str,
        phase: NanoTransitionPhase,
    ) -> bool {
        let key = SideEffectKey::new(instance, component_type, component_name, state, phase);
        self.executed_or_queued.contains(&key)
    }

    /// Clears the run-once record for a state when it is back-tracked so a future re-reach
    /// can execute the post-action again.
    pub fn reset_transition(
        &mut self,
        instance: &IdInstance,
        component_type: &str,
        component_name: &str,
        state: &str,
        phase: NanoTransitionPhase,
    ) {
        let key = SideEffectKey::new(instance, component_type, component_name, state, phase);
        self.executed_or_queued.remove(&key);
    }

    /// Clears all run-once records for a fully deleted instance.
    pub fn clear_instance(&mut self, instance: &IdInstance) {
        self.executed_or_queued.retain(|k| &k.instance != instance);
    }

    /// Executes all currently `Pending` items once using `executor`.
    pub fn run_pending(&mut self, executor: &dyn PostActionExecutor) -> Vec<SideEffectOutcome> {
        let pending_ids: Vec<u64> = self
            .items
            .iter()
            .filter(|(_, item)| item.status == SideEffectStatus::Pending)
            .map(|(&id, _)| id)
            .collect();
        let mut outcomes = Vec::with_capacity(pending_ids.len());
        for id in pending_ids {
            if let Ok(outcome) = self.execute_item(id, executor) {
                outcomes.push(outcome);
            }
        }
        outcomes
    }

    /// Retries a specific `Failed` or `Pending` queue item by id.
    pub fn retry(
        &mut self,
        id: u64,
        executor: &dyn PostActionExecutor,
    ) -> Result<SideEffectOutcome, ServiceError> {
        let Some(item) = self.items.get(&id) else {
            return Err(ServiceError::CallbackFailed {
                point: "side-effect-queue".to_owned(),
                reason: format!("unknown side-effect-queue item {id}"),
            });
        };
        if item.status == SideEffectStatus::Completed {
            return Err(ServiceError::CallbackFailed {
                point: "side-effect-queue".to_owned(),
                reason: format!("side-effect-queue item {id} is already completed"),
            });
        }
        self.execute_item(id, executor)
    }

    fn execute_item(
        &mut self,
        id: u64,
        executor: &dyn PostActionExecutor,
    ) -> Result<SideEffectOutcome, ServiceError> {
        let snapshot = {
            let item = self
                .items
                .get_mut(&id)
                .ok_or_else(|| ServiceError::CallbackFailed {
                    point: "side-effect-queue".to_owned(),
                    reason: format!("unknown side-effect-queue item {id}"),
                })?;
            item.status = SideEffectStatus::Running;
            item.attempts = item.attempts.saturating_add(1);
            item.clone()
        };
        let result = executor.execute(&snapshot);
        let item = self
            .items
            .get_mut(&id)
            .ok_or_else(|| ServiceError::CallbackFailed {
                point: "side-effect-queue".to_owned(),
                reason: format!("side-effect-queue item {id} vanished during execution"),
            })?;
        match result {
            Ok(_) => {
                item.status = SideEffectStatus::Completed;
                item.error_message = None;
                Ok(SideEffectOutcome {
                    id,
                    instance: item.instance.clone(),
                    component_type: item.component_type.clone(),
                    component_name: item.component_name.clone(),
                    state: item.state.clone(),
                    phase: item.phase,
                    succeeded: true,
                    error: None,
                })
            }
            Err(err) => {
                item.status = SideEffectStatus::Failed;
                item.error_message = Some(err.clone());
                Ok(SideEffectOutcome {
                    id,
                    instance: item.instance.clone(),
                    component_type: item.component_type.clone(),
                    component_name: item.component_name.clone(),
                    state: item.state.clone(),
                    phase: item.phase,
                    succeeded: false,
                    error: Some(err),
                })
            }
        }
    }

    /// Returns all queue items in ascending id order.
    pub fn items(&self) -> Vec<&SideEffectItem> {
        self.items.values().collect()
    }

    /// Returns a queue item by id.
    pub fn get(&self, id: u64) -> Option<&SideEffectItem> {
        self.items.get(&id)
    }

    /// Returns `true` if there are any pending items waiting to run.
    pub fn has_pending(&self) -> bool {
        self.items
            .values()
            .any(|item| item.status == SideEffectStatus::Pending)
    }

    /// Renders the queue for `show side-effect-queue`.
    pub fn render_cli(&self) -> String {
        if self.items.is_empty() {
            return "% No entries found.\n".to_owned();
        }
        let mut out = String::from(
            "ID   STATUS      SYNC   ATTEMPTS  ACTION         COMPONENT     STATE                  SERVICE\n",
        );
        for item in self.items.values() {
            out.push_str(&format!(
                "{:<4} {:<11} {:<6} {:<9} {:<14} {:<13} {:<22} {}\n",
                item.id,
                item.status.as_str(),
                if item.sync { "true" } else { "false" },
                item.attempts,
                item.action_name,
                item.component_name,
                item.state,
                item.instance.text()
            ));
            if let Some(err) = &item.error_message {
                out.push_str(&format!("     error: {err}\n"));
            }
        }
        out
    }

    /// Writes `/tailf-ncs:side-effect-queue` operational data into `tree`.
    pub fn write_to_data_tree(&self, tree: &mut DataTree) -> Result<(), ServiceError> {
        if tree
            .schema()
            .node("/tailf-ncs:side-effect-queue/queue-item")
            .is_err()
        {
            return Ok(());
        }
        let base = DataPath::from_steps(vec![Step::simple(
            Some(MODULE_TAILF_NCS),
            "side-effect-queue",
        )]);
        for item in self.items.values() {
            let mut item_steps = base.steps().to_vec();
            item_steps.push(Step::new_value(
                Some(MODULE_TAILF_NCS),
                "queue-item",
                Predicate::Keys(vec![("id".to_owned(), item.id.to_string())]),
            ));
            let item_path = DataPath::from_steps(item_steps);
            let fields: [(&str, String); 9] = [
                ("id", item.id.to_string()),
                ("service-path", item.instance.text().to_owned()),
                ("component-type", item.component_type.clone()),
                ("component-name", item.component_name.clone()),
                ("state", item.state.clone()),
                ("action-node", item.action_node.clone()),
                ("action-name", item.action_name.clone()),
                ("sync", if item.sync { "true" } else { "false" }.to_owned()),
                ("status", item.status.as_str().to_owned()),
            ];
            for (leaf, value) in fields {
                let mut p = item_path.steps().to_vec();
                p.push(Step::simple(Some(MODULE_TAILF_NCS), leaf));
                tree.define_text(&DataPath::from_steps(p), &value)
                    .map_err(|e| ServiceError::Data(Box::new(e)))?;
            }
            let mut attempts_p = item_path.steps().to_vec();
            attempts_p.push(Step::simple(Some(MODULE_TAILF_NCS), "attempts"));
            tree.define_text(
                &DataPath::from_steps(attempts_p),
                &item.attempts.to_string(),
            )
            .map_err(|e| ServiceError::Data(Box::new(e)))?;
            if let Some(err) = &item.error_message {
                let mut err_p = item_path.steps().to_vec();
                err_p.push(Step::simple(Some(MODULE_TAILF_NCS), "error-message"));
                tree.define_text(&DataPath::from_steps(err_p), err)
                    .map_err(|e| ServiceError::Data(Box::new(e)))?;
            }
        }
        Ok(())
    }
}
