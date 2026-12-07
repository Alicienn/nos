//! Per-session private candidate datastores, 3-way rebase with conflict detection, and CLI
//! exclusive candidate tracking for multi-operator interactive sessions (`configure private` and
//! `configure exclusive`).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex, PoisonError};

use nos_data::diff::{ChangeKind, Difference, diff};
use nos_data::merge::{DefaultOperation, Deletion, Edition, apply_edition};
use nos_data::path::{DataPath, Predicate, Step};
use nos_data::tree::{DataTree, NodeView};
use nos_devices::inventory::Inventory;
use nos_north::commands::{Engine, TransactionsEngine};
use nos_north::errors::{ErrorLabel, ErrorType, NorthError};
use nos_north::sensitive::{MASK, is_sensitive};
use nos_north::tls::{
    Datastore, Identity, NorthCommitOptions, NorthPlan, NorthboundCommitResult,
    NorthboundModification, NorthboundTarget, PrivateCandidateConflict, RebaseReport,
};
use nos_services::memory::{DATA_ANNEX_PREFIX, MEMORY_ANNEX_PREFIX, PROPERTIES_ANNEX_PREFIX};
use nos_store::engine::{CommitNumber, DeviceId};
use nos_store::returned::{AnnexRollback, ReturnScope};
use nos_txn::plan::{ModificationTarget, Plan};
use nos_txn::tracked::IdTransaction;
use nos_yang::context::YangContext;
use nos_yang::schema::NodeKind;

use super::{AnnexWrite, LowerAlarms, SERVER_CONFIG_ANNEX_KEY, ServerCore, merge_tree_contents};

/// Maximum number of simultaneous open `configure private` sessions (anti-OOM bound).
pub(super) const MAX_PRIVATE_SESSIONS: usize = 128;

/// Snapshot of a single configuration tree edited inside a private candidate session.
#[derive(Clone)]
pub(super) struct PrivateTreeState {
    pub(super) base_commit: Option<CommitNumber>,
    pub(super) base_tree: DataTree,
    pub(super) working_tree: DataTree,
}

/// Pending NED-ID override in a private session with its observed base value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct PrivateNedState {
    pub(super) base_ned_id: Option<String>,
    pub(super) wanted_ned_id: Option<String>,
}

/// Complete isolated candidate state for one CLI session (`session_id: u32`).
pub(super) struct PrivateCandidateSession {
    pub(super) owner_user: String,
    pub(super) opened_at_commit: Option<CommitNumber>,
    pub(super) devices: BTreeMap<DeviceId, PrivateTreeState>,
    pub(super) server_config: Option<PrivateTreeState>,
    pub(super) services: Option<PrivateTreeState>,
    pub(super) inventory_ned: BTreeMap<DeviceId, PrivateNedState>,
    pub(super) rollback_annexes: Vec<AnnexRollback>,
    pub(super) plan_ids: BTreeSet<IdTransaction>,
}

impl PrivateCandidateSession {
    fn new(owner_user: String, opened_at_commit: Option<CommitNumber>) -> Self {
        Self {
            owner_user,
            opened_at_commit,
            devices: BTreeMap::new(),
            server_config: None,
            services: None,
            inventory_ned: BTreeMap::new(),
            rollback_annexes: Vec::new(),
            plan_ids: BTreeSet::new(),
        }
    }

    fn reset(&mut self, current_commit: Option<CommitNumber>) {
        self.opened_at_commit = current_commit;
        self.devices.clear();
        self.server_config = None;
        self.services = None;
        self.inventory_ned.clear();
        self.rollback_annexes.clear();
        self.plan_ids.clear();
    }
}

/// Prepared transaction snapshot created from a private candidate session.
#[derive(Clone)]
pub(super) struct PrivatePreparedPlan {
    pub(super) session_id: u32,
    pub(super) expected_device_bases: BTreeMap<DeviceId, Option<CommitNumber>>,
    pub(super) expected_server_base: Option<Option<CommitNumber>>,
    pub(super) expected_store_commit: Option<Option<CommitNumber>>,
    pub(super) device_targets: Vec<(DeviceId, DataTree)>,
    pub(super) server_config_bytes: Option<Vec<u8>>,
    pub(super) server_preview_trees: Option<(DataTree, DataTree)>,
    pub(super) ned_updates: Vec<(DeviceId, Option<String>)>,
    pub(super) rollback_writes: Vec<AnnexWrite>,
    pub(super) service_plan_id: Option<IdTransaction>,
    pub(super) plan_text: String,
}

/// Coordinator owning all active private candidate sessions and CLI exclusive tracking.
#[derive(Default)]
pub(super) struct PrivateCandidateManager {
    sessions: Mutex<HashMap<u32, PrivateCandidateSession>>,
    exclusive_cli_sessions: Mutex<BTreeSet<u32>>,
    prepared_plans: Mutex<HashMap<IdTransaction, PrivatePreparedPlan>>,
}

impl PrivateCandidateManager {
    pub(super) fn is_private_session(&self, session: Option<u32>) -> bool {
        let Some(id) = session else {
            return false;
        };
        self.sessions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains_key(&id)
    }

    pub(super) fn open_session(
        &self,
        session_id: u32,
        owner_user: String,
        opened_at_commit: Option<CommitNumber>,
    ) -> Result<Vec<IdTransaction>, NorthError> {
        let mut sessions = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(existing) = sessions.get_mut(&session_id) {
            let old_plans: Vec<IdTransaction> = existing.plan_ids.iter().copied().collect();
            existing.owner_user = owner_user;
            existing.reset(opened_at_commit);
            drop(sessions);
            self.remove_plans(&old_plans);
            return Ok(old_plans);
        }
        if sessions.len() >= MAX_PRIVATE_SESSIONS {
            return Err(NorthError::Protocol {
                error_type: ErrorType::Application,
                label: ErrorLabel::ResourceDenied,
                path: None,
                message: format!(
                    "maximum number of private candidate sessions ({MAX_PRIVATE_SESSIONS}) reached"
                ),
                app_tag: Some("too-many-private-sessions".to_owned()),
                info: Vec::new(),
            });
        }
        sessions.insert(
            session_id,
            PrivateCandidateSession::new(owner_user, opened_at_commit),
        );
        Ok(Vec::new())
    }

    pub(super) fn drop_session(&self, session_id: u32) -> Vec<IdTransaction> {
        let removed = self
            .sessions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&session_id);
        let plan_ids: Vec<IdTransaction> = removed
            .map(|s| s.plan_ids.into_iter().collect())
            .unwrap_or_default();
        self.remove_plans(&plan_ids);
        plan_ids
    }

    pub(super) fn reset_session(
        &self,
        session_id: u32,
        current_commit: Option<CommitNumber>,
    ) -> Vec<IdTransaction> {
        let mut sessions = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
        let plan_ids = match sessions.get_mut(&session_id) {
            Some(session) => {
                let ids: Vec<IdTransaction> = session.plan_ids.iter().copied().collect();
                session.reset(current_commit);
                ids
            }
            None => Vec::new(),
        };
        drop(sessions);
        self.remove_plans(&plan_ids);
        plan_ids
    }

    pub(super) fn invalidate_session_plans(&self, session_id: u32) -> Vec<IdTransaction> {
        let mut sessions = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
        let plan_ids = match sessions.get_mut(&session_id) {
            Some(session) => {
                let ids: Vec<IdTransaction> = session.plan_ids.iter().copied().collect();
                session.plan_ids.clear();
                ids
            }
            None => Vec::new(),
        };
        drop(sessions);
        self.remove_plans(&plan_ids);
        plan_ids
    }

    fn remove_plans(&self, ids: &[IdTransaction]) -> Vec<IdTransaction> {
        if ids.is_empty() {
            return Vec::new();
        }
        let mut plans = self
            .prepared_plans
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut service_ids = Vec::new();
        for id in ids {
            if let Some(prepared) = plans.remove(id)
                && let Some(svc_id) = prepared.service_plan_id
            {
                service_ids.push(svc_id);
            }
        }
        service_ids
    }

    pub(super) fn register_plan(&self, plan_id: IdTransaction, plan: PrivatePreparedPlan) {
        if let Some(session) = self
            .sessions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_mut(&plan.session_id)
        {
            session.plan_ids.insert(plan_id);
        }
        self.prepared_plans
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(plan_id, plan);
    }

    pub(super) fn get_plan(&self, plan_id: &IdTransaction) -> Option<PrivatePreparedPlan> {
        self.prepared_plans
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(plan_id)
            .cloned()
    }

    pub(super) fn set_exclusive_cli(&self, session_id: u32, active: bool) {
        let mut guard = self
            .exclusive_cli_sessions
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if active {
            guard.insert(session_id);
        } else {
            guard.remove(&session_id);
        }
    }

    pub(super) fn take_exclusive_cli(&self, session_id: u32) -> bool {
        self.exclusive_cli_sessions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&session_id)
    }

    pub(super) fn other_exclusive_holder(&self, caller_session: Option<u32>) -> Option<u32> {
        self.exclusive_cli_sessions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .copied()
            .find(|&holder| Some(holder) != caller_session)
    }
}

/// Returns `true` when `prefix` is a step-by-step prefix of `full`.
pub(super) fn steps_prefix(prefix: &[Step], full: &[Step]) -> bool {
    prefix.len() <= full.len() && prefix.iter().zip(full.iter()).all(|(a, b)| a == b)
}

/// Extracts the parent list identity (path up to the list node with `Predicate::NoneValue`)
/// when `path` addresses a list entry or one of its descendants.
fn enclosing_list_identity(path: &DataPath) -> Option<DataPath> {
    let steps = path.steps();
    let list_idx = steps
        .iter()
        .rposition(|s| matches!(s.predicate, Predicate::Keys(_) | Predicate::DataValue(_)))?;
    let mut prefix = steps[..=list_idx].to_vec();
    if let Some(last) = prefix.last_mut() {
        last.predicate = Predicate::NoneValue;
    }
    Some(DataPath::from_steps(prefix))
}

struct AtomicChangePath {
    path: DataPath,
    ordered_list_identity: Option<DataPath>,
}

fn collect_created_atomic_paths(
    view: NodeView<'_>,
    inherited_ordered_list: Option<&DataPath>,
    out: &mut Vec<AtomicChangePath>,
) {
    let own_ordered = if view.schema().ordered_by_user() {
        enclosing_list_identity(&view.path())
    } else {
        None
    };
    let active_ordered = own_ordered.as_ref().or(inherited_ordered_list);

    match view.schema().kind() {
        NodeKind::Leaf | NodeKind::LeavesList | NodeKind::Anydata | NodeKind::Anyxml => {
            out.push(AtomicChangePath {
                path: view.path(),
                ordered_list_identity: active_ordered.cloned(),
            });
        }
        NodeKind::Container { presence } => {
            let children = view.children();
            if children.is_empty() && presence {
                out.push(AtomicChangePath {
                    path: view.path(),
                    ordered_list_identity: active_ordered.cloned(),
                });
            } else {
                for child in children {
                    collect_created_atomic_paths(child, active_ordered, out);
                }
            }
        }
        NodeKind::List => {
            let non_key_children: Vec<_> = view
                .children()
                .into_iter()
                .filter(|child| !child.schema().is_key())
                .collect();
            if non_key_children.is_empty() {
                out.push(AtomicChangePath {
                    path: view.path(),
                    ordered_list_identity: active_ordered.cloned(),
                });
            } else {
                for child in non_key_children {
                    collect_created_atomic_paths(child, active_ordered, out);
                }
            }
        }
        _ => {
            out.push(AtomicChangePath {
                path: view.path(),
                ordered_list_identity: active_ordered.cloned(),
            });
        }
    }
}

/// Decomposes coarse `ChangeKind::Created` subtrees into atomic leaf, presence-container, and
/// key-only list-entry paths so disjoint creations under a newly created parent container do not
/// trigger false conflicts while conflicting descendant leaves (including sensitive ones) report
/// their exact leaf paths.
fn expand_difference_paths(difference: &Difference) -> Vec<AtomicChangePath> {
    let mut out = Vec::new();
    for change in difference.changes() {
        match &change.kind {
            ChangeKind::Created { content, position } => {
                let inherited = if position.is_some() {
                    enclosing_list_identity(&change.path)
                } else {
                    None
                };
                collect_created_atomic_paths(content.view(), inherited.as_ref(), &mut out);
            }
            ChangeKind::Deleted {
                former_position, ..
            } => {
                let ordered = if former_position.is_some() {
                    enclosing_list_identity(&change.path)
                } else {
                    None
                };
                out.push(AtomicChangePath {
                    path: change.path.clone(),
                    ordered_list_identity: ordered,
                });
            }
            ChangeKind::Moved { .. } => {
                out.push(AtomicChangePath {
                    path: change.path.clone(),
                    ordered_list_identity: enclosing_list_identity(&change.path),
                });
            }
            ChangeKind::ModifiedValue { .. } => {
                out.push(AtomicChangePath {
                    path: change.path.clone(),
                    ordered_list_identity: None,
                });
            }
        }
    }
    out
}

fn subtree_equal_at(a: &DataTree, b: &DataTree, path: &DataPath) -> bool {
    a.sub_tree(path) == b.sub_tree(path)
}

fn ordered_list_equal(a: &DataTree, b: &DataTree, list_identity: &DataPath) -> bool {
    let target_steps = list_identity.steps();
    let collect_keys = |tree: &DataTree| -> Vec<Step> {
        tree.browse()
            .filter_map(|(p, _)| {
                let s = p.steps();
                if s.len() == target_steps.len()
                    && s[..s.len() - 1] == target_steps[..target_steps.len() - 1]
                    && s.last().is_some_and(|last| {
                        last.module == target_steps[target_steps.len() - 1].module
                            && last.name == target_steps[target_steps.len() - 1].name
                    })
                {
                    s.last().cloned()
                } else {
                    None
                }
            })
            .collect()
    };
    collect_keys(a) == collect_keys(b)
}

/// Extracts a safe, masked textual representation of `path` inside `tree` (never leaking secrets).
pub(super) fn masked_value_at(
    tree: &DataTree,
    path: &DataPath,
    schema: &YangContext,
) -> Option<String> {
    let view = tree.obtain(path)?;
    if path
        .resolve(schema)
        .is_ok_and(|(_, node)| is_sensitive(&node))
    {
        return Some(MASK.to_owned());
    }
    if let Some(value) = view.value() {
        return Some(value.canonical_form());
    }
    Some("<present>".to_owned())
}

/// Detects path-level and `ordered-by user` list conflicts between `session_diff` (base -> private)
/// and `concurrent_diff` (base -> current running), masking sensitive leaf values with [`MASK`].
pub(super) fn detect_path_overlaps(
    scope: &str,
    base_tree: &DataTree,
    running_tree: &DataTree,
    candidate_tree: &DataTree,
    session_diff: &Difference,
    concurrent_diff: &Difference,
) -> Vec<PrivateCandidateConflict> {
    let schema = candidate_tree.schema();
    let session_items = expand_difference_paths(session_diff);
    let concurrent_items = expand_difference_paths(concurrent_diff);
    let mut seen = BTreeSet::new();
    let mut conflicts = Vec::new();

    for s_item in &session_items {
        let s_steps = s_item.path.steps();
        for c_item in &concurrent_items {
            let c_steps = c_item.path.steps();
            let direct = steps_prefix(s_steps, c_steps) || steps_prefix(c_steps, s_steps);
            if direct {
                let ancestor_path = if s_steps.len() <= c_steps.len() {
                    &s_item.path
                } else {
                    &c_item.path
                };
                if subtree_equal_at(running_tree, candidate_tree, ancestor_path) {
                    continue;
                }
                let report_path = if s_steps.len() >= c_steps.len() {
                    &s_item.path
                } else {
                    &c_item.path
                };
                let path_str = report_path.to_string();
                if seen.insert(path_str.clone()) {
                    conflicts.push(PrivateCandidateConflict {
                        scope: scope.to_owned(),
                        path: path_str,
                        base_value: masked_value_at(base_tree, report_path, schema),
                        running_value: masked_value_at(running_tree, report_path, schema),
                        candidate_value: masked_value_at(candidate_tree, report_path, schema),
                    });
                }
                continue;
            }

            if let (Some(list_a), Some(list_b)) =
                (&s_item.ordered_list_identity, &c_item.ordered_list_identity)
                && list_a == list_b
                && !ordered_list_equal(running_tree, candidate_tree, list_a)
            {
                let path_str = list_a.to_string();
                if seen.insert(path_str.clone()) {
                    conflicts.push(PrivateCandidateConflict {
                        scope: scope.to_owned(),
                        path: path_str,
                        base_value: Some("<ordered-list>".to_owned()),
                        running_value: Some("<reordered>".to_owned()),
                        candidate_value: Some("<reordered>".to_owned()),
                    });
                }
            }
        }
    }

    conflicts
}

/// Performs a 3-way merge of `candidate_tree` (based on `base_tree`) onto `running_tree`.
/// Returns either the merged `DataTree` or the non-empty list of conflicts.
pub(super) fn three_way_merge_tree(
    scope: &str,
    base_tree: &DataTree,
    running_tree: &DataTree,
    candidate_tree: &DataTree,
) -> Result<DataTree, Vec<PrivateCandidateConflict>> {
    let session_diff = match diff(base_tree, candidate_tree) {
        Ok(d) => d,
        Err(_) => {
            return Err(vec![PrivateCandidateConflict {
                scope: scope.to_owned(),
                path: "/".to_owned(),
                base_value: None,
                running_value: None,
                candidate_value: None,
            }]);
        }
    };
    if session_diff.is_empty() {
        return Ok(running_tree.clone());
    }
    let concurrent_diff = match diff(base_tree, running_tree) {
        Ok(d) => d,
        Err(_) => {
            return Err(vec![PrivateCandidateConflict {
                scope: scope.to_owned(),
                path: "/".to_owned(),
                base_value: None,
                running_value: None,
                candidate_value: None,
            }]);
        }
    };
    if concurrent_diff.is_empty() {
        return Ok(candidate_tree.clone());
    }

    let overlaps = detect_path_overlaps(
        scope,
        base_tree,
        running_tree,
        candidate_tree,
        &session_diff,
        &concurrent_diff,
    );
    if !overlaps.is_empty() {
        return Err(overlaps);
    }

    let mut rebased = running_tree.clone();
    let edition = session_diff.in_revision(Deletion::Remove);
    if apply_edition(&mut rebased, &edition, DefaultOperation::Merge).is_err() {
        let fallback_path = session_diff
            .changes()
            .first()
            .map_or_else(|| "/".to_owned(), |c| c.path.to_string());
        return Err(vec![PrivateCandidateConflict {
            scope: scope.to_owned(),
            path: fallback_path,
            base_value: None,
            running_value: None,
            candidate_value: None,
        }]);
    }

    // Detect implicit YANG choice-case clobbering where applying `session_diff` silently deleted
    // a sibling branch created or modified by `concurrent_diff`.
    if let Ok(applied_delta) = diff(running_tree, &rebased) {
        let schema = rebased.schema();
        let session_items = expand_difference_paths(&session_diff);
        let concurrent_items = expand_difference_paths(&concurrent_diff);
        let delta_items = expand_difference_paths(&applied_delta);
        let mut seen_implicit = BTreeSet::new();
        let mut implicit = Vec::new();
        for delta in &delta_items {
            let was_in_session = session_items.iter().any(|s| {
                steps_prefix(s.path.steps(), delta.path.steps())
                    || steps_prefix(delta.path.steps(), s.path.steps())
            });
            if !was_in_session {
                for c_item in &concurrent_items {
                    if (steps_prefix(c_item.path.steps(), delta.path.steps())
                        || steps_prefix(delta.path.steps(), c_item.path.steps()))
                        && !subtree_equal_at(running_tree, &rebased, &c_item.path)
                    {
                        let path_str = c_item.path.to_string();
                        if seen_implicit.insert(path_str.clone()) {
                            implicit.push(PrivateCandidateConflict {
                                scope: scope.to_owned(),
                                path: path_str,
                                base_value: masked_value_at(base_tree, &c_item.path, schema),
                                running_value: masked_value_at(running_tree, &c_item.path, schema),
                                candidate_value: masked_value_at(&rebased, &c_item.path, schema),
                            });
                        }
                    }
                }
            }
        }
        if !implicit.is_empty() {
            return Err(implicit);
        }
    }

    Ok(rebased)
}

pub(super) fn format_conflict_error(conflicts: &[PrivateCandidateConflict]) -> NorthError {
    fn fmt_opt(v: &Option<String>) -> &str {
        v.as_deref().unwrap_or("<absent>")
    }
    let mut lines = Vec::with_capacity(conflicts.len().saturating_add(2));
    lines.push("private candidate conflict with newer running configuration:".to_owned());
    for c in conflicts {
        lines.push(format!(
            "  [{}] {} (base: {}, running: {}, private: {})",
            c.scope,
            c.path,
            fmt_opt(&c.base_value),
            fmt_opt(&c.running_value),
            fmt_opt(&c.candidate_value),
        ));
    }
    lines.push(
        "hint: inspect with 'show configuration | compare running', discard conflicting paths with 'revert <path>', then run 'rebase' or 'commit'".to_owned(),
    );
    NorthError::Protocol {
        error_type: ErrorType::Application,
        label: ErrorLabel::OperationFailed,
        path: conflicts.first().map(|c| c.path.clone()),
        message: lines.join("\n"),
        app_tag: Some("private-candidate-conflict".to_owned()),
        info: Vec::new(),
    }
}

struct RebasedSnapshot {
    store_commit: Option<CommitNumber>,
    rebased_targets: usize,
    devices: BTreeMap<DeviceId, PrivateTreeState>,
    server_config: Option<PrivateTreeState>,
    services: Option<PrivateTreeState>,
    inventory_ned: BTreeMap<DeviceId, PrivateNedState>,
    rollback_annexes: Vec<AnnexRollback>,
}

impl ServerCore {
    pub(super) fn is_private_session(&self, session: Option<u32>) -> bool {
        self.private_candidates.is_private_session(session)
    }

    pub(super) fn is_private_plan(&self, plan_id: &IdTransaction) -> bool {
        self.private_candidates.get_plan(plan_id).is_some()
    }

    pub(super) fn private_plan_device_trees(
        &self,
        plan_id: &IdTransaction,
    ) -> Option<Vec<(DeviceId, DataTree)>> {
        self.private_candidates
            .get_plan(plan_id)
            .map(|p| p.device_targets)
    }

    pub(super) fn private_plan_server_preview(
        &self,
        plan_id: &IdTransaction,
    ) -> Option<(DataTree, DataTree)> {
        self.private_candidates
            .get_plan(plan_id)
            .and_then(|p| p.server_preview_trees)
    }

    pub(super) fn verify_not_exclusively_locked(
        &self,
        identity: &Identity,
    ) -> Result<(), NorthError> {
        if let Some(holder_session) = self
            .private_candidates
            .other_exclusive_holder(identity.session)
        {
            let holder_user = self
                .northbound_locks
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&Datastore::Candidate)
                .filter(|l| l.session == holder_session)
                .map(|l| l.user.clone());
            let detail = match holder_user {
                Some(user) => format!(
                    "configuration is locked exclusively by {user} (session {holder_session})"
                ),
                None => format!("configuration is locked exclusively by session {holder_session}"),
            };
            return Err(NorthError::Protocol {
                error_type: ErrorType::Protocol,
                label: ErrorLabel::LockDenied,
                path: None,
                message: detail,
                app_tag: None,
                info: vec![("session-id".to_owned(), holder_session.to_string())],
            });
        }
        Ok(())
    }

    pub(super) async fn open_private_candidate_internal(
        &self,
        identity: &Identity,
    ) -> Result<(), NorthError> {
        self.keep_cluster_write()?;
        let Some(session_id) = identity.session else {
            return Err(NorthError::Protocol {
                error_type: ErrorType::Protocol,
                label: ErrorLabel::OperationFailed,
                path: None,
                message: "a private candidate requires an active session".to_owned(),
                app_tag: None,
                info: Vec::new(),
            });
        };
        self.verify_not_exclusively_locked(identity)?;
        let root = NorthboundTarget::Server(DataPath::root());
        nos_north::tls::Core::authorize_may_write(self, identity, &root)?;
        let current_commit = self
            .server
            .store
            .last_commit()
            .map_err(|e| NorthError::Storage(Box::new(e)))?;
        let old_service_plans = self.private_candidates.open_session(
            session_id,
            identity.name.clone(),
            current_commit,
        )?;
        self.drop_service_plan_ids(&old_service_plans);
        Ok(())
    }

    pub(super) fn close_private_candidate_internal(&self, identity: &Identity) {
        if let Some(session_id) = identity.session {
            let plan_ids = self.private_candidates.drop_session(session_id);
            self.drop_service_plan_ids(&plan_ids);
        }
    }

    pub(super) fn register_exclusive_cli_internal(&self, identity: &Identity, active: bool) {
        if let Some(session_id) = identity.session {
            self.private_candidates
                .set_exclusive_cli(session_id, active);
        }
    }

    pub(super) async fn cleanup_session_f1(&self, session: u32) -> Result<(), NorthError> {
        let plan_ids = self.private_candidates.drop_session(session);
        self.drop_service_plan_ids(&plan_ids);
        if self.private_candidates.take_exclusive_cli(session) {
            let _cycle = self.candidate_cycle.lock().await;
            self.candidate
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clear();
            *self
                .server_candidate
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = None;
            *self
                .server
                .server_candidate_data
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = None;
            self.rollback_annexes
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clear();
            self.inventory_ned_candidate
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clear();
            self.clear_service_candidate();
            self.invalidate_candidate_plans();
        }
        Ok(())
    }

    fn drop_service_plan_ids(&self, ids: &[IdTransaction]) {
        if ids.is_empty() {
            return;
        }
        let mut svc_plans = self
            .service_plans
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for id in ids {
            svc_plans.remove(id);
        }
    }

    /// Reads the private candidate configuration for `session_id` on `target`.
    pub(super) async fn read_private_candidate_unmasked(
        &self,
        session_id: u32,
        target: &NorthboundTarget,
    ) -> Result<Option<DataTree>, NorthError> {
        match target {
            NorthboundTarget::Device { id, .. } => {
                let existing = self
                    .private_candidates
                    .sessions
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(&session_id)
                    .and_then(|s| s.devices.get(id).map(|st| st.working_tree.clone()));
                if let Some(tree) = existing {
                    return Ok(Some(tree));
                }
                let state = self.load_running_device_state(id).await?;
                Ok(Some(state.working_tree))
            }
            NorthboundTarget::Server(_) => {
                let (dev_map, srv_cfg, svc_cfg, ned_map) = {
                    let guard = self
                        .private_candidates
                        .sessions
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    let Some(sess) = guard.get(&session_id) else {
                        return Ok(None);
                    };
                    (
                        sess.devices
                            .iter()
                            .map(|(k, v)| (k.clone(), v.working_tree.clone()))
                            .collect::<BTreeMap<_, _>>(),
                        sess.server_config.as_ref().map(|v| v.working_tree.clone()),
                        sess.services.as_ref().map(|v| v.working_tree.clone()),
                        sess.inventory_ned
                            .iter()
                            .map(|(k, v)| (k.clone(), v.wanted_ned_id.clone()))
                            .collect::<BTreeMap<_, _>>(),
                    )
                };

                let mut tree = DataTree::new(Arc::clone(&self.schema_server));
                for device in self.server.list_devices().await? {
                    let device_tree = match dev_map.get(&device.id) {
                        Some(t) => t.clone(),
                        None => match self.server.read_config(&device.id, None).await {
                            Ok(Some(t)) => t,
                            Ok(None) | Err(_) => continue,
                        },
                    };
                    for (path, node) in device_tree.browse() {
                        if let Some(value) = node.value()
                            && node.schema().is_config()
                            && path
                                .resolve(&self.schema_server)
                                .is_ok_and(|(_, schema)| schema.is_config())
                        {
                            tree.define_text(&path, &value.canonical_form())
                                .map_err(|e| NorthError::Data(Box::new(e)))?;
                        }
                    }
                }
                let server_tree = match srv_cfg {
                    Some(t) => t,
                    None => self.running_server_config_tree()?,
                };
                merge_tree_contents(&mut tree, &server_tree)
                    .map_err(|e| NorthError::Data(Box::new(e)))?;

                let service_tree = match svc_cfg {
                    Some(t) => t,
                    None => self.running_service_tree()?,
                };
                merge_tree_contents(&mut tree, &service_tree)
                    .map_err(|e| NorthError::Data(Box::new(e)))?;

                if super::devices_projection::asks_for_devices(target) {
                    self.add_devices_container_with_overrides(
                        &mut tree,
                        target,
                        Some(&ned_map),
                        Some(&dev_map),
                        None,
                    )
                    .await?;
                }
                self.add_commit_queue_data(&mut tree).await?;
                Ok(Some(tree))
            }
        }
    }

    /// Reads the full server tree (server configuration, device projections, services) at an
    /// historical commit `target_commit` for `show running-config | compare rollback <n>`.
    pub(super) async fn read_server_tree_at_commit(
        &self,
        target: &NorthboundTarget,
        target_commit: CommitNumber,
    ) -> Result<DataTree, NorthError> {
        let annex_rollbacks = self
            .server
            .store
            .prepare_annex_return(
                target_commit,
                &[SERVER_CONFIG_ANNEX_KEY, DATA_ANNEX_PREFIX],
                &*self.server,
            )
            .map_err(|e| NorthError::Storage(Box::new(e)))?;
        let overrides: BTreeMap<String, Option<Vec<u8>>> = annex_rollbacks
            .into_iter()
            .map(|entry| (entry.key, entry.target))
            .collect();

        let mut tree = DataTree::new(Arc::clone(&self.schema_server));

        // 1. Server configuration annex at `target_commit`.
        let srv_bytes = match overrides.get(SERVER_CONFIG_ANNEX_KEY) {
            Some(opt) => opt.clone(),
            None => self
                .server
                .store
                .read_annex(SERVER_CONFIG_ANNEX_KEY)
                .map_err(|e| NorthError::Storage(Box::new(e)))?,
        };
        if let Some(bytes) = srv_bytes {
            let decoded = self.decode_server_xml_fragment(&bytes)?;
            merge_tree_contents(&mut tree, &decoded).map_err(|e| NorthError::Data(Box::new(e)))?;
        }

        // 2. Device configurations at `target_commit`.
        for device in self.server.list_devices().await? {
            let configuration = match self
                .server
                .read_config(&device.id, Some(target_commit))
                .await
            {
                Ok(Some(cfg)) => cfg,
                Ok(None) | Err(_) => continue,
            };
            for (path, node) in configuration.browse() {
                let Some(value) = node.value() else {
                    continue;
                };
                if node.schema().is_config()
                    && path
                        .resolve(&self.schema_server)
                        .is_ok_and(|(_, n)| n.is_config())
                {
                    tree.define_text(&path, &value.canonical_form())
                        .map_err(|e| NorthError::Data(Box::new(e)))?;
                }
            }
        }

        // 3. Service data annexes at `target_commit`.
        let mut service_keys: BTreeSet<String> = self
            .server
            .store
            .annex_keys(DATA_ANNEX_PREFIX)
            .map_err(|e| NorthError::Storage(Box::new(e)))?
            .into_iter()
            .collect();
        for key in overrides.keys() {
            if key.starts_with(DATA_ANNEX_PREFIX) {
                service_keys.insert(key.clone());
            }
        }
        for key in service_keys {
            let Some(path_text) = key.strip_prefix(DATA_ANNEX_PREFIX) else {
                continue;
            };
            let known = DataPath::parse(path_text)
                .ok()
                .and_then(|p| self.root_service_point(&p))
                .is_some();
            if !known {
                continue;
            }
            let raw_bytes = match overrides.get(&key) {
                Some(opt) => opt.clone(),
                None => self
                    .server
                    .store
                    .read_annex(&key)
                    .map_err(|e| NorthError::Storage(Box::new(e)))?,
            };
            if let Some(bytes) = raw_bytes
                && let Ok(decoded) = self.decode_server_xml_fragment(&bytes)
            {
                merge_tree_contents(&mut tree, &decoded)
                    .map_err(|e| NorthError::Data(Box::new(e)))?;
            }
        }

        // 4. Optional `/devices/device` projection at `target_commit`.
        if super::devices_projection::asks_for_devices(target) {
            self.add_devices_container_with_overrides(
                &mut tree,
                target,
                None,
                None,
                Some(target_commit),
            )
            .await?;
        }

        let _ = LowerAlarms;
        Ok(tree)
    }

    fn decode_server_xml_fragment(&self, bytes: &[u8]) -> Result<DataTree, NorthError> {
        let text = std::str::from_utf8(bytes).map_err(|e| NorthError::Usage {
            message: format!("invalid stored XML configuration: {e}"),
        })?;
        let envelope =
            format!("<data xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\">{text}</data>");
        nos_data::codec_xml::decoder_xml(
            &self.schema_server,
            envelope.as_bytes(),
            &nos_data::codec_xml::DecodingOptions::default(),
        )
        .map_err(|e| NorthError::Data(Box::new(e)))
    }

    async fn add_devices_container_with_overrides(
        &self,
        tree: &mut DataTree,
        target: &NorthboundTarget,
        ned_overrides: Option<&BTreeMap<DeviceId, Option<String>>>,
        device_overrides: Option<&BTreeMap<DeviceId, DataTree>>,
        at_commit: Option<CommitNumber>,
    ) -> Result<(), NorthError> {
        if self
            .schema_server
            .node("/tailf-ncs:devices/device")
            .is_err()
        {
            return Ok(());
        }
        let mut lines = Vec::new();
        let mut ned_ids = BTreeMap::<String, String>::new();
        for device in self.server.list_devices().await? {
            let ned_id = Inventory::on(&self.server.store)
                .ned_id(&device.id)
                .map_err(|error| NorthError::Device(Box::new(error)))?;
            if let Some(ned_id) = ned_id {
                ned_ids.insert(device.id.as_str().to_owned(), ned_id);
            }
            lines.push(nos_compat::ncs_models::InventoryLine {
                name: device.id.as_str().to_owned(),
                address: device.host,
                port: device.port,
                profile: device.profile,
            });
        }
        if let Some(pending) = ned_overrides {
            for (dev_id, ned_id) in pending {
                match ned_id {
                    Some(v) => {
                        ned_ids.insert(dev_id.as_str().to_owned(), v.clone());
                    }
                    None => {
                        ned_ids.remove(dev_id.as_str());
                    }
                }
            }
        }
        let Ok(projected) = nos_compat::ncs_models::project_inventory_with_ned_ids(
            &self.schema_server,
            &lines,
            &ned_ids,
        ) else {
            return Ok(());
        };
        for root in projected.roots() {
            let path = root.path();
            if let Some(sub_tree) = projected.sub_tree(&path) {
                tree.graft(&path, sub_tree)
                    .map_err(|e| NorthError::Data(Box::new(e)))?;
            }
        }
        for line in &lines {
            let base = format!("/tailf-ncs:devices/device[name='{}']", line.name);
            if self
                .schema_server
                .node("/tailf-ncs:devices/device/authgroup")
                .is_ok()
                && let Ok(path) = DataPath::parse(&format!("{base}/authgroup"))
            {
                let _ = tree.define_text(&path, "default");
            }
            let Ok(id) = DeviceId::new(&line.name) else {
                continue;
            };
            let cfg_opt = if let Some(dev_tree) = device_overrides.and_then(|m| m.get(&id)).cloned()
            {
                Some(dev_tree)
            } else {
                self.server.read_config(&id, at_commit).await.ok().flatten()
            };
            if let Some(configuration) = cfg_opt {
                for (path, node) in configuration.browse() {
                    let Some(value) = node.value() else {
                        continue;
                    };
                    let text = format!("{base}/config{path}");
                    if let Ok(dest) = DataPath::parse(&text)
                        && self.schema_server.node(&dest.to_string()).is_ok()
                    {
                        tree.define_text(&dest, &value.canonical_form())
                            .map_err(|e| NorthError::Data(Box::new(e)))?;
                    }
                }
            }
        }
        let _ = target;
        Ok(())
    }

    async fn load_running_device_state(
        &self,
        id: &DeviceId,
    ) -> Result<PrivateTreeState, NorthError> {
        let schema = self.server.models(id).await?;
        let config = self
            .server
            .store
            .read_config(id, &schema)
            .map_err(|e| NorthError::Storage(Box::new(e)))?;
        let base_commit = config.as_ref().map(|c| c.version);
        let base_tree = config
            .map(|c| c.tree)
            .unwrap_or_else(|| DataTree::new(schema));
        Ok(PrivateTreeState {
            base_commit,
            working_tree: base_tree.clone(),
            base_tree,
        })
    }

    pub(super) async fn modify_private_candidate(
        &self,
        identity: &Identity,
        mut modifications: Vec<NorthboundModification>,
    ) -> Result<(), NorthError> {
        self.keep_cluster_write()?;
        let _cycle = self.candidate_cycle.lock().await;
        self.verify_not_exclusively_locked(identity)?;
        let Some(session_id) = identity.session else {
            return Ok(());
        };
        if modifications.is_empty() {
            return Ok(());
        }
        self.authorize_modifications(identity, Datastore::Candidate, &modifications)
            .await?;

        let mut ned_edits = Vec::new();
        let mut service_editions = Vec::new();
        let mut server_editions = Vec::new();
        let has_ncs_services = self.schema_server.node("/tailf-ncs:services").is_ok();

        for modification in &mut modifications {
            if modification.device.is_some() {
                continue;
            }
            let ModificationTarget::Edition(edition) = &modification.target else {
                continue;
            };
            let (ned_updates, remaining_after_ned) = self.split_inventory_ned_edition(edition)?;
            let mut handled_ned = false;
            if !ned_updates.is_empty() {
                ned_edits.extend(ned_updates);
                handled_ned = true;
            }
            let Some(edition_ref) = remaining_after_ned.as_ref() else {
                if handled_ned {
                    modification.target = ModificationTarget::Edition(Edition {
                        schema: Arc::clone(&edition.schema),
                        roots: Vec::new(),
                    });
                }
                continue;
            };
            let (service, other) = self.split_service_edition(edition_ref);
            if service.is_none() && other.is_some() && !has_ncs_services {
                continue;
            }
            let handled = handled_ned || service.is_some() || other.is_some();
            if let Some(svc) = service {
                service_editions.push(svc);
            }
            if let Some(srv) = other {
                server_editions.push(srv);
            }
            if handled {
                modification.target = ModificationTarget::Edition(Edition {
                    schema: Arc::clone(&edition.schema),
                    roots: Vec::new(),
                });
            }
        }

        modifications.retain(|m| {
            !(m.device.is_none()
                && matches!(&m.target, ModificationTarget::Edition(e) if e.roots.is_empty()))
        });

        // Apply NED-ID overrides lazily.
        for (dev_id, wanted_ned_id) in ned_edits {
            let current_ned = Inventory::on(&self.server.store)
                .ned_id(&dev_id)
                .map_err(|e| NorthError::Device(Box::new(e)))?;
            let mut sessions = self
                .private_candidates
                .sessions
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(sess) = sessions.get_mut(&session_id) {
                sess.inventory_ned
                    .entry(dev_id)
                    .and_modify(|st| st.wanted_ned_id = wanted_ned_id.clone())
                    .or_insert(PrivateNedState {
                        base_ned_id: current_ned,
                        wanted_ned_id,
                    });
            }
        }

        // Apply service candidate edits lazily.
        if !service_editions.is_empty() {
            let mut state = {
                let sessions = self
                    .private_candidates
                    .sessions
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                sessions.get(&session_id).and_then(|s| s.services.clone())
            };
            if state.is_none() {
                let base_commit = self
                    .server
                    .store
                    .last_commit()
                    .map_err(|e| NorthError::Storage(Box::new(e)))?;
                let base_tree = self.running_service_tree()?;
                state = Some(PrivateTreeState {
                    base_commit,
                    working_tree: base_tree.clone(),
                    base_tree,
                });
            }
            if let Some(mut st) = state {
                for ed in service_editions {
                    apply_edition(&mut st.working_tree, &ed, DefaultOperation::Merge)
                        .map_err(|e| NorthError::Data(Box::new(e)))?;
                }
                if let Some(sess) = self
                    .private_candidates
                    .sessions
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get_mut(&session_id)
                {
                    sess.services = Some(st);
                }
            }
        }

        // Apply server configuration edits lazily.
        if !server_editions.is_empty() {
            let mut state = {
                let sessions = self
                    .private_candidates
                    .sessions
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                sessions
                    .get(&session_id)
                    .and_then(|s| s.server_config.clone())
            };
            if state.is_none() {
                let base_commit = self
                    .server
                    .store
                    .commit_number_annex(SERVER_CONFIG_ANNEX_KEY)
                    .map_err(|e| NorthError::Storage(Box::new(e)))?;
                let base_tree = self.running_server_config_tree()?;
                state = Some(PrivateTreeState {
                    base_commit,
                    working_tree: base_tree.clone(),
                    base_tree,
                });
            }
            if let Some(mut st) = state {
                for ed in server_editions {
                    let converted =
                        if ed.fingerprint_schema() == st.working_tree.fingerprint_schema() {
                            ed
                        } else {
                            Edition {
                                schema: Arc::clone(st.working_tree.schema()),
                                roots: ed.roots,
                            }
                        };
                    apply_edition(&mut st.working_tree, &converted, DefaultOperation::Merge)
                        .map_err(|e| NorthError::Data(Box::new(e)))?;
                }
                if let Some(sess) = self
                    .private_candidates
                    .sessions
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get_mut(&session_id)
                {
                    sess.server_config = Some(st);
                }
            }
        }

        // Apply device edits lazily.
        for modification in modifications {
            let id = match modification.device {
                Some(id) => id,
                None => {
                    let existing_min = self
                        .private_candidates
                        .sessions
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .get(&session_id)
                        .and_then(|s| s.devices.keys().next().cloned());
                    match existing_min {
                        Some(id) => id,
                        None => self
                            .server
                            .list_devices()
                            .await?
                            .into_iter()
                            .map(|d| d.id)
                            .min_by(|a, b| a.as_str().cmp(b.as_str()))
                            .ok_or_else(|| {
                                super::unconnected_operation_error("candidate without device")
                            })?,
                    }
                }
            };
            let existing = self
                .private_candidates
                .sessions
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&session_id)
                .and_then(|s| s.devices.get(&id).cloned());
            let mut state = match existing {
                Some(st) => st,
                None => self.load_running_device_state(&id).await?,
            };
            match modification.target {
                ModificationTarget::Wanted(tree) => {
                    if tree.fingerprint_schema() == state.working_tree.fingerprint_schema() {
                        state.working_tree = tree;
                    } else {
                        let mut converted = DataTree::new(Arc::clone(state.working_tree.schema()));
                        for (path, node) in tree.browse() {
                            if let Some(value) = node.value()
                                && converted
                                    .schema()
                                    .node(&path.to_string())
                                    .is_ok_and(|s| s.is_config())
                            {
                                converted
                                    .define_text(&path, &value.canonical_form())
                                    .map_err(|e| NorthError::Data(Box::new(e)))?;
                            }
                        }
                        state.working_tree = converted;
                    }
                }
                ModificationTarget::Edition(edition) => {
                    let converted = if edition.fingerprint_schema()
                        == state.working_tree.fingerprint_schema()
                    {
                        edition
                    } else {
                        Edition {
                            schema: Arc::clone(state.working_tree.schema()),
                            roots: edition.roots,
                        }
                    };
                    apply_edition(&mut state.working_tree, &converted, DefaultOperation::Merge)
                        .map_err(|e| NorthError::Data(Box::new(e)))?;
                }
            }
            if let Some(sess) = self
                .private_candidates
                .sessions
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get_mut(&session_id)
            {
                sess.devices.insert(id, state);
            }
        }

        let old_plans = self.private_candidates.invalidate_session_plans(session_id);
        self.drop_service_plan_ids(&old_plans);
        Ok(())
    }

    pub(super) async fn validate_private_candidate(
        &self,
        identity: &Identity,
    ) -> Result<(), NorthError> {
        let Some(session_id) = identity.session else {
            return Ok(());
        };
        let (devices, srv_cfg, svc_cfg) = {
            let guard = self
                .private_candidates
                .sessions
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let Some(sess) = guard.get(&session_id) else {
                return Ok(());
            };
            (
                sess.devices
                    .iter()
                    .map(|(id, st)| (id.clone(), st.working_tree.clone()))
                    .collect::<Vec<_>>(),
                sess.server_config
                    .as_ref()
                    .map(|st| st.working_tree.clone()),
                sess.services.as_ref().map(|st| st.working_tree.clone()),
            )
        };

        for (device, tree) in &devices {
            nos_data::validation::validate(
                tree,
                &nos_data::validation::OptionsValidation::default(),
            )
            .map_err(|report| NorthError::Protocol {
                error_type: ErrorType::Application,
                label: ErrorLabel::OperationFailed,
                path: report.errors.first().map(|e| e.path.to_string()),
                message: super::validation_report_message(
                    &format!("device {device} validation refused"),
                    &report,
                ),
                app_tag: None,
                info: Vec::new(),
            })?;
        }

        let server_bytes = if let Some(srv_tree) = &srv_cfg {
            Some(
                self.validate_server_config_tree(srv_tree, svc_cfg.as_ref())
                    .await?,
            )
        } else {
            None
        };

        if let Some(wanted_services) = &svc_cfg {
            let pairs = self.requests_towards(wanted_services)?;
            let (requests, _undo): (Vec<_>, Vec<_>) = pairs.into_iter().unzip();
            self.server
                .preview_mixed_commit(
                    &requests,
                    server_bytes.as_deref(),
                    Some(&self.schema_server),
                    &devices,
                )
                .await?;
        }
        Ok(())
    }

    pub(super) async fn reset_private_candidate(
        &self,
        identity: &Identity,
    ) -> Result<(), NorthError> {
        let _cycle = self.candidate_cycle.lock().await;
        if let Some(session_id) = identity.session {
            let current_commit = self
                .server
                .store
                .last_commit()
                .map_err(|e| NorthError::Storage(Box::new(e)))?;
            let old_plans = self
                .private_candidates
                .reset_session(session_id, current_commit);
            self.drop_service_plan_ids(&old_plans);
        }
        Ok(())
    }

    pub(super) async fn rollback_private_candidate(
        &self,
        identity: &Identity,
        target: CommitNumber,
    ) -> Result<(), NorthError> {
        self.keep_cluster_write()?;
        let _cycle = self.candidate_cycle.lock().await;
        self.verify_not_exclusively_locked(identity)?;
        let Some(session_id) = identity.session else {
            return Ok(());
        };
        let prepared = self
            .server
            .store
            .prepare_return(target, &ReturnScope::All, &*self.server)
            .map_err(|e| NorthError::Storage(Box::new(e)))?;
        let annexes = self
            .server
            .store
            .prepare_annex_return(
                target,
                &[
                    MEMORY_ANNEX_PREFIX,
                    DATA_ANNEX_PREFIX,
                    PROPERTIES_ANNEX_PREFIX,
                    SERVER_CONFIG_ANNEX_KEY,
                ],
                &*self.server,
            )
            .map_err(|e| NorthError::Storage(Box::new(e)))?;
        self.authorize_rollback(identity, &prepared, !annexes.is_empty())
            .await?;

        let mut device_states = BTreeMap::new();
        for rollback in prepared.devices {
            let running = self.load_running_device_state(&rollback.device).await?;
            device_states.insert(
                rollback.device,
                PrivateTreeState {
                    base_commit: Some(rollback.current_version),
                    base_tree: running.base_tree,
                    working_tree: rollback.target,
                },
            );
        }

        let srv_state =
            if let Some(srv_annex) = annexes.iter().find(|a| a.key == SERVER_CONFIG_ANNEX_KEY) {
                let base_commit = self
                    .server
                    .store
                    .commit_number_annex(SERVER_CONFIG_ANNEX_KEY)
                    .map_err(|e| NorthError::Storage(Box::new(e)))?;
                let base_tree = self.running_server_config_tree()?;
                let working_tree = match &srv_annex.target {
                    Some(bytes) => self.decode_server_xml_fragment(bytes)?,
                    None => DataTree::new(Arc::clone(&self.schema_server)),
                };
                Some(PrivateTreeState {
                    base_commit,
                    base_tree,
                    working_tree,
                })
            } else {
                None
            };

        {
            let mut sessions = self
                .private_candidates
                .sessions
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(sess) = sessions.get_mut(&session_id) {
                sess.devices = device_states;
                sess.server_config = srv_state;
                sess.rollback_annexes = annexes;
            }
        }
        let old_plans = self.private_candidates.invalidate_session_plans(session_id);
        self.drop_service_plan_ids(&old_plans);
        Ok(())
    }

    async fn compute_rebased_snapshot(
        &self,
        session_id: u32,
    ) -> Result<
        Result<RebasedSnapshot, (Option<CommitNumber>, Vec<PrivateCandidateConflict>)>,
        NorthError,
    > {
        let (devices, srv_cfg, svc_cfg, ned_map, rollback_annexes) = {
            let guard = self
                .private_candidates
                .sessions
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let Some(sess) = guard.get(&session_id) else {
                return Err(NorthError::Usage {
                    message: "private candidate is not active for this session".to_owned(),
                });
            };
            (
                sess.devices.clone(),
                sess.server_config.clone(),
                sess.services.clone(),
                sess.inventory_ned.clone(),
                sess.rollback_annexes.clone(),
            )
        };

        let store_commit = self
            .server
            .store
            .last_commit()
            .map_err(|e| NorthError::Storage(Box::new(e)))?;
        let mut conflicts = Vec::new();
        let mut rebased_targets = 0usize;

        // 1. Rebase device trees.
        let mut rebased_devices = BTreeMap::new();
        for (id, st) in devices {
            let current = self.load_running_device_state(&id).await?;
            if current.base_commit == st.base_commit {
                rebased_devices.insert(id, st);
            } else {
                let scope = format!("device {id}");
                match three_way_merge_tree(
                    &scope,
                    &st.base_tree,
                    &current.base_tree,
                    &st.working_tree,
                ) {
                    Ok(merged) => {
                        rebased_targets = rebased_targets.saturating_add(1);
                        rebased_devices.insert(
                            id,
                            PrivateTreeState {
                                base_commit: current.base_commit,
                                base_tree: current.base_tree,
                                working_tree: merged,
                            },
                        );
                    }
                    Err(c) => conflicts.extend(c),
                }
            }
        }

        // 2. Rebase server configuration tree.
        let rebased_server = if let Some(st) = srv_cfg {
            let current_commit = self
                .server
                .store
                .commit_number_annex(SERVER_CONFIG_ANNEX_KEY)
                .map_err(|e| NorthError::Storage(Box::new(e)))?;
            if current_commit == st.base_commit {
                Some(st)
            } else {
                let current_tree = self.running_server_config_tree()?;
                match three_way_merge_tree("server", &st.base_tree, &current_tree, &st.working_tree)
                {
                    Ok(merged) => {
                        rebased_targets = rebased_targets.saturating_add(1);
                        Some(PrivateTreeState {
                            base_commit: current_commit,
                            base_tree: current_tree,
                            working_tree: merged,
                        })
                    }
                    Err(c) => {
                        conflicts.extend(c);
                        None
                    }
                }
            }
        } else {
            None
        };

        // 3. Rebase service configuration tree.
        let rebased_services = if let Some(st) = svc_cfg {
            if store_commit == st.base_commit {
                Some(st)
            } else {
                let current_tree = self.running_service_tree()?;
                match three_way_merge_tree(
                    "services",
                    &st.base_tree,
                    &current_tree,
                    &st.working_tree,
                ) {
                    Ok(merged) => {
                        rebased_targets = rebased_targets.saturating_add(1);
                        Some(PrivateTreeState {
                            base_commit: store_commit,
                            base_tree: current_tree,
                            working_tree: merged,
                        })
                    }
                    Err(c) => {
                        conflicts.extend(c);
                        None
                    }
                }
            }
        } else {
            None
        };

        // 4. Rebase inventory NED-ID updates.
        let mut rebased_ned = BTreeMap::new();
        for (id, st) in ned_map {
            let current_ned = Inventory::on(&self.server.store)
                .ned_id(&id)
                .map_err(|e| NorthError::Device(Box::new(e)))?;
            if current_ned != st.base_ned_id && current_ned != st.wanted_ned_id {
                conflicts.push(PrivateCandidateConflict {
                    scope: "inventory".to_owned(),
                    path: format!(
                        "/tailf-ncs:devices/device[name='{id}']/device-type/netconf/ned-id"
                    ),
                    base_value: st.base_ned_id,
                    running_value: current_ned,
                    candidate_value: st.wanted_ned_id,
                });
            } else {
                if current_ned != st.base_ned_id {
                    rebased_targets = rebased_targets.saturating_add(1);
                }
                rebased_ned.insert(
                    id,
                    PrivateNedState {
                        base_ned_id: current_ned,
                        wanted_ned_id: st.wanted_ned_id,
                    },
                );
            }
        }

        // 5. Verify rollback annexes were not concurrently overwritten.
        for annex in &rollback_annexes {
            let current = self
                .server
                .store
                .read_annex(&annex.key)
                .map_err(|e| NorthError::Storage(Box::new(e)))?;
            if current != annex.current && current != annex.target {
                conflicts.push(PrivateCandidateConflict {
                    scope: "rollback".to_owned(),
                    path: format!("/annex/{}", annex.key),
                    base_value: Some("<snapshot>".to_owned()),
                    running_value: Some("<modified>".to_owned()),
                    candidate_value: Some("<rollback>".to_owned()),
                });
            }
        }

        if !conflicts.is_empty() {
            return Ok(Err((store_commit, conflicts)));
        }

        // 6. Semantic YANG validation across rebased trees (`must`, `when`, `unique`, `leafref`).
        for (id, st) in &rebased_devices {
            nos_data::validation::validate_complete(
                &st.working_tree,
                &nos_data::validation::OptionsValidationComplete::default(),
            )
            .map_err(|report| NorthError::Protocol {
                error_type: ErrorType::Application,
                label: ErrorLabel::OperationFailed,
                path: report.errors.first().map(|e| e.path.to_string()),
                message: super::validation_report_message(
                    &format!("device {id} validation refused after rebase"),
                    &report,
                ),
                app_tag: None,
                info: Vec::new(),
            })?;
        }

        if let Some(srv) = &rebased_server {
            let _ = self
                .validate_server_config_tree(
                    &srv.working_tree,
                    rebased_services.as_ref().map(|s| &s.working_tree),
                )
                .await?;
        }

        Ok(Ok(RebasedSnapshot {
            store_commit,
            rebased_targets,
            devices: rebased_devices,
            server_config: rebased_server,
            services: rebased_services,
            inventory_ned: rebased_ned,
            rollback_annexes,
        }))
    }

    pub(super) async fn rebase_private_candidate_internal(
        &self,
        identity: &Identity,
    ) -> Result<RebaseReport, NorthError> {
        self.keep_cluster_write()?;
        let _cycle = self.candidate_cycle.lock().await;
        self.verify_not_exclusively_locked(identity)?;
        let Some(session_id) = identity.session else {
            return Err(NorthError::Usage {
                message: "a private candidate rebase requires an active session".to_owned(),
            });
        };
        match self.compute_rebased_snapshot(session_id).await? {
            Ok(snapshot) => {
                {
                    let mut sessions = self
                        .private_candidates
                        .sessions
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    if let Some(sess) = sessions.get_mut(&session_id) {
                        sess.opened_at_commit = snapshot.store_commit;
                        sess.devices = snapshot.devices;
                        sess.server_config = snapshot.server_config;
                        sess.services = snapshot.services;
                        sess.inventory_ned = snapshot.inventory_ned;
                    }
                }
                let old_plans = self.private_candidates.invalidate_session_plans(session_id);
                self.drop_service_plan_ids(&old_plans);
                Ok(RebaseReport {
                    new_base: snapshot.store_commit,
                    rebased_targets: snapshot.rebased_targets,
                    conflicts: Vec::new(),
                })
            }
            Err((store_commit, conflicts)) => Ok(RebaseReport {
                new_base: store_commit,
                rebased_targets: 0,
                conflicts,
            }),
        }
    }

    async fn authorize_private_snapshot(
        &self,
        identity: &Identity,
        snapshot: &RebasedSnapshot,
    ) -> Result<(), NorthError> {
        let Some(nacm) = &self.nacm_equipements else {
            return Ok(());
        };
        if !nacm.is_active() || nacm.is_admin_user(identity) {
            return Ok(());
        }
        for (id, st) in &snapshot.devices {
            let _ =
                self.authorize_diff_changes(identity, Some(id), &st.base_tree, &st.working_tree)?;
        }
        if let Some(srv) = &snapshot.server_config {
            let _ =
                self.authorize_diff_changes(identity, None, &srv.base_tree, &srv.working_tree)?;
        }
        if let Some(svc) = &snapshot.services {
            let _ =
                self.authorize_diff_changes(identity, None, &svc.base_tree, &svc.working_tree)?;
        }
        if !snapshot.rollback_annexes.is_empty() || !snapshot.inventory_ned.is_empty() {
            nos_north::tls::Core::authorize(
                self,
                identity,
                nos_north::tls::AccessAction::Write,
                &NorthboundTarget::Server(DataPath::root()),
            )?;
        }
        Ok(())
    }

    pub(super) async fn prepare_private_candidate_plan(
        &self,
        identity: &Identity,
    ) -> Result<NorthPlan, NorthError> {
        self.keep_cluster_write()?;
        let _cycle = self.candidate_cycle.lock().await;
        self.verify_not_exclusively_locked(identity)?;
        let Some(session_id) = identity.session else {
            return Err(NorthError::Usage {
                message: "missing session for private candidate".to_owned(),
            });
        };

        let snapshot = match self.compute_rebased_snapshot(session_id).await? {
            Ok(s) => s,
            Err((_, conflicts)) => return Err(format_conflict_error(&conflicts)),
        };
        self.authorize_private_snapshot(identity, &snapshot).await?;

        let expected_device_bases: BTreeMap<DeviceId, Option<CommitNumber>> = snapshot
            .devices
            .iter()
            .map(|(id, st)| (id.clone(), st.base_commit))
            .collect();
        let expected_server_base = snapshot.server_config.as_ref().map(|st| st.base_commit);

        let mut server_preview_trees = None;
        let server_config_bytes = if let Some(srv) = &snapshot.server_config {
            let changed = diff(&srv.base_tree, &srv.working_tree)
                .map(|d| !d.is_empty())
                .unwrap_or(false);
            if changed {
                server_preview_trees = Some((srv.base_tree.clone(), srv.working_tree.clone()));
                Some(
                    self.validate_server_config_tree(
                        &srv.working_tree,
                        snapshot.services.as_ref().map(|s| &s.working_tree),
                    )
                    .await?,
                )
            } else {
                None
            }
        } else {
            snapshot
                .rollback_annexes
                .iter()
                .find(|a| a.key == SERVER_CONFIG_ANNEX_KEY)
                .map(|a| a.target.clone().unwrap_or_default())
        };

        let rollback_writes: Vec<AnnexWrite> = snapshot
            .rollback_annexes
            .iter()
            .filter(|a| a.key != SERVER_CONFIG_ANNEX_KEY)
            .map(|a| (a.key.clone(), a.target.clone()))
            .collect();

        let device_targets: Vec<(DeviceId, DataTree)> = snapshot
            .devices
            .iter()
            .map(|(id, st)| (id.clone(), st.working_tree.clone()))
            .collect();

        let ned_updates: Vec<(DeviceId, Option<String>)> = snapshot
            .inventory_ned
            .iter()
            .filter(|(_, st)| st.base_ned_id != st.wanted_ned_id)
            .map(|(id, st)| (id.clone(), st.wanted_ned_id.clone()))
            .collect();

        // Persist clean rebased bases into the private session so subsequent reads reflect them.
        {
            let mut sessions = self
                .private_candidates
                .sessions
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(sess) = sessions.get_mut(&session_id) {
                sess.opened_at_commit = snapshot.store_commit;
                sess.devices = snapshot.devices.clone();
                sess.server_config = snapshot.server_config.clone();
                sess.services = snapshot.services.clone();
                sess.inventory_ned = snapshot.inventory_ned.clone();
            }
        }

        // Branch 1: Service changes (optionally mixed with server config and device edits).
        if let Some(svc) = &snapshot.services {
            let requests = self.requests_towards(&svc.working_tree)?;
            if !requests.is_empty() {
                let north_plan = self
                    .register_mixed_service_plan(
                        requests,
                        false,
                        server_config_bytes.clone(),
                        device_targets.clone(),
                    )
                    .await?;
                let plan_text = self
                    .service_commit(&north_plan.plan.id)
                    .map(|c| c.text)
                    .unwrap_or_default();
                self.private_candidates.register_plan(
                    north_plan.plan.id,
                    PrivatePreparedPlan {
                        session_id,
                        expected_device_bases,
                        expected_server_base,
                        expected_store_commit: Some(snapshot.store_commit),
                        device_targets,
                        server_config_bytes,
                        server_preview_trees,
                        ned_updates,
                        rollback_writes,
                        service_plan_id: Some(north_plan.plan.id),
                        plan_text,
                    },
                );
                return Ok(north_plan);
            }
        }

        // Branch 2: Direct device edits (optionally combined with server config / rollback annexes).
        let mut computed_plans = Vec::new();
        let mut non_empty_targets = Vec::new();
        for (id, tree) in &device_targets {
            let p = self
                .server
                .compute_plan(id, ModificationTarget::Wanted(tree.clone()))
                .await?;
            if !p.is_empty() {
                non_empty_targets.push((id.clone(), tree.clone()));
            }
            computed_plans.push(p);
        }

        if let Some(first_plan) = computed_plans
            .iter()
            .find(|p| !p.is_empty())
            .or_else(|| computed_plans.first())
            .cloned()
            && (!non_empty_targets.is_empty() || !rollback_writes.is_empty())
        {
            let id_plan = first_plan.id;
            let fingerprint = first_plan.fingerprint;
            let empty = computed_plans.iter().all(Plan::is_empty)
                && server_config_bytes.is_none()
                && rollback_writes.is_empty()
                && ned_updates.is_empty();
            let mut plan_text = computed_plans
                .iter()
                .filter(|p| !p.is_empty())
                .map(nos_north::sensitive::display_plan)
                .collect::<Vec<_>>()
                .join("\n");
            if server_config_bytes.is_some() {
                plan_text.push_str("server configuration will change\n");
            }
            let devices_touched: Vec<DeviceId> =
                device_targets.iter().map(|(id, _)| id.clone()).collect();
            self.private_candidates.register_plan(
                id_plan,
                PrivatePreparedPlan {
                    session_id,
                    expected_device_bases,
                    expected_server_base,
                    expected_store_commit: None,
                    device_targets,
                    server_config_bytes,
                    server_preview_trees,
                    ned_updates,
                    rollback_writes,
                    service_plan_id: None,
                    plan_text,
                },
            );
            return Ok(NorthPlan {
                plan: first_plan,
                fingerprint,
                devices: devices_touched,
                empty,
            });
        }

        // Branch 3: Inventory NED-ID only.
        if !ned_updates.is_empty() && server_config_bytes.is_none() {
            let plan = self.server_only_north_plan()?;
            let plan_text = ned_updates
                .iter()
                .map(|(device, ned_id)| match ned_id {
                    Some(v) => format!("device {device}: ned-id -> {v}\n"),
                    None => format!("device {device}: ned-id cleared\n"),
                })
                .collect::<String>();
            self.private_candidates.register_plan(
                plan.plan.id,
                PrivatePreparedPlan {
                    session_id,
                    expected_device_bases,
                    expected_server_base,
                    expected_store_commit: None,
                    device_targets: Vec::new(),
                    server_config_bytes: None,
                    server_preview_trees: None,
                    ned_updates,
                    rollback_writes,
                    service_plan_id: None,
                    plan_text,
                },
            );
            return Ok(plan);
        }

        // Branch 4: Server configuration only.
        if let Some(bytes) = server_config_bytes {
            let plan = self.server_only_north_plan()?;
            self.private_candidates.register_plan(
                plan.plan.id,
                PrivatePreparedPlan {
                    session_id,
                    expected_device_bases,
                    expected_server_base,
                    expected_store_commit: None,
                    device_targets: Vec::new(),
                    server_config_bytes: Some(bytes),
                    server_preview_trees,
                    ned_updates,
                    rollback_writes,
                    service_plan_id: None,
                    plan_text: "server configuration will change\n".to_owned(),
                },
            );
            return Ok(plan);
        }

        Err(NorthError::Protocol {
            error_type: ErrorType::Application,
            label: ErrorLabel::OperationFailed,
            path: None,
            message: "candidate contains no device configuration".to_owned(),
            app_tag: None,
            info: Vec::new(),
        })
    }

    pub(super) async fn apply_private_plan(
        &self,
        identity: &Identity,
        plan: &NorthPlan,
        options: &NorthCommitOptions,
    ) -> Result<NorthboundCommitResult, NorthError> {
        self.keep_cluster_write()?;
        let _cycle = self.candidate_cycle.lock().await;
        self.verify_not_exclusively_locked(identity)?;

        if let Some(holder) = self
            .northbound_locks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&Datastore::Running)
            .filter(|holder| Some(holder.session) != identity.session)
            .cloned()
        {
            return Err(NorthError::Protocol {
                error_type: ErrorType::Protocol,
                label: ErrorLabel::LockDenied,
                path: None,
                message: "the running datastore is locked by another session".to_owned(),
                app_tag: None,
                info: vec![("session-id".to_owned(), holder.session.to_string())],
            });
        }

        let Some(prepared) = self.private_candidates.get_plan(&plan.plan.id) else {
            return Err(super::candidate_expired_error());
        };
        if identity.session != Some(prepared.session_id) {
            return Err(NorthError::Protocol {
                error_type: ErrorType::Application,
                label: ErrorLabel::AccessDenied,
                path: None,
                message: "private candidate plan belongs to another session".to_owned(),
                app_tag: None,
                info: Vec::new(),
            });
        }

        // Anti-TOCTOU check: verify no base moved between `prepare_candidate_plan` and `apply_plan`.
        for (id, expected_base) in &prepared.expected_device_bases {
            let schema = self.server.models(id).await?;
            let current_base = self
                .server
                .store
                .read_config(id, &schema)
                .map_err(|e| NorthError::Storage(Box::new(e)))?
                .map(|c| c.version);
            if &current_base != expected_base {
                return Err(super::candidate_expired_error());
            }
        }
        if let Some(expected_srv) = prepared.expected_server_base {
            let current_srv = self
                .server
                .store
                .commit_number_annex(SERVER_CONFIG_ANNEX_KEY)
                .map_err(|e| NorthError::Storage(Box::new(e)))?;
            if current_srv != expected_srv {
                return Err(super::candidate_expired_error());
            }
        }
        if let Some(expected_store) = prepared.expected_store_commit {
            let current_store = self
                .server
                .store
                .last_commit()
                .map_err(|e| NorthError::Storage(Box::new(e)))?;
            if current_store != expected_store {
                return Err(super::candidate_expired_error());
            }
        }

        if options.without_effect {
            return Ok(NorthboundCommitResult {
                transaction: plan.plan.id,
                queue_id: None,
                version: None,
                plan_text: Some(prepared.plan_text),
            });
        }

        // Execute service plan if present.
        let result = if let Some(svc_id) = prepared.service_plan_id {
            let Some(commit) = self.service_commit(&svc_id) else {
                return Err(super::candidate_expired_error());
            };
            self.apply_service_commit(svc_id, commit, identity, options)
                .await?
        } else if prepared.device_targets.is_empty()
            && !prepared.ned_updates.is_empty()
            && prepared.server_config_bytes.is_none()
        {
            let version = Inventory::on(&self.server.store)
                .set_ned_ids(&prepared.ned_updates, &identity.name, super::now())
                .map_err(|e| NorthError::Device(Box::new(e)))?;
            for (id, ned_id) in &prepared.ned_updates {
                self.server.refresh_device_ned_cache(id, ned_id.as_deref());
            }
            NorthboundCommitResult {
                transaction: plan.plan.id,
                queue_id: None,
                version,
                plan_text: None,
            }
        } else {
            let mut annex_writes = prepared.rollback_writes.clone();
            if let Some(bytes) = prepared.server_config_bytes.clone() {
                annex_writes.push((SERVER_CONFIG_ANNEX_KEY.to_owned(), Some(bytes)));
            }
            let targets: Vec<(DeviceId, ModificationTarget)> = prepared
                .device_targets
                .iter()
                .map(|(id, tree)| (id.clone(), ModificationTarget::Wanted(tree.clone())))
                .collect();
            let confirmation = options.confirmed.as_ref();
            let mut message = options.message.clone();
            if let Some(comment) = &options.comment {
                message.push_str(&format!(" comment {comment}"));
            }
            if let Some(label) = &options.label {
                message.push_str(&format!(" label {label}"));
            }
            let kicker_before = if prepared.server_config_bytes.is_some() {
                self.server.running_server_kicker_tree().ok()
            } else {
                None
            };
            let transaction = self
                .server
                .schedule_transaction_with_annexes(
                    targets,
                    confirmation.map(|c| c.timeout),
                    confirmation.and_then(|c| c.persist.clone()),
                    &annex_writes,
                )
                .await?;
            let report = self
                .server
                .apply_transaction(
                    &transaction,
                    Some(transaction.fingerprint),
                    &message,
                    &identity.name,
                )
                .await?;
            if matches!(
                &report.outcome,
                nos_txn::transaction::TransactionResult::WasApplied { .. }
            ) && let Some(before) = kicker_before
                && let Ok(after) = self.server.running_server_kicker_tree()
            {
                self.server
                    .dispatch_data_kickers(&after, &before, &after, report.id.to_string())
                    .await;
            }
            if !prepared.ned_updates.is_empty() {
                let _ = Inventory::on(&self.server.store)
                    .set_ned_ids(&prepared.ned_updates, &identity.name, super::now())
                    .map_err(|e| NorthError::Device(Box::new(e)))?;
                for (id, ned_id) in &prepared.ned_updates {
                    self.server.refresh_device_ned_cache(id, ned_id.as_deref());
                }
            }
            if matches!(
                report.outcome,
                nos_txn::transaction::TransactionResult::Waiting { .. }
            ) && let Some(session) = identity.session
                && confirmation.is_none_or(|c| c.persist.is_none())
            {
                self.confirmations_session
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(session, (report.id, identity.name.clone()));
            }
            NorthboundCommitResult {
                transaction: report.id,
                queue_id: None,
                version: match report.outcome {
                    nos_txn::transaction::TransactionResult::WasApplied { version } => {
                        Some(version)
                    }
                    nos_txn::transaction::TransactionResult::NothingToDo
                    | nos_txn::transaction::TransactionResult::Waiting { .. } => None,
                },
                plan_text: None,
            }
        };

        let new_commit = self
            .server
            .store
            .last_commit()
            .map_err(|e| NorthError::Storage(Box::new(e)))?;
        let old_plans = self
            .private_candidates
            .reset_session(prepared.session_id, new_commit);
        self.drop_service_plan_ids(&old_plans);
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_yang::context::{ContextBuilder, FormatSource};
    use proptest::prelude::*;

    fn test_schema() -> Arc<YangContext> {
        let acm = "module ietf-netconf-acm { yang-version 1.1; namespace \"urn:acm\"; prefix nacm; extension default-deny-all; }";
        let model = r#"
        module rtr {
            yang-version 1.1;
            namespace "urn:test:rtr";
            prefix rtr;
            import ietf-netconf-acm { prefix nacm; }
            container interfaces {
                list interface {
                    key "name";
                    leaf name { type string; }
                    leaf mtu { type uint16; }
                    leaf descr { type string; }
                    leaf auth-key { type string; nacm:default-deny-all; }
                }
            }
            container acl {
                list rule {
                    key "id";
                    ordered-by user;
                    leaf id { type string; }
                    leaf action { type string; }
                }
            }
        }"#;
        Arc::new(
            ContextBuilder::new()
                .add_module_text(acm, FormatSource::Yang)
                .and_then(|b| b.add_module_text(model, FormatSource::Yang))
                .and_then(ContextBuilder::compile)
                .expect("compiled test schema"),
        )
    }

    fn set_leaf(tree: &mut DataTree, path: &str, val: &str) {
        let p = DataPath::parse(path).expect("valid path");
        tree.define_text(&p, val).expect("leaf set");
    }

    #[test]
    fn disjoint_edits_merge_cleanly_in_three_way_merge() {
        let schema = test_schema();
        let mut base = DataTree::new(Arc::clone(&schema));
        set_leaf(
            &mut base,
            "/rtr:interfaces/interface[name='eth0']/mtu",
            "1500",
        );

        let mut running = base.clone();
        set_leaf(
            &mut running,
            "/rtr:interfaces/interface[name='eth1']/mtu",
            "1400",
        );

        let mut private = base.clone();
        set_leaf(
            &mut private,
            "/rtr:interfaces/interface[name='eth2']/mtu",
            "9000",
        );

        let merged =
            three_way_merge_tree("device r1", &base, &running, &private).expect("clean merge");
        assert!(
            merged
                .obtain(&DataPath::parse("/rtr:interfaces/interface[name='eth1']/mtu").expect("p"))
                .is_some()
        );
        assert!(
            merged
                .obtain(&DataPath::parse("/rtr:interfaces/interface[name='eth2']/mtu").expect("p"))
                .is_some()
        );
    }

    #[test]
    fn conflicting_leaf_and_ancestor_edits_are_detected_both_ways() {
        let schema = test_schema();
        let mut base = DataTree::new(Arc::clone(&schema));
        set_leaf(
            &mut base,
            "/rtr:interfaces/interface[name='eth1']/mtu",
            "1500",
        );
        set_leaf(
            &mut base,
            "/rtr:interfaces/interface[name='eth1']/descr",
            "uplink",
        );

        // Same leaf diverged.
        let mut running = base.clone();
        set_leaf(
            &mut running,
            "/rtr:interfaces/interface[name='eth1']/mtu",
            "1400",
        );
        let mut private = base.clone();
        set_leaf(
            &mut private,
            "/rtr:interfaces/interface[name='eth1']/mtu",
            "9000",
        );
        let err =
            three_way_merge_tree("device r1", &base, &running, &private).expect_err("conflict");
        assert_eq!(err.len(), 1);
        assert_eq!(err[0].base_value.as_deref(), Some("1500"));
        assert_eq!(err[0].running_value.as_deref(), Some("1400"));
        assert_eq!(err[0].candidate_value.as_deref(), Some("9000"));

        // Symmetry 1: parent deleted in running, child modified in private.
        let mut running_del = base.clone();
        running_del
            .delete(&DataPath::parse("/rtr:interfaces/interface[name='eth1']").expect("p"))
            .expect("del");
        assert!(three_way_merge_tree("device r1", &base, &running_del, &private).is_err());

        // Symmetry 2: child modified in running, parent deleted in private.
        assert!(three_way_merge_tree("device r1", &base, &private, &running_del).is_err());

        // Convergence after `revert <path>` (private matches running): no conflict.
        let mut reverted = private.clone();
        set_leaf(
            &mut reverted,
            "/rtr:interfaces/interface[name='eth1']/mtu",
            "1400",
        );
        set_leaf(
            &mut reverted,
            "/rtr:interfaces/interface[name='eth2']/mtu",
            "9000",
        );
        let merged =
            three_way_merge_tree("device r1", &base, &running, &reverted).expect("converged");
        assert_eq!(
            merged
                .obtain(&DataPath::parse("/rtr:interfaces/interface[name='eth1']/mtu").expect("p"))
                .and_then(|v| v.value())
                .map(|v| v.canonical_form()),
            Some("1400".to_owned())
        );
    }

    #[test]
    fn sensitive_leaf_conflict_masks_all_three_values() {
        let schema = test_schema();
        let mut base = DataTree::new(Arc::clone(&schema));
        set_leaf(
            &mut base,
            "/rtr:interfaces/interface[name='eth1']/auth-key",
            "base-secret-1",
        );
        let mut running = base.clone();
        set_leaf(
            &mut running,
            "/rtr:interfaces/interface[name='eth1']/auth-key",
            "run-secret-2",
        );
        let mut private = base.clone();
        set_leaf(
            &mut private,
            "/rtr:interfaces/interface[name='eth1']/auth-key",
            "priv-secret-3",
        );

        let conflicts =
            three_way_merge_tree("device r1", &base, &running, &private).expect_err("conflict");
        assert_eq!(conflicts.len(), 1);
        assert_eq!(conflicts[0].base_value.as_deref(), Some(MASK));
        assert_eq!(conflicts[0].running_value.as_deref(), Some(MASK));
        assert_eq!(conflicts[0].candidate_value.as_deref(), Some(MASK));
        let formatted = format_conflict_error(&conflicts).to_string();
        assert!(!formatted.contains("base-secret-1"), "{formatted}");
        assert!(!formatted.contains("run-secret-2"), "{formatted}");
        assert!(!formatted.contains("priv-secret-3"), "{formatted}");
        assert!(formatted.contains(MASK), "{formatted}");
    }

    #[test]
    fn empty_base_concurrent_creations_merge_disjoint_and_mask_leaf_conflicts() {
        let schema = test_schema();
        let empty_base = DataTree::new(Arc::clone(&schema));

        // 1. Disjoint creations under an initially absent `/rtr:interfaces` container merge cleanly.
        let mut running = empty_base.clone();
        set_leaf(
            &mut running,
            "/rtr:interfaces/interface[name='eth1']/mtu",
            "1400",
        );
        let mut private = empty_base.clone();
        set_leaf(
            &mut private,
            "/rtr:interfaces/interface[name='eth2']/mtu",
            "9000",
        );
        let merged =
            three_way_merge_tree("device r1", &empty_base, &running, &private).expect("merged");
        assert!(
            merged
                .obtain(&DataPath::parse("/rtr:interfaces/interface[name='eth1']/mtu").expect("p"))
                .is_some()
        );
        assert!(
            merged
                .obtain(&DataPath::parse("/rtr:interfaces/interface[name='eth2']/mtu").expect("p"))
                .is_some()
        );

        // 2. Conflicting sensitive leaf creation on an empty base reports the exact leaf path
        //    with masked values (`base: None`, `running: ********`, `private: ********`).
        set_leaf(
            &mut running,
            "/rtr:interfaces/interface[name='eth1']/auth-key",
            "alice-created-secret",
        );
        set_leaf(
            &mut private,
            "/rtr:interfaces/interface[name='eth1']/auth-key",
            "bob-created-secret",
        );
        let conflicts = three_way_merge_tree("device r1", &empty_base, &running, &private)
            .expect_err("secret creation conflict");
        assert_eq!(conflicts.len(), 1);
        assert_eq!(
            conflicts[0].path,
            "/rtr:interfaces/interface[name='eth1']/auth-key"
        );
        assert_eq!(conflicts[0].base_value, None);
        assert_eq!(conflicts[0].running_value.as_deref(), Some(MASK));
        assert_eq!(conflicts[0].candidate_value.as_deref(), Some(MASK));
        let formatted = format_conflict_error(&conflicts).to_string();
        assert!(!formatted.contains("alice-created-secret"), "{formatted}");
        assert!(!formatted.contains("bob-created-secret"), "{formatted}");
        assert!(formatted.contains(MASK), "{formatted}");

        // 3. Concurrent insertions into an initially empty `ordered-by user` list conflict.
        let mut acl_run = empty_base.clone();
        set_leaf(&mut acl_run, "/rtr:acl/rule[id='r1']/action", "accept");
        let mut acl_priv = empty_base.clone();
        set_leaf(&mut acl_priv, "/rtr:acl/rule[id='r2']/action", "drop");
        let acl_conflicts = three_way_merge_tree("device r1", &empty_base, &acl_run, &acl_priv)
            .expect_err("ordered list conflict");
        assert_eq!(acl_conflicts[0].path, "/rtr:acl/rule");
    }

    #[test]
    fn manager_enforces_max_private_sessions_and_tracks_exclusive_cli() {
        let mgr = PrivateCandidateManager::default();
        for sid in 1..=(MAX_PRIVATE_SESSIONS as u32) {
            mgr.open_session(sid, format!("u{sid}"), Some(CommitNumber(1)))
                .expect("within session cap");
        }
        // Reopening an existing session succeeds within cap.
        mgr.open_session(1, "u1".to_owned(), Some(CommitNumber(2)))
            .expect("reopen existing session");
        // Opening the 129th distinct session is denied with ResourceDenied.
        let err = mgr
            .open_session(
                (MAX_PRIVATE_SESSIONS as u32) + 1,
                "overflow".to_owned(),
                None,
            )
            .expect_err("cap exceeded");
        assert!(matches!(
            err,
            NorthError::Protocol {
                label: ErrorLabel::ResourceDenied,
                ..
            }
        ));
        // Dropping one session frees the slot.
        mgr.drop_session(1);
        assert!(!mgr.is_private_session(Some(1)));
        mgr.open_session(
            (MAX_PRIVATE_SESSIONS as u32) + 1,
            "now-fits".to_owned(),
            None,
        )
        .expect("slot freed");

        // Exclusive CLI tracking.
        assert_eq!(mgr.other_exclusive_holder(Some(10)), None);
        mgr.set_exclusive_cli(10, true);
        assert_eq!(mgr.other_exclusive_holder(Some(10)), None);
        assert_eq!(mgr.other_exclusive_holder(Some(11)), Some(10));
        assert!(mgr.take_exclusive_cli(10));
        assert!(!mgr.take_exclusive_cli(10));
        assert_eq!(mgr.other_exclusive_holder(Some(11)), None);
    }

    proptest! {
        #[test]
        fn prop_disjoint_interfaces_always_merge_without_conflict(
            idx_a in 0u8..16,
            idx_b in 16u8..32,
            mtu_a in 576u16..9000,
            mtu_b in 576u16..9000,
        ) {
            let schema = test_schema();
            let base = DataTree::new(Arc::clone(&schema));
            let mut running = base.clone();
            set_leaf(
                &mut running,
                &format!("/rtr:interfaces/interface[name='eth{idx_a}']/mtu"),
                &mtu_a.to_string(),
            );
            let mut private = base.clone();
            set_leaf(
                &mut private,
                &format!("/rtr:interfaces/interface[name='eth{idx_b}']/mtu"),
                &mtu_b.to_string(),
            );
            let merged = three_way_merge_tree("device r1", &base, &running, &private);
            prop_assert!(merged.is_ok());
        }
    }
}
