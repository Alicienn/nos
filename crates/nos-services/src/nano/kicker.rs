//! Data kickers, reactive re-deploy matching, trigger coalescing, and anti-loop guards.
//!
//! Reuses the XPath absolute-path extraction and prefix-index lookup from [`crate::recalculation`]
//! so monitoring scales sub-linearly in the number of installed kickers.

use std::collections::{BTreeMap, BTreeSet};

use nos_data::diff::{ChangeKind, Difference};
use nos_data::path::DataPath;
use nos_data::tree::DataTree;
use nos_data::xpath::{Expression, Prefixes, XPathContext, XPathValue};

use crate::errors::ServiceError;
use crate::memory::IdInstance;
use crate::nano::model::{MonitorSpec, PreCondition};
use crate::recalculation::{add_index_matches, extract_xpath_paths, normalize_local_path};

/// Default maximum consecutive reactive re-deploys for a single instance within one cascade.
pub const DEFAULT_MAX_REACTIVE_CHAIN: usize = 16;

/// Which transition a data kicker is waiting on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KickerPhase {
    /// Waiting for a create pre-condition to become true.
    Create,
    /// Waiting for a delete pre-condition to become true (back-track / zombie).
    Delete,
}

/// An installed data kicker monitoring a path for a specific `(instance, component, state)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataKicker {
    /// Unique monotonic identifier.
    pub id: u64,
    /// Target service instance.
    pub instance: IdInstance,
    /// Target service point.
    pub servicepoint: String,
    /// Component type identity.
    pub component_type: String,
    /// Component instance name.
    pub component_name: String,
    /// State identity.
    pub state: String,
    /// Create or delete phase.
    pub phase: KickerPhase,
    /// Monitored XPath expression.
    pub monitor_xpath: String,
    /// Optional trigger predicate expression.
    pub trigger_expr: Option<String>,
    /// Whether deletion of the monitored node satisfies the kicker.
    pub trigger_on_delete: bool,
    /// Whether the target instance is currently a zombie.
    pub is_zombie: bool,
    /// Module that declared the pre-condition (for XPath prefix resolution).
    pub declaring_module: String,
}

/// Evaluates a single [`MonitorSpec`] against `data` (and optional `difference` for delete events).
pub fn evaluate_monitor(
    monitor: &MonitorSpec,
    data: &DataTree,
    difference: Option<&Difference>,
    prefixes: &Prefixes,
    service_path: &DataPath,
    variables: &BTreeMap<String, String>,
) -> Result<bool, ServiceError> {
    let ctx_path = if data.obtain(service_path).is_some() {
        service_path.clone()
    } else {
        DataPath::root()
    };
    let mut ctx = XPathContext::new(data, &ctx_path)
        .with_nso_extensions()
        .with_variable("SERVICE", XPathValue::Nodes(vec![service_path.clone()]));
    for (k, v) in variables {
        ctx = ctx.with_variable(k, XPathValue::Chain(v.clone()));
    }
    let expr = Expression::parse(&monitor.monitor_xpath, prefixes).map_err(|e| {
        ServiceError::CallbackFailed {
            point: "nano-pre-condition".to_owned(),
            reason: format!("invalid monitor XPath '{}': {e}", monitor.monitor_xpath),
        }
    })?;
    let val = expr
        .evaluate(&ctx)
        .map_err(|e| ServiceError::CallbackFailed {
            point: "nano-pre-condition".to_owned(),
            reason: format!("monitor XPath evaluation failed: {e}"),
        })?;
    let nodes = match val {
        XPathValue::Nodes(nodes) => nodes,
        other => {
            let truthy = other.as_boolean();
            return Ok(if monitor.trigger_on_delete {
                !truthy
            } else {
                truthy
            });
        }
    };

    if monitor.trigger_on_delete {
        if nodes.is_empty() {
            return Ok(true);
        }
        if let Some(diff) = difference {
            let deleted: BTreeSet<DataPath> = diff
                .changes()
                .iter()
                .filter(|c| matches!(c.kind, ChangeKind::Deleted { .. }))
                .map(|c| normalize_local_path(&c.path))
                .collect();
            if nodes
                .iter()
                .any(|n| deleted.contains(&normalize_local_path(n)))
            {
                return Ok(true);
            }
        }
        return Ok(false);
    }

    if nodes.is_empty() {
        return Ok(false);
    }

    let Some(trigger_text) = &monitor.trigger_expr else {
        return Ok(true);
    };
    let trigger_expr =
        Expression::parse(trigger_text, prefixes).map_err(|e| ServiceError::CallbackFailed {
            point: "nano-pre-condition".to_owned(),
            reason: format!("invalid trigger-expr '{trigger_text}': {e}"),
        })?;
    for node_path in &nodes {
        let mut node_ctx = XPathContext::new(data, node_path)
            .with_nso_extensions()
            .with_variable("SERVICE", XPathValue::Nodes(vec![service_path.clone()]));
        for (k, v) in variables {
            node_ctx = node_ctx.with_variable(k, XPathValue::Chain(v.clone()));
        }
        if trigger_expr
            .evaluate_boolean(&node_ctx)
            .map_err(|e| ServiceError::CallbackFailed {
                point: "nano-pre-condition".to_owned(),
                reason: format!("trigger-expr evaluation failed: {e}"),
            })?
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Evaluates a full [`PreCondition`] (`All` or `Any`) against `data`.
pub fn evaluate_pre_condition(
    pre_condition: &PreCondition,
    data: &DataTree,
    difference: Option<&Difference>,
    prefixes: &Prefixes,
    service_path: &DataPath,
    variables: &BTreeMap<String, String>,
) -> Result<bool, ServiceError> {
    match pre_condition {
        PreCondition::All(monitors) => {
            for monitor in monitors {
                if !evaluate_monitor(monitor, data, difference, prefixes, service_path, variables)?
                {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        PreCondition::Any(monitors) => {
            if monitors.is_empty() {
                return Ok(true);
            }
            for monitor in monitors {
                if evaluate_monitor(monitor, data, difference, prefixes, service_path, variables)? {
                    return Ok(true);
                }
            }
            Ok(false)
        }
    }
}

/// Prefix-indexed registry of active data kickers.
#[derive(Debug, Clone, Default)]
pub struct KickerRegistry {
    next_id: u64,
    kickers: BTreeMap<u64, DataKicker>,
    /// Prefix index reusing [`crate::recalculation`]'s path extraction.
    path_index: BTreeMap<DataPath, BTreeSet<u64>>,
    /// Kickers whose monitor XPath cannot be narrowed to a static prefix.
    wildcard_kickers: BTreeSet<u64>,
    /// Reverse index per service instance for O(k) cleanup.
    by_instance: BTreeMap<IdInstance, BTreeSet<u64>>,
    /// Indexed paths stored per kicker id for clean removal.
    kicker_paths: BTreeMap<u64, BTreeSet<DataPath>>,
}

impl KickerRegistry {
    /// Creates an empty kicker registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Installs a kicker (deduplicating identical `(instance, comp_type, comp_name, state, phase, monitor)`).
    pub fn install(&mut self, mut kicker: DataKicker) -> u64 {
        if let Some(existing) = self.by_instance.get(&kicker.instance).and_then(|ids| {
            ids.iter().copied().find(|id| {
                self.kickers.get(id).is_some_and(|k| {
                    k.component_type == kicker.component_type
                        && k.component_name == kicker.component_name
                        && k.state == kicker.state
                        && k.phase == kicker.phase
                        && k.monitor_xpath == kicker.monitor_xpath
                        && k.trigger_expr == kicker.trigger_expr
                        && k.trigger_on_delete == kicker.trigger_on_delete
                        && k.is_zombie == kicker.is_zombie
                })
            })
        }) {
            return existing;
        }
        self.next_id = self.next_id.saturating_add(1);
        let id = self.next_id;
        kicker.id = id;

        let (paths, wildcard) = extract_xpath_paths(&kicker.monitor_xpath);
        let mut indexed = BTreeSet::new();
        let mut use_wildcard = wildcard || paths.is_empty();
        for path in paths {
            if path.is_root() {
                use_wildcard = true;
            } else {
                indexed.insert(path);
            }
        }
        if use_wildcard {
            self.wildcard_kickers.insert(id);
        }
        for path in &indexed {
            self.path_index.entry(path.clone()).or_default().insert(id);
        }
        self.kicker_paths.insert(id, indexed);
        self.by_instance
            .entry(kicker.instance.clone())
            .or_default()
            .insert(id);
        self.kickers.insert(id, kicker);
        id
    }

    /// Removes a single kicker by id.
    pub fn remove(&mut self, id: u64) -> Option<DataKicker> {
        let kicker = self.kickers.remove(&id)?;
        self.wildcard_kickers.remove(&id);
        if let Some(paths) = self.kicker_paths.remove(&id) {
            for path in paths {
                if let Some(ids) = self.path_index.get_mut(&path) {
                    ids.remove(&id);
                    if ids.is_empty() {
                        self.path_index.remove(&path);
                    }
                }
            }
        }
        if let Some(ids) = self.by_instance.get_mut(&kicker.instance) {
            ids.remove(&id);
            if ids.is_empty() {
                self.by_instance.remove(&kicker.instance);
            }
        }
        Some(kicker)
    }

    /// Removes every kicker registered for `instance`.
    pub fn remove_for_instance(&mut self, instance: &IdInstance) {
        let Some(ids) = self.by_instance.remove(instance) else {
            return;
        };
        for id in ids {
            self.remove(id);
        }
    }

    /// Returns all currently installed kickers.
    pub fn all(&self) -> Vec<&DataKicker> {
        self.kickers.values().collect()
    }

    /// Returns kickers installed for `instance`.
    pub fn for_instance(&self, instance: &IdInstance) -> Vec<&DataKicker> {
        self.by_instance
            .get(instance)
            .map(|ids| {
                ids.iter()
                    .filter_map(|id| self.kickers.get(id))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default()
    }

    /// Finds candidate kickers whose monitored path intersects `difference` (sub-linear prefix lookup).
    pub fn candidate_ids(&self, difference: &Difference) -> BTreeSet<u64> {
        let mut candidates = self.wildcard_kickers.clone();
        for change in difference.changes() {
            match &change.kind {
                ChangeKind::Created { content, .. } => {
                    self.collect_ancestors(&normalize_local_path(&change.path), &mut candidates);
                    self.collect_subtree_exact(content.view(), &mut candidates);
                }
                ChangeKind::Deleted { old, .. } => {
                    let local = normalize_local_path(&change.path);
                    add_index_matches(&self.path_index, &local, &mut candidates);
                    self.collect_subtree_exact(old.view(), &mut candidates);
                }
                ChangeKind::ModifiedValue { .. } | ChangeKind::Moved { .. } => {
                    let local = normalize_local_path(&change.path);
                    add_index_matches(&self.path_index, &local, &mut candidates);
                }
            }
        }
        candidates
    }

    fn collect_ancestors(&self, path: &DataPath, out: &mut BTreeSet<u64>) {
        for depth in 1..=path.depth() {
            let prefix = DataPath::from_steps(path.steps()[..depth].to_vec());
            if let Some(ids) = self.path_index.get(&prefix) {
                out.extend(ids.iter().copied());
            }
        }
    }

    fn collect_subtree_exact(&self, view: nos_data::tree::NodeView<'_>, out: &mut BTreeSet<u64>) {
        let local = normalize_local_path(&view.path());
        if let Some(ids) = self.path_index.get(&local) {
            out.extend(ids.iter().copied());
        }
        for child in view.children() {
            self.collect_subtree_exact(child, out);
        }
    }

    /// Returns a kicker by id.
    pub fn get(&self, id: u64) -> Option<&DataKicker> {
        self.kickers.get(&id)
    }
}

/// Anti-loop guard for reactive re-deploy cascades.
///
/// Coalesces multiple kicker firings for the same service instance into one re-deploy per wave,
/// and caps consecutive reactive triggers per instance to prevent infinite oscillation.
#[derive(Debug, Clone)]
pub struct ReactiveLoopGuard {
    max_chain_depth: usize,
    counts: BTreeMap<IdInstance, usize>,
}

impl Default for ReactiveLoopGuard {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_REACTIVE_CHAIN)
    }
}

impl ReactiveLoopGuard {
    /// Creates a guard with the specified maximum reactive chain depth per instance.
    pub fn new(max_chain_depth: usize) -> Self {
        Self {
            max_chain_depth: max_chain_depth.max(1),
            counts: BTreeMap::new(),
        }
    }

    /// Configured maximum consecutive reactive triggers per instance.
    pub fn max_chain_depth(&self) -> usize {
        self.max_chain_depth
    }

    /// Resets per-instance counters (called when a fresh external commit starts a new cascade).
    pub fn reset(&mut self) {
        self.counts.clear();
    }

    /// Records one reactive wave for a coalesced set of instances.
    /// Returns `(allowed_instances, loop_detected_instances)`.
    pub fn check_and_record(
        &mut self,
        triggered: BTreeSet<IdInstance>,
    ) -> (Vec<IdInstance>, Vec<IdInstance>) {
        let mut allowed = Vec::new();
        let mut looped = Vec::new();
        for instance in triggered {
            let count = self.counts.entry(instance.clone()).or_insert(0);
            *count = count.saturating_add(1);
            if *count > self.max_chain_depth {
                looped.push(instance);
            } else {
                allowed.push(instance);
            }
        }
        (allowed, looped)
    }
}
