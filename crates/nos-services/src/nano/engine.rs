//! Core nano-service engine: behavior tree synthesis, ordered state progression,
//! per-(instance, component, state) FASTMAP memory, reverse back-tracking, zombies,
//! data kickers / reactive re-deploy with anti-loop protection, and post-actions.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use nos_data::codec_xml::{EncodingOptions, encoder_xml};
use nos_data::diff::{Difference, diff};
use nos_data::path::{DataPath, Predicate, Step};
use nos_data::tree::DataTree;
use nos_data::xpath::{Expression, Prefixes, XPathContext, XPathValue};
use nos_yang::extensions::MODULE_TAILF_NCS;

use crate::errors::ServiceError;
use crate::memory::{DevicesState, IdInstance, ServiceMemory};
use crate::nano::kicker::{
    DEFAULT_MAX_REACTIVE_CHAIN, DataKicker, KickerPhase, KickerRegistry, ReactiveLoopGuard,
    evaluate_monitor, evaluate_pre_condition,
};
use crate::nano::model::{
    BehaviorNode, ComponentTypeSpec, INIT_STATE, NanoModelRegistry, PlanOutline, READY_STATE,
    SELF_COMPONENT_NAME, SELF_COMPONENT_TYPE, normalize_identity,
};
use crate::nano::plan::{
    NanoAlarm, NanoPlan, NanoStatePreview, NanoTransitionPhase, PlanComponentEntry, PlanStateEntry,
    PlanStatus, PostActionStatus, ZombieAction, ZombieService,
};
use crate::nano::side_effect::{PostActionExecutor, SideEffectOutcome, SideEffectQueue};
use crate::servicepoint::{
    ExternalCallbackError, FutureCallback, Properties, ServiceTransactionAccess, TemplateCatalog,
    create_sandbox,
};
use crate::template::Template;
use crate::template::evaluation::{
    DeviceEffect, Effects, SchemasProvider, TemplateContext, TemplateLimits,
};

/// Context passed to a Rust [`NanoStateCallback`].
pub struct NanoCallbackContext<'a> {
    /// Service point name.
    pub servicepoint: &'a str,
    /// Instance identifier.
    pub instance: &'a IdInstance,
    /// Canonical component type identity.
    pub component_type: &'a str,
    /// Component instance name.
    pub component_name: &'a str,
    /// Canonical state identity.
    pub state: &'a str,
    /// Data view.
    pub data: &'a DataTree,
    /// Device configurations before this transition.
    pub configs: &'a DevicesState,
    /// Device schemas provider.
    pub schemas: &'a Arc<dyn SchemasProvider>,
    /// Current plan (read-only view).
    pub plan: &'a NanoPlan,
    /// Service-level properties.
    pub proplist: &'a Properties,
    /// Component-level properties.
    pub component_proplist: &'a Properties,
    /// Behavior-tree variables in scope.
    pub variables: &'a BTreeMap<String, String>,
}

/// Output of a Rust [`NanoStateCallback`].
#[derive(Debug, Clone, Default)]
pub struct NanoCallbackResult {
    /// Device effects produced by the callback (recorded in per-state FASTMAP memory on create).
    pub effects: Vec<DeviceEffect>,
    /// Optional updated service-level proplist.
    pub proplist: Option<Properties>,
    /// Optional updated component-level proplist.
    pub component_proplist: Option<Properties>,
}

/// Rust callback implementing `cb_nano_create` and/or `cb_nano_delete` for a `(servicepoint, componenttype, state)`.
pub trait NanoStateCallback: Send + Sync {
    /// Forward creation callback for the state.
    fn cb_nano_create(
        &self,
        ctx: &NanoCallbackContext<'_>,
    ) -> Result<NanoCallbackResult, ServiceError> {
        let _ = ctx;
        Ok(NanoCallbackResult::default())
    }

    /// Reverse back-track delete callback for the state (must be side-effect free: safe in dry-run).
    fn cb_nano_delete(
        &self,
        ctx: &NanoCallbackContext<'_>,
    ) -> Result<NanoCallbackResult, ServiceError> {
        let _ = ctx;
        Ok(NanoCallbackResult::default())
    }
}

/// Context passed to an external (Python VM) nano-service callback over the gRPC bridge.
#[derive(Clone)]
pub struct ExternalNanoContext {
    /// Service point name.
    pub point: String,
    /// Component type identity.
    pub component_type: String,
    /// Component instance name.
    pub component_name: String,
    /// State identity.
    pub state: String,
    /// Service instance keypath.
    pub service_path: String,
    /// Service opaque properties.
    pub proplist: Properties,
    /// Component opaque properties.
    pub component_proplist: Properties,
    /// Transaction access buffer.
    pub access: Arc<dyn ServiceTransactionAccess>,
    /// Optional W3C traceparent.
    pub traceparent: Option<String>,
    /// Optional timeout override.
    pub timeout: Option<Duration>,
}

/// Successful result of an external (Python) nano-service callback.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExternalNanoResult {
    /// Updated service proplist.
    pub proplist: Properties,
    /// Updated component proplist.
    pub component_proplist: Properties,
}

/// External (Python VM) nano-service callback trait implemented by `nos-compat::python_bridge`.
pub trait ExternalNanoCallback: Send + Sync {
    /// Invokes `cb_nano_create` in the external VM.
    fn nano_create(
        &self,
        context: ExternalNanoContext,
    ) -> FutureCallback<'_, Result<ExternalNanoResult, ExternalCallbackError>>;

    /// Invokes `cb_nano_delete` in the external VM (side-effect free, safe in dry-run).
    fn nano_delete(
        &self,
        context: ExternalNanoContext,
    ) -> FutureCallback<'_, Result<ExternalNanoResult, ExternalCallbackError>> {
        let _ = context;
        Box::pin(async { Ok(ExternalNanoResult::default()) })
    }

    /// Whether a `cb_nano_create` handler is registered.
    fn has_create(&self) -> bool {
        true
    }

    /// Whether a `cb_nano_delete` handler is registered.
    fn has_delete(&self) -> bool {
        false
    }
}

/// Implementation registered for a `(servicepoint, componenttype, state)` triple.
#[derive(Clone)]
pub enum NanoStateImpl {
    /// XML template carrying `servicepoint`, `componenttype`, and `state` root attributes.
    Template(Arc<Template>),
    /// In-process Rust callback.
    Rust(Arc<dyn NanoStateCallback>),
    /// External Python VM callback via the gRPC bridge.
    External(Arc<dyn ExternalNanoCallback>),
}

/// Registry of nano-service state callbacks and named templates available to callbacks.
#[derive(Default)]
pub struct NanoCallbackRegistry {
    /// Keyed by `(servicepoint, component_type, state)`.
    entries: RwLock<BTreeMap<(String, String, String), NanoStateImpl>>,
    /// Named templates available to `Template.apply` inside external Python callbacks.
    templates: Arc<RwLock<TemplateCatalog>>,
}

impl NanoCallbackRegistry {
    /// Creates an empty callback registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a named template so external callbacks can apply it via `Template.apply`.
    pub fn register_named_template(&self, template: Arc<Template>) {
        self.templates
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert_standalone(template);
    }

    /// Registers a named template belonging to `package` so external callbacks can apply it by
    /// relative path or as `<package>:<name>`.
    pub fn register_package_template(&self, package: &str, template: Arc<Template>) {
        self.templates
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert_package(package, template);
    }

    /// Removes all named templates previously registered for `package`.
    pub fn remove_package_templates(&self, package: &str) {
        self.templates
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove_package(package);
    }

    /// Registers a nano-service template using its `servicepoint`, `componenttype`, and `state`
    /// root attributes.
    pub fn register_template(&self, template: Arc<Template>) -> Result<(), ServiceError> {
        let point = template
            .servicepoint()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ServiceError::UnknownServicePoint {
                point: template.name().to_owned(),
            })?;
        let comp_type = template
            .componenttype()
            .ok_or_else(|| ServiceError::CallbackFailed {
                point: point.to_owned(),
                reason: format!(
                    "nano template '{}' missing componenttype attribute",
                    template.name()
                ),
            })?;
        let state = template
            .state()
            .ok_or_else(|| ServiceError::CallbackFailed {
                point: point.to_owned(),
                reason: format!(
                    "nano template '{}' missing state attribute",
                    template.name()
                ),
            })?;
        self.register_named_template(Arc::clone(&template));
        self.entries
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(
                (point.to_owned(), comp_type.to_owned(), state.to_owned()),
                NanoStateImpl::Template(template),
            );
        Ok(())
    }

    /// Registers a Rust callback for `(servicepoint, component_type, state)`.
    pub fn register_rust(
        &self,
        servicepoint: &str,
        component_type: &str,
        state: &str,
        callback: Arc<dyn NanoStateCallback>,
    ) {
        self.entries
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(
                (
                    servicepoint.to_owned(),
                    component_type.to_owned(),
                    state.to_owned(),
                ),
                NanoStateImpl::Rust(callback),
            );
    }

    /// Registers an external (Python VM) callback for `(servicepoint, component_type, state)`.
    pub fn register_external(
        &self,
        servicepoint: &str,
        component_type: &str,
        state: &str,
        callback: Arc<dyn ExternalNanoCallback>,
    ) {
        self.entries
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(
                (
                    servicepoint.to_owned(),
                    component_type.to_owned(),
                    state.to_owned(),
                ),
                NanoStateImpl::External(callback),
            );
    }

    /// Removes an external (Python VM) callback for `(servicepoint, component_type, state)`.
    /// Leaves XML templates and in-process Rust callbacks untouched.
    pub fn remove_external(&self, servicepoint: &str, component_type: &str, state: &str) -> bool {
        let mut map = self
            .entries
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = (
            servicepoint.to_owned(),
            component_type.to_owned(),
            state.to_owned(),
        );
        if matches!(map.get(&key), Some(NanoStateImpl::External(_))) {
            map.remove(&key);
            true
        } else {
            false
        }
    }

    /// Removes all external (Python VM) callbacks from this registry.
    pub fn clear_external(&self) {
        self.entries
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|_, v| !matches!(v, NanoStateImpl::External(_)));
    }

    /// Looks up the implementation for `(servicepoint, canonical_component_type, canonical_state)`.
    /// Matches exact canonical key first, then falls back to prefix-normalized keys (e.g. `ncs:self`
    /// matching `tailf-ncs:self` or `dn:vm` matching `demo-nano:vm`).
    pub fn get(
        &self,
        servicepoint: &str,
        component_type: &str,
        state: &str,
        prefixes: &Prefixes,
        default_module: &str,
    ) -> Option<NanoStateImpl> {
        let map = self
            .entries
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(exact) = map.get(&(
            servicepoint.to_owned(),
            component_type.to_owned(),
            state.to_owned(),
        )) {
            return Some(exact.clone());
        }
        for ((sp, ct, st), imp) in map.iter() {
            if sp != servicepoint {
                continue;
            }
            let norm_ct = normalize_identity(ct, prefixes, default_module);
            let norm_st = normalize_identity(st, prefixes, default_module);
            if norm_ct == component_type && norm_st == state {
                return Some(imp.clone());
            }
        }
        None
    }

    /// Shared named template map for external callback sandboxes.
    pub fn templates(&self) -> Arc<RwLock<BTreeMap<String, Arc<Template>>>> {
        let canonical = self
            .templates
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .canonical_map();
        Arc::new(RwLock::new(canonical))
    }

    /// Shared template catalog for external callback sandboxes.
    pub(crate) fn template_catalog(&self) -> Arc<RwLock<TemplateCatalog>> {
        Arc::clone(&self.templates)
    }
}

/// Deterministic timestamp provider for plan `when` fields and alarms.
pub trait NanoClock: Send + Sync {
    /// Returns an ISO-8601 timestamp string.
    fn now_rfc3339(&self) -> String;
}

/// Monotonic deterministic clock useful for tests and reproducible runs.
#[derive(Debug, Default)]
pub struct DeterministicClock {
    tick: std::sync::atomic::AtomicU64,
}

impl DeterministicClock {
    /// Creates a deterministic clock starting at tick 0.
    pub fn new() -> Self {
        Self::default()
    }
}

impl NanoClock for DeterministicClock {
    fn now_rfc3339(&self) -> String {
        let n = self.tick.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let secs = n % 60;
        let mins = (n / 60) % 60;
        let hours = (n / 3600) % 24;
        format!("2026-01-01T{hours:02}:{mins:02}:{secs:02}Z")
    }
}

/// Internal runtime record for an active nano-service instance.
#[derive(Debug, Clone)]
struct NanoInstanceRecord {
    servicepoint: String,
    plan: NanoPlan,
    data_xml: String,
    proplist: Properties,
    /// Last synthesized variables per `(component_type, component_name)`.
    component_vars: BTreeMap<(String, String), BTreeMap<String, String>>,
}

/// Synthesized component from a behavior tree pass.
#[derive(Debug, Clone)]
struct SynthesizedComponent {
    component_type: String,
    name: String,
    variables: BTreeMap<String, String>,
    properties: Properties,
}

/// Result of a single nano-service evaluation (create, modify, re-deploy, delete, or dry-run).
#[derive(Debug, Clone)]
pub struct NanoEvalOutput {
    /// Target service instance.
    pub instance: IdInstance,
    /// Updated operational plan (or final plan before deletion).
    pub plan: NanoPlan,
    /// Net device differences computed by this transaction.
    pub differences: BTreeMap<String, Difference>,
    /// Target device configurations after this transaction.
    pub targets: DevicesState,
    /// Per-state dry-run / transition preview details.
    pub state_previews: Vec<NanoStatePreview>,
    /// Whether this service is currently a zombie.
    pub is_zombie: bool,
    /// Whether this service was completely deleted (and its zombie removed).
    pub fully_deleted: bool,
    /// IDs of post-actions newly enqueued (always empty on `dry_run`).
    pub enqueued_side_effects: Vec<u64>,
    /// Updated server/service `DataTree` when external callbacks mutated non-device data.
    pub modified_data: Option<DataTree>,
}

impl NanoEvalOutput {
    /// Formats a per-state `commit dry-run` report showing what each state would produce.
    pub fn render_dry_run(&self) -> String {
        let mut out = format!("dry-run nano-service {}\n", self.instance.text());
        if self.state_previews.is_empty() {
            out.push_str("  (no state transitions)\n");
            return out;
        }
        for preview in &self.state_previews {
            let phase = match preview.phase {
                NanoTransitionPhase::Create => "create",
                NanoTransitionPhase::Delete => "delete",
            };
            out.push_str(&format!(
                "  component {} [{}] state {} ({}):\n",
                preview.component_name, preview.component_type, preview.state, phase
            ));
            if preview.effects.is_empty() {
                out.push_str("    (no device changes)\n");
            } else {
                for eff in &preview.effects {
                    let val = eff
                        .value
                        .as_ref()
                        .map(|v| format!(" = {}", v.canonical_form()))
                        .unwrap_or_default();
                    out.push_str(&format!(
                        "    device {} {:?} {}{}\n",
                        eff.device, eff.operation, eff.path, val
                    ));
                }
            }
            if let Some(action) = &preview.post_action_skipped_dry_run {
                out.push_str(&format!("    post-action '{}' skipped (dry-run)\n", action));
            }
        }
        out
    }
}

/// Outcome of a reactive re-deploy wave triggered by data commits or completed post-actions.
#[derive(Debug, Clone, Default)]
pub struct ReactiveOutcome {
    /// Instances that were reactively re-deployed and their evaluation outputs.
    pub evaluations: Vec<NanoEvalOutput>,
    /// Instances stopped by the anti-loop guard (plan marked `failed` with an alarm).
    pub loops_broken: Vec<IdInstance>,
}

/// Opaque snapshot of mutable [`NanoEngine`] state used to roll back on failed commits.
#[derive(Clone)]
pub struct NanoEngineSnapshot {
    instances: BTreeMap<IdInstance, NanoInstanceRecord>,
    zombies: BTreeMap<IdInstance, ZombieService>,
    memory: ServiceMemory,
    kickers: KickerRegistry,
    side_effects: SideEffectQueue,
    loop_guard: ReactiveLoopGuard,
    alarms: Vec<NanoAlarm>,
}

/// The nano-service engine managing plans, per-state FASTMAP memory, kickers, zombies, and
/// post-commit side-effects.
pub struct NanoEngine {
    models: NanoModelRegistry,
    callbacks: Arc<NanoCallbackRegistry>,
    schemas: Arc<dyn SchemasProvider>,
    clock: Arc<dyn NanoClock>,
    limits: TemplateLimits,
    instances: BTreeMap<IdInstance, NanoInstanceRecord>,
    zombies: BTreeMap<IdInstance, ZombieService>,
    memory: ServiceMemory,
    kickers: KickerRegistry,
    side_effects: SideEffectQueue,
    loop_guard: ReactiveLoopGuard,
    alarms: Vec<NanoAlarm>,
}

impl NanoEngine {
    /// Creates a new nano-service engine with default limits and deterministic clock.
    pub fn new(
        models: NanoModelRegistry,
        callbacks: Arc<NanoCallbackRegistry>,
        schemas: Arc<dyn SchemasProvider>,
    ) -> Self {
        Self {
            models,
            callbacks,
            schemas,
            clock: Arc::new(DeterministicClock::new()),
            limits: TemplateLimits::default(),
            instances: BTreeMap::new(),
            zombies: BTreeMap::new(),
            memory: ServiceMemory::new_value(),
            kickers: KickerRegistry::new(),
            side_effects: SideEffectQueue::new(),
            loop_guard: ReactiveLoopGuard::new(DEFAULT_MAX_REACTIVE_CHAIN),
            alarms: Vec::new(),
        }
    }

    /// Sets the maximum consecutive reactive re-deploy chain depth per instance (anti-loop limit).
    pub fn with_max_reactive_chain(mut self, max_chain: usize) -> Self {
        self.loop_guard = ReactiveLoopGuard::new(max_chain);
        self
    }

    /// Replaces the timestamp provider.
    pub fn with_clock(mut self, clock: Arc<dyn NanoClock>) -> Self {
        self.clock = clock;
        self
    }

    /// Replaces template evaluation limits.
    pub fn with_limits(mut self, limits: TemplateLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Read-only access to the parsed nano-service models.
    pub fn models(&self) -> &NanoModelRegistry {
        &self.models
    }

    /// Read-only access to the per-state FASTMAP service memory.
    pub fn memory(&self) -> &ServiceMemory {
        &self.memory
    }

    /// Read-only access to active kickers.
    pub fn kickers(&self) -> &KickerRegistry {
        &self.kickers
    }

    /// Read-only access to the post-action side-effect queue.
    pub fn side_effect_queue(&self) -> &SideEffectQueue {
        &self.side_effects
    }

    /// Read-only access to active zombies (`/ncs:zombies/service`).
    pub fn zombies(&self) -> &BTreeMap<IdInstance, ZombieService> {
        &self.zombies
    }

    /// Read-only access to raised alarms.
    pub fn alarms(&self) -> &[NanoAlarm] {
        &self.alarms
    }

    /// Returns the operational plan of an active instance or a zombie.
    pub fn plan(&self, instance: &IdInstance) -> Option<&NanoPlan> {
        self.instances
            .get(instance)
            .map(|r| &r.plan)
            .or_else(|| self.zombies.get(instance).map(|z| &z.plan))
    }

    /// Returns all active nano-service instance IDs.
    pub fn active_instances(&self) -> Vec<IdInstance> {
        self.instances.keys().cloned().collect()
    }

    /// Captures a snapshot of mutable engine state for transactional rollback.
    pub fn snapshot(&self) -> NanoEngineSnapshot {
        NanoEngineSnapshot {
            instances: self.instances.clone(),
            zombies: self.zombies.clone(),
            memory: self.memory.clone(),
            kickers: self.kickers.clone(),
            side_effects: self.side_effects.clone(),
            loop_guard: self.loop_guard.clone(),
            alarms: self.alarms.clone(),
        }
    }

    /// Restores mutable engine state from a previously captured [`NanoEngineSnapshot`].
    pub fn restore(&mut self, snapshot: NanoEngineSnapshot) {
        self.instances = snapshot.instances;
        self.zombies = snapshot.zombies;
        self.memory = snapshot.memory;
        self.kickers = snapshot.kickers;
        self.side_effects = snapshot.side_effects;
        self.loop_guard = snapshot.loop_guard;
        self.alarms = snapshot.alarms;
    }

    /// Evaluates a nano-service create, modify, or re-deploy.
    ///
    /// When `dry_run` is `true`:
    /// - Neither `self` state (plans, memory, kickers, side-effect queue) nor `configs` is mutated.
    /// - Post-actions are NEVER queued or executed (recorded in `state_previews`).
    /// - Returns the per-state previews and net device diffs that a real commit would produce.
    pub fn create_or_update(
        &mut self,
        instance: &IdInstance,
        servicepoint: &str,
        data: &DataTree,
        configs: &mut DevicesState,
        dry_run: bool,
    ) -> Result<NanoEvalOutput, ServiceError> {
        let (tree, outline) = {
            let (t, o) = self.models.resolve(servicepoint).ok_or_else(|| {
                ServiceError::UnknownServicePoint {
                    point: servicepoint.to_owned(),
                }
            })?;
            (t.clone(), o.clone())
        };
        let prefixes = self.models.prefixes_for(&tree.declaring_module);
        let service_path = instance.path()?;
        if data.obtain(&service_path).is_none() {
            return Err(ServiceError::InstanceUnknown {
                instance: instance.clone(),
            });
        }

        // Work on cloned copies so `dry_run` or any unexpected error leaves engine & configs untouched.
        let mut work_data = data.clone();
        let mut work_configs = configs.clone();
        let mut work_memory = self.memory.clone();
        let mut work_kickers = self.kickers.clone();
        let mut work_side_effects = self.side_effects.clone();
        let mut work_alarms = self.alarms.clone();
        let mut state_previews = Vec::new();
        let mut enqueued_side_effects = Vec::new();
        let mut touched_devices = BTreeSet::new();

        // Resynthesize components from the behavior tree.
        let synthesized = self.synthesize_behavior_tree(
            &tree.nodes,
            &work_data,
            &service_path,
            &prefixes,
            &tree.declaring_module,
        )?;

        let existing = self.instances.get(instance).cloned();
        let mut plan = existing
            .as_ref()
            .map(|r| r.plan.clone())
            .unwrap_or_default();
        let mut proplist = existing
            .as_ref()
            .map(|r| r.proplist.clone())
            .unwrap_or_default();
        let mut component_vars: BTreeMap<(String, String), BTreeMap<String, String>> = existing
            .as_ref()
            .map(|r| r.component_vars.clone())
            .unwrap_or_default();

        // 1. Detect components that disappeared from the synthesized behavior tree -> back-track them!
        let desired_keys: BTreeSet<(String, String)> = synthesized
            .iter()
            .map(|c| (c.component_type.clone(), c.name.clone()))
            .collect();
        let removed_components: Vec<(String, String)> = plan
            .components
            .iter()
            .filter(|c| {
                c.component_type != SELF_COMPONENT_TYPE
                    && !desired_keys.contains(&(c.component_type.clone(), c.name.clone()))
            })
            .map(|c| (c.component_type.clone(), c.name.clone()))
            .collect();

        // Remove stale kickers for this instance; unmet conditions will reinstall fresh ones below.
        if !dry_run {
            work_kickers.remove_for_instance(instance);
        }

        let mut remaining_removed = BTreeSet::new();
        for (comp_type, comp_name) in removed_components {
            if let Some(comp_spec) = outline.component_types.get(&comp_type) {
                let vars = component_vars
                    .get(&(comp_type.clone(), comp_name.clone()))
                    .cloned()
                    .unwrap_or_default();
                let fully_undone = self.backtrack_component(
                    BacktrackArgs {
                        instance,
                        servicepoint,
                        comp_type: &comp_type,
                        comp_name: &comp_name,
                        comp_spec,
                        declaring_module: &outline.declaring_module,
                        prefixes: &prefixes,
                        service_path: &service_path,
                        variables: &vars,
                        force: false,
                        goal_state: None,
                        is_zombie: false,
                        dry_run,
                    },
                    &mut work_data,
                    &mut plan,
                    &mut proplist,
                    &mut work_configs,
                    &mut work_memory,
                    &mut work_kickers,
                    &mut work_side_effects,
                    &mut state_previews,
                    &mut enqueued_side_effects,
                    &mut touched_devices,
                    configs,
                )?;
                if !fully_undone {
                    remaining_removed.insert((comp_type, comp_name));
                }
            }
        }
        plan.components.retain(|c| {
            c.component_type == SELF_COMPONENT_TYPE
                || desired_keys.contains(&(c.component_type.clone(), c.name.clone()))
                || remaining_removed.contains(&(c.component_type.clone(), c.name.clone()))
        });

        // 2. Ensure every synthesized component exists in `plan` in behavior-tree order.
        for synth in &synthesized {
            component_vars.insert(
                (synth.component_type.clone(), synth.name.clone()),
                synth.variables.clone(),
            );
            let Some(comp_spec) = outline.component_types.get(&synth.component_type) else {
                return Err(ServiceError::CallbackFailed {
                    point: servicepoint.to_owned(),
                    reason: format!(
                        "component type '{}' not found in plan-outline '{}'",
                        synth.component_type, outline.name
                    ),
                });
            };
            if let Some(existing_comp) = plan.component_mut(&synth.component_type, &synth.name) {
                existing_comp.back_track = false;
                existing_comp.back_track_goal = None;
                for (k, v) in &synth.properties {
                    if !existing_comp.properties.iter().any(|(ek, _)| ek == k) {
                        existing_comp.properties.push((k.clone(), v.clone()));
                    }
                }
                for st in &comp_spec.states {
                    if existing_comp.state(&st.name).is_none() {
                        existing_comp.states.push(PlanStateEntry {
                            name: st.name.clone(),
                            status: PlanStatus::NotReached,
                            when: None,
                            post_action_status: PostActionStatus::NotReached,
                        });
                    }
                }
            } else {
                plan.components.push(PlanComponentEntry {
                    component_type: synth.component_type.clone(),
                    name: synth.name.clone(),
                    back_track: false,
                    back_track_goal: None,
                    states: comp_spec
                        .states
                        .iter()
                        .map(|st| PlanStateEntry {
                            name: st.name.clone(),
                            status: PlanStatus::NotReached,
                            when: None,
                            post_action_status: PostActionStatus::NotReached,
                        })
                        .collect(),
                    properties: synth.properties.clone(),
                });
            }
        }

        // Ensure `ncs:self` component always exists and sits at the end for coordination.
        if plan
            .component(SELF_COMPONENT_TYPE, SELF_COMPONENT_NAME)
            .is_none()
            && let Some(self_spec) = outline.component_types.get(SELF_COMPONENT_TYPE)
        {
            plan.components.push(PlanComponentEntry {
                component_type: SELF_COMPONENT_TYPE.to_owned(),
                name: SELF_COMPONENT_NAME.to_owned(),
                back_track: false,
                back_track_goal: None,
                states: self_spec
                    .states
                    .iter()
                    .map(|st| PlanStateEntry {
                        name: st.name.clone(),
                        status: PlanStatus::NotReached,
                        when: None,
                        post_action_status: PostActionStatus::NotReached,
                    })
                    .collect(),
                properties: Vec::new(),
            });
        }

        // 3. Advance (or back-track on regressed pre-condition) each non-`self` active component.
        for synth in &synthesized {
            if synth.component_type == SELF_COMPONENT_TYPE {
                continue;
            }
            let Some(comp_spec) = outline.component_types.get(&synth.component_type) else {
                continue;
            };
            self.advance_component(
                AdvanceArgs {
                    instance,
                    servicepoint,
                    comp_type: &synth.component_type,
                    comp_name: &synth.name,
                    comp_spec,
                    declaring_module: &outline.declaring_module,
                    prefixes: &prefixes,
                    service_path: &service_path,
                    variables: &synth.variables,
                    dry_run,
                },
                &mut work_data,
                &mut plan,
                &mut proplist,
                &mut work_configs,
                &mut work_memory,
                &mut work_kickers,
                &mut work_side_effects,
                &mut work_alarms,
                &mut state_previews,
                &mut enqueued_side_effects,
                &mut touched_devices,
                configs,
            )?;
        }

        // 4. Coordinate implicit `ncs:self` component.
        self.reconcile_self_component(
            instance,
            servicepoint,
            &outline,
            &prefixes,
            &service_path,
            &mut work_data,
            dry_run,
            &mut plan,
            &mut proplist,
            &mut work_configs,
            &mut work_memory,
            &mut work_alarms,
            &mut state_previews,
            &mut touched_devices,
            configs,
        )?;

        let (differences, targets) =
            self.compute_net_diffs(configs, &mut work_configs, &touched_devices)?;

        if !dry_run {
            let xml = encoder_xml(
                &work_data.extract(std::slice::from_ref(&service_path)),
                &EncodingOptions::default(),
            );
            *configs = work_configs;
            self.memory = work_memory;
            self.kickers = work_kickers;
            self.side_effects = work_side_effects;
            self.alarms = work_alarms;
            self.instances.insert(
                instance.clone(),
                NanoInstanceRecord {
                    servicepoint: servicepoint.to_owned(),
                    plan: plan.clone(),
                    data_xml: xml,
                    proplist,
                    component_vars,
                },
            );
        }

        let modified_data = (&work_data != data).then_some(work_data);

        Ok(NanoEvalOutput {
            instance: instance.clone(),
            plan,
            differences,
            targets,
            state_previews,
            is_zombie: false,
            fully_deleted: false,
            enqueued_side_effects,
            modified_data,
        })
    }

    /// Deletes a nano-service instance: moves it into `/ncs:zombies/service` and runs
    /// reverse-order back-tracking. Removes the zombie immediately if all states unwind.
    pub fn delete(
        &mut self,
        instance: &IdInstance,
        data: &DataTree,
        configs: &mut DevicesState,
        dry_run: bool,
    ) -> Result<NanoEvalOutput, ServiceError> {
        let zombie = if let Some(existing_zombie) = self.zombies.get(instance).cloned() {
            existing_zombie
        } else {
            let record = self.instances.get(instance).cloned().ok_or_else(|| {
                ServiceError::InstanceUnknown {
                    instance: instance.clone(),
                }
            })?;
            let component_proplists = record
                .plan
                .components
                .iter()
                .map(|c| {
                    (
                        (c.component_type.clone(), c.name.clone()),
                        c.properties.clone(),
                    )
                })
                .collect();
            ZombieService {
                instance: instance.clone(),
                servicepoint: record.servicepoint,
                plan: record.plan,
                data_xml: record.data_xml,
                proplist: record.proplist,
                component_proplists,
                component_vars: record.component_vars,
            }
        };

        self.backtrack_zombie(zombie, data, configs, false, None, dry_run)
    }

    /// Invokes a management action (`re-deploy`, `reactive-re-deploy`, `resurrect`, `force-back-track`)
    /// on a zombie service in `/ncs:zombies/service`.
    pub fn zombie_action(
        &mut self,
        instance: &IdInstance,
        action: ZombieAction,
        data: &DataTree,
        configs: &mut DevicesState,
    ) -> Result<NanoEvalOutput, ServiceError> {
        let zombie =
            self.zombies
                .get(instance)
                .cloned()
                .ok_or_else(|| ServiceError::InstanceUnknown {
                    instance: instance.clone(),
                })?;

        match action {
            ZombieAction::Redeploy | ZombieAction::ReactiveRedeploy => {
                self.backtrack_zombie(zombie, data, configs, false, None, false)
            }
            ZombieAction::ForceBackTrack { goal } => {
                self.backtrack_zombie(zombie, data, configs, true, goal, false)
            }
            ZombieAction::Resurrect => {
                // Capture rollback snapshot BEFORE mutating engine state so any error in
                // `create_or_update` leaves `zombies`, `kickers`, `instances`, and `configs` intact.
                let snap = self.snapshot();
                let configs_before = configs.clone();
                let sp = zombie.servicepoint.clone();
                let mut resurrected_plan = zombie.plan.clone();
                for comp in &mut resurrected_plan.components {
                    comp.back_track = false;
                    comp.back_track_goal = None;
                }
                self.zombies.remove(instance);
                self.kickers.remove_for_instance(instance);
                self.instances.insert(
                    instance.clone(),
                    NanoInstanceRecord {
                        servicepoint: sp.clone(),
                        plan: resurrected_plan,
                        data_xml: zombie.data_xml,
                        proplist: zombie.proplist,
                        component_vars: zombie.component_vars,
                    },
                );
                match self.create_or_update(instance, &sp, data, configs, false) {
                    Ok(output) => Ok(output),
                    Err(err) => {
                        self.restore(snap);
                        *configs = configs_before;
                        Err(err)
                    }
                }
            }
        }
    }

    /// Handles a committed data change (`difference` on `data`):
    /// looks up matching kickers via prefix index, re-evaluates them, coalesces triggers per
    /// instance, removes satisfied kickers, and runs `reactive-re-deploy` transactions.
    /// Resets the reactive chain counter first (use [`Self::on_data_commit_in_chain`] for
    /// consecutive reactive commits inside a cascade).
    pub fn on_data_commit(
        &mut self,
        data: &DataTree,
        difference: &Difference,
        configs: &mut DevicesState,
    ) -> Result<ReactiveOutcome, ServiceError> {
        self.loop_guard.reset();
        self.on_data_commit_in_chain(data, difference, configs)
    }

    /// Same as [`Self::on_data_commit`] without resetting the anti-loop chain counter.
    /// Repeated reactive triggers on the same instance beyond `max_reactive_chain` stop
    /// executing, mark the plan `failed`, and raise a clear [`NanoAlarm`].
    pub fn on_data_commit_in_chain(
        &mut self,
        data: &DataTree,
        difference: &Difference,
        configs: &mut DevicesState,
    ) -> Result<ReactiveOutcome, ServiceError> {
        let candidate_ids = self.kickers.candidate_ids(difference);
        let mut triggered_instances = BTreeSet::new();
        let mut satisfied_ids = Vec::new();

        for id in candidate_ids {
            let Some(kicker) = self.kickers.get(id).cloned() else {
                continue;
            };
            let prefixes = self.models.prefixes_for(&kicker.declaring_module);
            let Ok(service_path) = kicker.instance.path() else {
                continue;
            };
            let monitor = crate::nano::model::MonitorSpec {
                monitor_xpath: kicker.monitor_xpath.clone(),
                trigger_expr: kicker.trigger_expr.clone(),
                trigger_on_delete: kicker.trigger_on_delete,
            };
            let key = (kicker.component_type.clone(), kicker.component_name.clone());
            let vars = self
                .instances
                .get(&kicker.instance)
                .and_then(|r| r.component_vars.get(&key))
                .or_else(|| {
                    self.zombies
                        .get(&kicker.instance)
                        .and_then(|z| z.component_vars.get(&key))
                })
                .cloned()
                .unwrap_or_default();
            if evaluate_monitor(
                &monitor,
                data,
                Some(difference),
                &prefixes,
                &service_path,
                &vars,
            )? {
                satisfied_ids.push(id);
                triggered_instances.insert(kicker.instance.clone());
            }
        }

        // Remove satisfied kickers before re-deploying.
        for id in satisfied_ids {
            self.kickers.remove(id);
        }

        // Also check active instances whose already-reached create pre-conditions might have turned
        // false because `difference` touched a monitored path!
        for (inst, rec) in &self.instances {
            let Some((_, outline)) = self.models.resolve(&rec.servicepoint) else {
                continue;
            };
            let prefixes = self.models.prefixes_for(&outline.declaring_module);
            let Ok(service_path) = inst.path() else {
                continue;
            };
            'comp_loop: for comp in &rec.plan.components {
                if comp.component_type == SELF_COMPONENT_TYPE {
                    continue;
                }
                let Some(spec) = outline.component_types.get(&comp.component_type) else {
                    continue;
                };
                let vars = rec
                    .component_vars
                    .get(&(comp.component_type.clone(), comp.name.clone()))
                    .cloned()
                    .unwrap_or_default();
                for state_spec in &spec.states {
                    let is_reached = comp
                        .state(&state_spec.name)
                        .is_some_and(|s| s.status == PlanStatus::Reached);
                    if !is_reached {
                        continue;
                    }
                    if let Some(pre) = state_spec
                        .create
                        .as_ref()
                        .and_then(|c| c.pre_condition.as_ref())
                        && !evaluate_pre_condition(
                            pre,
                            data,
                            Some(difference),
                            &prefixes,
                            &service_path,
                            &vars,
                        )?
                    {
                        triggered_instances.insert(inst.clone());
                        break 'comp_loop;
                    }
                }
            }
        }

        self.run_reactive_triggers(triggered_instances, data, configs)
    }

    /// Executes all pending post-actions in `side-effect-queue` after commit, updates each
    /// transition's `post-action-status`, and triggers `reactive-re-deploy` for affected instances.
    pub fn process_side_effects(
        &mut self,
        executor: &dyn PostActionExecutor,
        data: &DataTree,
        configs: &mut DevicesState,
    ) -> Result<(Vec<SideEffectOutcome>, ReactiveOutcome), ServiceError> {
        let outcomes = self.side_effects.run_pending(executor);
        let triggered = self.apply_side_effect_outcomes(&outcomes);
        let reactive = self.run_reactive_triggers(triggered, data, configs)?;
        Ok((outcomes, reactive))
    }

    /// Retries a single failed or pending item in `side-effect-queue` and triggers
    /// `reactive-re-deploy` on its service instance.
    pub fn retry_side_effect(
        &mut self,
        id: u64,
        executor: &dyn PostActionExecutor,
        data: &DataTree,
        configs: &mut DevicesState,
    ) -> Result<(SideEffectOutcome, ReactiveOutcome), ServiceError> {
        let outcome = self.side_effects.retry(id, executor)?;
        let triggered = self.apply_side_effect_outcomes(std::slice::from_ref(&outcome));
        let reactive = self.run_reactive_triggers(triggered, data, configs)?;
        Ok((outcome, reactive))
    }

    /// Writes operational state for all active nano-service plans, `/tailf-ncs:zombies`, and
    /// `/tailf-ncs:side-effect-queue` into `tree`.
    pub fn write_operational_state(&self, tree: &mut DataTree) -> Result<(), ServiceError> {
        for (instance, rec) in &self.instances {
            if let Ok(path) = instance.path() {
                // Only write plan if the service node schema contains `plan`
                let schema_path = strip_predicates(&path);
                let plan_schema_path = format!("{schema_path}/plan");
                if tree.schema().node(&plan_schema_path).is_ok() {
                    rec.plan.write_to_data_tree(tree, &path)?;
                }
            }
        }
        if tree.schema().node("/tailf-ncs:zombies/service").is_ok() {
            for zombie in self.zombies.values() {
                let z_path = DataPath::from_steps(vec![
                    Step::simple(Some(MODULE_TAILF_NCS), "zombies"),
                    Step::new_value(
                        Some(MODULE_TAILF_NCS),
                        "service",
                        Predicate::Keys(vec![(
                            "service-path".to_owned(),
                            zombie.instance.text().to_owned(),
                        )]),
                    ),
                ]);
                let mut sp_steps = z_path.steps().to_vec();
                sp_steps.push(Step::simple(Some(MODULE_TAILF_NCS), "service-path"));
                tree.define_text(&DataPath::from_steps(sp_steps), zombie.instance.text())
                    .map_err(|e| ServiceError::Data(Box::new(e)))?;

                let mut pt_steps = z_path.steps().to_vec();
                pt_steps.push(Step::simple(Some(MODULE_TAILF_NCS), "servicepoint"));
                tree.define_text(&DataPath::from_steps(pt_steps), &zombie.servicepoint)
                    .map_err(|e| ServiceError::Data(Box::new(e)))?;

                zombie.plan.write_to_data_tree(tree, &z_path)?;
            }
        }
        self.side_effects.write_to_data_tree(tree)?;
        Ok(())
    }

    fn apply_side_effect_outcomes(
        &mut self,
        outcomes: &[SideEffectOutcome],
    ) -> BTreeSet<IdInstance> {
        let mut triggered = BTreeSet::new();
        for outcome in outcomes {
            let new_status = match (outcome.phase, outcome.succeeded) {
                (NanoTransitionPhase::Create, true) => PostActionStatus::CreateReached,
                (NanoTransitionPhase::Delete, true) => PostActionStatus::DeleteReached,
                (_, false) => PostActionStatus::Failed,
            };
            if let Some(rec) = self.instances.get_mut(&outcome.instance) {
                if let Some(comp) = rec
                    .plan
                    .component_mut(&outcome.component_type, &outcome.component_name)
                    && let Some(st) = comp.state_mut(&outcome.state)
                {
                    st.post_action_status = new_status;
                    if !outcome.succeeded {
                        st.status = PlanStatus::Failed;
                        rec.plan.failed = true;
                        rec.plan.error_message = outcome.error.clone();
                    } else if st.status == PlanStatus::Failed {
                        st.status = PlanStatus::Reached;
                        rec.plan.failed = false;
                        rec.plan.error_message = None;
                    }
                }
                if !outcome.succeeded {
                    self.alarms.push(NanoAlarm {
                        instance: outcome.instance.clone(),
                        servicepoint: rec.servicepoint.clone(),
                        message: format!(
                            "post-action failed on ({}, {}, {}): {}",
                            outcome.component_type,
                            outcome.component_name,
                            outcome.state,
                            outcome.error.as_deref().unwrap_or("unknown error")
                        ),
                        timestamp: self.clock.now_rfc3339(),
                    });
                }
                triggered.insert(outcome.instance.clone());
            } else if let Some(zombie) = self.zombies.get_mut(&outcome.instance) {
                if let Some(comp) = zombie
                    .plan
                    .component_mut(&outcome.component_type, &outcome.component_name)
                    && let Some(st) = comp.state_mut(&outcome.state)
                {
                    st.post_action_status = new_status;
                    if !outcome.succeeded {
                        st.status = PlanStatus::Failed;
                        zombie.plan.failed = true;
                        zombie.plan.error_message = outcome.error.clone();
                    } else if st.status == PlanStatus::Failed {
                        st.status = PlanStatus::Reached;
                        zombie.plan.failed = false;
                        zombie.plan.error_message = None;
                    }
                }
                if !outcome.succeeded {
                    self.alarms.push(NanoAlarm {
                        instance: outcome.instance.clone(),
                        servicepoint: zombie.servicepoint.clone(),
                        message: format!(
                            "post-action failed on ({}, {}, {}): {}",
                            outcome.component_type,
                            outcome.component_name,
                            outcome.state,
                            outcome.error.as_deref().unwrap_or("unknown error")
                        ),
                        timestamp: self.clock.now_rfc3339(),
                    });
                }
                triggered.insert(outcome.instance.clone());
            }
        }
        triggered
    }

    fn run_reactive_triggers(
        &mut self,
        triggered: BTreeSet<IdInstance>,
        data: &DataTree,
        configs: &mut DevicesState,
    ) -> Result<ReactiveOutcome, ServiceError> {
        let mut outcome = ReactiveOutcome::default();
        if triggered.is_empty() {
            return Ok(outcome);
        }
        let (allowed, looped) = self.loop_guard.check_and_record(triggered);
        for inst in looped {
            self.mark_loop_failed(&inst);
            outcome.loops_broken.push(inst);
        }
        for inst in allowed {
            if let Some(sp) = self.instances.get(&inst).map(|r| r.servicepoint.clone()) {
                let eval = self.create_or_update(&inst, &sp, data, configs, false)?;
                outcome.evaluations.push(eval);
            } else if self.zombies.contains_key(&inst) {
                let eval =
                    self.zombie_action(&inst, ZombieAction::ReactiveRedeploy, data, configs)?;
                outcome.evaluations.push(eval);
            }
        }
        Ok(outcome)
    }

    fn mark_loop_failed(&mut self, instance: &IdInstance) {
        self.kickers.remove_for_instance(instance);
        let msg = format!(
            "reactive re-deploy loop detected: exceeded limit of {} consecutive reactive triggers",
            self.loop_guard.max_chain_depth()
        );
        let now = self.clock.now_rfc3339();
        let servicepoint = if let Some(rec) = self.instances.get_mut(instance) {
            rec.plan.failed = true;
            rec.plan.error_message = Some(msg.clone());
            if let Some(self_comp) = rec
                .plan
                .component_mut(SELF_COMPONENT_TYPE, SELF_COMPONENT_NAME)
                && let Some(ready) = self_comp.state_mut(READY_STATE)
            {
                ready.status = PlanStatus::Failed;
                ready.when = Some(now.clone());
            }
            rec.servicepoint.clone()
        } else if let Some(zombie) = self.zombies.get_mut(instance) {
            zombie.plan.failed = true;
            zombie.plan.error_message = Some(msg.clone());
            zombie.servicepoint.clone()
        } else {
            "unknown".to_owned()
        };
        self.alarms.push(NanoAlarm {
            instance: instance.clone(),
            servicepoint,
            message: msg,
            timestamp: now,
        });
    }

    fn synthesize_behavior_tree(
        &self,
        nodes: &[BehaviorNode],
        data: &DataTree,
        service_path: &DataPath,
        prefixes: &Prefixes,
        declaring_module: &str,
    ) -> Result<Vec<SynthesizedComponent>, ServiceError> {
        let mut out = Vec::new();
        let vars = BTreeMap::new();
        self.eval_behavior_nodes(
            nodes,
            data,
            service_path,
            service_path,
            prefixes,
            declaring_module,
            &vars,
            &mut out,
            0,
        )?;
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_behavior_nodes(
        &self,
        nodes: &[BehaviorNode],
        data: &DataTree,
        service_path: &DataPath,
        context_path: &DataPath,
        prefixes: &Prefixes,
        declaring_module: &str,
        parent_vars: &BTreeMap<String, String>,
        out: &mut Vec<SynthesizedComponent>,
        depth: usize,
    ) -> Result<(), ServiceError> {
        if depth > 64 {
            return Err(ServiceError::CallbackFailed {
                point: declaring_module.to_owned(),
                reason: "service-behavior-tree evaluation depth exceeded".to_owned(),
            });
        }
        for node in nodes {
            match node {
                BehaviorNode::Selector {
                    when,
                    variables,
                    children,
                } => {
                    if let Some(cond) = when
                        && !eval_xpath_bool(
                            cond,
                            data,
                            service_path,
                            context_path,
                            prefixes,
                            parent_vars,
                        )?
                    {
                        continue;
                    }
                    let mut vars = parent_vars.clone();
                    for v in variables {
                        let val = eval_xpath_string(
                            &v.value_expr,
                            data,
                            service_path,
                            context_path,
                            prefixes,
                            &vars,
                        )?;
                        vars.insert(v.name.clone(), val);
                    }
                    self.eval_behavior_nodes(
                        children,
                        data,
                        service_path,
                        context_path,
                        prefixes,
                        declaring_module,
                        &vars,
                        out,
                        depth + 1,
                    )?;
                }
                BehaviorNode::Multiplier {
                    foreach_expr,
                    when,
                    variables,
                    children,
                } => {
                    let matched_nodes = eval_xpath_nodes(
                        foreach_expr,
                        data,
                        service_path,
                        context_path,
                        prefixes,
                        parent_vars,
                    )?;
                    for item_path in matched_nodes {
                        if let Some(cond) = when
                            && !eval_xpath_bool(
                                cond,
                                data,
                                service_path,
                                &item_path,
                                prefixes,
                                parent_vars,
                            )?
                        {
                            continue;
                        }
                        let mut vars = parent_vars.clone();
                        for v in variables {
                            let val = eval_xpath_string(
                                &v.value_expr,
                                data,
                                service_path,
                                &item_path,
                                prefixes,
                                &vars,
                            )?;
                            vars.insert(v.name.clone(), val);
                        }
                        self.eval_behavior_nodes(
                            children,
                            data,
                            service_path,
                            &item_path,
                            prefixes,
                            declaring_module,
                            &vars,
                            out,
                            depth + 1,
                        )?;
                    }
                }
                BehaviorNode::CreateComponent {
                    name_expr,
                    component_type_ref,
                    when,
                    properties,
                } => {
                    if let Some(cond) = when
                        && !eval_xpath_bool(
                            cond,
                            data,
                            service_path,
                            context_path,
                            prefixes,
                            parent_vars,
                        )?
                    {
                        continue;
                    }
                    let name = eval_xpath_string(
                        name_expr,
                        data,
                        service_path,
                        context_path,
                        prefixes,
                        parent_vars,
                    )?;
                    let mut props = Vec::with_capacity(properties.len());
                    for p in properties {
                        let resolved = eval_xpath_string(
                            &p.value,
                            data,
                            service_path,
                            context_path,
                            prefixes,
                            parent_vars,
                        )
                        .unwrap_or_else(|_| p.value.clone());
                        props.push((p.name.clone(), resolved));
                    }
                    let already = out
                        .iter()
                        .any(|c| c.component_type == *component_type_ref && c.name == name);
                    if !already {
                        out.push(SynthesizedComponent {
                            component_type: component_type_ref.clone(),
                            name,
                            variables: parent_vars.clone(),
                            properties: props,
                        });
                    }
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn advance_component(
        &self,
        args: AdvanceArgs<'_>,
        work_data: &mut DataTree,
        plan: &mut NanoPlan,
        proplist: &mut Properties,
        work_configs: &mut DevicesState,
        work_memory: &mut ServiceMemory,
        work_kickers: &mut KickerRegistry,
        work_side_effects: &mut SideEffectQueue,
        work_alarms: &mut Vec<NanoAlarm>,
        state_previews: &mut Vec<NanoStatePreview>,
        enqueued_side_effects: &mut Vec<u64>,
        touched_devices: &mut BTreeSet<String>,
        base_configs: &DevicesState,
    ) -> Result<(), ServiceError> {
        // First check if any already-reached state's create pre-condition turned false -> back-track!
        let mut regressed_idx: Option<usize> = None;
        for (idx, state_spec) in args.comp_spec.states.iter().enumerate() {
            let is_reached = plan
                .component(args.comp_type, args.comp_name)
                .and_then(|c| c.state(&state_spec.name))
                .is_some_and(|s| s.status == PlanStatus::Reached);
            if !is_reached {
                break;
            }
            if let Some(pre) = state_spec
                .create
                .as_ref()
                .and_then(|c| c.pre_condition.as_ref())
                && !evaluate_pre_condition(
                    pre,
                    work_data,
                    None,
                    args.prefixes,
                    args.service_path,
                    args.variables,
                )?
            {
                regressed_idx = Some(idx);
                break;
            }
        }
        if let Some(stop_idx) = regressed_idx {
            let goal = if stop_idx == 0 {
                None
            } else {
                Some(args.comp_spec.states[stop_idx - 1].name.clone())
            };
            let undone = self.backtrack_component(
                BacktrackArgs {
                    instance: args.instance,
                    servicepoint: args.servicepoint,
                    comp_type: args.comp_type,
                    comp_name: args.comp_name,
                    comp_spec: args.comp_spec,
                    declaring_module: args.declaring_module,
                    prefixes: args.prefixes,
                    service_path: args.service_path,
                    variables: args.variables,
                    force: false,
                    goal_state: goal.as_deref(),
                    is_zombie: false,
                    dry_run: args.dry_run,
                },
                work_data,
                plan,
                proplist,
                work_configs,
                work_memory,
                work_kickers,
                work_side_effects,
                state_previews,
                enqueued_side_effects,
                touched_devices,
                base_configs,
            )?;
            if !undone {
                // Blocked by a delete pre-condition while back-tracking; do not advance forward.
                return Ok(());
            }
            if let Some(comp) = plan.component_mut(args.comp_type, args.comp_name) {
                comp.back_track = false;
                comp.back_track_goal = None;
            }
        }

        // Now advance states in outline order.
        for state_spec in &args.comp_spec.states {
            let (cur_status, cur_pa_status) = plan
                .component(args.comp_type, args.comp_name)
                .and_then(|c| c.state(&state_spec.name))
                .map(|s| (s.status, s.post_action_status))
                .unwrap_or((PlanStatus::NotReached, PostActionStatus::NotReached));

            if cur_status == PlanStatus::Reached {
                if let Some(pa) = state_spec
                    .create
                    .as_ref()
                    .and_then(|c| c.post_action.as_ref())
                    && pa.sync
                {
                    match cur_pa_status {
                        PostActionStatus::CreateReached => {}
                        PostActionStatus::Failed => return Ok(()),
                        _ => return Ok(()),
                    }
                }
                continue;
            }

            // Evaluate create pre-condition if declared.
            if let Some(pre) = state_spec
                .create
                .as_ref()
                .and_then(|c| c.pre_condition.as_ref())
            {
                let satisfied = evaluate_pre_condition(
                    pre,
                    work_data,
                    None,
                    args.prefixes,
                    args.service_path,
                    args.variables,
                )?;
                if !satisfied {
                    if !args.dry_run {
                        for monitor in pre.monitors() {
                            work_kickers.install(DataKicker {
                                id: 0,
                                instance: args.instance.clone(),
                                servicepoint: args.servicepoint.to_owned(),
                                component_type: args.comp_type.to_owned(),
                                component_name: args.comp_name.to_owned(),
                                state: state_spec.name.clone(),
                                phase: KickerPhase::Create,
                                monitor_xpath: monitor.monitor_xpath.clone(),
                                trigger_expr: monitor.trigger_expr.clone(),
                                trigger_on_delete: monitor.trigger_on_delete,
                                is_zombie: false,
                                declaring_module: args.declaring_module.to_owned(),
                            });
                        }
                    }
                    // Progression stops at the first state whose pre-condition is false.
                    break;
                }
            }

            // Execute create callback (template or Python or Rust) if registered.
            let cb_impl = self.callbacks.get(
                args.servicepoint,
                args.comp_type,
                &state_spec.name,
                args.prefixes,
                args.declaring_module,
            );
            let mut effects_for_state = Vec::new();
            let mut unshared_for_state = Vec::new();
            let mut callback_marked_failed = false;
            if let Some(imp) = cb_impl {
                let comp_props = plan
                    .component(args.comp_type, args.comp_name)
                    .map(|c| c.properties.clone())
                    .unwrap_or_default();
                match self.invoke_state_callback(
                    &imp,
                    NanoTransitionPhase::Create,
                    args.servicepoint,
                    args.instance,
                    args.comp_type,
                    args.comp_name,
                    &state_spec.name,
                    work_data,
                    work_configs,
                    plan,
                    proplist,
                    &comp_props,
                    args.variables,
                ) {
                    Ok((res, unshared, maybe_data)) => {
                        if let Some(new_pl) = res.proplist {
                            *proplist = new_pl;
                        }
                        if let Some(new_cpl) = res.component_proplist
                            && let Some(c) = plan.component_mut(args.comp_type, args.comp_name)
                        {
                            c.properties = new_cpl;
                        }
                        if let Some((before_seed, mut after_data)) = maybe_data {
                            callback_marked_failed = sync_plan_from_data_tree(
                                plan,
                                &before_seed,
                                &after_data,
                                args.service_path,
                                (args.prefixes, args.declaring_module),
                                (args.comp_type, args.comp_name, &state_spec.name),
                            );
                            strip_seeded_plan(&mut after_data, work_data, args.service_path);
                            *work_data = after_data;
                        }
                        effects_for_state = res.effects;
                        unshared_for_state = unshared;
                    }
                    Err(err) => {
                        let msg = err.to_string();
                        let now = self.clock.now_rfc3339();
                        if let Some(c) = plan.component_mut(args.comp_type, args.comp_name)
                            && let Some(st) = c.state_mut(&state_spec.name)
                        {
                            st.status = PlanStatus::Failed;
                            st.when = Some(now.clone());
                        }
                        plan.failed = true;
                        plan.error_message = Some(msg.clone());
                        work_alarms.push(NanoAlarm {
                            instance: args.instance.clone(),
                            servicepoint: args.servicepoint.to_owned(),
                            message: msg,
                            timestamp: now,
                        });
                        break;
                    }
                }
            }

            // Record effects into per-(instance, component_type, component_name, state) FASTMAP memory!
            let state_mem_id = IdInstance::for_nano_state(
                args.instance,
                args.comp_type,
                args.comp_name,
                &state_spec.name,
            );
            if work_memory.contains(&state_mem_id) {
                self.prepare_state_configs(
                    work_memory,
                    &state_mem_id,
                    base_configs,
                    work_configs,
                    touched_devices,
                )?;
                work_memory.inverse(&state_mem_id, work_configs)?;
            }
            if !effects_for_state.is_empty() {
                for eff in &effects_for_state {
                    touched_devices.insert(eff.device.clone());
                    self.ensure_device_config(&eff.device, base_configs, work_configs)?;
                }
                work_memory.record(
                    &state_mem_id,
                    work_configs,
                    &Effects::new(effects_for_state.clone()),
                )?;
            }
            for eff in &unshared_for_state {
                touched_devices.insert(eff.device.clone());
                self.ensure_device_config(&eff.device, base_configs, work_configs)?;
                apply_direct_effect(work_configs, eff)?;
            }

            if callback_marked_failed {
                let now = self.clock.now_rfc3339();
                plan.failed = true;
                let msg = plan.error_message.clone().unwrap_or_else(|| {
                    format!(
                        "state '{}' on component '{}' marked failed by callback",
                        state_spec.name, args.comp_name
                    )
                });
                plan.error_message = Some(msg.clone());
                work_alarms.push(NanoAlarm {
                    instance: args.instance.clone(),
                    servicepoint: args.servicepoint.to_owned(),
                    message: msg,
                    timestamp: now,
                });
                break;
            }

            // Handle post-action (never executed or enqueued in dry-run!).
            let mut post_action_skipped_dry_run = None;
            let mut waiting_sync_post_action = false;
            if let Some(pa) = state_spec
                .create
                .as_ref()
                .and_then(|c| c.post_action.as_ref())
            {
                if args.dry_run {
                    post_action_skipped_dry_run = Some(pa.action_name.clone());
                } else if let Some(item_id) = work_side_effects.enqueue(
                    args.instance.clone(),
                    args.servicepoint.to_owned(),
                    args.comp_type.to_owned(),
                    args.comp_name.to_owned(),
                    state_spec.name.clone(),
                    NanoTransitionPhase::Create,
                    pa.node_xpath.clone(),
                    pa.action_name.clone(),
                    pa.sync,
                ) {
                    enqueued_side_effects.push(item_id);
                    if let Some(c) = plan.component_mut(args.comp_type, args.comp_name)
                        && let Some(st) = c.state_mut(&state_spec.name)
                    {
                        st.post_action_status = PostActionStatus::CreateInit;
                    }
                    if pa.sync {
                        waiting_sync_post_action = true;
                    }
                } else if pa.sync {
                    let done = plan
                        .component(args.comp_type, args.comp_name)
                        .and_then(|c| c.state(&state_spec.name))
                        .is_some_and(|s| s.post_action_status == PostActionStatus::CreateReached);
                    if !done {
                        waiting_sync_post_action = true;
                    }
                }
            }

            state_previews.push(NanoStatePreview {
                component_type: args.comp_type.to_owned(),
                component_name: args.comp_name.to_owned(),
                state: state_spec.name.clone(),
                phase: NanoTransitionPhase::Create,
                effects: effects_for_state,
                post_action_skipped_dry_run,
            });

            // Mark state Reached and clear any stale Delete post-action deduplication key!
            work_side_effects.reset_transition(
                args.instance,
                args.comp_type,
                args.comp_name,
                &state_spec.name,
                NanoTransitionPhase::Delete,
            );
            let now = self.clock.now_rfc3339();
            if let Some(c) = plan.component_mut(args.comp_type, args.comp_name)
                && let Some(st) = c.state_mut(&state_spec.name)
            {
                st.status = PlanStatus::Reached;
                st.when = Some(now);
            }

            if waiting_sync_post_action {
                // `ncs:sync`: component waits for post-action completion before advancing further.
                break;
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn backtrack_component(
        &self,
        args: BacktrackArgs<'_>,
        work_data: &mut DataTree,
        plan: &mut NanoPlan,
        proplist: &mut Properties,
        work_configs: &mut DevicesState,
        work_memory: &mut ServiceMemory,
        work_kickers: &mut KickerRegistry,
        work_side_effects: &mut SideEffectQueue,
        state_previews: &mut Vec<NanoStatePreview>,
        enqueued_side_effects: &mut Vec<u64>,
        touched_devices: &mut BTreeSet<String>,
        base_configs: &DevicesState,
    ) -> Result<bool, ServiceError> {
        if let Some(comp) = plan.component_mut(args.comp_type, args.comp_name) {
            comp.back_track = true;
            comp.back_track_goal = args.goal_state.map(str::to_owned);
        }

        // Walk states in strict REVERSE order!
        for state_spec in args.comp_spec.states.iter().rev() {
            if args.goal_state == Some(state_spec.name.as_str()) {
                break;
            }
            let (cur_status, cur_pa_status) = plan
                .component(args.comp_type, args.comp_name)
                .and_then(|c| c.state(&state_spec.name))
                .map(|s| (s.status, s.post_action_status))
                .unwrap_or((PlanStatus::NotReached, PostActionStatus::NotReached));
            if cur_status == PlanStatus::NotReached {
                continue;
            }

            let already_deleted = work_side_effects.has_seen_transition(
                args.instance,
                args.comp_type,
                args.comp_name,
                &state_spec.name,
                NanoTransitionPhase::Delete,
            );
            if already_deleted {
                if !args.force
                    && !args.dry_run
                    && matches!(
                        cur_pa_status,
                        PostActionStatus::DeleteInit | PostActionStatus::Failed
                    )
                {
                    return Ok(false);
                }
                // `cb_nano_delete` and FASTMAP inversion already ran when the delete post-action
                // was queued; finalize the unwind without invoking `cb_nano_delete` a second time.
                work_side_effects.reset_transition(
                    args.instance,
                    args.comp_type,
                    args.comp_name,
                    &state_spec.name,
                    NanoTransitionPhase::Create,
                );
                work_side_effects.reset_transition(
                    args.instance,
                    args.comp_type,
                    args.comp_name,
                    &state_spec.name,
                    NanoTransitionPhase::Delete,
                );
                if let Some(c) = plan.component_mut(args.comp_type, args.comp_name)
                    && let Some(st) = c.state_mut(&state_spec.name)
                {
                    st.status = PlanStatus::NotReached;
                    st.when = None;
                    st.post_action_status = PostActionStatus::NotReached;
                }
                continue;
            }

            // Check delete pre-condition unless forced.
            if !args.force
                && let Some(pre) = state_spec
                    .delete
                    .as_ref()
                    .and_then(|d| d.pre_condition.as_ref())
            {
                let satisfied = evaluate_pre_condition(
                    pre,
                    work_data,
                    None,
                    args.prefixes,
                    args.service_path,
                    args.variables,
                )?;
                if !satisfied {
                    if !args.dry_run {
                        for monitor in pre.monitors() {
                            work_kickers.install(DataKicker {
                                id: 0,
                                instance: args.instance.clone(),
                                servicepoint: args.servicepoint.to_owned(),
                                component_type: args.comp_type.to_owned(),
                                component_name: args.comp_name.to_owned(),
                                state: state_spec.name.clone(),
                                phase: KickerPhase::Delete,
                                monitor_xpath: monitor.monitor_xpath.clone(),
                                trigger_expr: monitor.trigger_expr.clone(),
                                trigger_on_delete: monitor.trigger_on_delete,
                                is_zombie: args.is_zombie,
                                declaring_module: args.declaring_module.to_owned(),
                            });
                        }
                    }
                    return Ok(false);
                }
            }

            // 1. Reverse this state's FASTMAP memory first!
            let state_mem_id = IdInstance::for_nano_state(
                args.instance,
                args.comp_type,
                args.comp_name,
                &state_spec.name,
            );
            let mut preview_effects = Vec::new();
            if work_memory.contains(&state_mem_id) {
                self.prepare_state_configs(
                    work_memory,
                    &state_mem_id,
                    base_configs,
                    work_configs,
                    touched_devices,
                )?;
                if let Ok(mods) = work_memory.inverse_modifications(&state_mem_id) {
                    for m in mods {
                        preview_effects.push(DeviceEffect {
                            device: m.device,
                            path: m.path,
                            operation: m.operation,
                            value: m.value,
                            insertion: m.position,
                        });
                    }
                }
                work_memory.inverse(&state_mem_id, work_configs)?;
            }

            // 2. Invoke `delete` callback if registered (side-effect free, safe in dry-run!).
            if let Some(imp) = self.callbacks.get(
                args.servicepoint,
                args.comp_type,
                &state_spec.name,
                args.prefixes,
                args.declaring_module,
            ) {
                let comp_props = plan
                    .component(args.comp_type, args.comp_name)
                    .map(|c| c.properties.clone())
                    .unwrap_or_default();
                let (res, unshared, maybe_data) = self.invoke_state_callback(
                    &imp,
                    NanoTransitionPhase::Delete,
                    args.servicepoint,
                    args.instance,
                    args.comp_type,
                    args.comp_name,
                    &state_spec.name,
                    work_data,
                    work_configs,
                    plan,
                    proplist,
                    &comp_props,
                    args.variables,
                )?;
                if let Some(new_pl) = res.proplist {
                    *proplist = new_pl;
                }
                if let Some(new_cpl) = res.component_proplist
                    && let Some(c) = plan.component_mut(args.comp_type, args.comp_name)
                {
                    c.properties = new_cpl;
                }
                if let Some((before_seed, mut after_data)) = maybe_data {
                    let _ = sync_plan_from_data_tree(
                        plan,
                        &before_seed,
                        &after_data,
                        args.service_path,
                        (args.prefixes, args.declaring_module),
                        (args.comp_type, args.comp_name, &state_spec.name),
                    );
                    strip_seeded_plan(&mut after_data, work_data, args.service_path);
                    *work_data = after_data;
                }
                for eff in res.effects.iter().chain(&unshared) {
                    touched_devices.insert(eff.device.clone());
                    self.ensure_device_config(&eff.device, base_configs, work_configs)?;
                    apply_direct_effect(work_configs, eff)?;
                }
                preview_effects.extend(res.effects);
                preview_effects.extend(unshared);
            }

            // 3. Handle delete post-action if declared (never in dry-run).
            let mut post_action_skipped_dry_run = None;
            let mut waiting_delete_pa = false;
            if let Some(pa) = state_spec
                .delete
                .as_ref()
                .and_then(|d| d.post_action.as_ref())
            {
                if args.dry_run {
                    post_action_skipped_dry_run = Some(pa.action_name.clone());
                } else if !args.force {
                    if let Some(item_id) = work_side_effects.enqueue(
                        args.instance.clone(),
                        args.servicepoint.to_owned(),
                        args.comp_type.to_owned(),
                        args.comp_name.to_owned(),
                        state_spec.name.clone(),
                        NanoTransitionPhase::Delete,
                        pa.node_xpath.clone(),
                        pa.action_name.clone(),
                        pa.sync,
                    ) {
                        enqueued_side_effects.push(item_id);
                        if let Some(c) = plan.component_mut(args.comp_type, args.comp_name)
                            && let Some(st) = c.state_mut(&state_spec.name)
                        {
                            st.post_action_status = PostActionStatus::DeleteInit;
                        }
                        if pa.sync {
                            waiting_delete_pa = true;
                        }
                    } else if pa.sync {
                        let done = plan
                            .component(args.comp_type, args.comp_name)
                            .and_then(|c| c.state(&state_spec.name))
                            .is_some_and(|s| {
                                s.post_action_status == PostActionStatus::DeleteReached
                            });
                        if !done {
                            waiting_delete_pa = true;
                        }
                    }
                }
            }

            state_previews.push(NanoStatePreview {
                component_type: args.comp_type.to_owned(),
                component_name: args.comp_name.to_owned(),
                state: state_spec.name.clone(),
                phase: NanoTransitionPhase::Delete,
                effects: preview_effects,
                post_action_skipped_dry_run,
            });

            if waiting_delete_pa {
                return Ok(false);
            }

            work_side_effects.reset_transition(
                args.instance,
                args.comp_type,
                args.comp_name,
                &state_spec.name,
                NanoTransitionPhase::Create,
            );
            work_side_effects.reset_transition(
                args.instance,
                args.comp_type,
                args.comp_name,
                &state_spec.name,
                NanoTransitionPhase::Delete,
            );
            if let Some(c) = plan.component_mut(args.comp_type, args.comp_name)
                && let Some(st) = c.state_mut(&state_spec.name)
            {
                st.status = PlanStatus::NotReached;
                st.when = None;
                st.post_action_status = PostActionStatus::NotReached;
            }
        }

        Ok(true)
    }

    #[allow(clippy::too_many_arguments)]
    fn backtrack_zombie(
        &mut self,
        mut zombie: ZombieService,
        data: &DataTree,
        configs: &mut DevicesState,
        force: bool,
        goal: Option<String>,
        dry_run: bool,
    ) -> Result<NanoEvalOutput, ServiceError> {
        let outline = self
            .models
            .resolve(&zombie.servicepoint)
            .ok_or_else(|| ServiceError::UnknownServicePoint {
                point: zombie.servicepoint.clone(),
            })?
            .1
            .clone();
        let prefixes = self.models.prefixes_for(&outline.declaring_module);
        let service_path = zombie.instance.path()?;
        let normalized_goal = goal
            .as_deref()
            .map(|g| normalize_identity(g, &prefixes, &outline.declaring_module));

        let mut work_data = data.clone();
        let mut work_configs = configs.clone();
        let mut work_memory = self.memory.clone();
        let mut work_kickers = self.kickers.clone();
        let mut work_side_effects = self.side_effects.clone();
        let mut state_previews = Vec::new();
        let mut enqueued_side_effects = Vec::new();
        let mut touched_devices = BTreeSet::new();

        if !dry_run {
            work_kickers.remove_for_instance(&zombie.instance);
        }

        // First mark `self` `ready` back to NotReached (and undo any self ready memory).
        let self_ready_mem = IdInstance::for_nano_state(
            &zombie.instance,
            SELF_COMPONENT_TYPE,
            SELF_COMPONENT_NAME,
            READY_STATE,
        );
        if work_memory.contains(&self_ready_mem) {
            self.prepare_state_configs(
                &work_memory,
                &self_ready_mem,
                configs,
                &mut work_configs,
                &mut touched_devices,
            )?;
            work_memory.inverse(&self_ready_mem, &mut work_configs)?;
        }
        if let Some(self_comp) = zombie
            .plan
            .component_mut(SELF_COMPONENT_TYPE, SELF_COMPONENT_NAME)
        {
            self_comp.back_track = true;
            if let Some(ready) = self_comp.state_mut(READY_STATE) {
                ready.status = PlanStatus::NotReached;
                ready.when = None;
            }
        }

        let comp_list: Vec<(String, String)> = zombie
            .plan
            .components
            .iter()
            .filter(|c| c.component_type != SELF_COMPONENT_TYPE)
            .map(|c| (c.component_type.clone(), c.name.clone()))
            .collect();

        let mut all_undone = true;
        for (comp_type, comp_name) in comp_list.into_iter().rev() {
            let Some(comp_spec) = outline.component_types.get(&comp_type) else {
                continue;
            };
            let vars = zombie
                .component_vars
                .get(&(comp_type.clone(), comp_name.clone()))
                .cloned()
                .unwrap_or_default();
            let undone = self.backtrack_component(
                BacktrackArgs {
                    instance: &zombie.instance,
                    servicepoint: &zombie.servicepoint,
                    comp_type: &comp_type,
                    comp_name: &comp_name,
                    comp_spec,
                    declaring_module: &outline.declaring_module,
                    prefixes: &prefixes,
                    service_path: &service_path,
                    variables: &vars,
                    force,
                    goal_state: normalized_goal.as_deref(),
                    is_zombie: true,
                    dry_run,
                },
                &mut work_data,
                &mut zombie.plan,
                &mut zombie.proplist,
                &mut work_configs,
                &mut work_memory,
                &mut work_kickers,
                &mut work_side_effects,
                &mut state_previews,
                &mut enqueued_side_effects,
                &mut touched_devices,
                configs,
            )?;
            if !undone {
                all_undone = false;
            }
        }

        let fully_deleted = all_undone && normalized_goal.is_none();
        if fully_deleted {
            // Also unwind `self` `init`.
            if let Some(self_comp) = zombie
                .plan
                .component_mut(SELF_COMPONENT_TYPE, SELF_COMPONENT_NAME)
            {
                for st in &mut self_comp.states {
                    st.status = PlanStatus::NotReached;
                    st.when = None;
                }
            }
            work_kickers.remove_for_instance(&zombie.instance);
            work_side_effects.clear_instance(&zombie.instance);
        }

        let (differences, targets) =
            self.compute_net_diffs(configs, &mut work_configs, &touched_devices)?;

        if !dry_run {
            *configs = work_configs;
            self.memory = work_memory;
            self.kickers = work_kickers;
            self.side_effects = work_side_effects;
            self.instances.remove(&zombie.instance);
            if fully_deleted {
                self.zombies.remove(&zombie.instance);
            } else {
                self.zombies.insert(zombie.instance.clone(), zombie.clone());
            }
        }

        let modified_data = (&work_data != data).then_some(work_data);

        Ok(NanoEvalOutput {
            instance: zombie.instance,
            plan: zombie.plan,
            differences,
            targets,
            state_previews,
            is_zombie: !fully_deleted,
            fully_deleted,
            enqueued_side_effects,
            modified_data,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn reconcile_self_component(
        &self,
        instance: &IdInstance,
        servicepoint: &str,
        outline: &PlanOutline,
        prefixes: &Prefixes,
        service_path: &DataPath,
        work_data: &mut DataTree,
        dry_run: bool,
        plan: &mut NanoPlan,
        proplist: &mut Properties,
        work_configs: &mut DevicesState,
        work_memory: &mut ServiceMemory,
        work_alarms: &mut Vec<NanoAlarm>,
        state_previews: &mut Vec<NanoStatePreview>,
        touched_devices: &mut BTreeSet<String>,
        base_configs: &DevicesState,
    ) -> Result<(), ServiceError> {
        let now = self.clock.now_rfc3339();
        // `self` `init` is always reached once the service exists.
        if let Some(self_comp) = plan.component_mut(SELF_COMPONENT_TYPE, SELF_COMPONENT_NAME)
            && let Some(init) = self_comp.state_mut(INIT_STATE)
            && init.status == PlanStatus::NotReached
        {
            init.status = PlanStatus::Reached;
            init.when = Some(now.clone());
        }

        let any_failed = plan.components.iter().any(|c| {
            c.component_type != SELF_COMPONENT_TYPE
                && c.states.iter().any(|s| {
                    s.status == PlanStatus::Failed
                        || s.post_action_status == PostActionStatus::Failed
                })
        });

        let all_others_ready = plan.components.iter().all(|c| {
            if c.component_type == SELF_COMPONENT_TYPE {
                return true;
            }
            if c.back_track {
                return false;
            }
            let ready_reached = c
                .state(READY_STATE)
                .is_some_and(|s| s.status == PlanStatus::Reached);
            let no_pending_sync = !c.states.iter().any(|s| {
                matches!(
                    s.post_action_status,
                    PostActionStatus::CreateInit | PostActionStatus::DeleteInit
                )
            });
            ready_reached && no_pending_sync
        });

        let self_ready_mem = IdInstance::for_nano_state(
            instance,
            SELF_COMPONENT_TYPE,
            SELF_COMPONENT_NAME,
            READY_STATE,
        );

        if any_failed {
            plan.failed = true;
            if let Some(self_comp) = plan.component_mut(SELF_COMPONENT_TYPE, SELF_COMPONENT_NAME)
                && let Some(ready) = self_comp.state_mut(READY_STATE)
            {
                ready.status = PlanStatus::Failed;
                ready.when = Some(now);
            }
            return Ok(());
        }

        if all_others_ready {
            let already_ready = plan
                .component(SELF_COMPONENT_TYPE, SELF_COMPONENT_NAME)
                .and_then(|c| c.state(READY_STATE))
                .is_some_and(|s| s.status == PlanStatus::Reached);
            if !already_ready {
                let mut effects_for_self = Vec::new();
                let mut unshared_for_self = Vec::new();
                let mut self_marked_failed = false;
                if let Some(imp) = self.callbacks.get(
                    servicepoint,
                    SELF_COMPONENT_TYPE,
                    READY_STATE,
                    prefixes,
                    &outline.declaring_module,
                ) {
                    let empty_vars = BTreeMap::new();
                    let comp_props = plan
                        .component(SELF_COMPONENT_TYPE, SELF_COMPONENT_NAME)
                        .map(|c| c.properties.clone())
                        .unwrap_or_default();
                    match self.invoke_state_callback(
                        &imp,
                        NanoTransitionPhase::Create,
                        servicepoint,
                        instance,
                        SELF_COMPONENT_TYPE,
                        SELF_COMPONENT_NAME,
                        READY_STATE,
                        work_data,
                        work_configs,
                        plan,
                        proplist,
                        &comp_props,
                        &empty_vars,
                    ) {
                        Ok((res, unshared, maybe_data)) => {
                            if let Some(new_pl) = res.proplist {
                                *proplist = new_pl;
                            }
                            if let Some((before_seed, mut after_data)) = maybe_data {
                                self_marked_failed = sync_plan_from_data_tree(
                                    plan,
                                    &before_seed,
                                    &after_data,
                                    service_path,
                                    (prefixes, &outline.declaring_module),
                                    (SELF_COMPONENT_TYPE, SELF_COMPONENT_NAME, READY_STATE),
                                );
                                strip_seeded_plan(&mut after_data, work_data, service_path);
                                *work_data = after_data;
                            }
                            effects_for_self = res.effects;
                            unshared_for_self = unshared;
                        }
                        Err(err) => {
                            let msg = err.to_string();
                            plan.failed = true;
                            plan.error_message = Some(msg.clone());
                            if let Some(self_comp) =
                                plan.component_mut(SELF_COMPONENT_TYPE, SELF_COMPONENT_NAME)
                                && let Some(ready) = self_comp.state_mut(READY_STATE)
                            {
                                ready.status = PlanStatus::Failed;
                                ready.when = Some(now.clone());
                            }
                            work_alarms.push(NanoAlarm {
                                instance: instance.clone(),
                                servicepoint: servicepoint.to_owned(),
                                message: msg,
                                timestamp: now,
                            });
                            return Ok(());
                        }
                    }
                }
                if !effects_for_self.is_empty() {
                    if work_memory.contains(&self_ready_mem) {
                        self.prepare_state_configs(
                            work_memory,
                            &self_ready_mem,
                            base_configs,
                            work_configs,
                            touched_devices,
                        )?;
                        work_memory.inverse(&self_ready_mem, work_configs)?;
                    }
                    for eff in &effects_for_self {
                        touched_devices.insert(eff.device.clone());
                        self.ensure_device_config(&eff.device, base_configs, work_configs)?;
                    }
                    work_memory.record(
                        &self_ready_mem,
                        work_configs,
                        &Effects::new(effects_for_self.clone()),
                    )?;
                }
                for eff in &unshared_for_self {
                    touched_devices.insert(eff.device.clone());
                    self.ensure_device_config(&eff.device, base_configs, work_configs)?;
                    apply_direct_effect(work_configs, eff)?;
                }
                if self_marked_failed {
                    plan.failed = true;
                    let msg = plan.error_message.clone().unwrap_or_else(|| {
                        "state 'ncs:ready' on component 'self' marked failed by callback".to_owned()
                    });
                    plan.error_message = Some(msg.clone());
                    work_alarms.push(NanoAlarm {
                        instance: instance.clone(),
                        servicepoint: servicepoint.to_owned(),
                        message: msg,
                        timestamp: now,
                    });
                    return Ok(());
                }
                state_previews.push(NanoStatePreview {
                    component_type: SELF_COMPONENT_TYPE.to_owned(),
                    component_name: SELF_COMPONENT_NAME.to_owned(),
                    state: READY_STATE.to_owned(),
                    phase: NanoTransitionPhase::Create,
                    effects: effects_for_self,
                    post_action_skipped_dry_run: None,
                });
                let _ = (service_path, dry_run);
                if let Some(self_comp) =
                    plan.component_mut(SELF_COMPONENT_TYPE, SELF_COMPONENT_NAME)
                    && let Some(ready) = self_comp.state_mut(READY_STATE)
                {
                    ready.status = PlanStatus::Reached;
                    ready.when = Some(now);
                }
            }
            plan.failed = false;
            plan.error_message = None;
        } else {
            // Not all other components are ready -> `self` `ready` must be `NotReached`.
            if work_memory.contains(&self_ready_mem) {
                self.prepare_state_configs(
                    work_memory,
                    &self_ready_mem,
                    base_configs,
                    work_configs,
                    touched_devices,
                )?;
                work_memory.inverse(&self_ready_mem, work_configs)?;
            }
            if let Some(self_comp) = plan.component_mut(SELF_COMPONENT_TYPE, SELF_COMPONENT_NAME)
                && let Some(ready) = self_comp.state_mut(READY_STATE)
            {
                ready.status = PlanStatus::NotReached;
                ready.when = None;
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn invoke_state_callback(
        &self,
        imp: &NanoStateImpl,
        phase: NanoTransitionPhase,
        servicepoint: &str,
        instance: &IdInstance,
        component_type: &str,
        component_name: &str,
        state: &str,
        data: &DataTree,
        configs: &DevicesState,
        plan: &NanoPlan,
        proplist: &Properties,
        component_proplist: &Properties,
        variables: &BTreeMap<String, String>,
    ) -> Result<StateCallbackOutcome, ServiceError> {
        match imp {
            NanoStateImpl::Template(template) => {
                if phase == NanoTransitionPhase::Delete {
                    // Templates are undone via FASTMAP memory inversion; no template execution on delete.
                    return Ok((NanoCallbackResult::default(), Vec::new(), None));
                }
                let service_path = instance.path()?;
                let mut ctx = TemplateContext::new(data, service_path, Arc::clone(&self.schemas))
                    .with_configs(configs)
                    .with_limits(self.limits)
                    .with_variable("COMPONENT", component_name)
                    .with_variable("COMPONENT_TYPE", component_type)
                    .with_variable("STATE", state);
                for (k, v) in variables {
                    ctx = ctx.with_variable(k, v);
                }
                for (k, v) in component_proplist {
                    ctx = ctx.with_variable(k, v);
                }
                let applied = template.apply(&ctx).map_err(|err| match err {
                    crate::errors::TemplateError::UnknownDevice { device, .. } => {
                        ServiceError::AbsentDeviceSchema { device }
                    }
                    other => ServiceError::Template(Box::new(other)),
                })?;
                Ok((
                    NanoCallbackResult {
                        effects: applied.effects().to_vec(),
                        proplist: None,
                        component_proplist: None,
                    },
                    Vec::new(),
                    None,
                ))
            }
            NanoStateImpl::Rust(cb) => {
                let ctx = NanoCallbackContext {
                    servicepoint,
                    instance,
                    component_type,
                    component_name,
                    state,
                    data,
                    configs,
                    schemas: &self.schemas,
                    plan,
                    proplist,
                    component_proplist,
                    variables,
                };
                let res = match phase {
                    NanoTransitionPhase::Create => cb.cb_nano_create(&ctx)?,
                    NanoTransitionPhase::Delete => cb.cb_nano_delete(&ctx)?,
                };
                Ok((res, Vec::new(), None))
            }
            NanoStateImpl::External(ext) => {
                if phase == NanoTransitionPhase::Delete && !ext.has_delete() {
                    return Ok((NanoCallbackResult::default(), Vec::new(), None));
                }
                if phase == NanoTransitionPhase::Create && !ext.has_create() {
                    return Ok((NanoCallbackResult::default(), Vec::new(), None));
                }
                let handle = tokio::runtime::Handle::try_current().map_err(|_| {
                    ServiceError::CallbackFailed {
                        point: servicepoint.to_owned(),
                        reason: "no tokio runtime".to_owned(),
                    }
                })?;
                if !matches!(
                    handle.runtime_flavor(),
                    tokio::runtime::RuntimeFlavor::MultiThread
                ) {
                    return Err(ServiceError::CallbackFailed {
                        point: servicepoint.to_owned(),
                        reason: "multi-thread tokio runtime required for external nano callback"
                            .to_owned(),
                    });
                }
                let service_path = instance.path()?;
                let mut sandbox_seed = data.clone();
                let schema_path = strip_predicates(&service_path);
                if sandbox_seed
                    .schema()
                    .node(&format!("{schema_path}/plan"))
                    .is_ok()
                {
                    let _ = plan.write_to_data_tree(&mut sandbox_seed, &service_path);
                }
                let mut template_ctx =
                    TemplateContext::new(&sandbox_seed, service_path, Arc::clone(&self.schemas))
                        .with_configs(configs)
                        .with_limits(self.limits)
                        .with_variable("COMPONENT", component_name)
                        .with_variable("COMPONENT_TYPE", component_type)
                        .with_variable("STATE", state);
                for (k, v) in variables {
                    template_ctx = template_ctx.with_variable(k, v);
                }
                for (k, v) in component_proplist {
                    template_ctx = template_ctx.with_variable(k, v);
                }
                let (access, drain) =
                    create_sandbox(&template_ctx, self.callbacks.template_catalog());
                let ext_ctx = ExternalNanoContext {
                    point: servicepoint.to_owned(),
                    component_type: component_type.to_owned(),
                    component_name: component_name.to_owned(),
                    state: state.to_owned(),
                    service_path: instance.text().to_owned(),
                    proplist: proplist.clone(),
                    component_proplist: component_proplist.clone(),
                    access,
                    traceparent: None,
                    timeout: None,
                };
                let outcome = tokio::task::block_in_place(|| {
                    handle.block_on(async {
                        match phase {
                            NanoTransitionPhase::Create => ext.nano_create(ext_ctx).await,
                            NanoTransitionPhase::Delete => ext.nano_delete(ext_ctx).await,
                        }
                    })
                });
                match outcome {
                    Ok(res) => {
                        let (effects, unshared, final_data) = drain.take_effects_and_data();
                        let data_delta = final_data
                            .filter(|after| after != &sandbox_seed)
                            .map(|after| (sandbox_seed, after));
                        Ok((
                            NanoCallbackResult {
                                effects,
                                proplist: Some(res.proplist),
                                component_proplist: Some(res.component_proplist),
                            },
                            unshared,
                            data_delta,
                        ))
                    }
                    Err(err) => Err(ServiceError::CallbackFailed {
                        point: servicepoint.to_owned(),
                        reason: err.to_string(),
                    }),
                }
            }
        }
    }

    fn ensure_device_config(
        &self,
        device: &str,
        base_configs: &DevicesState,
        work_configs: &mut DevicesState,
    ) -> Result<(), ServiceError> {
        if work_configs.contains_key(device) {
            return Ok(());
        }
        if let Some(existing) = base_configs.get(device) {
            work_configs.insert(device.to_owned(), existing.clone());
            return Ok(());
        }
        let schema =
            self.schemas
                .schema(device)
                .ok_or_else(|| ServiceError::AbsentDeviceSchema {
                    device: device.to_owned(),
                })?;
        work_configs.insert(device.to_owned(), DataTree::new(schema));
        Ok(())
    }

    fn prepare_state_configs(
        &self,
        memory: &ServiceMemory,
        state_mem_id: &IdInstance,
        base_configs: &DevicesState,
        work_configs: &mut DevicesState,
        touched_devices: &mut BTreeSet<String>,
    ) -> Result<(), ServiceError> {
        for device in memory.device_instances(state_mem_id)? {
            touched_devices.insert(device.clone());
            self.ensure_device_config(&device, base_configs, work_configs)?;
        }
        Ok(())
    }

    fn compute_net_diffs(
        &self,
        base_configs: &DevicesState,
        work_configs: &mut DevicesState,
        touched_devices: &BTreeSet<String>,
    ) -> Result<(BTreeMap<String, Difference>, DevicesState), ServiceError> {
        let mut differences = BTreeMap::new();
        let mut targets = DevicesState::new();
        for device in touched_devices {
            let Some(after) = work_configs.get(device) else {
                continue;
            };
            let empty;
            let before = if let Some(existing) = base_configs.get(device) {
                existing
            } else {
                let schema = self.schemas.schema(device).ok_or_else(|| {
                    ServiceError::AbsentDeviceSchema {
                        device: device.clone(),
                    }
                })?;
                empty = DataTree::new(schema);
                &empty
            };
            let d = diff(before, after).map_err(|e| ServiceError::Data(Box::new(e)))?;
            if !d.is_empty() {
                differences.insert(device.clone(), d);
                targets.insert(device.clone(), after.clone());
            }
        }
        Ok((differences, targets))
    }
}

struct AdvanceArgs<'a> {
    instance: &'a IdInstance,
    servicepoint: &'a str,
    comp_type: &'a str,
    comp_name: &'a str,
    comp_spec: &'a ComponentTypeSpec,
    declaring_module: &'a str,
    prefixes: &'a Prefixes,
    service_path: &'a DataPath,
    variables: &'a BTreeMap<String, String>,
    dry_run: bool,
}

struct BacktrackArgs<'a> {
    instance: &'a IdInstance,
    servicepoint: &'a str,
    comp_type: &'a str,
    comp_name: &'a str,
    comp_spec: &'a ComponentTypeSpec,
    declaring_module: &'a str,
    prefixes: &'a Prefixes,
    service_path: &'a DataPath,
    variables: &'a BTreeMap<String, String>,
    force: bool,
    goal_state: Option<&'a str>,
    is_zombie: bool,
    dry_run: bool,
}

fn eval_xpath_bool(
    expr_text: &str,
    data: &DataTree,
    service_path: &DataPath,
    context_path: &DataPath,
    prefixes: &Prefixes,
    variables: &BTreeMap<String, String>,
) -> Result<bool, ServiceError> {
    let mut ctx = XPathContext::new(data, context_path)
        .with_nso_extensions()
        .with_variable("SERVICE", XPathValue::Nodes(vec![service_path.clone()]));
    for (k, v) in variables {
        ctx = ctx.with_variable(k, XPathValue::Chain(v.clone()));
    }
    let expr =
        Expression::parse(expr_text, prefixes).map_err(|e| ServiceError::CallbackFailed {
            point: "nano-xpath".to_owned(),
            reason: format!("invalid XPath '{expr_text}': {e}"),
        })?;
    expr.evaluate_boolean(&ctx)
        .map_err(|e| ServiceError::CallbackFailed {
            point: "nano-xpath".to_owned(),
            reason: format!("XPath evaluation failed for '{expr_text}': {e}"),
        })
}

fn eval_xpath_string(
    expr_text: &str,
    data: &DataTree,
    service_path: &DataPath,
    context_path: &DataPath,
    prefixes: &Prefixes,
    variables: &BTreeMap<String, String>,
) -> Result<String, ServiceError> {
    let mut ctx = XPathContext::new(data, context_path)
        .with_nso_extensions()
        .with_variable("SERVICE", XPathValue::Nodes(vec![service_path.clone()]));
    for (k, v) in variables {
        ctx = ctx.with_variable(k, XPathValue::Chain(v.clone()));
    }
    let expr =
        Expression::parse(expr_text, prefixes).map_err(|e| ServiceError::CallbackFailed {
            point: "nano-xpath".to_owned(),
            reason: format!("invalid XPath '{expr_text}': {e}"),
        })?;
    let val = expr
        .evaluate(&ctx)
        .map_err(|e| ServiceError::CallbackFailed {
            point: "nano-xpath".to_owned(),
            reason: format!("XPath evaluation failed for '{expr_text}': {e}"),
        })?;
    val.as_chain(&ctx)
        .map_err(|e| ServiceError::CallbackFailed {
            point: "nano-xpath".to_owned(),
            reason: format!("XPath string conversion failed for '{expr_text}': {e}"),
        })
}

fn eval_xpath_nodes(
    expr_text: &str,
    data: &DataTree,
    service_path: &DataPath,
    context_path: &DataPath,
    prefixes: &Prefixes,
    variables: &BTreeMap<String, String>,
) -> Result<Vec<DataPath>, ServiceError> {
    let mut ctx = XPathContext::new(data, context_path)
        .with_nso_extensions()
        .with_variable("SERVICE", XPathValue::Nodes(vec![service_path.clone()]));
    for (k, v) in variables {
        ctx = ctx.with_variable(k, XPathValue::Chain(v.clone()));
    }
    let expr =
        Expression::parse(expr_text, prefixes).map_err(|e| ServiceError::CallbackFailed {
            point: "nano-xpath".to_owned(),
            reason: format!("invalid XPath '{expr_text}': {e}"),
        })?;
    expr.evaluate_nodes(&ctx)
        .map_err(|e| ServiceError::CallbackFailed {
            point: "nano-xpath".to_owned(),
            reason: format!("XPath node-set evaluation failed for '{expr_text}': {e}"),
        })
}

fn apply_direct_effect(
    configs: &mut DevicesState,
    effect: &DeviceEffect,
) -> Result<(), ServiceError> {
    let Some(tree) = configs.get_mut(&effect.device) else {
        return Err(ServiceError::AbsentDeviceSchema {
            device: effect.device.clone(),
        });
    };
    crate::memory::apply_effect(tree, effect)
}

fn plan_subpath(service_path: &DataPath) -> DataPath {
    let plan_module = service_path
        .last_step()
        .and_then(|s| s.module.as_deref())
        .unwrap_or(MODULE_TAILF_NCS);
    let mut steps = service_path.steps().to_vec();
    steps.push(Step::simple(Some(plan_module), "plan"));
    DataPath::from_steps(steps)
}

fn strip_seeded_plan(after_data: &mut DataTree, original_data: &DataTree, service_path: &DataPath) {
    let plan_path = plan_subpath(service_path);
    if original_data.obtain(&plan_path).is_none() && after_data.obtain(&plan_path).is_some() {
        let _ = after_data.delete(&plan_path);
    }
}

fn parse_plan_status(raw: &str) -> Option<PlanStatus> {
    match raw {
        "reached" => Some(PlanStatus::Reached),
        "failed" => Some(PlanStatus::Failed),
        "not-reached" => Some(PlanStatus::NotReached),
        _ => None,
    }
}

type StateCallbackOutcome = (
    NanoCallbackResult,
    Vec<DeviceEffect>,
    Option<(DataTree, DataTree)>,
);

fn sync_plan_from_data_tree(
    plan: &mut NanoPlan,
    before_tree: &DataTree,
    after_tree: &DataTree,
    service_path: &DataPath,
    (prefixes, default_module): (&Prefixes, &str),
    (active_comp_type, active_comp_name, active_state): (&str, &str, &str),
) -> bool {
    let plan_path = plan_subpath(service_path);
    let Some(plan_view) = after_tree.obtain(&plan_path) else {
        return false;
    };
    let mut active_marked_failed = false;
    for child in plan_view.children() {
        match child.name() {
            "failed" => {
                plan.failed = true;
            }
            "error-info" => {
                if let Some(msg) = child
                    .children()
                    .into_iter()
                    .find(|c| c.name() == "message")
                    .and_then(|c| c.value().map(|v| v.canonical_form()))
                {
                    plan.error_message = Some(msg);
                }
            }
            "component" => {
                let comp_children = child.children();
                let Some(raw_type) = comp_children
                    .iter()
                    .find(|c| c.name() == "type")
                    .and_then(|c| c.value().map(|v| v.canonical_form()))
                else {
                    continue;
                };
                let Some(comp_name) = comp_children
                    .iter()
                    .find(|c| c.name() == "name")
                    .and_then(|c| c.value().map(|v| v.canonical_form()))
                else {
                    continue;
                };
                let comp_type = normalize_identity(&raw_type, prefixes, default_module);
                if plan.component(&comp_type, &comp_name).is_none() {
                    plan.components.push(PlanComponentEntry {
                        component_type: comp_type.clone(),
                        name: comp_name.clone(),
                        back_track: false,
                        back_track_goal: None,
                        states: Vec::new(),
                        properties: Vec::new(),
                    });
                }
                for st_view in comp_children.iter().filter(|c| c.name() == "state") {
                    let st_children = st_view.children();
                    let Some(raw_st) = st_children
                        .iter()
                        .find(|c| c.name() == "state")
                        .and_then(|c| c.value().map(|v| v.canonical_form()))
                    else {
                        continue;
                    };
                    let st_name = normalize_identity(&raw_st, prefixes, default_module);
                    let after_status = st_children
                        .iter()
                        .find(|c| c.name() == "status")
                        .and_then(|c| c.value().map(|v| v.canonical_form()));
                    let after_when = st_children
                        .iter()
                        .find(|c| c.name() == "when")
                        .and_then(|c| c.value().map(|v| v.canonical_form()));
                    let before_st_view = before_tree.obtain(&st_view.path());
                    let before_status = before_st_view.and_then(|bv| {
                        bv.children()
                            .into_iter()
                            .find(|c| c.name() == "status")
                            .and_then(|c| c.value().map(|v| v.canonical_form()))
                    });
                    let before_when = before_st_view.and_then(|bv| {
                        bv.children()
                            .into_iter()
                            .find(|c| c.name() == "when")
                            .and_then(|c| c.value().map(|v| v.canonical_form()))
                    });
                    if before_st_view.is_some()
                        && before_status == after_status
                        && before_when == after_when
                    {
                        continue;
                    }
                    let Some(parsed_status) = after_status.as_deref().and_then(parse_plan_status)
                    else {
                        continue;
                    };
                    if let Some(comp_entry) = plan.component_mut(&comp_type, &comp_name) {
                        if let Some(existing_st) = comp_entry.state_mut(&st_name) {
                            existing_st.status = parsed_status;
                            existing_st.when = after_when;
                        } else {
                            comp_entry.states.push(PlanStateEntry {
                                name: st_name.clone(),
                                status: parsed_status,
                                when: after_when,
                                post_action_status: PostActionStatus::NotReached,
                            });
                        }
                    }
                    if parsed_status == PlanStatus::Failed
                        && comp_type == active_comp_type
                        && comp_name == active_comp_name
                        && st_name == active_state
                    {
                        active_marked_failed = true;
                    }
                }
            }
            _ => {}
        }
    }
    active_marked_failed
}

fn strip_predicates(path: &DataPath) -> String {
    let mut out = String::new();
    let mut prev_module: Option<&str> = None;
    for (idx, step) in path.steps().iter().enumerate() {
        out.push('/');
        if let Some(m) = step.module.as_deref()
            && (idx == 0 || prev_module != Some(m))
        {
            out.push_str(m);
            out.push(':');
            prev_module = Some(m);
        }
        out.push_str(&step.name);
    }
    out
}

#[cfg(test)]
mod snapshot_tests {
    use super::*;
    use crate::nano::model::extract_nano_models;
    use nos_data::codec_xml::{DecodingOptions, decoder_xml};
    use nos_yang::context::{ContextBuilder, FormatSource};

    struct EmptySchemas;
    impl SchemasProvider for EmptySchemas {
        fn schema(&self, _device: &str) -> Option<Arc<nos_yang::context::YangContext>> {
            None
        }

        fn profile(&self, _device: &str) -> Option<String> {
            None
        }

        fn devices(&self) -> Vec<String> {
            Vec::new()
        }
    }

    const NCS_STUB: &str = r#"module tailf-ncs {
      yang-version 1.1;
      namespace "http://tail-f.com/ns/ncs";
      prefix ncs;
      extension servicepoint { argument id; }
      extension plan-outline { argument name; }
      extension component-type { argument name; }
      extension state { argument name; }
      extension service-behavior-tree { argument name; }
      extension plan-outline-ref { argument name; }
      extension selector;
      extension create-component { argument name; }
      extension component-type-ref { argument name; }
      identity plan-component-type;
      identity self { base plan-component-type; }
      identity plan-state;
      identity init { base plan-state; }
      identity ready { base plan-state; }
      container services;
    }"#;

    #[test]
    fn nano_engine_snapshot_and_restore_rolls_back_all_mutable_state() {
        let yang = r#"module snap-nano {
          yang-version 1.1;
          namespace "urn:test:snap-nano";
          prefix sn;
          import tailf-ncs { prefix ncs; }

          identity comp { base ncs:plan-component-type; }
          identity step1 { base ncs:plan-state; }

          ncs:plan-outline snap-plan {
            ncs:component-type "ncs:self" {
              ncs:state "ncs:init";
              ncs:state "ncs:ready";
            }
            ncs:component-type "sn:comp" {
              ncs:state "ncs:init";
              ncs:state "sn:step1";
              ncs:state "ncs:ready";
            }
          }

          ncs:service-behavior-tree snap-sp {
            ncs:plan-outline-ref "snap-plan";
            ncs:selector {
              ncs:create-component "'c1'" {
                ncs:component-type-ref "sn:comp";
              }
            }
          }

          augment /ncs:services {
            list svc {
              key name;
              ncs:servicepoint "snap-sp";
              leaf name { type string; }
            }
          }
        }"#;
        let schema = Arc::new(
            ContextBuilder::new()
                .add_module_text(NCS_STUB, FormatSource::Yang)
                .and_then(|b| b.add_module_text(yang, FormatSource::Yang))
                .and_then(ContextBuilder::compile)
                .expect("compile snap-nano schema"),
        );
        let models = extract_nano_models(&schema).expect("extract nano models");
        let mut engine = NanoEngine::new(
            models,
            Arc::new(NanoCallbackRegistry::new()),
            Arc::new(EmptySchemas),
        );
        let snap = engine.snapshot();

        let data = decoder_xml(
            &schema,
            br#"<data xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" xmlns:ncs="http://tail-f.com/ns/ncs" xmlns:sn="urn:test:snap-nano">
              <ncs:services><sn:svc><sn:name>inst1</sn:name></sn:svc></ncs:services>
            </data>"#,
            &DecodingOptions::default(),
        )
        .expect("decode data");
        let inst = IdInstance::from_path(
            &DataPath::parse("/tailf-ncs:services/snap-nano:svc[name='inst1']").expect("path"),
        );
        let mut configs = DevicesState::new();
        engine
            .create_or_update(&inst, "snap-sp", &data, &mut configs, false)
            .expect("create nano instance");
        assert!(engine.plan(&inst).is_some());

        engine.restore(snap);
        assert!(engine.plan(&inst).is_none());
        assert!(engine.active_instances().is_empty());
    }

    #[test]
    fn kicker_delete_preserves_instance_predicate_and_callback_remove_works() {
        let Ok(schema_val) = ContextBuilder::new()
            .add_module_text(
                r#"module kd {
                    yang-version 1.1;
                    namespace "urn:test:kd";
                    prefix kd;
                    list alloc {
                        key id;
                        leaf id { type string; }
                        leaf ready { type boolean; }
                    }
                }"#,
                FormatSource::Yang,
            )
            .and_then(ContextBuilder::compile)
        else {
            panic!("kd schema");
        };
        let schema = Arc::new(schema_val);
        let mut before = DataTree::new(Arc::clone(&schema));
        let mut after = DataTree::new(Arc::clone(&schema));
        for id in ["a", "b"] {
            if let Ok(p) = DataPath::parse(&format!("/kd:alloc[id='{id}']/ready")) {
                assert!(before.define_text(&p, "true").is_ok());
                if id == "b" {
                    assert!(after.define_text(&p, "true").is_ok());
                }
            }
        }
        let Ok(diff_ab) = nos_data::diff::diff(&before, &after) else {
            panic!("diff");
        };
        let Ok(inst_a_path) = DataPath::parse("/kd:alloc[id='a']") else {
            panic!("inst_a");
        };
        let monitor_b = crate::nano::model::MonitorSpec {
            monitor_xpath: "/kd:alloc[id='b']/ready".to_owned(),
            trigger_expr: None,
            trigger_on_delete: true,
        };
        let prefixes = nos_data::xpath::Prefixes::new().with("kd", "kd");
        // SVC-07: while alloc[id='b']/ready still exists in `after`, deleting alloc[id='a']/ready
        // in `diff_ab` must NOT trigger `monitor_b` (`/kd:alloc[id='b']/ready`), whereas `monitor_a` fires!
        let eval_b = crate::nano::kicker::evaluate_monitor(
            &monitor_b,
            &after,
            Some(&diff_ab),
            &prefixes,
            &inst_a_path,
            &BTreeMap::new(),
        );
        assert_eq!(eval_b.ok(), Some(false));

        let monitor_a = crate::nano::model::MonitorSpec {
            monitor_xpath: "/kd:alloc[id='a']/ready".to_owned(),
            trigger_expr: None,
            trigger_on_delete: true,
        };
        let eval_a = crate::nano::kicker::evaluate_monitor(
            &monitor_a,
            &after,
            Some(&diff_ab),
            &prefixes,
            &inst_a_path,
            &BTreeMap::new(),
        );
        assert_eq!(eval_a.ok(), Some(true));

        // CARB-10: NanoCallbackRegistry::remove_external removes registered state callback cleanly.
        let reg = NanoCallbackRegistry::new();
        assert!(!reg.remove_external("sp", "ct", "st"));
    }
}
