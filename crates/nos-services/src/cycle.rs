//! Lifecycle of a service: creation, modification, deletion in one transaction (contract of
//! WP302, body of WP316).
//!
//! - [`CycleServices::compute`] is **pure**: no connection, no store, no clock;
//! - [`CycleServices::schedule`] builds the `Transaction` of `nos-txn` and schedules it, **without
//!   connection**;
//! - [`CycleServices::apply`] applies, the incoming service memory entering the same final store commit
//!   as the configs (transaction annex, WP325).
//!
//! `nos-services` does not depend on `nos-connect`: `TransactionContext<C: Connector>` cannot
//! appear here. [`TransactionExecutor`] is the small gate that `nos-server` (WP323) implements
//! on top of a `TransactionContext`. Step-by-step FASTMAP walkthrough: proposal §5.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::sync::Arc;

use nos_data::codec_xml::{EncodingOptions, encoder_xml};
use nos_data::diff::Difference;
use nos_data::diff::diff;
use nos_data::merge::{DefaultOperation, Deletion, apply_edition};
use nos_data::tree::DataTree;
use nos_store::engine::DeviceId;
use nos_txn::errors::TxnError;
use nos_txn::plan::ModificationTarget;
use nos_txn::tracked::IdTransaction;
use nos_txn::transaction::{
    OptionsTransaction, PlanTransaction, Transaction, TransactionReport, TransactionResult,
};

use crate::errors::ServiceError;
use crate::memory::{
    AnnexesService, DevicesState, IdInstance, MemoryStorage, ServiceFreshness, ServiceMemory,
};
use crate::servicepoint::{Implementation, ServicePointRegistry};
use crate::template::evaluation::{
    DeviceEffect, SchemasProvider, TemplateContext, TemplateDebugEvent, TemplateLimits,
};

/// Maximum operation limit accepted by a service cycle computation.
pub const OPERATIONS_LIMIT: usize = 1_000_000;

/// A requested operation on an instance, with its service point.
///
/// ```
/// use nos_services::cycle::OperationService;
///
/// # fn example(i: nos_services::memory::IdInstance) {
/// let o = OperationService::Delete { instance: i };
/// assert!(matches!(o, OperationService::Delete { .. }));
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OperationService {
    /// Creates the instance (it must not be in memory, it must be in the data).
    Create {
        /// The instance.
        instance: IdInstance,
        /// Its service point.
        point: String,
    },
    /// Modifies the instance (undo, re-evaluate).
    Modify {
        /// The instance.
        instance: IdInstance,
        /// Its service point.
        point: String,
    },
    /// Deletes the instance (undo).
    Delete {
        /// The instance.
        instance: IdInstance,
    },
}

impl OperationService {
    /// The targeted instance. Function written.
    ///
    /// ```
    /// # fn example(o: &nos_services::cycle::OperationService) {
    /// let _i = o.instance();
    /// # }
    /// ```
    pub fn instance(&self) -> &IdInstance {
        match self {
            OperationService::Create { instance, .. }
            | OperationService::Modify { instance, .. }
            | OperationService::Delete { instance } => instance,
        }
    }
}

/// Input of `compute`: everything is borrowed, nothing is modified.
///
/// `data`: the NSO data view **after** the operation (service instances, and
/// `/ncs:devices` projected by WP311); `configs`: the guarded copies of the devices **before**
/// the operation (a device absent from the table is seen with an empty config); `memory`: the memory
/// before the operation.
///
/// ```no_run
/// use nos_services::cycle::CycleEntry;
///
/// # fn example(d: &nos_data::tree::DataTree, c: &nos_services::memory::DevicesState, m: &nos_services::memory::ServiceMemory) {
/// let entry = CycleEntry { data: d, configs: c, memory: m, operations: &[] };
/// assert!(entry.operations.is_empty());
/// # }
/// ```
#[derive(Clone, Copy)]
pub struct CycleEntry<'a> {
    /// Data view after the operation.
    pub data: &'a DataTree,
    /// Guarded configs of the devices before the operation.
    pub configs: &'a DevicesState,
    /// Memory before the operation.
    pub memory: &'a ServiceMemory,
    /// Requested operations.
    pub operations: &'a [OperationService],
}

impl std::fmt::Debug for CycleEntry<'_> {
    /// Sizes only (never any config value).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EntreeCycle")
            .field("noeuds_donnees", &self.data.size())
            .field("devices", &self.configs.len())
            .field("instances", &self.memory.instances().len())
            .field("operations", &self.operations.len())
            .finish()
    }
}

/// Warning from a computation (never an error).
///
/// ```
/// use nos_services::cycle::ServiceWarning;
///
/// # fn example(c: nos_data::path::DataPath) {
/// let a = ServiceWarning::ConcurrentWrite { device: "r1".to_owned(), path: c, instances: vec![] };
/// assert!(matches!(a, ServiceWarning::ConcurrentWrite { .. }));
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceWarning {
    /// Two instances write different values into the same leaf: the last applied
    /// (order of the `IdInstance`) wins (`NSO-SERVICE-MODIFY-04`).
    ConcurrentWrite {
        /// Device.
        device: String,
        /// Leaf.
        path: nos_data::path::DataPath,
        /// Instances with different values, sorted.
        instances: Vec<IdInstance>,
    },
}

/// Result of `compute`: what the request would do, without having done anything.
///
/// ```no_run
/// # fn example(p: &nos_services::cycle::PlanService) {
/// assert_eq!(p.is_empty(), p.touched_devices().is_empty());
/// # }
/// ```
#[derive(Clone)]
pub struct PlanService {
    operations: Vec<OperationService>,
    differences: BTreeMap<String, Difference>,
    targets: DevicesState,
    memory_after: ServiceMemory,
    memory_modified: bool,
    warnings: Vec<ServiceWarning>,
    data_instances: BTreeMap<IdInstance, String>,
    properties: BTreeMap<IdInstance, crate::servicepoint::Properties>,
    template_traces: Vec<(String, Vec<TemplateDebugEvent>)>,
    collateral_memory_instances: BTreeSet<IdInstance>,
    modified_data: Option<DataTree>,
    resource_annexes: AnnexesService,
}

impl PlanService {
    /// Builds a plan from its parts, without checking (WP316 uses it;
    /// the formatting tests too). Invariant that the caller respects:
    /// `targets` and `differences` have the same keys. Function written.
    pub fn from_parts(
        operations: Vec<OperationService>,
        differences: BTreeMap<String, Difference>,
        targets: DevicesState,
        memory_after: ServiceMemory,
        memory_modified: bool,
        warnings: Vec<ServiceWarning>,
        data_instances: BTreeMap<IdInstance, String>,
    ) -> PlanService {
        PlanService {
            operations,
            differences,
            targets,
            memory_after,
            memory_modified,
            warnings,
            data_instances,
            properties: BTreeMap::new(),
            template_traces: Vec::new(),
            collateral_memory_instances: BTreeSet::new(),
            modified_data: None,
            resource_annexes: AnnexesService::default(),
        }
    }

    /// Attaches dirty resource-manager pool annexes (`rm_id_pool/*`, `rm_ip_pool/*`) computed
    /// synchronously during [`CycleServices::compute_with_resources`].
    pub fn with_resource_annexes(mut self, annexes: AnnexesService) -> PlanService {
        self.resource_annexes = annexes;
        self
    }

    /// Dirty resource-manager pool annexes to persist atomically alongside this service plan.
    pub fn resource_annexes(&self) -> &AnnexesService {
        &self.resource_annexes
    }

    pub(crate) fn with_modified_data(mut self, data: Option<DataTree>) -> PlanService {
        self.modified_data = data;
        self
    }

    /// Updated server/service `DataTree` when callbacks mutated data outside device configs.
    pub fn data_after(&self) -> Option<&DataTree> {
        self.modified_data.as_ref()
    }

    pub(crate) fn with_collateral_memory_instances(
        mut self,
        instances: BTreeSet<IdInstance>,
    ) -> PlanService {
        self.collateral_memory_instances = instances;
        self
    }

    pub(crate) fn collateral_memory_instances(&self) -> &BTreeSet<IdInstance> {
        &self.collateral_memory_instances
    }

    /// Attaches template debug traces collected during `compute` (`commit dry-run | debug template`).
    pub fn with_template_traces(
        mut self,
        traces: Vec<(String, Vec<TemplateDebugEvent>)>,
    ) -> PlanService {
        self.template_traces = traces;
        self
    }

    /// Raw template debug traces `(template_name, events)` collected when tracing is enabled.
    pub fn template_traces(&self) -> &[(String, Vec<TemplateDebugEvent>)] {
        &self.template_traces
    }

    /// Formats the template debug trace (`commit dry-run | debug template [name]`), optionally
    /// filtered to a single template name.
    pub fn format_template_debug_trace(&self, template_filter: Option<&str>) -> String {
        let mut out = String::new();
        for (name, events) in &self.template_traces {
            if template_filter.is_some_and(|wanted| wanted != name.as_str()) {
                continue;
            }
            out.push_str(&format!("template {name}:\n"));
            for event in events {
                out.push_str("  ");
                out.push_str(&event.to_string());
                out.push('\n');
            }
        }
        out
    }

    /// Adds the properties callbacks set for instances of the plan (written as annexes).
    pub fn with_properties(
        mut self,
        properties: BTreeMap<IdInstance, crate::servicepoint::Properties>,
    ) -> PlanService {
        self.properties = properties;
        self
    }

    /// Properties set by callbacks, by instance.
    pub fn properties(&self) -> &BTreeMap<IdInstance, crate::servicepoint::Properties> {
        &self.properties
    }

    /// XML of the data of each instance `Create` or `Modify` of the plan (subtree of the instance in
    /// `entry.data`, compact encoding): this is the content of the service data annexes.
    /// Function written.
    pub fn data_instances(&self) -> &BTreeMap<IdInstance, String> {
        &self.data_instances
    }

    /// Instances touched by the operation (those of `operations()`): these are the **only** ones whose
    /// annexes are written. Function written.
    pub fn modified_instances(&self) -> BTreeSet<IdInstance> {
        self.operations
            .iter()
            .map(|o| o.instance().clone())
            .collect()
    }

    /// Net differences, one device only if it has a non-empty difference. Function written.
    pub fn differences(&self) -> &BTreeMap<String, Difference> {
        &self.differences
    }

    /// Desired config of the devices with a non-empty difference (same keys as `differences`). Function
    /// written.
    pub fn targets(&self) -> &DevicesState {
        &self.targets
    }

    /// Merges an out-of-band candidate edit into this service plan so both reach the same
    /// transaction. The candidate is a complete target based on `base`; its diff is applied to
    /// the service result (using `Deletion::Remove` so deletions already reflected in a
    /// candidate-seeded service result do not fail), preserving FASTMAP changes that do not
    /// overlap the candidate edit while letting direct edits win on overlapping nodes.
    pub fn merge_device_candidate(
        &mut self,
        device: String,
        base: &DataTree,
        candidate: &DataTree,
    ) -> Result<(), ServiceError> {
        let candidate_difference =
            diff(base, candidate).map_err(|error| ServiceError::Data(Box::new(error)))?;
        let mut combined = self
            .targets
            .get(&device)
            .cloned()
            .unwrap_or_else(|| candidate.clone());
        apply_edition(
            &mut combined,
            &candidate_difference.in_revision(Deletion::Remove),
            DefaultOperation::Merge,
        )
        .map_err(|error| ServiceError::Data(Box::new(error)))?;
        let combined_difference =
            diff(base, &combined).map_err(|error| ServiceError::Data(Box::new(error)))?;
        if combined_difference.is_empty() {
            self.targets.remove(&device);
            self.differences.remove(&device);
        } else {
            self.targets.insert(device.clone(), combined);
            self.differences.insert(device, combined_difference);
        }
        Ok(())
    }

    /// Memory after the request. Function written.
    pub fn memory_after(&self) -> &ServiceMemory {
        &self.memory_after
    }

    /// `true` if the memory after the request differs from the one before (even when no device
    /// changes: creation identical to an existing instance). Function written.
    pub fn memory_modified(&self) -> bool {
        self.memory_modified
    }

    /// Devices with a non-empty difference. Function written.
    pub fn touched_devices(&self) -> BTreeSet<String> {
        self.differences.keys().cloned().collect()
    }

    /// Operations processed, sorted by instance. Function written.
    pub fn operations(&self) -> &[OperationService] {
        &self.operations
    }

    /// Warnings, sorted by (device, path). Function written.
    pub fn warnings(&self) -> &[ServiceWarning] {
        &self.warnings
    }

    /// `true` if no device has a difference (the memory may still change). Function
    /// written.
    pub fn is_empty(&self) -> bool {
        self.differences.is_empty()
    }

    /// Consumes the plan and returns the target configs as well as the memory after the computation.
    ///
    /// This extraction avoids cloning these structures when the caller needs to take them back.
    pub fn into_parts(self) -> (DevicesState, ServiceMemory) {
        (self.targets, self.memory_after)
    }
}

impl std::fmt::Debug for PlanService {
    /// Sizes only (never any config value).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PlanService")
            .field("operations", &self.operations.len())
            .field("devices", &self.differences.keys().collect::<Vec<_>>())
            .field("memoire_modifiee", &self.memory_modified)
            .field("warnings", &self.warnings.len())
            .finish()
    }
}

/// Result of `apply`. The caller keeps `memory` as the new memory.
///
/// ```no_run
/// # fn example(r: &nos_services::cycle::ServiceResult) {
/// println!("{}", r.memory.instances().len());
/// # }
/// ```
#[derive(Clone)]
pub struct ServiceResult {
    /// Outcome of the transaction: `NothingToDo` (empty plan, memory unchanged: no call); `WasApplied`
    /// (devices, or annex only: `version` of the commit which contains only the annexes).
    pub transaction: TransactionResult,
    /// Report of `nos-txn`: `None` for `NothingToDo`; `Some(report de write_annex_only)` for an
    /// annex only (no device, a **new** transaction identifier drawn as for a
    /// transaction, `IdTransaction::new`, and the same as the one given to `MemoryStorage::record`).
    pub report: Option<TransactionReport>,
    /// The memory after the operation (the one in the commit).
    pub memory: ServiceMemory,
}

impl std::fmt::Debug for ServiceResult {
    /// Outcome and sizes only.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResultatService")
            .field("transaction", &self.transaction)
            .field("report", &self.report.is_some())
            .field("memory", &self.memory)
            .finish()
    }
}

/// Gate toward `nos-txn`: `nos-server` implements it on top of a `TransactionContext` (WP323). The futures are
/// `Send`.
///
/// ```no_run
/// use nos_services::cycle::TransactionExecutor;
///
/// # async fn example<X: TransactionExecutor>(x: &X, t: &nos_txn::transaction::Transaction, o: &nos_txn::transaction::OptionsTransaction, a: &nos_services::memory::AnnexesService) -> Result<(), nos_txn::errors::TxnError> {
/// let plan = x.schedule(t, o, a)?;
/// println!("{}", plan.is_empty());
/// # Ok(()) }
/// ```
pub trait TransactionExecutor: Send + Sync {
    /// Guard for fine-grained instance locks (released when it is dropped).
    type Guard: Send;

    /// Takes, **in sorted order**, the fine-grained locks `service:<point>/<instance>` of
    /// `CycleServices::lock_keys`, before `compute` (two service operations on the same instance are thus
    /// serialized). The caller keeps the guard until the end of `apply`. Error:
    /// `Transaction(LockNotObtained | LockAlreadyHeld)`.
    fn lock_instances(
        &self,
        keys: &[String],
    ) -> impl Future<Output = Result<Self::Guard, ServiceError>> + Send;

    /// Schedules the transaction without connection. The annexes are added by
    /// `Transaction::write_annex` and `Transaction::remove_annex`; `options` keeps the
    /// ordinary options. Key validation and the `AnnexeEtConfirmation` refusal happen here, before any
    /// connection.
    fn schedule(
        &self,
        transaction: &Transaction,
        options: &OptionsTransaction,
        annexes: &AnnexesService,
    ) -> Result<PlanTransaction, TxnError>;

    /// Applies the transaction. **Under the locks, before writing**, the executor checks freshness:
    /// the copy of each device and each memory annex read by `compute` must have the
    /// commit number of `freshness` (in the manner of `verify_freshness` of J2); otherwise
    /// `ServiceConflict { element }` and **nothing is written**. The errors of `nos-txn` are filed in
    /// `Transaction(..)`.
    fn apply(
        &self,
        transaction: &Transaction,
        plan: &PlanTransaction,
        options: &OptionsTransaction,
        annexes: &AnnexesService,
        freshness: &ServiceFreshness,
    ) -> impl Future<Output = Result<TransactionReport, ServiceError>> + Send;

    /// Commit containing only the annexes: no connection, no marker, a single commit of the
    /// store, transaction identifier `id` (request to M4, proposal §12). Same freshness check
    /// on the memory annexes.
    fn write_annex_only(
        &self,
        id: IdTransaction,
        options: &OptionsTransaction,
        annexes: &AnnexesService,
        freshness: &ServiceFreshness,
    ) -> impl Future<Output = Result<TransactionReport, ServiceError>> + Send;
}

/// Orchestration of services: FASTMAP, scheduling, application.
///
/// ```no_run
/// use std::sync::Arc;
/// use nos_services::cycle::CycleServices;
/// use nos_services::servicepoint::ServicePointRegistry;
///
/// # fn example(s: Arc<dyn nos_services::template::evaluation::SchemasProvider>) {
/// let cycle = CycleServices::new(Arc::new(ServicePointRegistry::new()), s);
/// # let _ = cycle;
/// # }
/// ```
pub struct CycleServices {
    _registry: Arc<ServicePointRegistry>,
    _schemas: Arc<dyn SchemasProvider>,
    limits: TemplateLimits,
    trace: bool,
}

impl CycleServices {
    /// Builds the cycle. Function written.
    pub fn new(
        registry: Arc<ServicePointRegistry>,
        schemas: Arc<dyn SchemasProvider>,
    ) -> CycleServices {
        CycleServices {
            _registry: registry,
            _schemas: schemas,
            limits: TemplateLimits::default(),
            trace: false,
        }
    }

    /// Replaces the limits applied to each template evaluation by this cycle.
    /// The default limits remain those of [`TemplateLimits::default`].
    pub fn with_limits(mut self, limits: TemplateLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Enables template evaluation debug tracing (`commit dry-run | debug template`).
    pub fn with_trace(mut self, active: bool) -> Self {
        self.trace = active;
        self
    }

    /// Keys of the fine-grained locks `service:<point>/<instance>` to take (per
    /// `TransactionExecutor::lock_instances`) **before** `compute`, sorted, without duplicates. The point
    /// is that of the **schema** of the instance's node (`service_point`, in `data.schema()`), not
    /// the one given in the operation. Errors: `UnknownServicePoint` (the node has no service
    /// point; an operation `point` different from the schema's is likewise refused). For
    /// `Delete`, if the node has disappeared from the data, the documented fallback is
    /// `service:unknown/<instance>`: the lock remains fine-grained per instance.
    ///
    /// ```no_run
    /// # fn example(c: &nos_services::cycle::CycleServices, d: &nos_data::tree::DataTree, o: &[nos_services::cycle::OperationService]) -> Result<(), nos_services::errors::ServiceError> {
    /// let keys = c.lock_keys(d, o)?;
    /// println!("{}", keys.len());
    /// # Ok(()) }
    /// ```
    pub fn lock_keys(
        &self,
        data: &DataTree,
        operations: &[OperationService],
    ) -> Result<Vec<String>, ServiceError> {
        let mut keys = BTreeSet::new();
        for operation in operations {
            let instance = operation.instance();
            let point = match operation {
                OperationService::Delete { .. } => self
                    .point_schema(data, instance)
                    .unwrap_or_else(|_| "unknown".to_owned()),
                OperationService::Create { .. } | OperationService::Modify { .. } => {
                    self.point_schema(data, instance)?
                }
            };
            if let OperationService::Create { point: request, .. }
            | OperationService::Modify { point: request, .. } = operation
                && request != &point
            {
                return Err(ServiceError::UnknownServicePoint {
                    point: request.clone(),
                });
            }
            keys.insert(format!("service:{point}/{}", instance.text()));
        }
        Ok(keys.into_iter().collect())
    }

    fn point_schema(&self, data: &DataTree, instance: &IdInstance) -> Result<String, ServiceError> {
        point_schema_of_instance(data, instance)
    }

    /// Computes the request (FASTMAP, proposal §5.2). **Pure**: writes nothing, connects to nothing,
    /// does not read the time; `entry` is not modified. The plan keeps only the devices with a
    /// non-empty difference.
    ///
    /// # Errors
    ///
    /// In three phases, the **first** error of the
    /// earliest phase is returned, nothing is kept:
    /// 1. `LimitExceeded { Operations }`, then `OperationsConflict` (an instance named several
    ///    times; the smallest faulty instance);
    /// 2. operations sorted by instance: `InstanceAlreadyExisting` (`Create` of an instance already in
    ///    memory), `InstanceUnknown` (`Modify` or `Delete` outside memory; `Create` or `Modify`
    ///    of an instance absent from `data`), `UnknownServicePoint`;
    /// 3. sorted operations: `Template(..)` (including `UnknownDevice` returned as
    ///    `AbsentDeviceSchema`), `CallbackFailed` (or the error of the callback), `AbsentDeviceSchema`,
    ///    `Data`.
    ///
    /// ```no_run
    /// # use nos_services::cycle::*;
    /// # fn example(c: &CycleServices, e: &CycleEntry<'_>) -> Result<(), nos_services::errors::ServiceError> {
    /// let plan = c.compute(e)?;
    /// println!("{:?}", plan.touched_devices());
    /// # Ok(()) }
    /// ```
    pub fn compute(&self, entry: &CycleEntry<'_>) -> Result<PlanService, ServiceError> {
        self.compute_internal(entry, None)
    }

    /// Evaluates a FASTMAP cycle in a single synchronous pass with an attached transactional
    /// [`crate::resource_manager::overlay::AllocationOverlay`]:
    /// - `Create` / `Modify` instances execute inside `begin_instance_pass`..`finish_instance_pass`,
    ///   sweeping any previously-owned allocations not re-requested during the pass;
    /// - `Delete` instances release all allocations owned by the deleted `IdInstance`;
    /// - dirty `NOSR` pool annexes are attached to the returned [`PlanService::resource_annexes`].
    pub fn compute_with_resources(
        &self,
        entry: &CycleEntry<'_>,
        overlay: &Arc<std::sync::Mutex<crate::resource_manager::overlay::AllocationOverlay>>,
    ) -> Result<PlanService, ServiceError> {
        self.compute_internal(entry, Some(overlay))
    }

    fn compute_internal(
        &self,
        entry: &CycleEntry<'_>,
        resource_overlay: Option<
            &Arc<std::sync::Mutex<crate::resource_manager::overlay::AllocationOverlay>>,
        >,
    ) -> Result<PlanService, ServiceError> {
        if entry.operations.len() > OPERATIONS_LIMIT {
            return Err(ServiceError::LimitExceeded {
                limit: crate::errors::TemplateLimit::Operations,
            });
        }
        let mut operations = entry.operations.to_vec();
        operations.sort_by(|a, b| a.instance().cmp(b.instance()));
        for pair in operations.windows(2) {
            if pair[0].instance() == pair[1].instance() {
                return Err(ServiceError::OperationsConflict {
                    instance: pair[0].instance().clone(),
                });
            }
        }

        for operation in &operations {
            let instance = operation.instance();
            match operation {
                OperationService::Create { .. } => {
                    if entry.memory.contains(instance) {
                        return Err(ServiceError::InstanceAlreadyExisting {
                            instance: instance.clone(),
                        });
                    }
                    if entry.data.obtain(&instance.path()?).is_none() {
                        return Err(ServiceError::InstanceUnknown {
                            instance: instance.clone(),
                        });
                    }
                }
                OperationService::Modify { .. } => {
                    if !entry.memory.contains(instance)
                        || entry.data.obtain(&instance.path()?).is_none()
                    {
                        return Err(ServiceError::InstanceUnknown {
                            instance: instance.clone(),
                        });
                    }
                }
                OperationService::Delete { .. } => {
                    if !entry.memory.contains(instance) {
                        return Err(ServiceError::InstanceUnknown {
                            instance: instance.clone(),
                        });
                    }
                }
            }
            if let OperationService::Create { point, .. } | OperationService::Modify { point, .. } =
                operation
            {
                let point_schema = self.point_schema(entry.data, instance)?;
                self._registry.obtain(&point_schema)?;
                if point != &point_schema {
                    return Err(ServiceError::UnknownServicePoint {
                        point: point.clone(),
                    });
                }
            }
        }

        // The working copies start from the current configs of every device given by the caller,
        // so a template (or callback) sees the devices' state on a create exactly as on a modify
        // (`tags="nocreate"` / `"create"`, redeploy and `exists` tests depend on it). A device the
        // caller has no copy for is created empty on first use (`initialize_config`); only devices
        // a plan touches end up in the difference, so untouched copies cost no write.
        let max_total_ops = operations.len().saturating_add(self.limits.depth.max(64));
        let mut configs = entry.configs.clone();
        let mut memory = entry.memory.clone();
        let mut work_data: Option<DataTree> = None;
        let mut data_instances: BTreeMap<IdInstance, String> = BTreeMap::new();
        let mut properties_set = BTreeMap::new();
        let mut template_traces = Vec::new();
        let mut touched_devices = BTreeSet::new();
        let mut leaves_written = BTreeSet::new();
        let mut collateral_candidates = BTreeSet::new();
        let mut op_index = 0usize;
        while op_index < operations.len() {
            if operations.len() > max_total_ops {
                return Err(ServiceError::LimitExceeded {
                    limit: crate::errors::TemplateLimit::Depth,
                });
            }
            let operation = operations[op_index].clone();
            op_index += 1;
            let instance = operation.instance();
            match &operation {
                OperationService::Delete { .. } => {
                    prepare_instance_configs(
                        &memory,
                        instance,
                        entry.configs,
                        &mut configs,
                        &mut touched_devices,
                        &self._schemas,
                    )?;
                    let (_, collateral) = memory.inverse_with_collateral(instance, &mut configs)?;
                    collateral_candidates.extend(collateral);
                    if let Some(ov) = resource_overlay {
                        let mut guard = ov.lock().map_err(|_| {
                            ServiceError::ResourceManager(Box::new(
                                crate::resource_manager::ResourceManagerError::Unavailable {
                                    reason: "resource overlay lock poisoned".to_owned(),
                                },
                            ))
                        })?;
                        guard.release_all_for_owner(instance);
                    }
                }
                OperationService::Create { point, .. } | OperationService::Modify { point, .. } => {
                    if matches!(operation, OperationService::Modify { .. }) {
                        prepare_instance_configs(
                            &memory,
                            instance,
                            entry.configs,
                            &mut configs,
                            &mut touched_devices,
                            &self._schemas,
                        )?;
                        let (_, collateral) =
                            memory.inverse_with_collateral(instance, &mut configs)?;
                        collateral_candidates.extend(collateral);
                    }
                    let path = instance.path()?;
                    let implementation = self._registry.obtain(point)?;
                    if let Some(ov) = resource_overlay {
                        let mut guard = ov.lock().map_err(|_| {
                            ServiceError::ResourceManager(Box::new(
                                crate::resource_manager::ResourceManagerError::Unavailable {
                                    reason: "resource overlay lock poisoned".to_owned(),
                                },
                            ))
                        })?;
                        guard.begin_instance_pass(instance);
                    }
                    let current_data = work_data.as_ref().unwrap_or(entry.data);
                    let mut context = TemplateContext::new(
                        current_data,
                        path.clone(),
                        Arc::clone(&self._schemas),
                    )
                    .with_configs(&configs)
                    .with_limits(self.limits)
                    .with_trace(self.trace);
                    if let Some(ov) = resource_overlay {
                        context = context.with_resource_overlay(Arc::clone(ov));
                    }
                    let effects = match implementation {
                        Implementation::OnlyTemplate(template) => {
                            let applied =
                                template.apply(&context).map_err(|error| match error {
                                    crate::errors::TemplateError::UnknownDevice {
                                        device, ..
                                    } => ServiceError::AbsentDeviceSchema { device },
                                    crate::errors::TemplateError::ExpressionXPath { .. } => {
                                        if let Some(ov) = resource_overlay
                                            && let Ok(mut guard) = ov.lock()
                                            && let Some(rm_err) = guard.take_last_xpath_error()
                                        {
                                            return ServiceError::ResourceManager(Box::new(rm_err));
                                        }
                                        ServiceError::Template(Box::new(error))
                                    }
                                    other => ServiceError::Template(Box::new(other)),
                                })?;
                            if self.trace {
                                template_traces.push((
                                    template.name().to_owned(),
                                    applied.debug_trace().to_vec(),
                                ));
                            }
                            applied
                        }
                        Implementation::Callback(callback) => callback.create(&context)?,
                    };
                    if let Some(ov) = resource_overlay {
                        let mut guard = ov.lock().map_err(|_| {
                            ServiceError::ResourceManager(Box::new(
                                crate::resource_manager::ResourceManagerError::Unavailable {
                                    reason: "resource overlay lock poisoned".to_owned(),
                                },
                            ))
                        })?;
                        guard.finish_instance_pass(instance);
                    }
                    if let Some(properties) = effects.properties() {
                        properties_set.insert(instance.clone(), properties.clone());
                    }
                    for effect in effects.effects_of_plan() {
                        leaves_written.insert((
                            instance.clone(),
                            effect.device.clone(),
                            effect.path.clone(),
                        ));
                        touched_devices.insert(effect.device.clone());
                        initialize_config(
                            &effect.device,
                            entry.configs,
                            &mut configs,
                            &self._schemas,
                        )?;
                    }
                    for effect in effects.effects_before_memory() {
                        apply_effect_out_of_memory(effect, &mut configs)?;
                    }
                    memory.record(instance, &mut configs, &effects)?;
                    for effect in effects.effects_after_memory() {
                        apply_effect_out_of_memory(effect, &mut configs)?;
                    }
                    if let Some(mutated) = effects.modified_data() {
                        let stacked = discover_stacked_service_ops(
                            current_data,
                            mutated,
                            instance,
                            &memory,
                            &self._registry,
                        )?;
                        for stacked_op in stacked {
                            if !operations[op_index..]
                                .iter()
                                .any(|pending| pending.instance() == stacked_op.instance())
                            {
                                operations.push(stacked_op);
                            }
                        }
                        for (existing_inst, existing_xml) in &mut data_instances {
                            if existing_inst != instance
                                && let Ok(existing_path) = existing_inst.path()
                                && mutated.obtain(&existing_path).is_some()
                            {
                                let refreshed =
                                    mutated.extract(std::slice::from_ref(&existing_path));
                                *existing_xml =
                                    encoder_xml(&refreshed, &EncodingOptions::default());
                            }
                        }
                        work_data = Some(mutated.clone());
                    }
                    let latest_data = work_data.as_ref().unwrap_or(entry.data);
                    let extracted = latest_data.extract(std::slice::from_ref(&path));
                    data_instances.insert(
                        instance.clone(),
                        encoder_xml(&extracted, &EncodingOptions::default()),
                    );
                }
            }
        }
        operations.sort_by(|a, b| a.instance().cmp(b.instance()));
        operations.dedup_by(|b, a| {
            if a.instance() == b.instance() {
                *a = b.clone();
                true
            } else {
                false
            }
        });

        let mut differences = BTreeMap::new();
        let mut targets = BTreeMap::new();
        for device in touched_devices {
            let Some(after) = configs.get(&device) else {
                continue;
            };
            let empty_config;
            let prior = if let Some(prior) = entry.configs.get(&device) {
                prior
            } else {
                let schema = self._schemas.schema(&device).ok_or_else(|| {
                    ServiceError::AbsentDeviceSchema {
                        device: device.clone(),
                    }
                })?;
                empty_config = DataTree::new(schema);
                &empty_config
            };
            let difference = diff(prior, after).map_err(|e| ServiceError::Data(Box::new(e)))?;
            if !difference.is_empty() {
                differences.insert(device.clone(), difference);
                if let Some(target) = configs.remove(&device) {
                    targets.insert(device, target);
                }
            }
        }
        let warnings = warnings_write(&leaves_written, &memory)?;
        let op_instances: BTreeSet<IdInstance> =
            operations.iter().map(|o| o.instance().clone()).collect();
        let mut collateral_memory_instances = BTreeSet::new();
        for candidate in collateral_candidates {
            if op_instances.contains(&candidate) || !memory.contains(&candidate) {
                continue;
            }
            let prior = entry
                .memory
                .contains(&candidate)
                .then(|| entry.memory.instance_bytes(&candidate))
                .transpose()?;
            let after = memory.instance_bytes(&candidate)?;
            if prior.as_ref() != Some(&after) {
                collateral_memory_instances.insert(candidate);
            }
        }
        let mut memory_modified = !collateral_memory_instances.is_empty();
        if !memory_modified {
            for operation in &operations {
                let instance = operation.instance();
                let prior = entry
                    .memory
                    .contains(instance)
                    .then(|| entry.memory.instance_bytes(instance))
                    .transpose()?;
                let after = memory
                    .contains(instance)
                    .then(|| memory.instance_bytes(instance))
                    .transpose()?;
                if prior != after {
                    memory_modified = true;
                    break;
                }
            }
        }
        let resource_annexes = if let Some(ov) = resource_overlay {
            let guard = ov.lock().map_err(|_| {
                ServiceError::ResourceManager(Box::new(
                    crate::resource_manager::ResourceManagerError::Unavailable {
                        reason: "resource overlay lock poisoned".to_owned(),
                    },
                ))
            })?;
            guard
                .dirty_annexes()
                .map_err(|e| ServiceError::ResourceManager(Box::new(e)))?
        } else {
            AnnexesService::default()
        };
        Ok(PlanService::from_parts(
            operations,
            differences,
            targets,
            memory,
            memory_modified,
            warnings,
            data_instances,
        )
        .with_properties(properties_set)
        .with_template_traces(template_traces)
        .with_collateral_memory_instances(collateral_memory_instances)
        .with_modified_data(work_data)
        .with_resource_annexes(resource_annexes))
    }

    /// Builds the `Transaction` of the plan: one `ModificationTarget::Wanted` per device of
    /// `plan.targets()`. Error: `InvalidDevice` (name refused by `DeviceId`).
    ///
    /// ```no_run
    /// # fn example(c: &nos_services::cycle::CycleServices, p: &nos_services::cycle::PlanService) -> Result<(), nos_services::errors::ServiceError> {
    /// let _t = c.build_transaction(p)?;
    /// # Ok(()) }
    /// ```
    pub fn build_transaction(&self, plan: &PlanService) -> Result<Transaction, ServiceError> {
        let mut transaction = Transaction::new_value();
        for (name, target) in plan.targets() {
            let device = DeviceId::new(name).map_err(|e| ServiceError::InvalidDevice {
                device: name.clone(),
                reason: e.to_string(),
            })?;
            transaction
                .modify(device, ModificationTarget::Wanted(target.clone()))
                .map_err(|e| ServiceError::Transaction(Box::new(e)))?;
        }
        Ok(transaction)
    }

    /// Schedules the plan with `nos-txn`: **no connection**. `options` carries **already** `annexes`
    /// (`plan_annexes`): keys validated and refusal `AnnexeEtConfirmation` before any connection. The fingerprint
    /// of the `PlanTransaction` depends neither on the transaction identifier nor on the annexes: two calls on
    /// the same plan give the same fingerprint and the same payloads.
    ///
    /// # Errors
    ///
    /// `InvalidDevice`, then `Transaction(..)`: `EmptyTransaction` when `plan.is_empty()` (the caller
    /// tests `is_empty` first), `DeviceValidationDenied`, `DeviceNotSynchronized`…
    ///
    /// ```no_run
    /// # use nos_services::cycle::*;
    /// # fn example<X: TransactionExecutor>(c: &CycleServices, p: &PlanService, x: &X, o: &nos_txn::transaction::OptionsTransaction, a: &nos_services::memory::AnnexesService) -> Result<(), nos_services::errors::ServiceError> {
    /// let plan_tx = c.schedule(p, x, o, a)?;
    /// println!("{}", plan_tx.fingerprint);
    /// # Ok(()) }
    /// ```
    pub fn schedule<X: TransactionExecutor>(
        &self,
        plan: &PlanService,
        executor: &X,
        options: &OptionsTransaction,
        annexes: &AnnexesService,
    ) -> Result<PlanTransaction, ServiceError> {
        let mut transaction = self.build_transaction(plan)?;
        add_annexes(&mut transaction, annexes);
        executor
            .schedule(&transaction, options, annexes)
            .map_err(|e| ServiceError::Transaction(Box::new(e)))
    }

    /// Prepares the annexes, schedules, applies (proposal §5.3). The instance locks
    /// (`lock_keys`) are already taken by the caller, before `compute`. Order: empty plan and memory
    /// unchanged: `NothingToDo`; transaction identifier (that of the `Transaction`, or a
    /// `IdTransaction::new()` for an annex only); `storage.record` (refusal:
    /// `MemoryStorage`, **before** any connection); scheduling with the annexes; application with
    /// `options` as given (the fingerprint expected by the user is there) and `freshness` (copies
    /// and annexes read by `compute`, checked under the locks: `ServiceConflict`, nothing written). Empty plan
    /// and memory changed: `write_annex_only`. A failure writes no annex.
    ///
    /// # Errors
    ///
    /// `InvalidDevice`, `MemoryStorage`, `LimitExceeded { MemorySize }`, `ServiceConflict`,
    /// `Transaction(..)`.
    ///
    /// ```no_run
    /// # use nos_services::cycle::*;
    /// # use nos_services::memory::{ServiceFreshness, MemoryStorage};
    /// # async fn example<X: TransactionExecutor, S: MemoryStorage>(c: &CycleServices, p: &PlanService, x: &X, s: &S, f: &ServiceFreshness) -> Result<(), nos_services::errors::ServiceError> {
    /// let options = nos_txn::transaction::OptionsTransaction::new_items("alice", "creation vpn");
    /// let outcome = c.apply(p, x, options, s, f).await?;
    /// println!("{:?}", outcome.transaction);
    /// # Ok(()) }
    /// ```
    pub async fn apply<X: TransactionExecutor, S: MemoryStorage>(
        &self,
        plan: &PlanService,
        executor: &X,
        options: OptionsTransaction,
        storage: &S,
        freshness: &ServiceFreshness,
    ) -> Result<ServiceResult, ServiceError> {
        self.apply_with_annexes(
            plan,
            executor,
            options,
            storage,
            freshness,
            &AnnexesService::default(),
        )
        .await
    }

    /// Applies a service plan and extra versioned annexes in the same transaction.
    pub async fn apply_with_annexes<X: TransactionExecutor, S: MemoryStorage>(
        &self,
        plan: &PlanService,
        executor: &X,
        options: OptionsTransaction,
        storage: &S,
        freshness: &ServiceFreshness,
        extra_annexes: &AnnexesService,
    ) -> Result<ServiceResult, ServiceError> {
        if plan.is_empty()
            && !plan.memory_modified()
            && plan.resource_annexes().is_empty()
            && extra_annexes.is_empty()
        {
            self.notify_committed(plan);
            return Ok(ServiceResult {
                transaction: TransactionResult::NothingToDo,
                report: None,
                memory: plan.memory_after().clone(),
            });
        }
        let mut transaction = self.build_transaction(plan)?;
        let id = transaction.id();
        let mut annexes = storage.record(plan, &id).await?;
        for source in [plan.resource_annexes(), extra_annexes] {
            for annex in &source.writes {
                annexes.removals.retain(|key| key != &annex.key);
                annexes.writes.retain(|old| old.key != annex.key);
                annexes.writes.push(annex.clone());
            }
            for key in &source.removals {
                annexes.writes.retain(|old| old.key != *key);
                if !annexes.removals.contains(key) {
                    annexes.removals.push(key.clone());
                }
            }
        }
        annexes.writes.sort_by(|a, b| a.key.cmp(&b.key));
        annexes.removals.sort();
        add_annexes(&mut transaction, &annexes);
        let outcome = if plan.is_empty() {
            let report = executor
                .write_annex_only(id, &options, &annexes, freshness)
                .await?;
            (report.outcome.clone(), Some(report))
        } else {
            let plan_transaction = executor
                .schedule(&transaction, &options, &annexes)
                .map_err(|e| ServiceError::Transaction(Box::new(e)))?;
            let mut options = options;
            if options.fingerprint_expected.is_none() {
                options.fingerprint_expected = Some(plan_transaction.fingerprint);
            }
            let report = executor
                .apply(
                    &transaction,
                    &plan_transaction,
                    &options,
                    &annexes,
                    freshness,
                )
                .await?;
            (report.outcome.clone(), Some(report))
        };
        self.notify_committed(plan);
        Ok(ServiceResult {
            transaction: outcome.0,
            report: outcome.1,
            memory: plan.memory_after().clone(),
        })
    }

    /// Lets the callbacks keep what they computed for the instances of an applied plan
    /// (`compute` itself is a dry run and keeps nothing).
    pub(crate) fn notify_committed(&self, plan: &PlanService) {
        for operation in plan.operations() {
            match operation {
                OperationService::Create { instance, point }
                | OperationService::Modify { instance, point } => {
                    self._registry.notify_committed_with_properties(
                        Some(point),
                        instance,
                        false,
                        Some(plan.properties().get(instance)),
                    );
                }
                OperationService::Delete { instance } => {
                    self._registry
                        .notify_committed_with_properties(None, instance, true, None);
                }
            }
        }
    }
}

fn collect_service_instances_in_view(
    view: nos_data::tree::NodeView<'_>,
    registry: &crate::servicepoint::ServicePointRegistry,
    found: &mut BTreeMap<IdInstance, String>,
) {
    if let Some(point) = view.schema().service_point()
        && registry.obtain(&point).is_ok()
    {
        found.insert(IdInstance::from_path(&view.path()), point);
        return;
    }
    for child in view.children() {
        collect_service_instances_in_view(child, registry, found);
    }
}

fn discover_stacked_service_ops(
    before: &DataTree,
    after: &DataTree,
    current_instance: &IdInstance,
    memory: &ServiceMemory,
    registry: &crate::servicepoint::ServicePointRegistry,
) -> Result<Vec<OperationService>, ServiceError> {
    let delta = diff(before, after).map_err(|e| ServiceError::Data(Box::new(e)))?;
    if delta.is_empty() {
        return Ok(Vec::new());
    }
    let mut touched_services = BTreeMap::<IdInstance, String>::new();
    for change in delta.changes() {
        for depth in 1..=change.path.steps().len() {
            let prefix =
                nos_data::path::DataPath::from_steps(change.path.steps()[..depth].to_vec());
            let id = IdInstance::from_path(&prefix);
            if &id == current_instance {
                break;
            }
            if let Ok(point) = point_schema_of_instance(after, &id)
                && registry.obtain(&point).is_ok()
            {
                touched_services.insert(id, point);
                break;
            }
        }
        match &change.kind {
            nos_data::diff::ChangeKind::Created { content, .. } => {
                collect_service_instances_in_view(content.view(), registry, &mut touched_services);
            }
            nos_data::diff::ChangeKind::Deleted { old, .. } => {
                collect_service_instances_in_view(old.view(), registry, &mut touched_services);
            }
            _ => {}
        }
    }
    touched_services.remove(current_instance);
    let mut ops = Vec::with_capacity(touched_services.len());
    for (sub_inst, point) in touched_services {
        let sub_path = sub_inst.path()?;
        if after.obtain(&sub_path).is_some() {
            if memory.contains(&sub_inst) {
                ops.push(OperationService::Modify {
                    instance: sub_inst,
                    point,
                });
            } else {
                ops.push(OperationService::Create {
                    instance: sub_inst,
                    point,
                });
            }
        } else if memory.contains(&sub_inst) {
            ops.push(OperationService::Delete { instance: sub_inst });
        }
    }
    Ok(ops)
}

pub(crate) fn point_schema_of_instance(
    data: &DataTree,
    instance: &IdInstance,
) -> Result<String, ServiceError> {
    let path = instance.path()?;
    let Some(first_one) = path.steps().first() else {
        return Err(ServiceError::UnknownServicePoint {
            point: instance.text().to_owned(),
        });
    };
    let Some(mut previous_module) = first_one.module.as_deref() else {
        return Err(ServiceError::UnknownServicePoint {
            point: instance.text().to_owned(),
        });
    };
    let mut schema_path = String::new();
    for (index, step) in path.steps().iter().enumerate() {
        let module = step.module.as_deref().unwrap_or(previous_module);
        schema_path.push('/');
        if index == 0 || module != previous_module {
            schema_path.push_str(module);
            schema_path.push(':');
        }
        schema_path.push_str(&step.name);
        previous_module = module;
    }
    data.schema()
        .node(&schema_path)
        .ok()
        .and_then(|node| node.service_point())
        .filter(|point| !point.is_empty())
        .ok_or_else(|| ServiceError::UnknownServicePoint {
            point: instance.text().to_owned(),
        })
}

fn apply_effect_out_of_memory(
    effect: &DeviceEffect,
    configs: &mut DevicesState,
) -> Result<(), ServiceError> {
    let Some(config) = configs.get_mut(&effect.device) else {
        return Err(ServiceError::AbsentDeviceSchema {
            device: effect.device.clone(),
        });
    };
    crate::memory::apply_effect(config, effect)
}

fn add_annexes(transaction: &mut Transaction, annexes: &AnnexesService) {
    for annex in &annexes.writes {
        transaction.write_annex(&annex.key, annex.bytes.clone());
    }
    for key in &annexes.removals {
        transaction.remove_annex(key);
    }
}

fn prepare_instance_configs(
    memory: &ServiceMemory,
    instance: &IdInstance,
    configs_source: &DevicesState,
    configs: &mut DevicesState,
    devices: &mut BTreeSet<String>,
    schemas: &Arc<dyn SchemasProvider>,
) -> Result<(), ServiceError> {
    for device in memory.device_instances(instance)? {
        devices.insert(device.clone());
        initialize_config(&device, configs_source, configs, schemas)?;
    }
    Ok(())
}

fn initialize_config(
    device: &str,
    configs_source: &DevicesState,
    configs: &mut DevicesState,
    schemas: &Arc<dyn SchemasProvider>,
) -> Result<(), ServiceError> {
    if configs.contains_key(device) {
        return Ok(());
    }
    let copy = if let Some(config) = configs_source.get(device) {
        config.clone()
    } else {
        let schema = schemas
            .schema(device)
            .ok_or_else(|| ServiceError::AbsentDeviceSchema {
                device: device.to_owned(),
            })?;
        DataTree::new(schema)
    };
    configs.insert(device.to_owned(), copy);
    Ok(())
}

fn warnings_write(
    leaves_written: &BTreeSet<(IdInstance, String, nos_data::path::DataPath)>,
    memory: &ServiceMemory,
) -> Result<Vec<ServiceWarning>, ServiceError> {
    let mut writes = BTreeMap::<
        (String, nos_data::path::DataPath),
        BTreeMap<IdInstance, Option<nos_data::value::DataValue>>,
    >::new();
    let mut operated = BTreeSet::new();
    for (instance, device, path) in leaves_written {
        operated.insert(instance.clone());
        for value in memory.log_written_values(instance, device, path)? {
            writes
                .entry((device.clone(), path.clone()))
                .or_default()
                .insert(instance.clone(), value);
        }
    }
    let written_nodes = writes.keys().cloned().collect::<Vec<_>>();
    for (device, path) in written_nodes {
        for instance in memory.writer_instances(&device, &path) {
            if writes
                .get(&(device.clone(), path.clone()))
                .is_some_and(|values| values.contains_key(&instance))
            {
                continue;
            }
            for value in memory.log_written_values(&instance, &device, &path)? {
                writes
                    .entry((device.clone(), path.clone()))
                    .or_default()
                    .insert(instance.clone(), value);
            }
        }
    }
    Ok(writes
        .into_iter()
        .filter_map(|((device, path), values)| {
            let distinct = values.values().collect::<BTreeSet<_>>();
            let contains_operation = values.keys().any(|instance| operated.contains(instance));
            (distinct.len() > 1 && contains_operation).then(|| ServiceWarning::ConcurrentWrite {
                device,
                path,
                instances: values.keys().cloned().collect(),
            })
        })
        .collect())
}

/// Compile guard: `Send + Sync`.
const fn verify_send_sync<T: Send + Sync>() {}
const _: () = {
    verify_send_sync::<CycleServices>();
    verify_send_sync::<PlanService>();
    verify_send_sync::<OperationService>();
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::DevicesState;
    use crate::servicepoint::ServiceCallback;
    use crate::template::OperationTemplate;
    use crate::template::evaluation::{DeviceEffect, Effects};
    use nos_data::codec_xml::{DecodingOptions, decoder_xml};
    use nos_data::path::DataPath;
    use nos_data::value::DataValue;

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

    struct SingleDeviceSchemas(Arc<nos_yang::context::YangContext>);

    impl SchemasProvider for SingleDeviceSchemas {
        fn schema(&self, device: &str) -> Option<Arc<nos_yang::context::YangContext>> {
            (device == "r1").then(|| Arc::clone(&self.0))
        }

        fn profile(&self, device: &str) -> Option<String> {
            (device == "r1").then(|| "test".to_owned())
        }

        fn devices(&self) -> Vec<String> {
            vec!["r1".to_owned()]
        }
    }

    struct MeasureSchemas(Arc<nos_yang::context::YangContext>);

    impl SchemasProvider for MeasureSchemas {
        fn schema(&self, device: &str) -> Option<Arc<nos_yang::context::YangContext>> {
            device.starts_with('r').then(|| Arc::clone(&self.0))
        }

        fn profile(&self, device: &str) -> Option<String> {
            device.starts_with('r').then(|| "measure".to_owned())
        }

        fn devices(&self) -> Vec<String> {
            Vec::new()
        }
    }

    struct MeasureCallback;

    impl ServiceCallback for MeasureCallback {
        fn create(&self, _context: &TemplateContext<'_>) -> Result<Effects, ServiceError> {
            Ok(Effects::new(vec![DeviceEffect {
                device: "r1".to_owned(),
                path: path("/unit:config/unit:value"),
                operation: OperationTemplate::Merge,
                value: Some(DataValue::Chain("new".to_owned())),
                insertion: None,
            }]))
        }
    }

    struct CallbackWithLimits(TemplateLimits);

    impl ServiceCallback for CallbackWithLimits {
        fn create(&self, context: &TemplateContext<'_>) -> Result<Effects, ServiceError> {
            assert_eq!(context.limits(), self.0);
            MeasureCallback.create(context)
        }
    }

    fn path(text: &str) -> DataPath {
        DataPath::parse(text).unwrap_or_else(|error| panic!("invalid path : {error}"))
    }

    fn id(text: &str) -> IdInstance {
        IdInstance::from_path(&path(text))
    }

    fn schema_config() -> Arc<nos_yang::context::YangContext> {
        Arc::new(
            nos_yang::context::ContextBuilder::new()
                .add_module_text(
                    "module unit { yang-version 1.1; namespace \"urn:unit\"; prefix unit; container config { leaf value { type string; } } }",
                    nos_yang::context::FormatSource::Yang,
                )
                .and_then(nos_yang::context::ContextBuilder::compile)
                .unwrap_or_else(|error| panic!("invalid schema : {error}")),
        )
    }

    #[test]
    fn instance_under_container_resolved_for_calculation_and_lock() {
        let schema_service = Arc::new(
            nos_yang::context::ContextBuilder::new()
                .add_module_text(
                    "module tailf-ncs { yang-version 1.1; namespace \"urn:tailf\"; prefix ncs; extension servicepoint { argument name; } }",
                    nos_yang::context::FormatSource::Yang,
                )
                .and_then(|builder| {
                    builder.add_module_text(
                        "module service { yang-version 1.1; namespace \"urn:service\"; prefix s; import tailf-ncs { prefix ncs; } container services { list vpn { key name; ncs:servicepoint \"p\"; leaf name { type string; } } } }",
                        nos_yang::context::FormatSource::Yang,
                    )
                })
                .and_then(nos_yang::context::ContextBuilder::compile)
                .unwrap_or_else(|error| panic!("invalid nested schema : {error}")),
        );
        let data = decoder_xml(
            &schema_service,
            b"<services xmlns=\"urn:service\"><vpn><name>v1</name></vpn></services>",
            &DecodingOptions::default(),
        )
        .unwrap_or_else(|error| panic!("invalid nested data : {error}"));
        let instance = id("/service:services/service:vpn[name='v1']");
        let registry = Arc::new(ServicePointRegistry::new());
        let limits = TemplateLimits {
            depth: 12,
            iterations: 34,
            effects: 56,
        };
        registry
            .record(
                "p",
                Implementation::Callback(Arc::new(CallbackWithLimits(limits))),
            )
            .unwrap_or_else(|error| panic!("callback registration : {error}"));
        let schemas: Arc<dyn SchemasProvider> = Arc::new(SingleDeviceSchemas(schema_config()));
        let cycle = CycleServices::new(registry, schemas).with_limits(limits);
        let operations = [OperationService::Create {
            instance: instance.clone(),
            point: "p".to_owned(),
        }];

        let keys = cycle
            .lock_keys(&data, &operations)
            .unwrap_or_else(|error| panic!("lock keys : {error}"));
        assert_eq!(keys, vec![format!("service:p/{}", instance.text())]);
        let entry = CycleEntry {
            data: &data,
            configs: &DevicesState::new(),
            memory: &ServiceMemory::new_value(),
            operations: &operations,
        };
        let plan = cycle
            .compute(&entry)
            .unwrap_or_else(|error| panic!("nested compute : {error}"));
        assert_eq!(plan.touched_devices(), BTreeSet::from(["r1".to_owned()]));
        assert_eq!(plan.data_instances().len(), 1);
    }

    #[test]
    fn computation_without_operation_touches_no_device() {
        let cycle = CycleServices::new(
            Arc::new(ServicePointRegistry::new()),
            Arc::new(EmptySchemas),
        );
        let data = DataTree::new(Arc::new(
            nos_yang::context::ContextBuilder::new()
                .compile()
                .unwrap_or_else(|error| panic!("invalid empty schema : {error}")),
        ));
        let entry = CycleEntry {
            data: &data,
            configs: &DevicesState::new(),
            memory: &ServiceMemory::new_value(),
            operations: &[],
        };

        let plan = cycle
            .compute(&entry)
            .unwrap_or_else(|error| panic!("computation : {error}"));
        assert!(plan.is_empty());
        assert!(plan.targets().is_empty());
        assert!(plan.memory_after().instances().is_empty());
    }

    #[test]
    fn plan_consumed_returns_target_configs_and_memory_after() {
        let mut targets = DevicesState::new();
        targets.insert("r1".to_owned(), DataTree::new(schema_config()));
        let memory = ServiceMemory::new_value();
        let plan = PlanService::from_parts(
            Vec::new(),
            BTreeMap::new(),
            targets,
            memory,
            false,
            Vec::new(),
            BTreeMap::new(),
        );

        let (targets, memory) = plan.into_parts();

        assert_eq!(
            targets.keys().map(String::as_str).collect::<Vec<_>>(),
            ["r1"]
        );
        assert!(memory.instances().is_empty());
    }

    #[test]
    fn computation_refuses_unknown_instance_before_service_point() {
        let cycle = CycleServices::new(
            Arc::new(ServicePointRegistry::new()),
            Arc::new(EmptySchemas),
        );
        let data = DataTree::new(Arc::new(
            nos_yang::context::ContextBuilder::new()
                .compile()
                .unwrap_or_else(|error| panic!("invalid empty schema : {error}")),
        ));
        let operation = OperationService::Delete {
            instance: id("/unit:service[name='absent']"),
        };
        let configs = DevicesState::new();
        let memory = ServiceMemory::new_value();
        let entry = CycleEntry {
            data: &data,
            configs: &configs,
            memory: &memory,
            operations: &[operation],
        };

        assert!(matches!(
            cycle.compute(&entry),
            Err(ServiceError::InstanceUnknown { .. })
        ));
    }

    #[test]
    fn writes_of_two_instances_on_device_are_signaled() {
        let instance_a = id("/unit:service[name='a']");
        let instance_b = id("/unit:service[name='b']");
        let mut memory = ServiceMemory::new_value();
        let mut configs = DevicesState::new();
        configs.insert("r1".to_owned(), DataTree::new(schema_config()));
        let effects_a = Effects::new(vec![DeviceEffect {
            device: "r1".to_owned(),
            path: path("/unit:config/unit:value"),
            operation: OperationTemplate::Merge,
            value: Some(DataValue::Chain("a".to_owned())),
            insertion: None,
        }]);
        let effects_b = Effects::new(vec![DeviceEffect {
            device: "r1".to_owned(),
            path: path("/unit:config/unit:value"),
            operation: OperationTemplate::Merge,
            value: Some(DataValue::Chain("b".to_owned())),
            insertion: None,
        }]);
        assert!(memory.record(&instance_a, &mut configs, &effects_a).is_ok());
        assert!(memory.record(&instance_b, &mut configs, &effects_b).is_ok());
        let leaves_written = BTreeSet::from([
            (
                instance_a.clone(),
                "r1".to_owned(),
                path("/unit:config/unit:value"),
            ),
            (
                instance_b.clone(),
                "r1".to_owned(),
                path("/unit:config/unit:value"),
            ),
        ]);
        let warnings = warnings_write(&leaves_written, &memory)
            .unwrap_or_else(|error| panic!("warnings: {error}"));
        assert_eq!(warnings.len(), 1);
        assert!(matches!(
            &warnings[0],
            ServiceWarning::ConcurrentWrite { device, instances, .. }
                if device == "r1" && instances == &[id("/unit:service[name='a']"), id("/unit:service[name='b']")]
        ));
    }

    #[test]
    fn writing_equal_to_origin_is_logged_for_warning() {
        let instance_a = id("/unit:service[name='a']");
        let instance_b = id("/unit:service[name='b']");
        let target = path("/unit:config/unit:value");
        let mut configs = DevicesState::new();
        let mut config = DataTree::new(schema_config());
        config
            .define_leaf(&target, DataValue::Chain("origin".to_owned()))
            .unwrap_or_else(|error| panic!("initial config: {error}"));
        configs.insert("r1".to_owned(), config);
        let mut memory = ServiceMemory::new_value();
        let same_origin = Effects::new(vec![DeviceEffect {
            device: "r1".to_owned(),
            path: target.clone(),
            operation: OperationTemplate::Merge,
            value: Some(DataValue::Chain("origin".to_owned())),
            insertion: None,
        }]);
        let other_value = Effects::new(vec![DeviceEffect {
            device: "r1".to_owned(),
            path: target.clone(),
            operation: OperationTemplate::Merge,
            value: Some(DataValue::Chain("other".to_owned())),
            insertion: None,
        }]);
        memory
            .record(&instance_a, &mut configs, &same_origin)
            .unwrap_or_else(|error| panic!("origin write : {error}"));
        memory
            .record(&instance_b, &mut configs, &other_value)
            .unwrap_or_else(|error| panic!("write concurrent : {error}"));

        let candidates = BTreeSet::from([(instance_a.clone(), "r1".to_owned(), target)]);
        let warnings = warnings_write(&candidates, &memory)
            .unwrap_or_else(|error| panic!("warning : {error}"));
        assert_eq!(warnings.len(), 1);
        assert!(matches!(
            &warnings[0],
            ServiceWarning::ConcurrentWrite { instances, .. }
                if instances == &[instance_a, instance_b]
        ));
    }

    #[test]
    fn diagnostics_plan_and_entry_expose_metadata_without_values() {
        let operations = vec![OperationService::Delete {
            instance: id("/unit:service[name='a']"),
        }];
        let entry = CycleEntry {
            data: &DataTree::new(Arc::new(
                nos_yang::context::ContextBuilder::new()
                    .compile()
                    .unwrap_or_else(|error| panic!("invalid empty schema : {error}")),
            )),
            configs: &DevicesState::new(),
            memory: &ServiceMemory::new_value(),
            operations: &operations,
        };
        assert!(format!("{entry:?}").contains("operations: 1"));

        let plan = PlanService::from_parts(
            operations,
            BTreeMap::new(),
            DevicesState::new(),
            ServiceMemory::new_value(),
            false,
            Vec::new(),
            BTreeMap::new(),
        );
        assert!(format!("{plan:?}").contains("operations: 1"));
        assert_eq!(
            plan.modified_instances(),
            BTreeSet::from([id("/unit:service[name='a']")])
        );
        assert!(plan.data_instances().is_empty());
        assert!(plan.differences().is_empty());
        assert!(plan.targets().is_empty());
        assert!(!plan.memory_modified());
        assert!(plan.warnings().is_empty());
        assert!(plan.is_empty());
    }

    #[test]
    fn excess_operation_count_refused_before_sort() {
        let cycle = CycleServices::new(
            Arc::new(ServicePointRegistry::new()),
            Arc::new(EmptySchemas),
        );
        let data = DataTree::new(Arc::new(
            nos_yang::context::ContextBuilder::new()
                .compile()
                .unwrap_or_else(|error| panic!("invalid empty schema : {error}")),
        ));
        let configs = DevicesState::new();
        let memory = ServiceMemory::new_value();
        let operations = vec![
            OperationService::Delete {
                instance: id("/unit:service[name='a']"),
            };
            OPERATIONS_LIMIT + 1
        ];
        let entry = CycleEntry {
            data: &data,
            configs: &configs,
            memory: &memory,
            operations: &operations,
        };
        assert!(matches!(
            cycle.compute(&entry),
            Err(ServiceError::LimitExceeded {
                limit: crate::errors::TemplateLimit::Operations
            })
        ));
    }

    #[test]
    fn restoration_refuses_absent_device_schema() {
        let instance = id("/unit:service[name='a']");
        let mut memory = ServiceMemory::new_value();
        let mut configs = DevicesState::new();
        configs.insert("r1".to_owned(), DataTree::new(schema_config()));
        let effects = Effects::new(vec![DeviceEffect {
            device: "r1".to_owned(),
            path: path("/unit:config/unit:value"),
            operation: OperationTemplate::Merge,
            value: Some(DataValue::Chain("persisted".to_owned())),
            insertion: None,
        }]);
        assert!(memory.record(&instance, &mut configs, &effects).is_ok());
        configs.clear();
        let schemas: Arc<dyn SchemasProvider> = Arc::new(EmptySchemas);
        assert!(matches!(
            prepare_instance_configs(
                &memory,
                &instance,
                &DevicesState::new(),
                &mut configs,
                &mut BTreeSet::new(),
                &schemas,
            ),
            Err(ServiceError::AbsentDeviceSchema { device }) if device == "r1"
        ));
    }

    #[test]
    fn measure_cycle_overhead_small_change_release() {
        let schema_config = schema_config();
        let schema_service = Arc::new(
            nos_yang::context::ContextBuilder::new()
                .add_module_text(
                    "module tailf-ncs { yang-version 1.1; namespace \"urn:tailf\"; prefix ncs; extension servicepoint { argument name; } }",
                    nos_yang::context::FormatSource::Yang,
                )
                .and_then(|builder| {
                    builder.add_module_text(
                        "module service { yang-version 1.1; namespace \"urn:service\"; prefix s; import tailf-ncs { prefix ncs; } list vpn { key name; ncs:servicepoint \"p\"; leaf name { type string; } } }",
                        nos_yang::context::FormatSource::Yang,
                    )
                })
                .and_then(nos_yang::context::ContextBuilder::compile)
                .unwrap_or_else(|error| panic!("invalid service schema : {error}")),
        );
        let data = decoder_xml(
            &schema_service,
            b"<vpn xmlns=\"urn:service\"><name>v1</name></vpn>",
            &DecodingOptions::default(),
        )
        .unwrap_or_else(|error| panic!("invalid service data : {error}"));
        let registry = Arc::new(ServicePointRegistry::new());
        registry
            .record("p", Implementation::Callback(Arc::new(MeasureCallback)))
            .unwrap_or_else(|error| panic!("callback registration : {error}"));
        let schemas: Arc<dyn SchemasProvider> = Arc::new(SingleDeviceSchemas(schema_config));
        let cycle = CycleServices::new(registry, schemas);
        let mut configs = DevicesState::from([(
            "r1".to_owned(),
            DataTree::new(Arc::new(
                nos_yang::context::ContextBuilder::new()
                    .add_module_text(
                        "module unit { yang-version 1.1; namespace \"urn:unit\"; prefix unit; container config { leaf value { type string; } } }",
                        nos_yang::context::FormatSource::Yang,
                    )
                    .and_then(nos_yang::context::ContextBuilder::compile)
                    .unwrap_or_else(|error| panic!("invalid device schema : {error}")),
            )),
        )]);
        let instance = id("/service:vpn[name='v1']");
        let mut memory = ServiceMemory::new_value();
        let effects_before = Effects::new(vec![DeviceEffect {
            device: "r1".to_owned(),
            path: path("/unit:config/unit:value"),
            operation: OperationTemplate::Merge,
            value: Some(DataValue::Chain("old".to_owned())),
            insertion: None,
        }]);
        memory
            .record(&instance, &mut configs, &effects_before)
            .unwrap_or_else(|error| panic!("initialization of the measurement memory : {error}"));
        let operations = [OperationService::Modify {
            instance,
            point: "p".to_owned(),
        }];
        let entry = CycleEntry {
            data: &data,
            configs: &configs,
            memory: &memory,
            operations: &operations,
        };
        let repetitions = 1_000_u32;
        let start = std::time::Instant::now();
        let mut latest = None;
        for _ in 0..repetitions {
            latest = Some(
                cycle
                    .compute(&entry)
                    .unwrap_or_else(|error| panic!("measure computation: {error}")),
            );
        }
        let total_time = start.elapsed();
        let plan = latest.unwrap_or_else(|| panic!("no plan computed"));
        assert_eq!(plan.operations().len(), 1);
        assert_eq!(plan.touched_devices(), BTreeSet::from(["r1".to_owned()]));
        eprintln!(
            "WP316_COST repetitions={repetitions} operations_par_calcul={} equipements_touches={} total_ns={} ns_par_calcul={}",
            plan.operations().len(),
            plan.touched_devices().len(),
            total_time.as_nanos(),
            total_time.as_nanos() / u128::from(repetitions),
        );
    }

    #[test]
    fn measure_cycle_cost_at_release_scale() {
        let schema_config = Arc::new(
            nos_yang::context::ContextBuilder::new()
                .add_module_text(
                    "module unit { yang-version 1.1; namespace \"urn:unit\"; prefix unit; container config { leaf value { type string; } leaf extra1 { type string; } leaf extra2 { type string; } leaf extra3 { type string; } leaf extra4 { type string; } } }",
                    nos_yang::context::FormatSource::Yang,
                )
                .and_then(nos_yang::context::ContextBuilder::compile)
                .unwrap_or_else(|error| panic!("invalid device schema : {error}")),
        );
        let schema_service = Arc::new(
            nos_yang::context::ContextBuilder::new()
                .add_module_text(
                    "module tailf-ncs { yang-version 1.1; namespace \"urn:tailf\"; prefix ncs; extension servicepoint { argument name; } }",
                    nos_yang::context::FormatSource::Yang,
                )
                .and_then(|builder| {
                    builder.add_module_text(
                        "module service { yang-version 1.1; namespace \"urn:service\"; prefix s; import tailf-ncs { prefix ncs; } list vpn { key name; ncs:servicepoint \"p\"; leaf name { type string; } } }",
                        nos_yang::context::FormatSource::Yang,
                    )
                })
                .and_then(nos_yang::context::ContextBuilder::compile)
                .unwrap_or_else(|error| panic!("invalid service schema : {error}")),
        );
        let data = decoder_xml(
            &schema_service,
            b"<vpn xmlns=\"urn:service\"><name>v1</name></vpn>",
            &DecodingOptions::default(),
        )
        .unwrap_or_else(|error| panic!("invalid service data : {error}"));
        let registry = Arc::new(ServicePointRegistry::new());
        registry
            .record("p", Implementation::Callback(Arc::new(MeasureCallback)))
            .unwrap_or_else(|error| panic!("callback registration : {error}"));
        let cycle = CycleServices::new(
            registry,
            Arc::new(MeasureSchemas(Arc::clone(&schema_config))),
        );
        let operation_id = id("/service:vpn[name='v1']");
        let operations = [OperationService::Modify {
            instance: operation_id.clone(),
            point: "p".to_owned(),
        }];
        let fields = ["value", "extra1", "extra2", "extra3", "extra4"];

        for device_count in [1_usize, 200] {
            for instance_count in [1_000_usize, 20_000] {
                let mut configs = (0..device_count)
                    .map(|index| {
                        (
                            format!("r{}", index + 1),
                            DataTree::new(Arc::clone(&schema_config)),
                        )
                    })
                    .collect::<DevicesState>();
                let mut memory = ServiceMemory::new_value();
                for instance_index in 0..instance_count {
                    let instance = if instance_index == 0 {
                        operation_id.clone()
                    } else {
                        id(&format!(
                            "/service:vpn[name='instance-{instance_index:05}']"
                        ))
                    };
                    let device = if instance_index == 0 {
                        "r1".to_owned()
                    } else {
                        format!("r{}", instance_index % device_count + 1)
                    };
                    let effects = Effects::new(
                        fields
                            .iter()
                            .enumerate()
                            .map(|(champ_index, field)| DeviceEffect {
                                device: device.clone(),
                                path: path(&format!("/unit:config/unit:{field}")),
                                operation: OperationTemplate::Merge,
                                value: Some(DataValue::Chain(format!(
                                    "instance-{instance_index:05}-valeur-{champ_index}"
                                ))),
                                insertion: None,
                            })
                            .collect(),
                    );
                    memory
                        .record(&instance, &mut configs, &effects)
                        .unwrap_or_else(|error| {
                            panic!("measurement memory initialization : {error}")
                        });
                }

                let entry = CycleEntry {
                    data: &data,
                    configs: &configs,
                    memory: &memory,
                    operations: &operations,
                };
                let repetitions = if instance_count == 20_000 {
                    30_u32
                } else {
                    100_u32
                };
                let mut means = Vec::with_capacity(2);
                for execution in 1..=2 {
                    let start = std::time::Instant::now();
                    let mut latest = None;
                    for _ in 0..repetitions {
                        latest = Some(
                            cycle
                                .compute(&entry)
                                .unwrap_or_else(|error| panic!("measure computation: {error}")),
                        );
                    }
                    let total_time = start.elapsed();
                    let plan = latest.unwrap_or_else(|| panic!("no plan computed"));
                    assert_eq!(plan.operations().len(), 1);
                    assert_eq!(plan.touched_devices(), BTreeSet::from(["r1".to_owned()]));
                    let mean_ns = total_time.as_nanos() / u128::from(repetitions);
                    means.push(mean_ns);
                    eprintln!(
                        "WP316_SCALE instances={instance_count} entrees_par_instance=5 configs_equipements={device_count} execution={execution} repetitions={repetitions} total_ns={} ns_par_calcul={mean_ns}",
                        total_time.as_nanos(),
                    );
                }
                eprintln!(
                    "WP316_SCALE_SUMMARY instances={instance_count} configs_equipements={device_count} execution_1_ns_par_calcul={} execution_2_ns_par_calcul={}",
                    means[0], means[1],
                );
            }
        }
    }

    #[test]
    fn merge_device_candidate_keeps_direct_edits_on_overlap_and_allows_direct_deletions() {
        let schema = Arc::new(
            nos_yang::context::ContextBuilder::new()
                .add_module_text(
                    r#"module dev-test {
                      yang-version 1.1;
                      namespace "urn:test:dev-merge";
                      prefix dt;
                      container cfg {
                        leaf a { type string; }
                        leaf b { type string; }
                        leaf c { type string; }
                        leaf obsolete { type string; }
                      }
                    }"#,
                    nos_yang::context::FormatSource::Yang,
                )
                .and_then(nos_yang::context::ContextBuilder::compile)
                .expect("device schema compiles"),
        );
        let mut base = DataTree::new(Arc::clone(&schema));
        base.define_text(
            &nos_data::path::DataPath::parse("/dev-test:cfg/obsolete").expect("path"),
            "gone",
        )
        .expect("define obsolete");

        // Candidate deletes `obsolete`, adds `a = direct-a` and `b = direct-b`.
        let mut candidate = DataTree::new(Arc::clone(&schema));
        candidate
            .define_text(
                &nos_data::path::DataPath::parse("/dev-test:cfg/a").expect("path"),
                "direct-a",
            )
            .expect("define a");
        candidate
            .define_text(
                &nos_data::path::DataPath::parse("/dev-test:cfg/b").expect("path"),
                "direct-b",
            )
            .expect("define b");

        // Service computed on `candidate`: overwrites `b = svc-b` and adds `c = svc-c`.
        let mut svc_after = candidate.clone();
        svc_after
            .define_text(
                &nos_data::path::DataPath::parse("/dev-test:cfg/b").expect("path"),
                "svc-b",
            )
            .expect("define svc b");
        svc_after
            .define_text(
                &nos_data::path::DataPath::parse("/dev-test:cfg/c").expect("path"),
                "svc-c",
            )
            .expect("define svc c");

        let svc_diff = diff(&candidate, &svc_after).expect("svc diff");
        let mut plan = PlanService::from_parts(
            Vec::new(),
            BTreeMap::from([("r1".to_owned(), svc_diff)]),
            BTreeMap::from([("r1".to_owned(), svc_after)]),
            ServiceMemory::new_value(),
            true,
            Vec::new(),
            BTreeMap::new(),
        );

        plan.merge_device_candidate("r1".to_owned(), &base, &candidate)
            .expect("merge candidate onto service target");

        let target = plan.targets().get("r1").expect("r1 target present");
        let val = |p: &str| {
            target
                .obtain(&nos_data::path::DataPath::parse(p).expect("path"))
                .and_then(|n| n.value())
                .map(|v| v.canonical_form())
        };
        assert_eq!(val("/dev-test:cfg/a").as_deref(), Some("direct-a"));
        assert_eq!(val("/dev-test:cfg/b").as_deref(), Some("direct-b"));
        assert_eq!(val("/dev-test:cfg/c").as_deref(), Some("svc-c"));
        assert_eq!(val("/dev-test:cfg/obsolete"), None);
    }
}
